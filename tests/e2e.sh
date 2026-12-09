#!/usr/bin/env bash
# end-to-end test: connects two shortwired instances through a local peer-linker
# and checks that packets pass through the tunnel in both directions.
# runs inside an unprivileged user namespace, so no root privileges are required.
#
# topology:
#   outer netns:    peer-linker, server daemons, link$i 10.0.$i.1/24, vnics 192.168.2.$((4i+1))/24
#   inner netns $i: client daemon $i,            wan    10.0.$i.2/24, vnic  192.168.2.$((4i+2))/24
#   link$i and wan in inner netns $i are connected by netns-link
#   all vnics share the same subnet, so each pair relies on the host route to its peer
#
# usage: e2e.sh SHORTWIRED PEER_LINKER NETNS_LINK TCP_TRANSFER MAX_UDP_PACKET_SIZE LINK_MTU PAIRS [SERVER_ARGS...]
#   MAX_UDP_PACKET_SIZE: udp packets larger than this are dropped by the link, 0 for unlimited
#                        the daemons are expected to calibrate the mtu below it
#   LINK_MTU: mtu of the link devices, 0 for default
#             the kernel would fragment larger datagrams, so the daemons are expected to
#             calibrate the mtu so that the outer packets fit in it without fragmentation
#   PAIRS: number of server-client pairs to run at the same time
#   -e METHOD in SERVER_ARGS enables encryption with a generated key
set -u

if [[ -z ${SHORTWIRE_E2E_INNER:-} ]]; then
    SHORTWIRE_E2E_INNER=1 exec unshare --map-root-user --net "$0" "$@"
fi

shortwired=$(realpath "$1")
peer_linker=$(realpath "$2")
netns_link=$(realpath "$3")
tcp_transfer=$(realpath "$4")
max_udp_packet_size=$5
link_mtu=$6
num_pairs=$7
shift 7
server_args=("$@")

workdir=$(mktemp -d)
pids=()

cleanup() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null
    done
    wait 2>/dev/null
    rm -rf "$workdir"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*"
    for log in "$workdir"/*.log; do
        echo "==== $(basename "$log") ===="
        cat "$log"
    done
    exit 1
}

# in_inner INDEX COMMAND...
in_inner() {
    local index=$1
    shift
    nsenter --net=/proc/${inners[index]}/ns/net "$@"
}

# wait_for_line FILE PATTERN PID
wait_for_line() {
    for _ in $(seq 300); do
        grep -q -- "$2" "$1" && return 0
        kill -0 "$3" 2>/dev/null || fail "$(basename "$1" .log) exited before printing \"$2\""
        sleep 0.1
    done
    fail "timed out waiting for \"$2\" in $(basename "$1" .log)"
}

# setup network
# pair i has its own inner netns, connected to the outer netns by link$i
ip link set lo up || fail "failed to setup network"
inners=()
for ((i = 0; i < num_pairs; i += 1)); do
    unshare --net sleep infinity &
    inners+=($!)
    pids+=($!)
    sleep 0.1 # wait for unshare
    link_args=(/proc/${inners[i]}/ns/net link$i wan)
    if [[ $max_udp_packet_size != 0 ]]; then
        link_args+=($max_udp_packet_size)
    fi
    "$netns_link" "${link_args[@]}" >"$workdir/netns-link$i.log" 2>&1 &
    pids+=($!)
    wait_for_line "$workdir/netns-link$i.log" "^ready" $!
    ip addr add 10.0.$i.1/24 dev link$i || fail "failed to setup network"
    ip link set link$i up || fail "failed to setup network"
    in_inner $i ip link set lo up || fail "failed to setup network"
    in_inner $i ip addr add 10.0.$i.2/24 dev wan || fail "failed to setup network"
    in_inner $i ip link set wan up || fail "failed to setup network"
    if [[ $link_mtu != 0 ]]; then
        ip link set link$i mtu $link_mtu || fail "failed to setup network"
        in_inner $i ip link set wan mtu $link_mtu || fail "failed to setup network"
    fi
done

# prepare key
# also compute the per-packet overhead added by shortwired: packet type + iv + tag/padding
common_args=(-pp 8080)
overhead=1
for ((j = 0; j < ${#server_args[@]}; j += 1)); do
    case ${server_args[j]} in
    -e)
        head -c 32 /dev/urandom >"$workdir/key.bin"
        common_args+=(-k "$workdir/key.bin")
        case ${server_args[j + 1]} in
        aes) overhead=$((overhead + 16 + 16)) ;;
        chacha20-poly1305) overhead=$((overhead + 12 + 16)) ;;
        esac
        ;;
    -t) overhead=$((overhead + 14)) ;;
    esac
done

# start processes
stdbuf -oL "$peer_linker" >"$workdir/peer-linker.log" 2>&1 &
peer_linker_pid=$!
pids+=($peer_linker_pid)
for _ in $(seq 50); do
    (exec 3<>/dev/tcp/10.0.0.1/8080) 2>/dev/null && break
    sleep 0.1
done

# pair i: user e2e$i, server 192.168.2.(4i+1), client 192.168.2.(4i+2)
servers=()
clients=()
for ((i = 0; i < num_pairs; i += 1)); do
    pair_args=("${common_args[@]}" -u e2e$i -pa 10.0.$i.1)
    # bind to the links, otherwise ice may pick a candidate on another pair's vnic
    stdbuf -oL "$shortwired" "${pair_args[@]}" -b link$i -c 192.168.2.$((4 * i + 1))/24 -s "${server_args[@]}" >"$workdir/server$i.log" 2>&1 &
    servers+=($!)
    pids+=($!)
    # the client fails if the server pad does not exist yet
    wait_for_line "$workdir/peer-linker.log" "pad e2e${i}_server regist" $peer_linker_pid
    in_inner $i stdbuf -oL "$shortwired" "${pair_args[@]}" -b wan -c 192.168.2.$((4 * i + 2))/24 >"$workdir/client$i.log" 2>&1 &
    clients+=($!)
    pids+=($!)
done

for ((i = 0; i < num_pairs; i += 1)); do
    wait_for_line "$workdir/server$i.log" "^ready" ${servers[i]}
    wait_for_line "$workdir/client$i.log" "^ready" ${clients[i]}
done

for ((i = 0; i < num_pairs; i += 1)); do
    server_addr=192.168.2.$((4 * i + 1))
    client_addr=192.168.2.$((4 * i + 2))

    # mtu calibration must settle at a sane value, not fall back to the minimum
    for side in server$i client$i; do
        mtu=$(sed -n 's/^mtu calibrate to \([0-9]*\)$/\1/p' "$workdir/$side.log")
        [[ -n $mtu && $mtu -ge 1300 ]] || fail "$side mtu calibrated to \"$mtu\""
        if [[ $max_udp_packet_size != 0 ]]; then
            [[ $mtu -lt $max_udp_packet_size ]] || fail "$side mtu calibrated to $mtu, exceeding the link limit $max_udp_packet_size"
        fi
        if [[ $link_mtu != 0 ]]; then
            # ipv4 header + udp header + shortwire overhead
            outer=$((mtu + 20 + 8 + overhead))
            [[ $outer -le $link_mtu ]] || fail "$side mtu calibrated to $mtu, outer packets ($outer) are fragmented on the link (mtu $link_mtu)"
        fi
    done

    # traffic through the tunnel
    ping -c 3 -W 2 $client_addr >>"$workdir/ping.log" 2>&1 || fail "ping server$i -> client$i failed"
    in_inner $i ping -c 3 -W 2 $server_addr >>"$workdir/ping.log" 2>&1 || fail "ping client$i -> server$i failed"
    # large packets close to the calibrated mtu
    ping -c 3 -W 2 -s 1200 -M do $client_addr >>"$workdir/ping.log" 2>&1 || fail "large ping server$i -> client$i failed"
    in_inner $i ping -c 3 -W 2 -s 1200 -M do $server_addr >>"$workdir/ping.log" 2>&1 || fail "large ping client$i -> server$i failed"
    # bursts of packets, read from the vnic and sent at once
    ping -c 64 -l 16 -i 0.01 -W 2 -s 1200 $client_addr >>"$workdir/ping.log" 2>&1 || fail "burst ping server$i -> client$i failed"
    in_inner $i ping -c 64 -l 16 -i 0.01 -W 2 -s 1200 $server_addr >>"$workdir/ping.log" 2>&1 || fail "burst ping client$i -> server$i failed"

    # bulk tcp, the stream is verified by the receiver
    transfer_bytes=$((16 * 1024 * 1024))
    in_inner $i timeout 30 "$tcp_transfer" recv $client_addr 5201 $transfer_bytes >"$workdir/tcp-recv$i.log" 2>&1 &
    recv_pid=$!
    wait_for_line "$workdir/tcp-recv$i.log" "^ready" $recv_pid
    timeout 20 "$tcp_transfer" send $client_addr 5201 $transfer_bytes >"$workdir/tcp-send$i.log" 2>&1 || fail "tcp send server$i -> client$i failed"
    wait $recv_pid || fail "tcp recv server$i -> client$i failed"
    timeout 30 "$tcp_transfer" recv $server_addr 5202 $transfer_bytes >"$workdir/tcp-recv$i.log" 2>&1 &
    recv_pid=$!
    wait_for_line "$workdir/tcp-recv$i.log" "^ready" $recv_pid
    in_inner $i timeout 20 "$tcp_transfer" send $server_addr 5202 $transfer_bytes >"$workdir/tcp-send$i.log" 2>&1 || fail "tcp send client$i -> server$i failed"
    wait $recv_pid || fail "tcp recv client$i -> server$i failed"
done

for ((i = 0; i < num_pairs; i += 1)); do
    kill -0 ${servers[i]} 2>/dev/null || fail "server$i exited"
    kill -0 ${clients[i]} 2>/dev/null || fail "client$i exited"
done

echo "pass"
