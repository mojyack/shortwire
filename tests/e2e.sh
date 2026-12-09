#!/usr/bin/env bash
# end-to-end test: connects two shortwired instances through a local peer-linker
# and checks that packets pass through the tunnel in both directions.
# runs inside an unprivileged user namespace, so no root privileges are required.
#
# topology:
#   outer netns: peer-linker, server daemon, link0 10.0.0.1/24, vnic 192.168.2.1/24
#   inner netns: client daemon,              link1 10.0.0.2/24, vnic 192.168.2.2/24
#   link0 and link1 are connected by netns-link
#
# usage: e2e.sh SHORTWIRED PEER_LINKER NETNS_LINK MAX_UDP_PACKET_SIZE [SERVER_ARGS...]
#   MAX_UDP_PACKET_SIZE: udp packets larger than this are dropped by the link, 0 for unlimited
#                        the daemons are expected to calibrate the mtu below it
#   -e METHOD in SERVER_ARGS enables encryption with a generated key
set -u

if [[ -z ${SHORTWIRE_E2E_INNER:-} ]]; then
    SHORTWIRE_E2E_INNER=1 exec unshare --map-root-user --net "$0" "$@"
fi

shortwired=$(realpath "$1")
peer_linker=$(realpath "$2")
netns_link=$(realpath "$3")
max_udp_packet_size=$4
shift 4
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
unshare --net sleep infinity &
inner=$!
pids+=($inner)
in_inner() {
    nsenter --net=/proc/$inner/ns/net "$@"
}
sleep 0.1 # wait for unshare
link_args=(/proc/$inner/ns/net)
if [[ $max_udp_packet_size != 0 ]]; then
    link_args+=($max_udp_packet_size)
fi
"$netns_link" "${link_args[@]}" >"$workdir/netns-link.log" 2>&1 &
pids+=($!)
wait_for_line "$workdir/netns-link.log" "^ready" $!
ip link set lo up || fail "failed to setup network"
ip addr add 10.0.0.1/24 dev link0 || fail "failed to setup network"
ip link set link0 up || fail "failed to setup network"
in_inner ip link set lo up || fail "failed to setup network"
in_inner ip addr add 10.0.0.2/24 dev link1 || fail "failed to setup network"
in_inner ip link set link1 up || fail "failed to setup network"

# prepare key
common_args=(-u e2e -pa 10.0.0.1 -pp 8080)
for arg in "${server_args[@]}"; do
    if [[ $arg == -e ]]; then
        head -c 32 /dev/urandom >"$workdir/key.bin"
        common_args+=(-k "$workdir/key.bin")
        break
    fi
done

# start processes
stdbuf -oL "$peer_linker" >"$workdir/peer-linker.log" 2>&1 &
peer_linker_pid=$!
pids+=($peer_linker_pid)
for _ in $(seq 50); do
    (exec 3<>/dev/tcp/10.0.0.1/8080) 2>/dev/null && break
    sleep 0.1
done

stdbuf -oL "$shortwired" "${common_args[@]}" -c 192.168.2.1/24 -s "${server_args[@]}" >"$workdir/server.log" 2>&1 &
server=$!
pids+=($server)
# the client fails if the server pad does not exist yet
wait_for_line "$workdir/peer-linker.log" "pad e2e_server regist" $peer_linker_pid
in_inner stdbuf -oL "$shortwired" "${common_args[@]}" -c 192.168.2.2/24 >"$workdir/client.log" 2>&1 &
client=$!
pids+=($client)

wait_for_line "$workdir/server.log" "^ready" $server
wait_for_line "$workdir/client.log" "^ready" $client

# mtu calibration must settle at a sane value, not fall back to the minimum
for side in server client; do
    mtu=$(sed -n 's/^mtu calibrate to \([0-9]*\)$/\1/p' "$workdir/$side.log")
    [[ -n $mtu && $mtu -ge 1300 ]] || fail "$side mtu calibrated to \"$mtu\""
    if [[ $max_udp_packet_size != 0 ]]; then
        [[ $mtu -lt $max_udp_packet_size ]] || fail "$side mtu calibrated to $mtu, exceeding the link limit $max_udp_packet_size"
    fi
done

# traffic through the tunnel
ping -c 3 -W 2 192.168.2.2 >>"$workdir/ping.log" 2>&1 || fail "ping server -> client failed"
in_inner ping -c 3 -W 2 192.168.2.1 >>"$workdir/ping.log" 2>&1 || fail "ping client -> server failed"
# large packets close to the calibrated mtu
ping -c 3 -W 2 -s 1200 -M do 192.168.2.2 >>"$workdir/ping.log" 2>&1 || fail "large ping server -> client failed"
in_inner ping -c 3 -W 2 -s 1200 -M do 192.168.2.1 >>"$workdir/ping.log" 2>&1 || fail "large ping client -> server failed"

kill -0 $server 2>/dev/null || fail "server exited"
kill -0 $client 2>/dev/null || fail "client exited"

echo "pass"
