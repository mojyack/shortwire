#!/bin/zsh
# usage: $0 [-s] [-d] [-1] USER ADDR

# parse args
server=0
discord=0
oneshot=0

while (( $# > 0 )); do
    case $1 in
        "-s") server=1; shift;;
        "-d") discord=1; shift;;
        "-1") oneshot=1; shift;;
        *); break;;
    esac
done

user=$1
addr=$2

# base opts
if [[ $server == 0 ]]; then
    args=()
else
    args=(
        -s
        -e chacha20-poly1305
    )
fi

# signaling opts
source var/env

if [[ $discord == 0 ]]; then
    args=(
        -pa $plink_addr
        -pp $plink_port
        -pc var/plink-user-cert.txt
        $args
    )
else  # discord == 1
    args=(
        -dc $discord_room_id
        -dt "$discord_api_token"
        $args
    )
fi

# datachannel opts
args=(
    -u $user
    -c $addr
    -k var/key.bin
    $args
)

modprobe tun;
if [[ $oneshot == 0 ]]; then
    while true; do
        release/shortwired $args
        sleep 3
    done
else
    exec release/shortwired $args
fi
