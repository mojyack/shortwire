# signaling server for the end-to-end test
peer_linker = executable(
    'peer-linker',
    files(
        '../src/plink/crypto/base64.cpp',
        '../src/plink/crypto/hmac.cpp',
        '../src/plink/peer-linker.cpp',
        '../src/plink/server.cpp',
        '../src/plink/session-key.cpp',
        '../src/plink/spawn/process.cpp',
    ) + netprotocol_files + netprotocol_tcp_server_files + netprotocol_enc_server_files,
    dependencies: netprotocol_deps + netprotocol_tcp_deps + netprotocol_enc_deps + crypto_utils_deps,
)

# connects network namespaces, substitutes for veth
netns_link = executable(
    'netns-link',
    files('netns-link.cpp'),
)

test('vnet', executable(
    'vnet-test',
    files('vnet-test.cpp', '../src/vnet.cpp'),
))

# verified tcp stream through the tunnel, exercises tcp segmentation/coalescing offloads
tcp_transfer = executable(
    'tcp-transfer',
    files('tcp-transfer.cpp'),
)

# each test runs two daemons in its own network namespaces and pings through the tunnel
e2e = find_program('e2e.sh')
# [name, max udp packet size on the link (0 for unlimited), link mtu (0 for default), number of pairs, server args]
foreach t : [
    ['e2e-tun', 0, 0, 1, []],
    ['e2e-tun-aes', 0, 0, 1, ['-e', 'aes']],
    ['e2e-tun-c20p1305', 0, 0, 1, ['-e', 'chacha20-poly1305']],
    ['e2e-tap-c20p1305', 0, 0, 1, ['-e', 'chacha20-poly1305', '-t']],
    # forces mtu calibration to time out several times
    ['e2e-mtu-blackhole', 1450, 0, 1, ['-e', 'chacha20-poly1305']],
    # the kernel fragments oversized datagrams unless DF is set, which hides them from the calibration
    ['e2e-mtu-fragment', 0, 1452, 1, ['-e', 'chacha20-poly1305']],
    ['e2e-mtu-fragment-tap', 0, 1452, 1, ['-e', 'chacha20-poly1305', '-t']],
    # multiple vnics in the same subnet
    ['e2e-multi-tun', 0, 0, 2, ['-e', 'chacha20-poly1305']],
    ['e2e-multi-tap', 0, 0, 2, ['-e', 'chacha20-poly1305', '-t']],
]
    test(
        t[0],
        e2e,
        args: [shortwired, peer_linker, netns_link, tcp_transfer, t[1].to_string(), t[2].to_string(), t[3].to_string()] + t[4],
        timeout: 60,
    )
endforeach

# throughput and cpu usage benchmark, `meson test -C BUILDDIR --benchmark`
# needs iperf3, use a release build (-Dbuildtype=release) to get meaningful numbers
benchmark(
    'bench',
    find_program('bench.py'),
    args: [shortwired, peer_linker],
    timeout: 600,
    verbose: true,
)
