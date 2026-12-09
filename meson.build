project(
    'shortwire',
    'cpp',
    version: '1.0.0',
    default_options: ['warning_level=3', 'werror=false', 'cpp_std=c++23'],
)
add_project_arguments('-Wno-missing-field-initializers', language: 'cpp')
add_project_arguments('-Wfatal-errors', language: 'cpp')

subdir('src/plink')

discord_files = []
discord_deps = []
if dependency('dpp', required: get_option('discord')).found()
    subdir('src/p2p/net/discord')
    discord_files = netprotocol_discord_files
    discord_deps = netprotocol_discord_deps
    add_project_arguments('-DSHORTWIRE_DISCORD', language: 'cpp')
endif

shortwired = executable(
    'shortwired',
    files(
        'src/args.cpp',
        'src/common.cpp',
        'src/crypto/aes.cpp',
        'src/p2p/conn.cpp',
        'src/p2p/ice/addr.cpp',
        'src/p2p/ice/agent.cpp',
        'src/p2p/ice/sdp.cpp',
        'src/p2p/ice/stun.cpp',
        'src/p2p/ice/udp.cpp',
        'src/crypto/hmac.cpp',
        'src/crypto/sha.cpp',
        'src/packet-cipher.cpp',
        'src/vnet.cpp',
        # 'src/crypto/cipher.cpp',   # included in plink
        # 'src/crypto/c20p1305.cpp', # included in plink
        'src/shortwired.cpp',
    ) + plink_client_files + discord_files,
    dependencies: plink_client_deps + crypto_utils_deps + discord_deps,
    install: true,
)

executable(
    'tun-test',
    files(
        'src/common.cpp',
        'src/tun-test.cpp',
    ),
)

if get_option('test')
    subdir('tests')
endif
