// connects the current network namespace and another one with a pair of tun devices
// substitutes for veth, which may be unavailable on the test host
// usage: netns-link NETNS_PATH LOCAL_IFNAME REMOTE_IFNAME [MAX_UDP_PACKET_SIZE]
//   creates LOCAL_IFNAME in the current namespace and REMOTE_IFNAME in NETNS_PATH,
//   then forwards packets between them until killed
//   ipv4 udp packets larger than MAX_UDP_PACKET_SIZE are silently dropped, to simulate a path mtu black hole
//   other packets are not limited so that the signaling (tcp) is not affected
#include <array>
#include <limits>

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../src/macros/unwrap.hpp"
#include "../src/util/charconv.hpp"
#include "../src/util/fd.hpp"

namespace {
auto create_tun(const char* const name) -> std::optional<FileDescriptor> {
    auto dev = FileDescriptor(open("/dev/net/tun", O_RDWR));
    ensure(dev.as_handle() >= 0, "{}", strerror(errno));
    auto ifr      = ifreq();
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    ensure(ioctl(dev.as_handle(), TUNSETIFF, &ifr) == 0, "{}", strerror(errno));
    return dev;
}

auto run(const int argc, const char* const* const argv) -> bool {
    ensure(argc == 4 || argc == 5, "usage: netns-link NETNS_PATH LOCAL_IFNAME REMOTE_IFNAME [MAX_UDP_PACKET_SIZE]");
    const auto netns_path  = argv[1];
    const auto local_name  = argv[2];
    const auto remote_name = argv[3];
    auto       max_len     = std::numeric_limits<size_t>::max();
    if(argc == 5) {
        unwrap(value, from_chars<size_t>(argv[4]), "invalid packet size");
        max_len = value;
    }
    unwrap_mut(link0, create_tun(local_name));
    {
        const auto netns = FileDescriptor(open(netns_path, O_RDONLY));
        ensure(netns.as_handle() >= 0, "{}", strerror(errno));
        ensure(setns(netns.as_handle(), CLONE_NEWNET) == 0, "{}", strerror(errno));
    }
    unwrap_mut(link1, create_tun(remote_name));
    std::println("ready");
    std::fflush(stdout);

    auto buf = std::array<std::byte, 65536>();
    auto fds = std::array{
        pollfd{.fd = link0.as_handle(), .events = POLLIN},
        pollfd{.fd = link1.as_handle(), .events = POLLIN},
    };
loop:
    ensure(poll(fds.data(), fds.size(), -1) != -1, "{}", strerror(errno));
    for(auto i = 0uz; i < fds.size(); i += 1) {
        if(!(fds[i].revents & POLLIN)) {
            continue;
        }
        const auto len = read(fds[i].fd, buf.data(), buf.size());
        ensure(len > 0, "{}", strerror(errno));
        const auto is_udp = len >= 20 && (uint8_t(buf[0]) >> 4) == 4 && uint8_t(buf[9]) == IPPROTO_UDP;
        if(is_udp && size_t(len) > max_len) {
            continue;
        }
        // write errors (e.g. the other side is not up yet) are ignored, like a lossy cable
        write(fds[1 - i].fd, buf.data(), len);
    }
    goto loop;
}
} // namespace

auto main(const int argc, const char* const* const argv) -> int {
    return run(argc, argv) ? 0 : 1;
}
