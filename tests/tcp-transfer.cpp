// transfers a deterministic byte stream over tcp and verifies it on the receiver
// usage: tcp-transfer recv ADDR PORT BYTES | tcp-transfer send ADDR PORT BYTES
//   recv listens on ADDR:PORT, accepts one connection and exits with 0 if BYTES bytes are received intact
//   send connects to ADDR:PORT and sends BYTES bytes
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/macros/unwrap.hpp"
#include "../src/util/charconv.hpp"
#include "../src/util/fd.hpp"

namespace {
// byte at offset i of the stream
auto pattern(const size_t i) -> uint8_t {
    auto x = uint64_t(i / 8) * 0x9e3779b97f4a7c15u;
    x ^= x >> 29;
    return uint8_t(x >> ((i % 8) * 8));
}

auto run(const int argc, const char* const* const argv) -> bool {
    ensure(argc == 5, "usage: tcp-transfer recv|send ADDR PORT BYTES");
    const auto mode = std::string_view(argv[1]);
    auto       addr = sockaddr_in{.sin_family = AF_INET};
    ensure(inet_pton(AF_INET, argv[2], &addr.sin_addr) == 1);
    unwrap(port, from_chars<uint16_t>(argv[3]));
    unwrap(total, from_chars<size_t>(argv[4]));
    addr.sin_port = htons(port);

    auto sock = FileDescriptor(socket(AF_INET, SOCK_STREAM, 0));
    ensure(sock.as_handle() >= 0, "{}", strerror(errno));
    auto buf = std::array<uint8_t, 65536>();
    if(mode == "recv") {
        const auto on = 1;
        ensure(setsockopt(sock.as_handle(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0);
        ensure(bind(sock.as_handle(), (sockaddr*)&addr, sizeof(addr)) == 0, "{}", strerror(errno));
        ensure(listen(sock.as_handle(), 1) == 0);
        std::println("ready");
        std::fflush(stdout);
        const auto conn = FileDescriptor(accept(sock.as_handle(), nullptr, nullptr));
        ensure(conn.as_handle() >= 0, "{}", strerror(errno));
        auto received = 0uz;
        while(true) {
            const auto len = read(conn.as_handle(), buf.data(), buf.size());
            ensure(len >= 0, "{}", strerror(errno));
            if(len == 0) {
                break;
            }
            for(auto i = 0; i < len; i += 1) {
                ensure(buf[i] == pattern(received + i), "corrupted at {}", received + i);
            }
            received += len;
        }
        ensure(received == total, "received {} bytes, expected {}", received, total);
        std::println("received {} bytes", received);
    } else {
        ensure(mode == "send");
        ensure(connect(sock.as_handle(), (sockaddr*)&addr, sizeof(addr)) == 0, "{}", strerror(errno));
        for(auto sent = 0uz; sent < total;) {
            const auto len = std::min(buf.size(), total - sent);
            for(auto i = 0uz; i < len; i += 1) {
                buf[i] = pattern(sent + i);
            }
            for(auto pos = 0uz; pos < len;) {
                const auto ret = write(sock.as_handle(), buf.data() + pos, len - pos);
                ensure(ret > 0, "{}", strerror(errno));
                pos += ret;
            }
            sent += len;
        }
    }
    return true;
}
} // namespace

auto main(const int argc, const char* const* const argv) -> int {
    return run(argc, argv) ? 0 : 1;
}
