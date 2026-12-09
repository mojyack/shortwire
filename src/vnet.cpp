#include <array>
#include <cstring>

#include <netinet/in.h>

#include "macros/assert.hpp"
#include "vnet.hpp"

namespace vnet {
namespace {
constexpr auto ipv4_header_min = 20uz;
constexpr auto ipv6_header_len = 40uz;
constexpr auto tcp_header_min  = 20uz;
constexpr auto max_ip_len      = 65535uz;

constexpr auto tcp_fin = uint8_t(0x01);
constexpr auto tcp_psh = uint8_t(0x08);
constexpr auto tcp_ack = uint8_t(0x10);
constexpr auto tcp_cwr = uint8_t(0x80);

auto u8(const std::byte* const p) -> uint8_t {
    return uint8_t(*p);
}

auto read16(const std::byte* const p) -> uint16_t {
    return uint16_t(u8(p) << 8 | u8(p + 1));
}

auto read32(const std::byte* const p) -> uint32_t {
    return uint32_t(read16(p)) << 16 | read16(p + 2);
}

auto write16(std::byte* const p, const uint16_t v) -> void {
    p[0] = std::byte(v >> 8);
    p[1] = std::byte(v);
}

auto write32(std::byte* const p, const uint32_t v) -> void {
    write16(p, uint16_t(v >> 16));
    write16(p + 2, uint16_t(v));
}

// ones' complement sum of big endian 16-bit words, not folded
auto sum(const std::byte* const data, const size_t len, uint64_t acc = 0) -> uint64_t {
    auto i = 0uz;
    for(; i + 8 <= len; i += 8) {
        auto v = uint64_t();
        std::memcpy(&v, data + i, 8);
        // add the 32-bit halves in native order, byte order is fixed in fold()
        acc += (v & 0xffffffff) + (v >> 32);
    }
    for(; i + 4 <= len; i += 4) {
        auto v = uint32_t();
        std::memcpy(&v, data + i, 4);
        acc += v;
    }
    for(; i + 2 <= len; i += 2) {
        auto v = uint16_t();
        std::memcpy(&v, data + i, 2);
        acc += v;
    }
    if(i < len) {
        // the odd byte is the high byte of a big endian word
        auto v = uint16_t();
        std::memcpy(&v, data + i, 1);
        acc += v;
    }
    return acc;
}

// folds a sum() result into a 16-bit value in host order
auto fold(uint64_t acc) -> uint16_t {
    acc = (acc & 0xffffffff) + (acc >> 32);
    acc = (acc & 0xffffffff) + (acc >> 32);
    acc = (acc & 0xffff) + (acc >> 16);
    acc = (acc & 0xffff) + (acc >> 16);
    acc = (acc & 0xffff) + (acc >> 16);
    // acc holds a native order sum of the memory, convert to big endian value
    auto       bytes = std::array<std::byte, 2>();
    const auto v     = uint16_t(acc);
    std::memcpy(bytes.data(), &v, 2);
    return read16(bytes.data());
}

// sum of the pseudo header, without the length
auto pseudo_sum(const std::byte* const ip, const bool ipv6, const size_t l4_len) -> uint64_t {
    auto acc = uint64_t();
    if(ipv6) {
        acc = sum(ip + 8, 32); // src + dst
    } else {
        acc = sum(ip + 12, 8); // src + dst
    }
    // protocol and length as big endian words
    auto tail = std::array<std::byte, 8>();
    write32(tail.data(), uint32_t(l4_len));
    write32(tail.data() + 4, IPPROTO_TCP);
    return sum(tail.data(), tail.size(), acc);
}

auto set_ipv4_checksum(std::byte* const ip, const size_t header_len) -> void {
    write16(ip + 10, 0);
    write16(ip + 10, uint16_t(~fold(sum(ip, header_len))));
}

auto set_tcp_checksum(std::byte* const ip, const bool ipv6, std::byte* const tcp, const size_t tcp_len) -> void {
    write16(tcp + 16, 0);
    write16(tcp + 16, uint16_t(~fold(sum(tcp, tcp_len, pseudo_sum(ip, ipv6, tcp_len)))));
}

auto split_tcp(const Header& hdr, const BytesMutSpan packet, const size_t l2_len, const BytesMutSpan scratch, const std::function<bool(BytesSpan)>& emit) -> bool {
    const auto ipv6 = (hdr.gso_type & ~hdr_gso_ecn) == hdr_gso_tcpv6;
    ensure(packet.size() > l2_len + ipv4_header_min);
    const auto ip         = packet.data() + l2_len;
    const auto ip_hdr_len = ipv6 ? ipv6_header_len : size_t(u8(ip) & 0x0f) * 4;
    ensure((u8(ip) >> 4) == (ipv6 ? 6 : 4), "unexpected ip version");
    ensure(u8(ip + (ipv6 ? 6 : 9)) == IPPROTO_TCP, "unsupported gso packet");
    const auto l4_offset = l2_len + ip_hdr_len;
    ensure(packet.size() >= l4_offset + tcp_header_min);
    const auto tcp_hdr_len = size_t(u8(packet.data() + l4_offset + 12) >> 4) * 4;
    const auto header_len  = l4_offset + tcp_hdr_len;
    ensure(tcp_hdr_len >= tcp_header_min && packet.size() >= header_len);
    const auto gso_size = size_t(hdr.gso_size);
    ensure(gso_size > 0);
    ensure(scratch.size() >= header_len + gso_size);

    const auto payload = packet.subspan(header_len);
    const auto seq0    = read32(packet.data() + l4_offset + 4);
    const auto id0     = read16(ip + 4);
    const auto flags0  = u8(packet.data() + l4_offset + 13);
    std::memcpy(scratch.data(), packet.data(), header_len);
    const auto s_ip  = scratch.data() + l2_len;
    const auto s_tcp = scratch.data() + l4_offset;
    for(auto pos = 0uz, i = 0uz; pos < payload.size(); pos += gso_size, i += 1) {
        const auto len  = std::min(gso_size, payload.size() - pos);
        const auto last = pos + len == payload.size();
        std::memcpy(scratch.data() + header_len, payload.data() + pos, len);
        const auto total = header_len + len;
        if(ipv6) {
            write16(s_ip + 4, uint16_t(total - l2_len - ipv6_header_len));
        } else {
            write16(s_ip + 2, uint16_t(total - l2_len));
            write16(s_ip + 4, uint16_t(id0 + i));
            set_ipv4_checksum(s_ip, ip_hdr_len);
        }
        write32(s_tcp + 4, uint32_t(seq0 + pos));
        auto flags = flags0;
        if(!last) {
            flags &= ~(tcp_fin | tcp_psh);
        }
        if(i != 0) {
            flags &= ~tcp_cwr;
        }
        s_tcp[13] = std::byte(flags);
        set_tcp_checksum(s_ip, ipv6, s_tcp, tcp_hdr_len + len);
        ensure(emit(BytesSpan(scratch.data(), total)));
    }
    return true;
}
} // namespace

auto split(const BytesMutSpan data, const size_t l2_len, const BytesMutSpan scratch, const std::function<bool(BytesSpan)>& emit) -> bool {
    ensure(data.size() >= hdr_len);
    auto hdr = Header();
    std::memcpy(&hdr, data.data(), hdr_len);
    const auto packet = data.subspan(hdr_len);
    switch(hdr.gso_type & ~hdr_gso_ecn) {
    case hdr_gso_none:
        if(hdr.flags & hdr_f_needs_csum) {
            // the checksum field holds the pseudo header sum
            const auto start  = size_t(hdr.csum_start);
            const auto offset = size_t(hdr.csum_offset);
            ensure(start + offset + 2 <= packet.size(), "invalid checksum offset");
            auto csum = uint16_t(~fold(sum(packet.data() + start, packet.size() - start)));
            if(csum == 0 && offset == 6) {
                csum = 0xffff; // zero means no checksum for udp
            }
            write16(packet.data() + start + offset, csum);
        }
        return emit(packet);
    case hdr_gso_tcpv4:
    case hdr_gso_tcpv6:
        return split_tcp(hdr, packet, l2_len, scratch, emit);
    default:
        bail("unsupported gso type {}", hdr.gso_type);
    }
}

auto Coalescer::flush() -> bool {
    if(len == 0) {
        return true;
    }
    auto hdr = Header();
    if(count > 1) {
        const auto packet = buffer.data() + hdr_len;
        const auto ip     = packet + l2_len;
        const auto l3_len = len - hdr_len - l2_len;
        if(ipv6) {
            write16(ip + 4, uint16_t(l3_len - ipv6_header_len));
        } else {
            write16(ip + 2, uint16_t(l3_len));
            set_ipv4_checksum(ip, l4_offset - l2_len);
        }
        // partial checksum: the checksum field holds the pseudo header sum, completed by the kernel if needed
        const auto tcp_len = len - hdr_len - l4_offset;
        write16(packet + l4_offset + 16, fold(pseudo_sum(ip, ipv6, tcp_len)));
        hdr.flags       = hdr_f_needs_csum;
        hdr.gso_type    = ipv6 ? hdr_gso_tcpv6 : hdr_gso_tcpv4;
        hdr.hdr_len     = uint16_t(header_len);
        hdr.gso_size    = uint16_t(segment_len);
        hdr.csum_start  = uint16_t(l4_offset);
        hdr.csum_offset = 16;
    }
    std::memcpy(buffer.data(), &hdr, hdr_len);
    const auto ret = write(BytesSpan(buffer).subspan(0, len));
    len            = 0;
    count          = 0;
    return ret;
}

auto Coalescer::push(const BytesSpan packet) -> bool {
    // parse
    auto candidate   = false;
    auto c_ipv6      = false;
    auto c_l4_offset = 0uz;
    auto c_header    = 0uz;
    auto c_payload   = 0uz;
    auto c_flags     = uint8_t();
    // for tap, only ipv4 and ipv6 frames
    const auto ethertype = l2_len >= 14 ? read16(packet.data() + 12) : 0;
    if(packet.size() >= l2_len + ipv4_header_min && (l2_len == 0 || ethertype == 0x0800 || ethertype == 0x86dd)) {
        const auto ip      = packet.data() + l2_len;
        const auto version = u8(ip) >> 4;
        if(version == 4) {
            const auto ihl        = size_t(u8(ip) & 0x0f) * 4;
            const auto total      = size_t(read16(ip + 2));
            const auto fragmented = (read16(ip + 6) & 0x3fff) != 0; // MF or offset
            candidate             = ihl >= ipv4_header_min && u8(ip + 9) == IPPROTO_TCP && !fragmented && total == packet.size() - l2_len;
            c_l4_offset           = l2_len + ihl;
        } else if(version == 6 && packet.size() >= l2_len + ipv6_header_len) {
            const auto payload = size_t(read16(ip + 4));
            candidate          = u8(ip + 6) == IPPROTO_TCP && payload == packet.size() - l2_len - ipv6_header_len;
            c_l4_offset        = l2_len + ipv6_header_len;
            c_ipv6             = true;
        }
        if(candidate && packet.size() >= c_l4_offset + tcp_header_min) {
            const auto tcp = packet.data() + c_l4_offset;
            c_header       = c_l4_offset + size_t(u8(tcp + 12) >> 4) * 4;
            c_flags        = u8(tcp + 13);
            candidate      = c_header >= c_l4_offset + tcp_header_min && c_header < packet.size() && (c_flags & ~(tcp_ack | tcp_psh)) == 0 && (c_flags & tcp_ack);
            c_payload      = packet.size() - c_header;
            if(candidate && verify_checksums) {
                const auto l4_len = packet.size() - c_l4_offset;
                candidate         = fold(sum(tcp, l4_len, pseudo_sum(packet.data() + l2_len, c_ipv6, l4_len))) == 0xffff;
            }
        } else {
            candidate = false;
        }
    }

    // try to merge
    if(candidate && len != 0 && mergeable && count > 0) {
        const auto cur = buffer.data() + hdr_len;
        auto       ok  = c_ipv6 == ipv6 && c_l4_offset == l4_offset && c_header == header_len &&
                         last_len == segment_len && c_payload <= segment_len &&
                         len + c_payload <= hdr_len + l2_len + max_ip_len &&
                         read32(packet.data() + c_l4_offset + 4) == next_seq;
        if(ok) {
            const auto ip  = packet.data() + l2_len;
            const auto cip = cur + l2_len;
            // l2 header
            ok = std::memcmp(packet.data(), cur, l2_len) == 0;
            // ip header except lengths, id and checksum
            if(ipv6) {
                ok = ok && std::memcmp(ip, cip, 4) == 0 && std::memcmp(ip + 6, cip + 6, 34) == 0;
            } else {
                ok = ok && std::memcmp(ip, cip, 2) == 0 && std::memcmp(ip + 6, cip + 6, 4) == 0 && std::memcmp(ip + 12, cip + 12, l4_offset - l2_len - 12) == 0;
            }
            // tcp ports, ack, offset, window, urgent pointer and options
            const auto tcp  = packet.data() + c_l4_offset;
            const auto ctcp = cur + l4_offset;
            ok              = ok && std::memcmp(tcp, ctcp, 4) == 0 && std::memcmp(tcp + 8, ctcp + 8, 5) == 0 && std::memcmp(tcp + 14, ctcp + 14, 2) == 0 &&
                              std::memcmp(tcp + 18, ctcp + 18, header_len - l4_offset - 18) == 0;
        }
        if(ok) {
            std::memcpy(buffer.data() + len, packet.data() + c_header, c_payload);
            len += c_payload;
            count += 1;
            last_len = c_payload;
            next_seq += uint32_t(c_payload);
            if(c_flags & tcp_psh) {
                // pushed data should not wait
                cur[l4_offset + 13] = std::byte(u8(cur + l4_offset + 13) | tcp_psh);
                return flush();
            }
            return true;
        }
    }

    ensure(flush());
    ensure(hdr_len + packet.size() <= buffer.size(), "packet too large");
    std::memcpy(buffer.data() + hdr_len, packet.data(), packet.size());
    len       = hdr_len + packet.size();
    count     = 1;
    mergeable = candidate && !(c_flags & tcp_psh);
    if(!mergeable) {
        return flush();
    }
    ipv6        = c_ipv6;
    l4_offset   = c_l4_offset;
    header_len  = c_header;
    segment_len = c_payload;
    last_len    = c_payload;
    next_seq    = read32(packet.data() + c_l4_offset + 4) + uint32_t(c_payload);
    return true;
}

Coalescer::Coalescer(const size_t l2_len)
    : l2_len(l2_len) {
}
} // namespace vnet
