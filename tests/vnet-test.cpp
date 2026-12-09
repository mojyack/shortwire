// unit test of vnet.cpp: tcp segments -> Coalescer -> gso packet -> split() must give the same segments
#include <cstring>

#include <netinet/in.h>

#include "../src/macros/assert.hpp"
#include "../src/vnet.hpp"

namespace {
// straightforward rfc 1071 checksum, independent of vnet.cpp
auto checksum(const std::vector<uint8_t>& data, uint32_t acc = 0) -> uint16_t {
    for(auto i = 0uz; i < data.size(); i += 2) {
        acc += uint32_t(data[i]) << 8 | (i + 1 < data.size() ? data[i + 1] : 0);
    }
    while(acc >> 16) {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    return uint16_t(~acc);
}

auto put16(std::vector<uint8_t>& v, const size_t pos, const uint16_t x) -> void {
    v[pos]     = x >> 8;
    v[pos + 1] = x & 0xff;
}

auto put32(std::vector<uint8_t>& v, const size_t pos, const uint32_t x) -> void {
    put16(v, pos, x >> 16);
    put16(v, pos + 2, x & 0xffff);
}

// tcp segment with valid checksums
auto make_segment(const bool ipv6, const size_t l2_len, const uint32_t seq, const uint16_t id, const size_t payload_len, const uint8_t flags, const uint8_t fill) -> std::vector<uint8_t> {
    const auto ip_len  = ipv6 ? 40uz : 20uz;
    const auto tcp_len = 32uz; // with timestamp option
    auto       p       = std::vector<uint8_t>(l2_len + ip_len + tcp_len + payload_len);
    for(auto i = 0uz; i < l2_len; i += 1) {
        p[i] = uint8_t(0xa0 + i);
    }
    if(l2_len == 14) {
        put16(p, 12, ipv6 ? 0x86dd : 0x0800);
    }
    const auto ip = l2_len;
    if(ipv6) {
        p[ip] = 0x60;
        put16(p, ip + 4, uint16_t(tcp_len + payload_len));
        p[ip + 6] = IPPROTO_TCP;
        p[ip + 7] = 64;
        for(auto i = 0; i < 16; i += 1) {
            p[ip + 8 + i]  = uint8_t(0x20 + i);
            p[ip + 24 + i] = uint8_t(0x40 + i);
        }
    } else {
        p[ip] = 0x45;
        put16(p, ip + 2, uint16_t(ip_len + tcp_len + payload_len));
        put16(p, ip + 4, id);
        put16(p, ip + 6, 0x4000); // DF
        p[ip + 8] = 64;
        p[ip + 9] = IPPROTO_TCP;
        put32(p, ip + 12, 0xc0a80201);
        put32(p, ip + 16, 0xc0a80202);
        put16(p, ip + 10, checksum(std::vector<uint8_t>(p.begin() + ip, p.begin() + ip + ip_len)));
    }
    const auto tcp = ip + ip_len;
    put16(p, tcp, 12345);
    put16(p, tcp + 2, 5201);
    put32(p, tcp + 4, seq);
    put32(p, tcp + 8, 0x11223344);
    p[tcp + 12] = (tcp_len / 4) << 4;
    p[tcp + 13] = flags;
    put16(p, tcp + 14, 512);
    p[tcp + 20] = 1;
    p[tcp + 21] = 1;
    p[tcp + 22] = 8;
    p[tcp + 23] = 10;
    put32(p, tcp + 24, 1000);
    put32(p, tcp + 28, 2000);
    for(auto i = 0uz; i < payload_len; i += 1) {
        p[tcp + tcp_len + i] = uint8_t(fill + i * 7);
    }
    // pseudo header
    auto pseudo = std::vector<uint8_t>();
    if(ipv6) {
        pseudo.insert(pseudo.end(), p.begin() + ip + 8, p.begin() + ip + 40);
    } else {
        pseudo.insert(pseudo.end(), p.begin() + ip + 12, p.begin() + ip + 20);
    }
    pseudo.insert(pseudo.end(), {0, 0, 0, 0, 0, 0, 0, IPPROTO_TCP});
    put32(pseudo, pseudo.size() - 8, uint32_t(tcp_len + payload_len));
    pseudo.insert(pseudo.end(), p.begin() + tcp, p.end());
    put16(p, tcp + 16, checksum(pseudo));
    return p;
}

auto as_span(const std::vector<uint8_t>& v) -> BytesSpan {
    return BytesSpan((const std::byte*)v.data(), v.size());
}

auto run_case(const bool ipv6, const size_t l2_len, const std::vector<size_t>& lens, const uint8_t last_flags, const size_t expected_writes, const size_t corrupt = size_t(-1)) -> bool {
    PRINT("==== ipv6={} l2={} segments={} ====", ipv6, l2_len, lens.size());
    constexpr auto ack      = uint8_t(0x10);
    auto           segments = std::vector<std::vector<uint8_t>>();
    auto           seq      = uint32_t(0xfffff000); // wraps around
    for(auto i = 0uz; i < lens.size(); i += 1) {
        const auto flags = i + 1 == lens.size() ? last_flags : ack;
        segments.push_back(make_segment(ipv6, l2_len, seq, uint16_t(100 + i), lens[i], flags, uint8_t(i)));
        seq += uint32_t(lens[i]);
    }
    if(corrupt < segments.size()) {
        segments[corrupt].back() ^= 0x01;
    }

    auto writes     = std::vector<std::vector<std::byte>>();
    auto coalescer  = vnet::Coalescer(l2_len);
    coalescer.write = [&writes](const BytesSpan data) {
        writes.emplace_back(data.begin(), data.end());
        return true;
    };
    for(const auto& s : segments) {
        ensure(coalescer.push(as_span(s)));
    }
    ensure(coalescer.flush());
    ensure(writes.size() == expected_writes, "writes={}", writes.size());

    // merged packets carry the pseudo header sum in the tcp checksum field
    for(const auto& w : writes) {
        auto hdr = vnet::Header();
        std::memcpy(&hdr, w.data(), vnet::hdr_len);
        if(hdr.gso_type == vnet::hdr_gso_none) {
            continue;
        }
        const auto p      = std::vector<uint8_t>((const uint8_t*)w.data() + vnet::hdr_len, (const uint8_t*)w.data() + w.size());
        const auto ip     = l2_len;
        const auto tcp    = size_t(hdr.csum_start);
        auto       pseudo = ipv6 ? std::vector<uint8_t>(p.begin() + ip + 8, p.begin() + ip + 40) : std::vector<uint8_t>(p.begin() + ip + 12, p.begin() + ip + 20);
        pseudo.insert(pseudo.end(), {0, 0, 0, 0, 0, 0, 0, IPPROTO_TCP});
        put32(pseudo, pseudo.size() - 8, uint32_t(p.size() - tcp));
        const auto field = uint16_t(p[tcp + 16] << 8 | p[tcp + 17]);
        ensure(field == uint16_t(~checksum(pseudo)), "wrong partial checksum {:04x}", field);
        ensure(hdr.flags == vnet::hdr_f_needs_csum && hdr.csum_offset == 16 && tcp == l2_len + (ipv6 ? 40 : 20));
    }

    auto split   = std::vector<std::vector<uint8_t>>();
    auto scratch = BytesVec(65536);
    for(auto& w : writes) {
        ensure(vnet::split(w, l2_len, scratch, [&split](const BytesSpan p) {
            split.emplace_back((const uint8_t*)p.data(), (const uint8_t*)p.data() + p.size());
            return true;
        }));
    }
    ensure(split.size() == segments.size(), "split={}", split.size());
    for(auto i = 0uz; i < segments.size(); i += 1) {
        ensure(split[i] == segments[i], "segment {} differs", i);
    }
    return true;
}

auto run() -> bool {
    constexpr auto ack = uint8_t(0x10);
    constexpr auto psh = uint8_t(0x08);
    // full segments and a shorter last one, merged into one gso packet
    ensure(run_case(false, 0, {1000, 1000, 1000, 500}, ack | psh, 1));
    ensure(run_case(true, 0, {1000, 1000, 1000, 500}, ack | psh, 1));
    ensure(run_case(false, 14, {1000, 1000, 1000}, ack, 1));
    // a shorter segment ends the gso packet
    ensure(run_case(false, 0, {1000, 500, 1000, 1000}, ack, 2));
    // pure acks are not merged
    ensure(run_case(false, 0, {0, 0}, ack, 2));
    // a segment with a wrong checksum is passed alone
    ensure(run_case(false, 0, {1000, 1000, 1000}, ack, 3, 1));
    // up to 64KiB per gso packet
    ensure(run_case(false, 0, std::vector<size_t>(100, 1400), ack, 3));

    // non-gso packet with a partial checksum
    PRINT("==== partial checksum ====");
    auto seg    = make_segment(false, 0, 1, 1, 100, ack, 0);
    auto with   = std::vector<std::byte>(vnet::hdr_len + seg.size());
    auto hdr    = vnet::Header{.flags = vnet::hdr_f_needs_csum, .csum_start = 20, .csum_offset = 16};
    auto pseudo = std::vector<uint8_t>(seg.begin() + 12, seg.begin() + 20);
    pseudo.insert(pseudo.end(), {0, 0, 0, 0, 0, 0, 0, IPPROTO_TCP});
    put32(pseudo, 8, uint32_t(seg.size() - 20));
    auto partial = seg;
    put16(partial, 36, uint16_t(~checksum(pseudo))); // pseudo header sum, not complemented
    std::memcpy(with.data(), &hdr, vnet::hdr_len);
    std::memcpy(with.data() + vnet::hdr_len, partial.data(), partial.size());
    auto out     = std::vector<uint8_t>();
    auto scratch = BytesVec(65536);
    ensure(vnet::split(with, 0, scratch, [&out](const BytesSpan p) {
        out.assign((const uint8_t*)p.data(), (const uint8_t*)p.data() + p.size());
        return true;
    }));
    ensure(out == seg, "partial checksum not completed");
    return true;
}
} // namespace

auto main() -> int {
    if(!run()) {
        return 1;
    }
    std::println("pass");
    return 0;
}
