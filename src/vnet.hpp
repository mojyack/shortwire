#pragma once
#include <functional>
#include <optional>

#include "util/bytes.hpp"

// offloads of a tun/tap device opened with IFF_VNET_HDR
// every packet read from or written to the device is prefixed with a virtio_net_hdr
// the packets on the wire are plain ip (or ethernet) packets, so the peer does not need this
namespace vnet {
// struct virtio_net_hdr from linux/virtio_net.h, which is not valid c++
// little endian on little endian hosts (the tun default)
struct Header {
    uint8_t  flags;
    uint8_t  gso_type;
    uint16_t hdr_len;
    uint16_t gso_size;
    uint16_t csum_start;
    uint16_t csum_offset;
};
static_assert(sizeof(Header) == 10);

constexpr auto hdr_f_needs_csum = uint8_t(1);
constexpr auto hdr_gso_none     = uint8_t(0);
constexpr auto hdr_gso_tcpv4    = uint8_t(1);
constexpr auto hdr_gso_tcpv6    = uint8_t(4);
constexpr auto hdr_gso_ecn      = uint8_t(0x80);

constexpr auto hdr_len = sizeof(Header);

// splits a packet read from the device into wire packets
// tcp segmentation offload (gso) packets are segmented and partial checksums are completed
// data: virtio_net_hdr + packet, modified in place
// l2_len: 14 for tap, 0 for tun
// scratch: used to build segments, at least as large as data
// emit: called for each wire packet, valid only during the call
auto split(BytesMutSpan data, size_t l2_len, BytesMutSpan scratch, const std::function<bool(BytesSpan)>& emit) -> bool;

// merges consecutive tcp segments of the same flow received from the peer into one gso packet,
// so that the kernel processes them at once (like gro)
struct Coalescer {
    // virtio_net_hdr + l2 + l3 + l4 headers + payloads
    BytesVec buffer = BytesVec(hdr_len + 65536);
    size_t   l2_len;
    size_t   len         = 0; // bytes in buffer, 0 if empty
    size_t   count       = 0; // merged packets
    size_t   l4_offset   = 0; // offset of the tcp header in the packet
    size_t   header_len  = 0; // l2 + l3 + l4 header length
    size_t   segment_len = 0; // payload length of the first segment, gso size
    size_t   last_len    = 0; // payload length of the last segment
    uint32_t next_seq    = 0;
    bool     ipv6        = false;
    bool     mergeable   = false; // tcp segment that can be merged with following ones
    // the kernel does not verify the checksums of merged packets
    // set this unless the packets are authenticated, so that corrupted ones are passed unmerged and dropped by the kernel
    bool verify_checksums = true;

    // write: writes a buffer (virtio_net_hdr + packet) to the device
    std::function<bool(BytesSpan)> write;

    // packet: a wire packet (without virtio_net_hdr)
    auto push(BytesSpan packet) -> bool;
    // writes the pending packet
    auto flush() -> bool;

    Coalescer(size_t l2_len);
};
} // namespace vnet
