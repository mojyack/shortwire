#pragma once
#include "args.hpp"
#include "p2p/net/common.hpp"

namespace proto {
// control packets
struct Success {
    constexpr static auto pt = net::PacketID(0x00);
};

struct Error {
    constexpr static auto pt = net::PacketID(0x01);
};

struct StartSignaling {
    constexpr static auto pt = net::PacketID(0x02);
};

struct Signaling {
    constexpr static auto pt = net::PacketID(0x03);

    SerdeFieldsBegin;
    BytesVec SerdeField(payload);
    SerdeFieldsEnd;
};

struct ServerParameters {
    constexpr static auto pt = net::PacketID(0x04);

    SerdeFieldsBegin;
    EncMethod SerdeField(enc);
    bool      SerdeField(tap);
    uint32_t  SerdeField(address); // vnic address of the server
    SerdeFieldsEnd;
};

// response to ServerParameters
struct ClientParameters {
    constexpr static auto pt = net::PacketID(0x05);

    SerdeFieldsBegin;
    uint32_t SerdeField(address); // vnic address of the client
    SerdeFieldsEnd;
};

// sent by both peers after p2p connection is established
struct P2PConnected {
    constexpr static auto pt = net::PacketID(0x06);
};

// p2p packets
struct P2PPacketType {
    constexpr static auto Payload              = std::byte(0x00);
    constexpr static auto ConnectivityTest     = std::byte(0x01);
    constexpr static auto ConnectivityResponse = std::byte(0x02);
};
} // namespace proto
