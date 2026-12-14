#include <fcntl.h>

#include <coop/generator.hpp>
#include <coop/io.hpp>
#include <coop/single-event.hpp>
#include <coop/task-injector.hpp>
#include <coop/thread.hpp>

#include "args.hpp"
#include "common.hpp"
#include "macros/coop-unwrap.hpp"
#include "p2p/conn.hpp"
#if defined(SHORTWIRE_DISCORD)
#include "p2p/net/discord/client.hpp"
#endif
#include "p2p/net/packet-parser.hpp"
#include "packet-cipher.hpp"
#include "plink/peer-linker-client.hpp"
#include "protocol.hpp"
#include "util/fd.hpp"
#include "util/file-io.hpp"
#include "util/random.hpp"
#include "util/span.hpp"
#include "vnet.hpp"

namespace {
using Key = std::array<std::byte, PacketCipher::key_len>;

// large enough for any udp datagram
constexpr auto max_packet_len = 65536;

struct ShortWire {
    Args                           args;
    net::PacketParser              parser;
    p2p::Connection                p2p;
    FileDescriptor                 vnic;
    std::optional<PacketCipher>    enc_cipher; // used by vnic_reader_main()
    std::optional<PacketCipher>    dec_cipher; // used by handle_payload_datagram()
    BytesVec                       dec_buffer = BytesVec(max_packet_len);
    std::optional<vnet::Coalescer> coalescer;                     // set if the vnic uses virtio_net_hdr
    coop::SingleEvent*             conn_test_responded = nullptr; // valid while calibrate_mtu() is waiting

    auto get_packet_overhead() const -> size_t;

    auto calibrate_mtu() -> coop::Async<bool>;
    auto handle_payload_datagram(BytesSpan data) -> bool;
    auto write_vnic(BytesSpan data) -> bool;
    auto handle_datagram(BytesSpan data) -> bool;
    auto vnic_reader_main() -> coop::Async<bool>;

    auto connect(coop::TaskInjector& injector) -> coop::Async<bool>;
};

auto ShortWire::get_packet_overhead() const -> size_t {
    const auto header_len = (args.tap ? 14 : 0) + sizeof(proto::P2PPacketType::Payload);
    return header_len + (enc_cipher ? enc_cipher->max_overhead() : 0);
}

auto ShortWire::calibrate_mtu() -> coop::Async<bool> {
    coop_unwrap_mut(mtu, get_mtu(vnic.as_handle()));
    const auto overhead = get_packet_overhead();
    auto       dummy    = BytesVec{proto::P2PPacketType::ConnectivityTest};
loop:
    coop_ensure(mtu >= 500);
    dummy.resize(mtu + overhead);
    switch(p2p.send_data(dummy)) {
    case p2p::SendResult::Success: {
        // the response is delivered by the ice agent running on this runner, so wait asynchronously
        auto event           = coop::SingleEvent();
        conn_test_responded  = &event;
        const auto responded = co_await coop::wait_for_event(event, 1'000'000);
        conn_test_responded  = nullptr;
        if(responded) {
            goto finish;
        }
    }
        [[fallthrough]];
    case p2p::SendResult::MessageTooLarge:
        mtu -= 10;
        coop_ensure(set_mtu(vnic.as_handle(), mtu));
        break;
    case p2p::SendResult::WouldBlock:
        co_await coop::yield();
        break;
    case p2p::SendResult::UnknownError:
        coop_bail("send failed");
    }
    goto loop;
finish:
    std::println("mtu calibrate to {}", mtu);
    co_return true;
}

auto ShortWire::handle_payload_datagram(BytesSpan data) -> bool {
    if(dec_cipher) {
        const auto iv_len = dec_cipher->iv_len();
        ensure(data.size() > iv_len, "packet too short");
        unwrap(len, dec_cipher->decrypt(data.subspan(0, iv_len), data.subspan(iv_len), dec_buffer));
        data = BytesSpan(dec_buffer).subspan(0, len);
    }
    return coalescer ? coalescer->push(data) : write_vnic(data);
}

auto ShortWire::write_vnic(const BytesSpan data) -> bool {
    ensure(size_t(write(vnic.as_handle(), data.data(), data.size())) == data.size(), "{}", strerror(errno));
    return true;
}

auto ShortWire::handle_datagram(BytesSpan data) -> bool {
    ensure(!data.empty());
    switch(data[0]) {
    case proto::P2PPacketType::Payload: {
        ensure(handle_payload_datagram(data.subspan(1)));
    } break;
    case proto::P2PPacketType::ConnectivityTest: {
        p2p.send_data(std::array{proto::P2PPacketType::ConnectivityResponse});
    } break;
    case proto::P2PPacketType::ConnectivityResponse: {
        if(conn_test_responded != nullptr) {
            conn_test_responded->notify();
        }
    } break;
    default:
        bail("invalid p2p packet: type={:02X}", uint8_t(data[0]));
    }
    return true;
}

// collects encrypted packets into a buffer to send them at once with udp segmentation offload
// all datagrams in a batch have the same size, except for the last one which may be shorter
struct Batcher {
    constexpr static auto max_count = p2p::ice::UDPSocket::max_segments;
    constexpr static auto max_bytes = 65000; // below the max udp payload

    p2p::Connection* p2p;
    PacketCipher*    cipher;
    RandomEngine     random_engine;
    BytesVec         buffer;
    size_t           len              = 0; // bytes in the batch
    size_t           count            = 0; // datagrams in the batch
    size_t           segment_size     = 0; // size of the datagrams in the batch
    size_t           pushed           = 0; // packets pushed, reset by the user
    bool             need_calibration = false;

    // sends the batch
    auto flush() -> void {
        if(count == 0) {
            return;
        }
        const auto ret = p2p->send_data(BytesSpan(buffer).subspan(0, len), segment_size);
        if(ret != p2p::SendResult::Success) {
            WARN("send failed: {}", std::to_underlying(ret));
            need_calibration |= ret == p2p::SendResult::MessageTooLarge;
        }
        len   = 0;
        count = 0;
    }

    // appends a plain packet
    auto push(const BytesSpan data) -> bool {
        const auto packet = BytesMutSpan(buffer).subspan(len);
        packet[0]         = proto::P2PPacketType::Payload;
        auto packet_len   = 1uz;
        pushed += 1;
        if(cipher != nullptr) {
            const auto iv_len = cipher->iv_len();
            const auto iv     = packet.subspan(1, iv_len);
            random_engine.random_fill(iv);
            unwrap(enc_len, cipher->encrypt(iv, data, packet.subspan(1 + iv_len)));
            packet_len += iv_len + enc_len;
        } else {
            std::memcpy(packet.data() + 1, data.data(), data.size());
            packet_len += data.size();
        }

        if(count > 0 && (packet_len > segment_size || len + packet_len > max_bytes)) {
            // does not fit, send the batch without this packet
            flush();
            std::memmove(buffer.data(), packet.data(), packet_len);
        }
        if(count == 0) {
            segment_size = packet_len;
        }
        len += packet_len;
        count += 1;
        if(packet_len < segment_size || count >= max_count) {
            // a shorter datagram must be the last one
            flush();
        }
        return true;
    }

    Batcher(p2p::Connection& p2p, PacketCipher* const cipher)
        : p2p(&p2p),
          cipher(cipher),
          // room for one more packet that does not fit in the current batch
          buffer(max_bytes + 1 + (cipher != nullptr ? cipher->max_overhead() : 0) + max_packet_len) {
    }
};

auto ShortWire::vnic_reader_main() -> coop::Async<bool> {
    // queued packets are read at once and sent in batches
    auto       buf     = BytesVec((coalescer ? vnet::hdr_len : 0) + max_packet_len);
    auto       scratch = BytesVec(coalescer ? max_packet_len : 0);
    auto       batcher = Batcher(p2p, enc_cipher ? &*enc_cipher : nullptr);
    auto       emit    = std::function<bool(BytesSpan)>([&batcher](const BytesSpan packet) { return batcher.push(packet); });
    const auto l2_len  = args.tap ? 14uz : 0uz;

    const auto flags = fcntl(vnic.as_handle(), F_GETFL);
    coop_ensure(flags >= 0 && fcntl(vnic.as_handle(), F_SETFL, flags | O_NONBLOCK) == 0, "{}", strerror(errno));

loop:
    if(batcher.need_calibration) {
        batcher.need_calibration = false;
        coop_ensure(co_await calibrate_mtu());
    }
    const auto len = read(vnic.as_handle(), buf.data(), buf.size());
    if(len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        batcher.flush();
        batcher.pushed = 0;
        if(!batcher.need_calibration) {
            coop_ensure(!(co_await coop::wait_for_file(vnic.as_handle(), true, false)).error);
        }
        goto loop;
    }
    coop_ensure(len > 0, "{}", strerror(errno));
    if(coalescer) {
        if(!vnet::split(BytesMutSpan(buf).subspan(0, len), l2_len, scratch, emit)) {
            WARN("dropping a packet that could not be split");
        }
    } else {
        coop_ensure(batcher.push(BytesSpan(buf).subspan(0, len)));
    }
    if(batcher.pushed >= Batcher::max_count) {
        // let the other tasks (the ice agent) run
        batcher.flush();
        batcher.pushed = 0;
        co_await coop::yield();
    }
    goto loop;
}

auto ShortWire::connect(coop::TaskInjector& injector) -> coop::Async<bool> {
    constexpr auto error_value = false;

    auto backend = std::unique_ptr<net::ClientBackend>();

    // setup parser
    auto server_params_received = coop::SingleEvent();
    auto peer_address           = uint32_t();
    auto signaling_ready        = coop::SingleEvent();
    auto peer_p2p_connected     = coop::SingleEvent();

    parser.send_data = [&](PrependableBuffer buffer) -> coop::Async<bool> {
        return backend->send(std::move(buffer));
    };
    parser.callbacks.by_type[proto::StartSignaling::pt] = [this, &signaling_ready](net::Header header, PrependableBuffer /*buffer*/) -> coop::Async<bool> {
        signaling_ready.notify();
        return parser.send_packet(proto::Success{}, header.id);
    };
    parser.callbacks.by_type[proto::Signaling::pt] = [this](net::Header /*header*/, PrependableBuffer buffer) -> coop::Async<bool> {
        return p2p.push_signaling_data(std::move(buffer));
    };
    parser.callbacks.by_type[proto::P2PConnected::pt] = [&peer_p2p_connected](net::Header /*header*/, PrependableBuffer /*buffer*/) -> coop::Async<bool> {
        peer_p2p_connected.notify();
        co_return true;
    };
    parser.callbacks.by_type[proto::ServerParameters::pt] = [this, &server_params_received, &peer_address](net::Header header, PrependableBuffer buffer) -> coop::Async<bool> {
        co_unwrap_v_mut(request, (serde::load<net::BinaryFormat, proto::ServerParameters>(buffer.body())));
        args.enc     = request.enc;
        args.tap     = request.tap;
        peer_address = request.address;
        server_params_received.notify();
        co_ensure_v(co_await parser.send_packet(proto::ClientParameters{args.address}, header.id));
        co_return true;
    };

    // setup backend
    if(args.sig_method.get<PeerLinkerArgs>() != nullptr) {
        auto impl             = new plink::PeerLinkerClientBackend();
        impl->on_auth_request = [this](std::string_view name, BytesSpan) { return name == std::format("{}_client", args.username); };
        backend.reset(impl);
    }
#if defined(SHORTWIRE_DISCORD)
    else if(args.sig_method.get<DiscordArgs>() != nullptr) {
        auto impl = new net::discord::DiscordClient();
        backend.reset(impl);
    }
#endif
    else {
        PANIC();
    }
    backend->on_closed   = []() { std::quick_exit(1); };
    backend->on_received = [this](PrependableBuffer buffer) -> coop::Async<void> {
        coop_unwrap(parsed, net::split_header(buffer.body()));
        const auto [header, _] = parsed;
        if(!co_await parser.callbacks.invoke(header, std::move(buffer)) && header.type != proto::Error::pt) {
            co_await parser.send_packet(proto::Error{}, header.id);
        }
    };

    // start backend
    const auto server_name = std::format("{}_server", args.username);
    const auto client_name = std::format("{}_client", args.username);
    std::println("waiting for peer");
    if(const auto method = args.sig_method.get<PeerLinkerArgs>()) {
        auto plink_user_cert = std::string();
        if(method->user_cert_path != nullptr) {
            coop_unwrap(cert, read_file(method->user_cert_path), "failed to read user certificate");
            plink_user_cert = span_as_str(cert);
        }
        auto params = plink::PeerLinkerClientBackend::Params{
            .peer_linker_addr = method->addr,
            .peer_linker_port = method->port,
            .user_certificate = std::move(plink_user_cert),
        };
        if(args.server) {
            params.pad_name = server_name;
        } else {
            params.pad_name  = client_name;
            params.peer_info = plink::PeerLinkerClientBackend::Params::PeerInfo{
                .pad_name = server_name,
            };
        }
        coop_ensure(co_await std::bit_cast<plink::PeerLinkerClientBackend*>(backend.get())->connect(std::move(params)));
    }
#if defined(SHORTWIRE_DISCORD)
    else if(const auto method = args.sig_method.get<DiscordArgs>()) {
        auto& name_1 = args.server ? server_name : client_name;
        auto& name_2 = args.server ? client_name : server_name;
        coop_ensure(co_await std::bit_cast<net::discord::DiscordClient*>(backend.get())->connect(name_1, name_2, method->channel_id, method->bot_token, injector));
    }
#endif
    else {
        PANIC();
    }
    std::println("backend ready");

    // exchange parameters
    if(args.server) {
        coop_unwrap(response, co_await parser.receive_response<proto::ClientParameters>(proto::ServerParameters{args.enc, args.tap, args.address}));
        peer_address = response.address;
    } else {
        co_await server_params_received;
    }
    if(args.enc != EncMethod::None) {
        coop_ensure(args.key_file != nullptr, "private key required");
        coop_unwrap(key_b, read_file(args.key_file));
        auto key = Key();
        coop_ensure(key_b.size() == key.size());
        std::memcpy(key.data(), key_b.data(), key.size());
        coop_unwrap_mut(enc, PacketCipher::create(args.enc, key, true));
        coop_unwrap_mut(dec, PacketCipher::create(args.enc, key, false));
        enc_cipher.emplace(std::move(enc));
        dec_cipher.emplace(std::move(dec));
    } else {
        WARN("continuing without encryption");
    }

    // create virtual nic
    coop_unwrap(dev, setup_virtual_nic({
                         .address  = args.address,
                         .mask     = args.mask,
                         .mtu      = 1500,
                         .tap      = args.tap,
                         .vnet_hdr = true,
                     }));
    this->vnic = FileDescriptor(dev);
    coalescer.emplace(args.tap ? 14 : 0);
    // chacha20-poly1305 packets are authenticated, aes-cbc and plain ones are not
    coalescer->verify_checksums = args.enc != EncMethod::C20P1305;
    coalescer->write            = [this](const BytesSpan data) { return write_vnic(data); };
    // the subnet route may be owned by another vnic, so route the peer address explicitly
    coop_ensure(add_host_route(dev, peer_address), "failed to add route to peer");

    // setup p2p
    p2p.on_received       = [this](BytesSpan data) { handle_datagram(data); };
    p2p.on_received_flush = [this] {
        if(coalescer) {
            coalescer->flush();
        }
    };
    p2p.on_disconnected  = []() { std::quick_exit(1); };
    p2p.parser.send_data = [this](PrependableBuffer buffer) -> coop::Async<bool> {
        return parser.send_packet(proto::Signaling::pt, std::move(buffer));
    };
    coop_ensure(co_await p2p.connect({
        .start_backend = [&] -> coop::Async<bool> {
            co_ensure_v(co_await parser.receive_response<proto::Success>(proto::StartSignaling{}));
            co_await signaling_ready; // wait for remote start_backend
            co_return true;
        },
        .stun_addr   = "stun.l.google.com",
        .stun_port   = 19302,
        .controlling = !args.server,
        .bind_device = args.bind_device,
    }));
    std::println("connected");

    // closing the signaling channel is fatal while the peer is connecting
    backend->on_closed = [&peer_p2p_connected] { peer_p2p_connected.notify(); };
    coop_ensure(co_await parser.send_packet(proto::P2PConnected{}));
    co_await peer_p2p_connected;

    // backend is no longer used
    parser.send_data = [&](PrependableBuffer) -> coop::Async<bool> {
        co_bail_v("no more data expected");
    };
    backend->on_closed = [] {};

    // calibrate mtu
    coop_ensure(co_await calibrate_mtu());
    coop_ensure(co_await backend->finish());
    std::println("ready");

    co_return true;
}
} // namespace

auto main(const int argc, const char* const* const argv) -> int {
    unwrap(args, Args::parse(argc, argv));
    auto shortwire = ShortWire{args};
    {
        auto runner   = coop::Runner();
        auto injector = coop::TaskInjector(runner);
        auto main     = [&] -> coop::Async<void> {
            ASSERT(co_await shortwire.connect(injector));
            injector.blocker.stop(); // signaling backend is no longer used
            // the ice agent runs on this runner, so the vnic reader must not block it
            ASSERT(co_await shortwire.vnic_reader_main(), "vnic reader failed");
        };
        ASSERT(runner.push_task(main()), "failed to push main task");
        ASSERT(runner.run(), "deadlock detected");
    }
    return 0;
}
