#include <limits>

#include <openssl/evp.h>

#include "macros/unwrap.hpp"
#include "packet-cipher.hpp"

namespace {
constexpr auto aes_iv_len    = 16;
constexpr auto aes_block_len = 16;
constexpr auto c20_iv_len    = 12;
constexpr auto c20_tag_len   = 16;

auto as_uc(const std::byte* const ptr) -> const unsigned char* {
    return std::bit_cast<const unsigned char*>(ptr);
}

auto as_uc(std::byte* const ptr) -> unsigned char* {
    return std::bit_cast<unsigned char*>(ptr);
}
} // namespace

auto PacketCipher::iv_len() const -> size_t {
    switch(method) {
    case EncMethod::None:
        return 0;
    case EncMethod::AES:
        return aes_iv_len;
    case EncMethod::C20P1305:
        return c20_iv_len;
    }
    return 0;
}

auto PacketCipher::max_overhead() const -> size_t {
    switch(method) {
    case EncMethod::None:
        return 0;
    case EncMethod::AES:
        return aes_iv_len + aes_block_len;
    case EncMethod::C20P1305:
        return c20_iv_len + c20_tag_len;
    }
    return 0;
}

auto PacketCipher::encrypt(const BytesSpan iv, const BytesSpan data, const BytesMutSpan dest) -> std::optional<size_t> {
    ensure(iv.size() == iv_len());
    ensure(data.size() <= size_t(std::numeric_limits<int>::max()) - aes_block_len);
    ensure(dest.size() >= data.size() + max_overhead() - iv_len());
    const auto ctx = (EVP_CIPHER_CTX*)context.get();
    ensure(EVP_EncryptInit_ex2(ctx, nullptr, nullptr, as_uc(iv.data()), nullptr) == 1);
    switch(method) {
    case EncMethod::None:
        bail("no cipher");
    case EncMethod::AES: {
        auto body_len   = 0;
        auto remain_len = 0;
        ensure(EVP_EncryptUpdate(ctx, as_uc(dest.data()), &body_len, as_uc(data.data()), int(data.size())) == 1);
        ensure(EVP_EncryptFinal_ex(ctx, as_uc(dest.data()) + body_len, &remain_len) == 1);
        return size_t(body_len + remain_len);
    }
    case EncMethod::C20P1305: {
        const auto tag_head  = as_uc(dest.data());
        const auto enc_head  = tag_head + c20_tag_len;
        auto       body_len  = 0;
        auto       final_len = 0;
        if(!data.empty()) {
            ensure(EVP_EncryptUpdate(ctx, enc_head, &body_len, as_uc(data.data()), int(data.size())) == 1);
        }
        ensure(EVP_EncryptFinal_ex(ctx, enc_head + body_len, &final_len) == 1);
        ensure(size_t(body_len + final_len) == data.size());
        ensure(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, c20_tag_len, tag_head) == 1);
        return c20_tag_len + data.size();
    }
    }
    return std::nullopt;
}

auto PacketCipher::decrypt(const BytesSpan iv, const BytesSpan data, const BytesMutSpan dest) -> std::optional<size_t> {
    ensure(iv.size() == iv_len());
    ensure(data.size() <= size_t(std::numeric_limits<int>::max()));
    ensure(dest.size() >= data.size());
    const auto ctx = (EVP_CIPHER_CTX*)context.get();
    ensure(EVP_DecryptInit_ex2(ctx, nullptr, nullptr, as_uc(iv.data()), nullptr) == 1);
    switch(method) {
    case EncMethod::None:
        bail("no cipher");
    case EncMethod::AES: {
        auto body_len   = 0;
        auto remain_len = 0;
        ensure(EVP_DecryptUpdate(ctx, as_uc(dest.data()), &body_len, as_uc(data.data()), int(data.size())) == 1);
        ensure(EVP_DecryptFinal_ex(ctx, as_uc(dest.data()) + body_len, &remain_len) == 1);
        return size_t(body_len + remain_len);
    }
    case EncMethod::C20P1305: {
        ensure(data.size() >= c20_tag_len, "packet too short");
        const auto tag_head = as_uc(data.data());
        const auto enc      = data.subspan(c20_tag_len);
        // the tag is passed as a const pointer by openssl despite the signature
        ensure(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, c20_tag_len, const_cast<unsigned char*>(tag_head)) == 1);
        auto body_len  = 0;
        auto final_len = 0;
        if(!enc.empty()) {
            ensure(EVP_DecryptUpdate(ctx, as_uc(dest.data()), &body_len, as_uc(enc.data()), int(enc.size())) == 1);
        }
        ensure(EVP_DecryptFinal_ex(ctx, as_uc(dest.data()) + body_len, &final_len) == 1, "authentication failed");
        ensure(size_t(body_len + final_len) == enc.size());
        return enc.size();
    }
    }
    return std::nullopt;
}

auto PacketCipher::create(const EncMethod method, const BytesRef<key_len> key, const bool encrypt) -> std::optional<PacketCipher> {
    auto cipher = (const EVP_CIPHER*)(nullptr);
    switch(method) {
    case EncMethod::None:
        bail("no cipher");
    case EncMethod::AES:
        cipher = EVP_aes_256_cbc();
        break;
    case EncMethod::C20P1305:
        cipher = EVP_chacha20_poly1305();
        break;
    }
    auto ret = PacketCipher{.context = crypto::AutoCipherContext(crypto::alloc_cipher_context()), .method = method};
    ensure(ret.context);
    const auto ctx = (EVP_CIPHER_CTX*)ret.context.get();
    // the iv is set per packet
    ensure(EVP_CipherInit_ex2(ctx, cipher, as_uc(key.data()), nullptr, encrypt ? 1 : 0, nullptr) == 1);
    return ret;
}
