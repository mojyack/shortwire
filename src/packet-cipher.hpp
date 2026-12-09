#pragma once
#include <optional>

#include "args.hpp"
#include "crypto/cipher.hpp"
#include "util/bytes.hpp"

// encrypts or decrypts payload packets with a fixed key
// the cipher and the key are set up once, only the iv is set per packet
// packet format:
//   aes:               iv(16) + cbc ciphertext (pkcs#7 padded)
//   chacha20-poly1305: iv(12) + tag(16) + ciphertext
struct PacketCipher {
    constexpr static auto key_len = 32;

    crypto::AutoCipherContext context;
    EncMethod                 method;

    // iv length of the method, 0 for EncMethod::None
    auto iv_len() const -> size_t;
    // worst case size of iv + encrypted data
    auto max_overhead() const -> size_t;
    // iv: iv_len() bytes, dest: at least data.size() + max_overhead() - iv_len() bytes
    // returns the number of bytes written to dest
    auto encrypt(BytesSpan iv, BytesSpan data, BytesMutSpan dest) -> std::optional<size_t>;
    // data: encrypted data following the iv, dest: at least data.size() bytes
    // returns the number of bytes written to dest
    auto decrypt(BytesSpan iv, BytesSpan data, BytesMutSpan dest) -> std::optional<size_t>;

    static auto create(EncMethod method, BytesRef<key_len> key, bool encrypt) -> std::optional<PacketCipher>;
};
