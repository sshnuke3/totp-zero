/*
 * SPDX-License-Identifier: MIT
 *
 * Encrypted vault: secrets are never stored in plaintext.
 *   key  = PBKDF2-HMAC-SHA256(PIN, random 16-byte salt, 120k iterations)
 *   AEAD = ChaCha20-Poly1305 (RFC 8439), random 12-byte nonce per save,
 *          header authenticated as AAD.
 * File format: "TZV1" | iterations u32le | salt[16] | nonce[12] |
 *              ciphertext | poly1305 tag[16]
 * Implemented in-tree so desktop and device builds behave identically
 * with no external crypto dependency. Wrong PIN and tampering are
 * indistinguishable by design (AEAD tag failure).
 */

#pragma once

#include "totp_core.h"

#include <cstdint>
#include <string>
#include <vector>

namespace vault {

struct VaultData {
    std::vector<totp::Account> accounts;
    int clock_offset_seconds = 0;
};

enum class Status { Ok, NotFound, WrongPinOrCorrupt, IoError };

// $TOTP_ZERO_VAULT if set, else $XDG_DATA_HOME/totp-zero/vault.tzv,
// else ~/.local/share/totp-zero/vault.tzv.
std::string default_vault_path();

bool exists(const std::string& path);
Status load(const std::string& path, const std::string& pin, VaultData& out,
            std::string& error);
// Atomic save (tmp file + rename), mode 0600, parent dirs created.
bool save(const std::string& path, const std::string& pin, const VaultData& data,
          std::string& error);

// Exposed for unit tests (RFC 8439 / PBKDF2 vectors).
std::vector<uint8_t> pbkdf2_hmac_sha256(const std::string& password,
                                        const std::vector<uint8_t>& salt,
                                        uint32_t iterations, size_t dk_len);
bool chacha20_poly1305_encrypt(const std::array<uint8_t, 32>& key,
                               const std::array<uint8_t, 12>& nonce,
                               const std::vector<uint8_t>& aad,
                               const std::vector<uint8_t>& plaintext,
                               std::vector<uint8_t>& ciphertext,
                               std::array<uint8_t, 16>& tag);
bool chacha20_poly1305_decrypt(const std::array<uint8_t, 32>& key,
                               const std::array<uint8_t, 12>& nonce,
                               const std::vector<uint8_t>& aad,
                               const std::vector<uint8_t>& ciphertext,
                               const std::array<uint8_t, 16>& tag,
                               std::vector<uint8_t>& plaintext);

} // namespace vault
