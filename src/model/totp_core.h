/*
 * SPDX-License-Identifier: MIT
 *
 * TOTP core: RFC 4226 (HOTP) / RFC 6238 (TOTP), base32 secrets and
 * otpauth:// parsing. Self-contained SHA-1/256/512 + HMAC so the app
 * needs no crypto library on desktop or on the CM0 device image.
 * Ported from the tested Python prototype (totp-zero-prep/totp_core.py).
 */

#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace totp {

enum class Algo { Sha1, Sha256, Sha512 };

struct Account {
    std::string issuer;
    std::string name;
    std::string secret_b32;  // normalized uppercase base32, no padding
    int digits = 6;
    int period = 30;
    Algo algo = Algo::Sha1;
};

// SHA-256 of arbitrary data (also used by the vault KDF).
std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);
std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len);

// Decode a base32 secret, tolerating spaces/dashes/lowercase/missing padding.
// Returns false on invalid input.
bool decode_secret(const std::string& secret, std::vector<uint8_t>& out);

// Normalize a user-typed secret for storage; false if not valid base32.
bool normalize_secret(const std::string& secret, std::string& out);

std::string hotp(const std::vector<uint8_t>& secret, uint64_t counter, int digits, Algo algo);

// Code for an account at unix time `ts` (already offset-adjusted by caller).
// Empty string if the stored secret cannot be decoded.
std::string code_at(const Account& account, int64_t ts);
int seconds_left(const Account& account, int64_t ts);

// Parse otpauth://totp/Issuer:name?secret=...&issuer=...&digits=6&period=30
bool parse_otpauth(const std::string& uri, Account& out, std::string& error);

const char* algo_name(Algo algo);
bool algo_from_name(const std::string& name, Algo& out);

// "123456" -> "123 456", "12345678" -> "1234 5678"
std::string group_digits(const std::string& code);

} // namespace totp
