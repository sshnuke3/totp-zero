/*
 * SPDX-License-Identifier: MIT
 *
 * Unit tests: RFC 4226 App. D, RFC 6238 App. B, RFC 8439 AEAD,
 * PBKDF2-HMAC-SHA256 vectors, otpauth parsing, vault round-trip.
 * Build via CMake (totp_core_test) or directly:
 *   g++ -std=c++17 -Isrc/model tests/test_totp_core.cpp \
 *       src/model/totp_core.cpp src/model/vault.cpp -o /tmp/totp_test
 */

#include "totp_core.h"
#include "vault.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace {
int failures = 0;
void check(bool ok, const char* what) {
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        ++failures;
    }
}
void check_eq(const std::string& got, const std::string& want, const char* what) {
    if (got != want) {
        std::printf("FAIL: %s: got %s want %s\n", what, got.c_str(), want.c_str());
        ++failures;
    }
}
std::vector<uint8_t> hex(const char* s) {
    std::vector<uint8_t> out;
    for (size_t i = 0; s[i] && s[i + 1]; i += 2) {
        auto v = [](char c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return c - 'A' + 10;
        };
        out.push_back(uint8_t(v(s[i]) * 16 + v(s[i + 1])));
    }
    return out;
}
std::string to_hex(const std::vector<uint8_t>& data) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (uint8_t b : data) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0xf]);
    }
    return out;
}
} // namespace

int main() {
    // RFC 4226 Appendix D
    const std::vector<uint8_t> secret = {'1','2','3','4','5','6','7','8','9','0',
                                         '1','2','3','4','5','6','7','8','9','0'};
    const char* hotp_expected[10] = {"755224","287082","359152","969429","338314",
                                     "254676","287922","162583","399871","520489"};
    for (uint64_t counter = 0; counter < 10; ++counter) {
        check_eq(totp::hotp(secret, counter, 6, totp::Algo::Sha1),
                 hotp_expected[counter], "RFC4226 HOTP");
    }

    // RFC 6238 Appendix B (8 digits, period 30). Base32 of the ASCII seeds.
    struct Vector { int64_t ts; const char* sha1; const char* sha256; const char* sha512; };
    const Vector vectors[] = {
        {59,          "94287082", "46119246", "90693936"},
        {1111111109,  "07081804", "68084774", "25091201"},
        {1111111111,  "14050471", "67062674", "99943326"},
        {1234567890,  "89005924", "91819424", "93441116"},
        {2000000000,  "69279037", "90698825", "38618901"},
        {20000000000, "65353130", "77737706", "47863826"},
    };
    // base32("12345678901234567890") etc., computed from the RFC seeds.
    const char* seed_b32[3] = {
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
    };
    const totp::Algo algos[3] = {totp::Algo::Sha1, totp::Algo::Sha256, totp::Algo::Sha512};
    for (const auto& v : vectors) {
        const char* want[3] = {v.sha1, v.sha256, v.sha512};
        for (int i = 0; i < 3; ++i) {
            totp::Account account;
            account.secret_b32 = seed_b32[i];
            account.digits = 8;
            account.period = 30;
            account.algo = algos[i];
            check_eq(totp::code_at(account, v.ts), want[i], "RFC6238 TOTP");
        }
    }

    // base32 tolerance
    std::vector<uint8_t> a, b;
    check(totp::decode_secret("jbsw y3dp eb3w", a), "base32 lowercase/spaces");
    check(totp::decode_secret("JBSWY3DPEB3W====", b), "base32 padded");
    check(a == b, "base32 equivalence");
    check(!totp::decode_secret("not!base32", a), "base32 rejects junk");
    check(!totp::decode_secret("", a), "base32 rejects empty");

    // otpauth parsing
    totp::Account account;
    std::string error;
    check(totp::parse_otpauth(
              "otpauth://totp/GitHub:sshnuke3?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30",
              account, error),
          "otpauth parse");
    check(account.issuer == "GitHub" && account.name == "sshnuke3" &&
              account.digits == 6 && account.period == 30,
          "otpauth fields");
    check(!totp::parse_otpauth("otpauth://hotp/x?secret=JBSWY3DP", account, error),
          "otpauth rejects hotp");
    check(!totp::parse_otpauth("otpauth://totp/x", account, error),
          "otpauth rejects missing secret");

    // PBKDF2-HMAC-SHA256 vectors (password/salt, dkLen 32)
    check_eq(to_hex(vault::pbkdf2_hmac_sha256("password", {'s','a','l','t'}, 1, 32)),
             "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
             "PBKDF2 c=1");
    check_eq(to_hex(vault::pbkdf2_hmac_sha256("password", {'s','a','l','t'}, 4096, 32)),
             "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
             "PBKDF2 c=4096");

    // RFC 8439 A.5 AEAD test vector
    {
        const auto key_bytes = hex("808182838485868788898a8b8c8d8e8f"
                                   "909192939495969798999a9b9c9d9e9f");
        const auto nonce_bytes = hex("070000004041424344454647");
        std::array<uint8_t, 32> key{};
        std::array<uint8_t, 12> nonce{};
        std::copy(key_bytes.begin(), key_bytes.end(), key.begin());
        std::copy(nonce_bytes.begin(), nonce_bytes.end(), nonce.begin());
        const std::string plain_text =
            "Ladies and Gentlemen of the class of '99: If I could offer you "
            "only one tip for the future, sunscreen would be it.";
        const std::vector<uint8_t> plaintext(plain_text.begin(), plain_text.end());
        const auto aad = hex("50515253c0c1c2c3c4c5c6c7");
        std::vector<uint8_t> ciphertext;
        std::array<uint8_t, 16> tag{};
        vault::chacha20_poly1305_encrypt(key, nonce, aad, plaintext, ciphertext, tag);
        check_eq(to_hex(std::vector<uint8_t>(ciphertext.begin(), ciphertext.begin() + 32)),
                 "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
                 "RFC8439 ciphertext prefix");
        check_eq(to_hex(std::vector<uint8_t>(tag.begin(), tag.end())),
                 "1ae10b594f09e26a7e902ecbd0600691", "RFC8439 tag");
        std::vector<uint8_t> round_trip;
        check(vault::chacha20_poly1305_decrypt(key, nonce, aad, ciphertext, tag, round_trip),
              "RFC8439 decrypt");
        check(round_trip == plaintext, "RFC8439 round trip");
        tag[0] ^= 1;
        check(!vault::chacha20_poly1305_decrypt(key, nonce, aad, ciphertext, tag, round_trip),
              "AEAD rejects bad tag");
    }

    // Vault round-trip in a temp dir
    {
        const auto dir = std::filesystem::temp_directory_path() / "totp-zero-test-vault";
        std::filesystem::remove_all(dir);
        const std::string path = (dir / "vault.tzv").string();
        vault::VaultData data;
        data.clock_offset_seconds = -7;
        data.accounts.push_back({"GitHub", "sshnuke3", "JBSWY3DPEHPK3PXP", 6, 30, totp::Algo::Sha1});
        data.accounts.push_back({"Issuer\tTab", "na\nme", "JBSWY3DPEHPK3PXQ", 8, 60, totp::Algo::Sha256});
        std::string err;
        check(vault::save(path, "1234", data, err), "vault save");
        vault::VaultData loaded;
        check(vault::load(path, "1234", loaded, err) == vault::Status::Ok, "vault load");
        check(loaded.accounts.size() == 2 && loaded.clock_offset_seconds == -7,
              "vault contents");
        check(loaded.accounts[1].issuer == "Issuer\tTab" &&
                  loaded.accounts[1].name == "na\nme" &&
                  loaded.accounts[1].digits == 8,
              "vault escaping");
        check(vault::load(path, "9999", loaded, err) == vault::Status::WrongPinOrCorrupt,
              "vault wrong PIN rejected");
        // No plaintext secret in the file.
        std::FILE* f = std::fopen(path.c_str(), "rb");
        std::string blob;
        char buf[4096];
        size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) blob.append(buf, n);
        std::fclose(f);
        check(blob.find("JBSWY3DPEHPK3PXP") == std::string::npos,
              "vault file has no plaintext secret");
        std::filesystem::remove_all(dir);
    }

    if (failures == 0) {
        std::printf("ALL PASS\n");
        return 0;
    }
    std::printf("%d FAILURES\n", failures);
    return 1;
}
