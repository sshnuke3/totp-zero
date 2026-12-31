/*
 * SPDX-License-Identifier: MIT
 */

#include "totp_core.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace totp {
namespace {

// ---------- SHA-1 / SHA-256 / SHA-512 (FIPS 180-4) ----------

uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

std::vector<uint8_t> pad_message(const uint8_t* data, size_t len, size_t block,
                                 size_t length_bytes) {
    std::vector<uint8_t> msg(data, data + len);
    const uint64_t bit_len = static_cast<uint64_t>(len) * 8;
    msg.push_back(0x80);
    while ((msg.size() + length_bytes) % block != 0) {
        msg.push_back(0);
    }
    for (int i = static_cast<int>(length_bytes) - 1; i >= 0; --i) {
        // High bytes of the 128-bit length (SHA-512) stay zero for our sizes.
        msg.push_back(i < 8 ? static_cast<uint8_t>(bit_len >> (i * 8)) : 0);
    }
    return msg;
}

std::array<uint8_t, 20> sha1_digest(const uint8_t* data, size_t len) {
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    const auto msg = pad_message(data, len, 64, 8);
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(msg[off + i * 4]) << 24) | (uint32_t(msg[off + i * 4 + 1]) << 16) |
                   (uint32_t(msg[off + i * 4 + 2]) << 8) | uint32_t(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i) {
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
            const uint32_t tmp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    std::array<uint8_t, 20> out{};
    for (int i = 0; i < 5; ++i) {
        for (int j = 0; j < 4; ++j) out[i * 4 + j] = uint8_t(h[i] >> (24 - j * 8));
    }
    return out;
}

constexpr uint32_t kSha256K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

std::array<uint8_t, 32> sha256_digest(const uint8_t* data, size_t len) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    const auto msg = pad_message(data, len, 64, 8);
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(msg[off + i * 4]) << 24) | (uint32_t(msg[off + i * 4 + 1]) << 16) |
                   (uint32_t(msg[off + i * 4 + 2]) << 8) | uint32_t(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
            const uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + s1 + ch + kSha256K[i] + w[i];
            const uint32_t s0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 4; ++j) out[i * 4 + j] = uint8_t(h[i] >> (24 - j * 8));
    }
    return out;
}

constexpr uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};

std::array<uint8_t, 64> sha512_digest(const uint8_t* data, size_t len) {
    uint64_t h[8] = {0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,
                     0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,
                     0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
    const auto msg = pad_message(data, len, 128, 16);
    for (size_t off = 0; off < msg.size(); off += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) {
            uint64_t v = 0;
            for (int j = 0; j < 8; ++j) v = (v << 8) | msg[off + i * 8 + j];
            w[i] = v;
        }
        for (int i = 16; i < 80; ++i) {
            const uint64_t s0 = rotr64(w[i-15],1) ^ rotr64(w[i-15],8) ^ (w[i-15] >> 7);
            const uint64_t s1 = rotr64(w[i-2],19) ^ rotr64(w[i-2],61) ^ (w[i-2] >> 6);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint64_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 80; ++i) {
            const uint64_t s1 = rotr64(e,14) ^ rotr64(e,18) ^ rotr64(e,41);
            const uint64_t ch = (e & f) ^ (~e & g);
            const uint64_t t1 = hh + s1 + ch + kSha512K[i] + w[i];
            const uint64_t s0 = rotr64(a,28) ^ rotr64(a,34) ^ rotr64(a,39);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = s0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    std::array<uint8_t, 64> out{};
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 8; ++j) out[i * 8 + j] = uint8_t(h[i] >> (56 - j * 8));
    }
    return out;
}

std::vector<uint8_t> digest(Algo algo, const uint8_t* data, size_t len) {
    switch (algo) {
        case Algo::Sha1:   { auto d = sha1_digest(data, len);   return {d.begin(), d.end()}; }
        case Algo::Sha256: { auto d = sha256_digest(data, len); return {d.begin(), d.end()}; }
        case Algo::Sha512: { auto d = sha512_digest(data, len); return {d.begin(), d.end()}; }
    }
    return {};
}

std::vector<uint8_t> hmac(Algo algo, const uint8_t* key, size_t key_len,
                          const uint8_t* data, size_t data_len) {
    const size_t block = algo == Algo::Sha512 ? 128 : 64;
    std::vector<uint8_t> k(key, key + key_len);
    if (k.size() > block) k = digest(algo, k.data(), k.size());
    k.resize(block, 0);
    std::vector<uint8_t> inner(block), outer(block);
    for (size_t i = 0; i < block; ++i) {
        inner[i] = uint8_t(k[i] ^ 0x36);
        outer[i] = uint8_t(k[i] ^ 0x5c);
    }
    inner.insert(inner.end(), data, data + data_len);
    const auto inner_hash = digest(algo, inner.data(), inner.size());
    outer.insert(outer.end(), inner_hash.begin(), inner_hash.end());
    return digest(algo, outer.data(), outer.size());
}

std::string trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(uint8_t(s[b]))) ++b;
    while (e > b && std::isspace(uint8_t(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string url_decode(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() &&
            std::isxdigit(uint8_t(s[i + 1])) && std::isxdigit(uint8_t(s[i + 2]))) {
            auto hex = [](char c) {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return c - 'A' + 10;
            };
            out.push_back(char(hex(s[i + 1]) * 16 + hex(s[i + 2])));
            i += 2;
        } else if (s[i] == '+') {
            out.push_back(' ');
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

} // namespace

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    return sha256_digest(data, len);
}

std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len) {
    const auto d = hmac(Algo::Sha256, key, key_len, data, data_len);
    std::array<uint8_t, 32> out{};
    std::copy(d.begin(), d.end(), out.begin());
    return out;
}

bool decode_secret(const std::string& secret, std::vector<uint8_t>& out) {
    std::string s;
    for (char c : secret) {
        if (std::isspace(uint8_t(c)) || c == '-') continue;
        if (c == '=') break;
        s.push_back(char(std::toupper(uint8_t(c))));
    }
    if (s.empty()) return false;
    out.clear();
    uint32_t buffer = 0;
    int bits = 0;
    for (char c : s) {
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        else return false;
        buffer = (buffer << 5) | uint32_t(v);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t(buffer >> bits));
        }
    }
    return !out.empty();
}

bool normalize_secret(const std::string& secret, std::string& out) {
    std::vector<uint8_t> bytes;
    if (!decode_secret(secret, bytes)) return false;
    out.clear();
    for (char c : secret) {
        if (std::isspace(uint8_t(c)) || c == '-' || c == '=') continue;
        out.push_back(char(std::toupper(uint8_t(c))));
    }
    return true;
}

std::string hotp(const std::vector<uint8_t>& secret, uint64_t counter, int digits, Algo algo) {
    uint8_t msg[8];
    for (int i = 7; i >= 0; --i) {
        msg[i] = uint8_t(counter & 0xff);
        counter >>= 8;
    }
    const auto mac = hmac(algo, secret.data(), secret.size(), msg, sizeof(msg));
    const size_t offset = mac.back() & 0x0f;
    const uint32_t code = ((uint32_t(mac[offset]) & 0x7f) << 24) |
                          (uint32_t(mac[offset + 1]) << 16) |
                          (uint32_t(mac[offset + 2]) << 8) | uint32_t(mac[offset + 3]);
    uint32_t mod = 1;
    for (int i = 0; i < digits; ++i) mod *= 10;
    std::string result = std::to_string(code % mod);
    if (result.size() < static_cast<size_t>(digits)) {
        result.insert(0, digits - result.size(), '0');
    }
    return result;
}

std::string code_at(const Account& account, int64_t ts) {
    std::vector<uint8_t> secret;
    if (!decode_secret(account.secret_b32, secret)) return {};
    const int period = account.period > 0 ? account.period : 30;
    return hotp(secret, static_cast<uint64_t>(ts / period), account.digits, account.algo);
}

int seconds_left(const Account& account, int64_t ts) {
    const int period = account.period > 0 ? account.period : 30;
    int64_t rem = ts % period;
    if (rem < 0) rem += period;
    return static_cast<int>(period - rem);
}

bool parse_otpauth(const std::string& uri, Account& out, std::string& error) {
    const std::string prefix = "otpauth://totp/";
    std::string lower = uri;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    if (lower.rfind(prefix, 0) != 0) {
        error = "only otpauth://totp/ URIs";
        return false;
    }
    const std::string rest = uri.substr(prefix.size());
    const size_t qpos = rest.find('?');
    const std::string label = url_decode(rest.substr(0, qpos));
    std::string secret, issuer, digits = "6", period = "30", algorithm = "SHA1";
    if (qpos != std::string::npos) {
        const std::string query = rest.substr(qpos + 1);
        size_t start = 0;
        while (start <= query.size()) {
            const size_t amp = query.find('&', start);
            const std::string pair = query.substr(start, amp == std::string::npos
                                                             ? std::string::npos
                                                             : amp - start);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                const std::string key = pair.substr(0, eq);
                const std::string value = url_decode(pair.substr(eq + 1));
                if (key == "secret") secret = value;
                else if (key == "issuer") issuer = value;
                else if (key == "digits") digits = value;
                else if (key == "period") period = value;
                else if (key == "algorithm") algorithm = value;
            }
            if (amp == std::string::npos) break;
            start = amp + 1;
        }
    }
    if (secret.empty()) {
        error = "URI missing secret";
        return false;
    }
    Account account;
    if (!normalize_secret(secret, account.secret_b32)) {
        error = "invalid base32 secret";
        return false;
    }
    std::string name = label;
    const size_t colon = label.find(':');
    if (colon != std::string::npos) {
        if (issuer.empty()) issuer = label.substr(0, colon);
        name = label.substr(colon + 1);
    }
    account.issuer = trim(issuer);
    account.name = trim(name);
    if (account.name.empty()) account.name = account.issuer;
    if (account.name.empty()) account.name = "account";
    try {
        account.digits = std::stoi(digits);
        account.period = std::stoi(period);
    } catch (...) {
        error = "bad digits/period";
        return false;
    }
    if (account.digits < 6 || account.digits > 8 || account.period <= 0) {
        error = "bad digits/period";
        return false;
    }
    if (!algo_from_name(algorithm, account.algo)) {
        error = "unsupported algorithm";
        return false;
    }
    out = account;
    return true;
}

const char* algo_name(Algo algo) {
    switch (algo) {
        case Algo::Sha1: return "SHA1";
        case Algo::Sha256: return "SHA256";
        case Algo::Sha512: return "SHA512";
    }
    return "SHA1";
}

bool algo_from_name(const std::string& name, Algo& out) {
    std::string upper;
    for (char c : name) upper.push_back(char(std::toupper(uint8_t(c))));
    if (upper == "SHA1") { out = Algo::Sha1; return true; }
    if (upper == "SHA256") { out = Algo::Sha256; return true; }
    if (upper == "SHA512") { out = Algo::Sha512; return true; }
    return false;
}

std::string group_digits(const std::string& code) {
    if (code.size() == 6) return code.substr(0, 3) + " " + code.substr(3);
    if (code.size() == 8) return code.substr(0, 4) + " " + code.substr(4);
    if (code.size() == 7) return code.substr(0, 3) + " " + code.substr(3);
    return code;
}

} // namespace totp
