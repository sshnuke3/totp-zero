/*
 * SPDX-License-Identifier: MIT
 */

#include "vault.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace vault {
namespace {

constexpr uint32_t kIterations = 120000;
constexpr char kMagic[4] = {'T', 'Z', 'V', '1'};

uint32_t load32_le(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}
void store32_le(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}
uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

// ---------- ChaCha20 (RFC 8439) ----------

void quarter_round(uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

std::array<uint8_t, 64> chacha20_block(const std::array<uint8_t, 32>& key,
                                       const std::array<uint8_t, 12>& nonce,
                                       uint32_t counter) {
    uint32_t state[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; ++i) state[4 + i] = load32_le(key.data() + i * 4);
    state[12] = counter;
    for (int i = 0; i < 3; ++i) state[13 + i] = load32_le(nonce.data() + i * 4);
    uint32_t work[16];
    std::memcpy(work, state, sizeof(work));
    for (int i = 0; i < 10; ++i) {
        quarter_round(work, 0, 4, 8, 12);
        quarter_round(work, 1, 5, 9, 13);
        quarter_round(work, 2, 6, 10, 14);
        quarter_round(work, 3, 7, 11, 15);
        quarter_round(work, 0, 5, 10, 15);
        quarter_round(work, 1, 6, 11, 12);
        quarter_round(work, 2, 7, 8, 13);
        quarter_round(work, 3, 4, 9, 14);
    }
    std::array<uint8_t, 64> out{};
    for (int i = 0; i < 16; ++i) store32_le(out.data() + i * 4, work[i] + state[i]);
    return out;
}

std::vector<uint8_t> chacha20_xor(const std::array<uint8_t, 32>& key,
                                  const std::array<uint8_t, 12>& nonce,
                                  uint32_t initial_counter,
                                  const std::vector<uint8_t>& input) {
    std::vector<uint8_t> out(input.size());
    uint32_t counter = initial_counter;
    for (size_t off = 0; off < input.size(); off += 64, ++counter) {
        const auto block = chacha20_block(key, nonce, counter);
        const size_t n = std::min<size_t>(64, input.size() - off);
        for (size_t i = 0; i < n; ++i) out[off + i] = uint8_t(input[off + i] ^ block[i]);
    }
    return out;
}

// ---------- Poly1305 (RFC 8439), 26-bit limbs ----------

struct Poly1305 {
    uint32_t r[5]{};
    uint32_t s[5]{};  // s[i] = r[i] * 5 for i >= 1
    uint32_t h[5]{};
    uint8_t pad[16]{};

    explicit Poly1305(const uint8_t key[32]) {
        const uint32_t t0 = load32_le(key), t1 = load32_le(key + 4),
                       t2 = load32_le(key + 8), t3 = load32_le(key + 12);
        r[0] = t0 & 0x3ffffff;
        r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        r[4] = (t3 >> 8) & 0x00fffff;
        for (int i = 1; i < 5; ++i) s[i] = r[i] * 5;
        std::memcpy(pad, key + 16, 16);
    }

    void block(const uint8_t* m, size_t len) {
        uint8_t buf[16] = {};
        std::memcpy(buf, m, len);
        uint32_t hibit = 0;
        if (len == 16) {
            hibit = 1u << 24;
        } else {
            buf[len] = 1;
        }
        const uint32_t t0 = load32_le(buf), t1 = load32_le(buf + 4),
                       t2 = load32_le(buf + 8), t3 = load32_le(buf + 12);
        h[0] += t0 & 0x3ffffff;
        h[1] += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
        h[2] += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
        h[3] += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
        h[4] += (t3 >> 8) | hibit;

        uint64_t d[5];
        d[0] = uint64_t(h[0]) * r[0] + uint64_t(h[1]) * s[4] + uint64_t(h[2]) * s[3] +
               uint64_t(h[3]) * s[2] + uint64_t(h[4]) * s[1];
        d[1] = uint64_t(h[0]) * r[1] + uint64_t(h[1]) * r[0] + uint64_t(h[2]) * s[4] +
               uint64_t(h[3]) * s[3] + uint64_t(h[4]) * s[2];
        d[2] = uint64_t(h[0]) * r[2] + uint64_t(h[1]) * r[1] + uint64_t(h[2]) * r[0] +
               uint64_t(h[3]) * s[4] + uint64_t(h[4]) * s[3];
        d[3] = uint64_t(h[0]) * r[3] + uint64_t(h[1]) * r[2] + uint64_t(h[2]) * r[1] +
               uint64_t(h[3]) * r[0] + uint64_t(h[4]) * s[4];
        d[4] = uint64_t(h[0]) * r[4] + uint64_t(h[1]) * r[3] + uint64_t(h[2]) * r[2] +
               uint64_t(h[3]) * r[1] + uint64_t(h[4]) * r[0];

        uint64_t c;
        c = d[0] >> 26; h[0] = uint32_t(d[0]) & 0x3ffffff;
        d[1] += c;      c = d[1] >> 26; h[1] = uint32_t(d[1]) & 0x3ffffff;
        d[2] += c;      c = d[2] >> 26; h[2] = uint32_t(d[2]) & 0x3ffffff;
        d[3] += c;      c = d[3] >> 26; h[3] = uint32_t(d[3]) & 0x3ffffff;
        d[4] += c;      c = d[4] >> 26; h[4] = uint32_t(d[4]) & 0x3ffffff;
        h[0] += uint32_t(c) * 5;
        c = h[0] >> 26; h[0] &= 0x3ffffff;
        h[1] += uint32_t(c);
    }

    void update(const uint8_t* data, size_t len) {
        while (len >= 16) {
            block(data, 16);
            data += 16;
            len -= 16;
        }
        if (len > 0) block(data, len);
    }

    std::array<uint8_t, 16> finish() {
        // Fully carry h.
        uint32_t c;
        c = h[1] >> 26; h[1] &= 0x3ffffff; h[2] += c;
        c = h[2] >> 26; h[2] &= 0x3ffffff; h[3] += c;
        c = h[3] >> 26; h[3] &= 0x3ffffff; h[4] += c;
        c = h[4] >> 26; h[4] &= 0x3ffffff; h[0] += c * 5;
        c = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += c;

        // Compute h + -p (p = 2^130 - 5); select h if h < p else h - p.
        uint32_t g[5];
        c = h[1] >> 26; h[1] &= 0x3ffffff;
        g[0] = h[0] + 5;
        c = g[0] >> 26; g[0] &= 0x3ffffff;
        g[1] = h[1] + c;
        c = g[1] >> 26; g[1] &= 0x3ffffff;
        g[2] = h[2] + c;
        c = g[2] >> 26; g[2] &= 0x3ffffff;
        g[3] = h[3] + c;
        c = g[3] >> 26; g[3] &= 0x3ffffff;
        g[4] = h[4] + c - (1u << 26);

        // If h >= p then g[4] did not borrow (top bit clear): select g.
        const uint32_t mask = (g[4] >> 31) - 1;  // h<p: g4 negative -> mask 0; else ~0
        const uint32_t nmask = ~mask;
        for (int i = 0; i < 5; ++i) h[i] = (h[i] & nmask) | (g[i] & mask);

        // Serialize h mod 2^128, add pad mod 2^128.
        uint32_t f[4];
        f[0] = h[0] | (h[1] << 26);
        f[1] = (h[1] >> 6) | (h[2] << 20);
        f[2] = (h[2] >> 12) | (h[3] << 14);
        f[3] = (h[3] >> 18) | (h[4] << 8);
        std::array<uint8_t, 16> out{};
        uint64_t acc = 0;
        for (int i = 0; i < 4; ++i) {
            acc += uint64_t(f[i]) + load32_le(pad + i * 4);
            store32_le(out.data() + i * 4, uint32_t(acc));
            acc >>= 32;
        }
        return out;
    }
};

std::array<uint8_t, 16> aead_tag(const std::array<uint8_t, 32>& key,
                                 const std::array<uint8_t, 12>& nonce,
                                 const std::vector<uint8_t>& aad,
                                 const std::vector<uint8_t>& ciphertext) {
    const auto block0 = chacha20_block(key, nonce, 0);
    Poly1305 poly(block0.data());
    // Build the exact RFC 8439 MAC input: aad|pad|ciphertext|pad|len(aad)|len(ct)
    std::vector<uint8_t> mac;
    mac.insert(mac.end(), aad.begin(), aad.end());
    while (mac.size() % 16 != 0) mac.push_back(0);
    const size_t ct_start = mac.size();
    mac.insert(mac.end(), ciphertext.begin(), ciphertext.end());
    while ((mac.size() - ct_start) % 16 != 0) mac.push_back(0);
    uint8_t lens[16] = {};
    const uint64_t aad_len = aad.size(), ct_len = ciphertext.size();
    for (int i = 0; i < 8; ++i) {
        lens[i] = uint8_t(aad_len >> (i * 8));
        lens[8 + i] = uint8_t(ct_len >> (i * 8));
    }
    mac.insert(mac.end(), lens, lens + 16);
    poly.update(mac.data(), mac.size());
    return poly.finish();
}

bool random_bytes(uint8_t* out, size_t len) {
#if defined(__unix__) || defined(__APPLE__)
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::read(fd, out + done, len - done);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
#else
    (void)out; (void)len;
    return false;
#endif
}

// ---------- plaintext serialization ----------

std::string escape_field(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '\t') out += "\\t";
        else if (c == '\n') out += "\\n";
        else out.push_back(c);
    }
    return out;
}

bool unescape_field(const std::string& s, std::string& out) {
    out.clear();
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\') {
            out.push_back(s[i]);
            continue;
        }
        if (++i >= s.size()) return false;
        if (s[i] == 't') out.push_back('\t');
        else if (s[i] == 'n') out.push_back('\n');
        else if (s[i] == '\\') out.push_back('\\');
        else return false;
    }
    return true;
}

std::string serialize(const VaultData& data) {
    std::string out = "TZV-PLAINTEXT-1\n";
    out += "offset=" + std::to_string(data.clock_offset_seconds) + "\n";
    for (const auto& a : data.accounts) {
        out += escape_field(a.issuer) + "\t" + escape_field(a.name) + "\t" +
               a.secret_b32 + "\t" + std::to_string(a.digits) + "\t" +
               std::to_string(a.period) + "\t" + totp::algo_name(a.algo) + "\n";
    }
    return out;
}

bool deserialize(const std::string& text, VaultData& out) {
    VaultData data;
    size_t start = 0;
    bool first = true;
    while (start < text.size()) {
        const size_t nl = text.find('\n', start);
        const std::string line =
            text.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        start = nl == std::string::npos ? text.size() : nl + 1;
        if (first) {
            if (line != "TZV-PLAINTEXT-1") return false;
            first = false;
            continue;
        }
        if (line.rfind("offset=", 0) == 0) {
            try {
                data.clock_offset_seconds = std::stoi(line.substr(7));
            } catch (...) {
                return false;
            }
            continue;
        }
        if (line.empty()) continue;
        std::vector<std::string> fields;
        size_t fstart = 0;
        while (true) {
            const size_t tab = line.find('\t', fstart);
            fields.push_back(line.substr(
                fstart, tab == std::string::npos ? std::string::npos : tab - fstart));
            if (tab == std::string::npos) break;
            fstart = tab + 1;
        }
        if (fields.size() != 6) return false;
        totp::Account account;
        if (!unescape_field(fields[0], account.issuer) ||
            !unescape_field(fields[1], account.name)) {
            return false;
        }
        if (!totp::normalize_secret(fields[2], account.secret_b32)) return false;
        try {
            account.digits = std::stoi(fields[3]);
            account.period = std::stoi(fields[4]);
        } catch (...) {
            return false;
        }
        if (!totp::algo_from_name(fields[5], account.algo)) return false;
        data.accounts.push_back(account);
    }
    if (first) return false;
    out = data;
    return true;
}

} // namespace

std::vector<uint8_t> pbkdf2_hmac_sha256(const std::string& password,
                                        const std::vector<uint8_t>& salt,
                                        uint32_t iterations, size_t dk_len) {
    std::vector<uint8_t> out;
    uint32_t block_index = 1;
    while (out.size() < dk_len) {
        std::vector<uint8_t> msg = salt;
        uint8_t idx[4];
        idx[0] = uint8_t(block_index >> 24);
        idx[1] = uint8_t(block_index >> 16);
        idx[2] = uint8_t(block_index >> 8);
        idx[3] = uint8_t(block_index);
        msg.insert(msg.end(), idx, idx + 4);
        auto u = totp::hmac_sha256(reinterpret_cast<const uint8_t*>(password.data()),
                                   password.size(), msg.data(), msg.size());
        std::array<uint8_t, 32> t = u;
        for (uint32_t i = 1; i < iterations; ++i) {
            u = totp::hmac_sha256(reinterpret_cast<const uint8_t*>(password.data()),
                                  password.size(), u.data(), u.size());
            for (size_t j = 0; j < t.size(); ++j) t[j] ^= u[j];
        }
        out.insert(out.end(), t.begin(), t.end());
        ++block_index;
    }
    out.resize(dk_len);
    return out;
}

bool chacha20_poly1305_encrypt(const std::array<uint8_t, 32>& key,
                               const std::array<uint8_t, 12>& nonce,
                               const std::vector<uint8_t>& aad,
                               const std::vector<uint8_t>& plaintext,
                               std::vector<uint8_t>& ciphertext,
                               std::array<uint8_t, 16>& tag) {
    ciphertext = chacha20_xor(key, nonce, 1, plaintext);
    tag = aead_tag(key, nonce, aad, ciphertext);
    return true;
}

bool chacha20_poly1305_decrypt(const std::array<uint8_t, 32>& key,
                               const std::array<uint8_t, 12>& nonce,
                               const std::vector<uint8_t>& aad,
                               const std::vector<uint8_t>& ciphertext,
                               const std::array<uint8_t, 16>& tag,
                               std::vector<uint8_t>& plaintext) {
    const auto expected = aead_tag(key, nonce, aad, ciphertext);
    uint8_t diff = 0;
    for (size_t i = 0; i < tag.size(); ++i) diff |= uint8_t(expected[i] ^ tag[i]);
    if (diff != 0) return false;
    plaintext = chacha20_xor(key, nonce, 1, ciphertext);
    return true;
}

std::string default_vault_path() {
    if (const char* env = std::getenv("TOTP_ZERO_VAULT"); env && env[0]) return env;
    std::filesystem::path base;
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && xdg[0] == '/') {
        base = xdg;
    } else if (const char* home = std::getenv("HOME"); home && home[0]) {
        base = std::filesystem::path(home) / ".local" / "share";
    } else {
        base = ".";
    }
    return (base / "totp-zero" / "vault.tzv").string();
}

bool exists(const std::string& path) {
    std::error_code ec;
    return std::filesystem::is_regular_file(path, ec);
}

Status load(const std::string& path, const std::string& pin, VaultData& out,
            std::string& error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = exists(path) ? "cannot open vault" : "no vault";
        return exists(path) ? Status::IoError : Status::NotFound;
    }
    const std::vector<uint8_t> blob((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
    constexpr size_t kHeader = 4 + 4 + 16 + 12;
    if (blob.size() < kHeader + 16 ||
        std::memcmp(blob.data(), kMagic, 4) != 0) {
        error = "vault file corrupt";
        return Status::WrongPinOrCorrupt;
    }
    const uint32_t iterations = load32_le(blob.data() + 4);
    if (iterations == 0 || iterations > 10000000) {
        error = "vault file corrupt";
        return Status::WrongPinOrCorrupt;
    }
    const std::vector<uint8_t> salt(blob.begin() + 8, blob.begin() + 24);
    std::array<uint8_t, 12> nonce{};
    std::copy(blob.begin() + 24, blob.begin() + 36, nonce.begin());
    const std::vector<uint8_t> aad(blob.begin(), blob.begin() + kHeader);
    const std::vector<uint8_t> ciphertext(blob.begin() + kHeader, blob.end() - 16);
    std::array<uint8_t, 16> tag{};
    std::copy(blob.end() - 16, blob.end(), tag.begin());

    const auto key_bytes = pbkdf2_hmac_sha256(pin, salt, iterations, 32);
    std::array<uint8_t, 32> key{};
    std::copy(key_bytes.begin(), key_bytes.end(), key.begin());
    std::vector<uint8_t> plaintext;
    if (!chacha20_poly1305_decrypt(key, nonce, aad, ciphertext, tag, plaintext)) {
        error = "wrong PIN";
        return Status::WrongPinOrCorrupt;
    }
    const std::string text(plaintext.begin(), plaintext.end());
    if (!deserialize(text, out)) {
        error = "vault contents corrupt";
        return Status::WrongPinOrCorrupt;
    }
    return Status::Ok;
}

bool save(const std::string& path, const std::string& pin, const VaultData& data,
          std::string& error) {
    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 12> nonce{};
    if (!random_bytes(salt.data(), salt.size()) ||
        !random_bytes(nonce.data(), nonce.size())) {
        error = "no secure random source; refusing to save";
        return false;
    }
    std::vector<uint8_t> header;
    header.insert(header.end(), kMagic, kMagic + 4);
    uint8_t iter_bytes[4];
    store32_le(iter_bytes, kIterations);
    header.insert(header.end(), iter_bytes, iter_bytes + 4);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), nonce.begin(), nonce.end());

    const auto key_bytes = pbkdf2_hmac_sha256(
        pin, std::vector<uint8_t>(salt.begin(), salt.end()), kIterations, 32);
    std::array<uint8_t, 32> key{};
    std::copy(key_bytes.begin(), key_bytes.end(), key.begin());
    const std::string text = serialize(data);
    const std::vector<uint8_t> plaintext(text.begin(), text.end());
    std::vector<uint8_t> ciphertext;
    std::array<uint8_t, 16> tag{};
    chacha20_poly1305_encrypt(key, nonce, header, plaintext, ciphertext, tag);

    std::error_code ec;
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) {
            error = "cannot create vault directory";
            return false;
        }
    }
    const std::string tmp_path = path + ".tmp";
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "cannot write vault";
            return false;
        }
        out.write(reinterpret_cast<const char*>(header.data()),
                  static_cast<std::streamsize>(header.size()));
        out.write(reinterpret_cast<const char*>(ciphertext.data()),
                  static_cast<std::streamsize>(ciphertext.size()));
        out.write(reinterpret_cast<const char*>(tag.data()),
                  static_cast<std::streamsize>(tag.size()));
        out.flush();
        if (!out) {
            error = "cannot write vault";
            return false;
        }
    }
#if defined(__unix__) || defined(__APPLE__)
    ::chmod(tmp_path.c_str(), 0600);
#endif
    std::filesystem::rename(tmp_path, target, ec);
    if (ec) {
        error = "cannot replace vault file";
        return false;
    }
#if defined(__unix__) || defined(__APPLE__)
    ::chmod(path.c_str(), 0600);
#endif
    return true;
}

} // namespace vault
