/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Master password hash storage, signed rotation proof and failed login
 * lockout.
 */

#include "ssh/master.hpp"

#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <system_error>
#include <vector>

#include "core/fsutil.hpp"

namespace eclipse::ssh {

namespace {

constexpr const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int b64_value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

bool parse_u32(std::string_view s, std::uint32_t& out) {
  if (s.empty() || s.size() > 10) return false;
  std::uint64_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + static_cast<std::uint64_t>(c - '0');
  }
  if (v > 0xffffffffULL) return false;
  out = static_cast<std::uint32_t>(v);
  return true;
}

/* Splits on '$'; the leading empty field is dropped. */
std::vector<std::string_view> split_dollar(std::string_view s) {
  std::vector<std::string_view> out;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= s.size(); ++i) {
    if (i == s.size() || s[i] == '$') {
      out.push_back(s.substr(start, i - start));
      start = i + 1;
    }
  }
  if (!out.empty() && out.front().empty()) out.erase(out.begin());
  return out;
}

int hex_value(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}

std::string b64_encode(std::string_view raw) {
  std::string out;
  out.reserve((raw.size() + 2) / 3 * 4);
  std::size_t i = 0;
  for (; i + 3 <= raw.size(); i += 3) {
    const std::uint32_t v = (static_cast<std::uint8_t>(raw[i]) << 16) | (static_cast<std::uint8_t>(raw[i + 1]) << 8) |
                            static_cast<std::uint8_t>(raw[i + 2]);
    out += kAlphabet[(v >> 18) & 63];
    out += kAlphabet[(v >> 12) & 63];
    out += kAlphabet[(v >> 6) & 63];
    out += kAlphabet[v & 63];
  }
  const std::size_t rest = raw.size() - i;
  if (rest == 1) {
    const std::uint32_t v = static_cast<std::uint8_t>(raw[i]) << 16;
    out += kAlphabet[(v >> 18) & 63];
    out += kAlphabet[(v >> 12) & 63];
  } else if (rest == 2) {
    const std::uint32_t v = (static_cast<std::uint8_t>(raw[i]) << 16) | (static_cast<std::uint8_t>(raw[i + 1]) << 8);
    out += kAlphabet[(v >> 18) & 63];
    out += kAlphabet[(v >> 12) & 63];
    out += kAlphabet[(v >> 6) & 63];
  }
  return out;
}

std::optional<std::string> b64_decode(std::string_view text) {
  if (text.size() % 4 == 1) return std::nullopt;
  std::string out;
  out.reserve(text.size() * 3 / 4);
  std::uint32_t acc = 0;
  int bits = 0;
  for (char c : text) {
    const int v = b64_value(c);
    if (v < 0) return std::nullopt;
    acc = (acc << 6) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += static_cast<char>((acc >> bits) & 0xff);
    }
  }
  /* Leftover bits must be zero, as in a canonical encoding. */
  if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) return std::nullopt;
  return out;
}

std::optional<HashInfo> parse_hash(std::string_view s) {
  if (s.size() > 512) return std::nullopt;
  const auto f = split_dollar(s);
  if (f.size() != 5 || f[0] != "argon2id" || f[1] != "v=19") return std::nullopt;
  HashInfo h;
  bool have_m = false, have_t = false, have_p = false;
  std::string_view params = f[2];
  while (!params.empty()) {
    const auto comma = params.find(',');
    const auto item = params.substr(0, comma);
    params = comma == std::string_view::npos ? std::string_view{} : params.substr(comma + 1);
    if (item.size() < 3 || item[1] != '=') return std::nullopt;
    const auto val = item.substr(2);
    if (item[0] == 'm' && !have_m) have_m = parse_u32(val, h.m_kib);
    else if (item[0] == 't' && !have_t) have_t = parse_u32(val, h.t);
    else if (item[0] == 'p' && !have_p) have_p = parse_u32(val, h.p);
    else return std::nullopt;
  }
  if (!have_m || !have_t || !have_p) return std::nullopt;
  auto salt = b64_decode(f[3]);
  auto key = b64_decode(f[4]);
  if (!salt || !key || salt->empty() || key->empty()) return std::nullopt;
  h.salt = std::move(*salt);
  h.key = std::move(*key);
  return h;
}

bool acceptable(const HashInfo& h, std::string& why) {
  if (h.p != 1) why = "parallelism must be 1";
  else if (h.m_kib < 19456 || h.m_kib > kMaxMemoryKib) why = "memory must be 19 to 256 MiB";
  else if (h.t < 2 || h.t > 10) why = "passes must be 2 to 10";
  else if (h.salt.size() < 16 || h.salt.size() > 64) why = "salt must be 16 to 64 bytes";
  else if (h.key.size() != 32) why = "key must be 32 bytes";
  else return true;
  return false;
}

std::optional<std::string> parse_sign_key(std::string_view b64) {
  while (!b64.empty() && b64.back() == '=') b64.remove_suffix(1);
  auto raw = b64_decode(b64);
  if (!raw || raw->size() != crypto_sign_PUBLICKEYBYTES) return std::nullopt;
  return raw;
}

std::string proof_message(std::string_view agent_id, std::string_view current_sign_key, std::string_view new_hash,
                          std::string_view new_sign_key) {
  std::string m = "eclipse/master/v2";
  for (std::string_view part : {agent_id, current_sign_key, new_hash, new_sign_key}) {
    m += '\0';
    m.append(part);
  }
  return m;
}

bool check_proof(std::string_view current_sign_key, std::string_view agent_id, std::string_view new_hash,
                 std::string_view new_sign_key, std::string_view proof_hex) {
  if (!sodium_ready() || proof_hex.size() != std::size_t{2} * crypto_sign_BYTES) return false;
  const auto pub = parse_sign_key(current_sign_key);
  if (!pub) return false;
  unsigned char sig[crypto_sign_BYTES];
  for (std::size_t i = 0; i < sizeof sig; ++i) {
    const int hi = hex_value(proof_hex[2 * i]);
    const int lo = hex_value(proof_hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    sig[i] = static_cast<unsigned char>(hi * 16 + lo);
  }
  /* The message carries the keys exactly as stored and sent: base64
     without padding. */
  auto unpadded = [](std::string_view k) {
    while (!k.empty() && k.back() == '=') k.remove_suffix(1);
    return k;
  };
  const std::string msg = proof_message(agent_id, unpadded(current_sign_key), new_hash, unpadded(new_sign_key));
  return crypto_sign_verify_detached(sig, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                                     reinterpret_cast<const unsigned char*>(pub->data())) == 0;
}

std::string sign_key_for(std::string_view password, const HashInfo& h) {
  if (!sodium_ready()) return {};
  std::string why;
  if (!acceptable(h, why)) return {};
  static_assert(crypto_pwhash_SALTBYTES == 16, "sign salt is 16 bytes");
  std::string salt_in = "eclipse/master/sign/v2";
  salt_in += '\0';
  salt_in += h.salt;
  unsigned char digest[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(digest, reinterpret_cast<const unsigned char*>(salt_in.data()), salt_in.size());
  unsigned char seed[crypto_sign_SEEDBYTES];
  unsigned char pk[crypto_sign_PUBLICKEYBYTES];
  unsigned char sk[crypto_sign_SECRETKEYBYTES];
  std::string out;
  if (crypto_pwhash(seed, sizeof seed, password.data(), password.size(), digest, h.t,
                    static_cast<std::size_t>(h.m_kib) * 1024, crypto_pwhash_ALG_ARGON2ID13) == 0 &&
      crypto_sign_seed_keypair(pk, sk, seed) == 0) {
    out = b64_encode(std::string_view(reinterpret_cast<const char*>(pk), sizeof pk));
  }
  sodium_memzero(seed, sizeof seed);
  sodium_memzero(sk, sizeof sk);
  return out;
}

bool sodium_ready() {
  static const bool ok = sodium_init() >= 0;
  return ok;
}

std::string hash_password(std::string_view password) {
  if (!sodium_ready()) return {};
  char out[crypto_pwhash_STRBYTES];
  if (crypto_pwhash_str_alg(out, password.data(), password.size(), 3, 64ULL << 20, crypto_pwhash_ALG_ARGON2ID13) != 0) {
    return {};
  }
  return out;
}

MasterRecord make_record(std::string_view password) {
  MasterRecord r;
  std::string hash = hash_password(password);
  const auto h = parse_hash(hash);
  if (!h) return r;
  std::string key = sign_key_for(password, *h);
  if (key.empty()) return r;
  r.hash = std::move(hash);
  r.sign_key = std::move(key);
  return r;
}

MasterRecord MasterStore::record() const {
  std::lock_guard<std::mutex> lk(mu_);
  MasterRecord r;
  auto text = fs::read_file(path_, 1024);
  if (!text) return r;
  const std::string body = *text;
  const auto nl = body.find('\n');
  const std::string hash = fs::trim(body.substr(0, nl));
  const auto h = parse_hash(hash);
  std::string why;
  if (!h || !acceptable(*h, why)) return r;
  r.hash = hash;
  if (nl != std::string::npos) {
    const std::string key = fs::trim(body.substr(nl + 1));
    if (parse_sign_key(key)) r.sign_key = key;
  }
  return r;
}

bool MasterStore::verify(std::string_view password) const {
  const std::string h = current();
  if (h.empty() || !sodium_ready()) return false;
  static std::mutex one_at_a_time;
  std::lock_guard<std::mutex> lk(one_at_a_time);
  return crypto_pwhash_str_verify(h.c_str(), password.data(), password.size()) == 0;
}

void MasterStore::set(const std::string& hash, const std::string& sign_key) {
  std::lock_guard<std::mutex> lk(mu_);
  std::string body = hash + "\n";
  if (!sign_key.empty()) body += sign_key + "\n";
  fs::write_file_atomic(path_, body, 0600);
}

void MasterStore::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  if (::unlink(path_.c_str()) != 0 && errno != ENOENT) {
    throw std::system_error(errno, std::generic_category(), "remove " + path_);
  }
}

nlohmann::json MasterStore::info() const {
  const MasterRecord rec = record();
  auto p = parse_hash(rec.hash);
  if (!p) return {{"set", false}};
  nlohmann::json j = {{"set", true}, {"salt", b64_encode(p->salt)}, {"m", p->m_kib}, {"t", p->t}, {"p", p->p}};
  if (!rec.sign_key.empty()) j["sign_key"] = rec.sign_key;
  return j;
}

std::int64_t MasterStore::mtime() const {
  struct stat st {};
  if (::stat(path_.c_str(), &st) != 0) return 0;
  return static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
}

std::int64_t Lockout::locked_for(std::int64_t now_ms) {
  std::lock_guard<std::mutex> lk(mu_);
  return until_ > now_ms ? until_ - now_ms : 0;
}

bool Lockout::failure(std::int64_t now_ms) {
  std::lock_guard<std::mutex> lk(mu_);
  while (!fails_.empty() && now_ms - fails_.front() > window_ms_) fails_.pop_front();
  fails_.push_back(now_ms);
  if (static_cast<int>(fails_.size()) >= max_ && until_ <= now_ms) {
    until_ = now_ms + lock_ms_;
    fails_.clear();
    return true;
  }
  return false;
}

void Lockout::success() {
  std::lock_guard<std::mutex> lk(mu_);
  fails_.clear();
}

}
