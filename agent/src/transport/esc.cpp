/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Secure channel implementation, see esc.hpp.
 */

#include "transport/esc.hpp"

#include <sodium.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstring>
#include <system_error>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "ssh/master.hpp"

namespace eclipse::esc {

namespace {

constexpr std::string_view kMagic = "ESC1";
constexpr std::string_view kLabelServer = "eclipse esc v1 server";
constexpr std::string_view kLabelClient = "eclipse esc v1 client";
constexpr std::string_view kLabelKeys = "eclipse esc v1 keys";
constexpr std::string_view kKeyPrefix = "ed25519:";

const unsigned char* bytes(std::string_view s) { return reinterpret_cast<const unsigned char*>(s.data()); }

std::string_view view(const unsigned char* p, std::size_t n) {
  return {reinterpret_cast<const char*>(p), n};
}

void nonce_for(std::uint64_t seq, unsigned char out[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES]) {
  std::memset(out, 0, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  for (int i = 0; i < 8; ++i) out[16 + i] = static_cast<unsigned char>(seq >> (56 - 8 * i));
}

/* H512 over the concatenation of two parts, optionally keyed. */
void hash512(const unsigned char* key, std::size_t keylen, std::string_view a, std::string_view b,
             unsigned char out[64]) {
  crypto_generichash_state st;
  crypto_generichash_init(&st, key, keylen, 64);
  crypto_generichash_update(&st, bytes(a), a.size());
  crypto_generichash_update(&st, bytes(b), b.size());
  crypto_generichash_final(&st, out, 64);
  sodium_memzero(&st, sizeof st);
}

int hex_value(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

}

std::string format_key(std::string_view pk) { return std::string(kKeyPrefix) + ssh::b64_encode(pk); }

std::optional<std::string> parse_key(std::string_view text) {
  std::string t = fs::trim(text);
  if (t.compare(0, kKeyPrefix.size(), kKeyPrefix) != 0) return std::nullopt;
  std::string_view b64(t);
  b64.remove_prefix(kKeyPrefix.size());
  while (!b64.empty() && b64.back() == '=') b64.remove_suffix(1);
  auto raw = ssh::b64_decode(b64);
  if (!raw || raw->size() != crypto_sign_PUBLICKEYBYTES) return std::nullopt;
  return raw;
}

std::optional<std::string> agent_id_bytes(std::string_view hex) {
  if (hex.size() != 32) return std::nullopt;
  std::string out(16, '\0');
  for (std::size_t i = 0; i < 16; ++i) {
    int hi = hex_value(hex[2 * i]);
    int lo = hex_value(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out[i] = static_cast<char>((hi << 4) | lo);
  }
  return out;
}

std::optional<LinkKey> LinkKey::from_seed(std::string_view seed32) {
  if (seed32.size() != crypto_sign_SEEDBYTES || !ssh::sodium_ready()) return std::nullopt;
  unsigned char pk[crypto_sign_PUBLICKEYBYTES];
  unsigned char sk[crypto_sign_SECRETKEYBYTES];
  if (crypto_sign_seed_keypair(pk, sk, bytes(seed32)) != 0) return std::nullopt;
  LinkKey k;
  k.pk.assign(view(pk, sizeof pk));
  k.sk.assign(view(sk, sizeof sk));
  sodium_memzero(sk, sizeof sk);
  return k;
}

std::optional<LinkKey> LinkKey::load_or_create(const std::string& path, std::string& err) {
  if (!ssh::sodium_ready()) {
    err = "libsodium cannot be initialised";
    return std::nullopt;
  }
  if (fs::exists(path)) {
    auto seed = fs::read_file(path, 4096);
    if (seed && seed->size() == crypto_sign_SEEDBYTES) {
      struct stat st {};
      if (::stat(path.c_str(), &st) == 0 && (st.st_mode & 07777) != 0600) ::chmod(path.c_str(), 0600);
      auto k = from_seed(*seed);
      sodium_memzero(seed->data(), seed->size());
      if (k) return k;
    }
    const std::string bad = path + ".bad";
    log::warn("link key ", path, " is damaged; keeping it as ", bad, " and creating a new one");
    if (std::rename(path.c_str(), bad.c_str()) != 0) {
      err = "cannot move the damaged link key " + path + " aside";
      return std::nullopt;
    }
  }
  std::string seed(crypto_sign_SEEDBYTES, '\0');
  randombytes_buf(seed.data(), seed.size());
  try {
    fs::write_file_atomic(path, seed, 0600);
  } catch (const std::system_error& e) {
    sodium_memzero(seed.data(), seed.size());
    err = std::string("write link key: ") + e.what();
    return std::nullopt;
  }
  auto k = from_seed(seed);
  sodium_memzero(seed.data(), seed.size());
  if (!k) err = "cannot derive the link key";
  return k;
}

std::string seal(const Key& key, std::uint64_t seq, std::string_view plain) {
  unsigned char n[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
  nonce_for(seq, n);
  std::string out(plain.size() + kTag, '\0');
  unsigned long long clen = 0;
  crypto_aead_xchacha20poly1305_ietf_encrypt(reinterpret_cast<unsigned char*>(out.data()), &clen, bytes(plain),
                                             plain.size(), nullptr, 0, nullptr, n, key.data());
  out.resize(static_cast<std::size_t>(clen));
  return out;
}

bool open(const Key& key, std::uint64_t seq, std::string_view rec, std::string& plain) {
  if (rec.size() <= kTag || rec.size() > kMaxRecord) return false;
  unsigned char n[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
  nonce_for(seq, n);
  std::string out(rec.size() - kTag, '\0');
  unsigned long long mlen = 0;
  if (crypto_aead_xchacha20poly1305_ietf_decrypt(reinterpret_cast<unsigned char*>(out.data()), &mlen, nullptr,
                                                 bytes(rec), rec.size(), nullptr, 0, n, key.data()) != 0)
    return false;
  out.resize(static_cast<std::size_t>(mlen));
  if (out.empty()) return false;
  plain = std::move(out);
  return true;
}

bool Channel::seal_next(std::string_view plain, std::string& rec) {
  if (wseq_ >= kMaxSeq || plain.empty() || plain.size() > kMaxPlain) return false;
  rec = seal(wkey_, wseq_++, plain);
  return true;
}

bool Channel::open_next(std::string_view rec, std::string& plain) {
  if (rseq_ >= kMaxSeq || !open(rkey_, rseq_, rec, plain)) return false;
  ++rseq_;
  return true;
}

ClientHandshake::ClientHandshake(std::string_view random) {
  if (random.size() != kRandomLen || !ssh::sodium_ready()) return;
  std::memcpy(secret_, random.data(), sizeof secret_);
  unsigned char ce[crypto_scalarmult_BYTES];
  if (crypto_scalarmult_base(ce, secret_) != 0) return;
  m1_.reserve(kM1Len);
  m1_ += kMagic;
  m1_ += static_cast<char>(kVersion);
  m1_ += view(ce, sizeof ce);
  m1_ += random.substr(32, 32);
  ok_ = true;
}

ClientHandshake::~ClientHandshake() {
  sodium_memzero(secret_, sizeof secret_);
  sodium_memzero(kc_.data(), kc_.size());
  sodium_memzero(ks_.data(), ks_.size());
}

bool ClientHandshake::on_m2(std::string_view m2, std::string_view server_pk, std::string& err) {
  if (!ok_) {
    err = "handshake not initialised";
    return false;
  }
  if (m2.size() != kM2Len || m2.substr(0, 4) != kMagic || static_cast<unsigned char>(m2[4]) != kVersion) {
    err = "bad server message";
    return false;
  }
  if (server_pk.size() != crypto_sign_PUBLICKEYBYTES ||
      sodium_memcmp(m2.data() + 69, server_pk.data(), crypto_sign_PUBLICKEYBYTES) != 0) {
    err = "server link key is not the pinned one";
    return false;
  }
  unsigned char th1[64];
  hash512(nullptr, 0, m1_, m2.substr(0, kM2aLen), th1);
  std::string msg(kLabelServer);
  msg += view(th1, sizeof th1);
  if (crypto_sign_verify_detached(bytes(m2.substr(kM2aLen)), bytes(msg), msg.size(), bytes(server_pk)) != 0) {
    err = "server signature";
    return false;
  }
  unsigned char dh[crypto_scalarmult_BYTES];
  if (crypto_scalarmult(dh, secret_, bytes(m2.substr(5, 32))) != 0 || sodium_is_zero(dh, sizeof dh) != 0) {
    sodium_memzero(dh, sizeof dh);
    err = "bad ephemeral key";
    return false;
  }
  hash512(nullptr, 0, m1_, m2, th_);
  unsigned char k[64];
  hash512(dh, sizeof dh, kLabelKeys, view(th_, sizeof th_), k);
  std::memcpy(kc_.data(), k, 32);
  std::memcpy(ks_.data(), k + 32, 32);
  sodium_memzero(k, sizeof k);
  sodium_memzero(dh, sizeof dh);
  sodium_memzero(secret_, sizeof secret_);
  return true;
}

std::string ClientHandshake::m3_plain(std::uint8_t mode, std::string_view id16, const LinkKey& key) const {
  if (key.sk.size() != crypto_sign_SECRETKEYBYTES || key.pk.size() != crypto_sign_PUBLICKEYBYTES) return {};
  std::string ids(16, '\0');
  if (id16.size() == 16) ids.assign(id16);
  std::string msg(kLabelClient);
  msg += view(th_, sizeof th_);
  msg += static_cast<char>(mode);
  msg += ids;
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, bytes(msg), msg.size(), bytes(key.sk));
  std::string out;
  out.reserve(kM3Len);
  out += static_cast<char>(mode);
  out += ids;
  out += key.pk;
  out += view(sig, sizeof sig);
  return out;
}

}
