/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The agent side of the Eclipse secure channel (docs/PROTOCOL.md section
 * 6, server/internal/esc). It runs inside a WebSocket whose outer TLS ends
 * at a proxy; this layer keeps the proxy from reading, changing, dropping,
 * reordering or replaying anything.
 *
 *   M1 (agent)  "ESC1" 01 | ce(32) | cn(32)
 *   M2 (server) "ESC1" 01 | se(32) | sn(32) | spk(32) | ssig(64)
 *               ssig = Ed25519(server, "eclipse esc v1 server" || H(M1 || M2a))
 *   keys        th = H(M1 || M2), k = H_key=dh("eclipse esc v1 keys" || th),
 *               kc = k[0..32), ks = k[32..64)
 *   M3 (agent)  record 0 under kc: mode | id16 | apk(32) | csig(64)
 *               csig = Ed25519(agent, "eclipse esc v1 client" || th || mode || id16)
 *
 * H is BLAKE2b-512. Records are XChaCha20-Poly1305 with the nonce 16 zero
 * bytes || seq (u64 big endian), one counter per direction. Only libsodium
 * 1.0.16 functions are used (Ubuntu 18.04). Randomness is passed in, so the
 * test vectors can be reproduced.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace eclipse::esc {

inline constexpr std::uint8_t kVersion = 0x01;
inline constexpr std::uint8_t kModeSession = 0x01;
inline constexpr std::uint8_t kModeEnroll = 0x02;
inline constexpr std::size_t kTag = 16;
inline constexpr std::size_t kMaxPlain = 65536;
inline constexpr std::size_t kMaxRecord = kMaxPlain + kTag;
/* WebSocket message limit of section 6.2. */
inline constexpr std::size_t kMaxMessage = 65600;
inline constexpr std::size_t kM1Len = 69;
inline constexpr std::size_t kM2aLen = 101;
inline constexpr std::size_t kM2Len = 165;
inline constexpr std::size_t kM3Len = 113;
inline constexpr std::size_t kRandomLen = 64;
inline constexpr std::uint64_t kMaxSeq = std::uint64_t{1} << 63;

using Key = std::array<unsigned char, 32>;

/* "ed25519:" + base64 without padding of a 32 byte public key. */
std::string format_key(std::string_view pk);

/* Reverse of format_key. Surrounding white space and "=" padding are
   accepted, as the server does. Returns the 32 raw bytes. */
std::optional<std::string> parse_key(std::string_view text);

/* 32 lower case hex digits to 16 bytes. */
std::optional<std::string> agent_id_bytes(std::string_view hex);

/* The agent's Ed25519 link key. */
struct LinkKey {
  std::string pk; /* 32 bytes */
  std::string sk; /* 64 bytes, libsodium layout (seed || pk) */

  std::string text() const { return format_key(pk); }

  static std::optional<LinkKey> from_seed(std::string_view seed32);

  /* Reads STATE_DIR/link.key (the 32 byte seed, mode 0600) or creates it.
     A damaged file is kept as link.key.bad and replaced. nullopt with err
     when the key can be neither read nor written. */
  static std::optional<LinkKey> load_or_create(const std::string& path, std::string& err);
};

/* One XChaCha20-Poly1305 record. open fails on a record of at most the tag
   size or above kMaxRecord, on a bad tag and on an empty plaintext. */
std::string seal(const Key& key, std::uint64_t seq, std::string_view plain);
bool open(const Key& key, std::uint64_t seq, std::string_view rec, std::string& plain);

/* Both directions after the handshake. */
class Channel {
 public:
  Channel() = default;
  Channel(const Key& wkey, const Key& rkey) : wkey_(wkey), rkey_(rkey) {}

  /* false once the counter reaches 2^63; plain must be 1..kMaxPlain. */
  bool seal_next(std::string_view plain, std::string& rec);
  bool open_next(std::string_view rec, std::string& plain);

  std::uint64_t write_seq() const { return wseq_; }
  std::uint64_t read_seq() const { return rseq_; }

 private:
  Key wkey_{};
  Key rkey_{};
  std::uint64_t wseq_ = 0;
  std::uint64_t rseq_ = 0;
};

/* The agent side of the handshake. random is kRandomLen bytes: the X25519
   secret then the nonce of M1. */
class ClientHandshake {
 public:
  explicit ClientHandshake(std::string_view random);
  ~ClientHandshake();
  ClientHandshake(const ClientHandshake&) = delete;
  ClientHandshake& operator=(const ClientHandshake&) = delete;

  /* False when the random input had the wrong size. */
  bool ok() const { return ok_; }
  const std::string& m1() const { return m1_; }

  /* Checks M2 against the pinned 32 byte server key and derives the keys. */
  bool on_m2(std::string_view m2, std::string_view server_pk, std::string& err);

  /* The plaintext of M3 for mode and the 16 byte id (zero for enrollment). */
  std::string m3_plain(std::uint8_t mode, std::string_view id16, const LinkKey& key) const;

  const Key& kc() const { return kc_; }
  const Key& ks() const { return ks_; }

  /* Channel for the agent: writes with kc, reads with ks. */
  Channel channel() const { return Channel(kc_, ks_); }

 private:
  bool ok_ = false;
  unsigned char secret_[32] = {};
  std::string m1_;
  unsigned char th_[64] = {};
  Key kc_{};
  Key ks_{};
};

}
