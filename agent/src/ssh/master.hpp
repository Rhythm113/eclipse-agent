/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Emergency SSH master password (Phase 6, docs/PLAN.md section 4.6).
 *
 * The agent keeps only an Argon2id hash in the libsodium string form
 *   $argon2id$v=19$m=<KiB>,t=<passes>,p=1$<salt>$<key>
 * (base64 without padding) in state_dir/master.hash, mode 0600.
 *
 * Next to the hash the agent stores an Ed25519 public key, the second line
 * of master.hash. Its private key is derived from the same password:
 *   seed = Argon2id(password, SHA-256("eclipse/master/sign/v2" 0 salt)[0..16],
 *                   same m, t, p, 32 bytes)
 * A new record sent by the server is accepted only with a signature by that
 * key over
 *   "eclipse/master/v2" 0 agent_id 0 current_sign_key 0 new_hash 0 new_sign_key
 * (docs/PROTOCOL.md section 4.8). The CLI derives the key from the password
 * the operator types; nothing stored on the agent or the server can sign,
 * so a copy of the hash, of the server database or of an old command does
 * not allow a rotation. The message names the key it replaces, so an old
 * signature is useless once a rotation has happened.
 */

#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace eclipse::ssh {

struct HashInfo {
  std::uint32_t m_kib = 0;
  std::uint32_t t = 0;
  std::uint32_t p = 0;
  std::string salt; /* raw bytes */
  std::string key;  /* raw bytes */
};

/* Standard base64 alphabet without padding, as libsodium writes it. */
std::string b64_encode(std::string_view raw);
std::optional<std::string> b64_decode(std::string_view text);

/* Parses an Argon2id hash string; nullopt when it is anything else. */
std::optional<HashInfo> parse_hash(std::string_view s);

/* Largest Argon2id memory accepted, in KiB. The agent unit runs with
   MemoryMax=768M and each login pays this cost. */
constexpr std::uint32_t kMaxMemoryKib = 262144;

/* Hashes the agent stores: version 19, one lane, 19 to 256 MiB, 2 to 10
   passes, a salt of 16 to 64 bytes and a 32 byte key. */
bool acceptable(const HashInfo& h, std::string& why);

/* A base64 (no padding) Ed25519 public key; nullopt unless 32 bytes. */
std::optional<std::string> parse_sign_key(std::string_view b64);

std::string proof_message(std::string_view agent_id, std::string_view current_sign_key, std::string_view new_hash,
                          std::string_view new_sign_key);

/* Checks a hex (either case) Ed25519 signature made by current_sign_key. */
bool check_proof(std::string_view current_sign_key, std::string_view agent_id, std::string_view new_hash,
                 std::string_view new_sign_key, std::string_view proof_hex);

/* The public signing key (base64) the password derives for hash h. Empty
   on failure. */
std::string sign_key_for(std::string_view password, const HashInfo& h);

/* Initialises libsodium once; false if it cannot be used. */
bool sodium_ready();

/* libsodium crypto_pwhash_str with the parameters the server uses
   (t=3, 64 MiB). Empty on failure. */
std::string hash_password(std::string_view password);

/* What master.hash holds: the login hash and the rotation public key. An
   older file has only the hash; sign_key is then empty and only a local
   "eclipse-agent master set" can change it. */
struct MasterRecord {
  std::string hash;
  std::string sign_key;
};

/* Hash and signing key for a new password. Used by "eclipse-agent master
   set". Both fields are empty on failure. */
MasterRecord make_record(std::string_view password);

class MasterStore {
 public:
  explicit MasterStore(std::string path) : path_(std::move(path)) {}

  /* The stored record, re-read on every call so a local "master clear" or
     "master set" takes effect without a restart. Empty when unset,
     unreadable or not acceptable(). */
  MasterRecord record() const;
  std::string current() const { return record().hash; }
  bool is_set() const { return !current().empty(); }

  /* Checks a password against the stored hash (Argon2id, about 0.1 to
     0.5 s). False when no hash is stored. Checks run one at a time across
     the process, so concurrent logins cannot multiply the memory cost. */
  bool verify(std::string_view password) const;

  /* Writes a new record atomically with mode 0600. Throws on I/O errors. */
  void set(const std::string& hash, const std::string& sign_key);
  void set(const MasterRecord& r) { set(r.hash, r.sign_key); }
  void clear();

  /* What the agent reports: {set, salt, m, t, p, sign_key}; never the
     hash key. */
  nlohmann::json info() const;

  /* Modification time of the file in ms, 0 when missing. */
  std::int64_t mtime() const;

  const std::string& path() const { return path_; }

 private:
  mutable std::mutex mu_;
  std::string path_;
};

/* Failed login accounting shared by every emergency session. */
class Lockout {
 public:
  Lockout(int max_failures, int window_sec, int lockout_sec)
      : max_(max_failures), window_ms_(window_sec * 1000LL), lock_ms_(lockout_sec * 1000LL) {}

  /* Milliseconds left of a lockout, 0 when logins are allowed. */
  std::int64_t locked_for(std::int64_t now_ms);

  /* Records a failure. True when this failure starts a lockout. */
  bool failure(std::int64_t now_ms);
  void success();

 private:
  std::mutex mu_;
  int max_;
  std::int64_t window_ms_;
  std::int64_t lock_ms_;
  std::deque<std::int64_t> fails_;
  std::int64_t until_ = 0;
};

}
