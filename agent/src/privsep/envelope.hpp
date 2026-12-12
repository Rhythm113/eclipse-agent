/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Signed server commands (PLAN 14.23 D265, D277, D282, D283).
 *
 * The broker acts on a command only when the server's command key signed
 * it, because the unprivileged net process that carries the command could
 * otherwise send anything. The server adds two fields to COMMAND:
 *
 *   env  base64 of  "eclipse/cmd/v1" 0 agent_id 0 id 0 name 0 args 0
 *                   issued_at 0 expires_at   (args: exact JSON bytes,
 *                   times: Unix seconds in decimal)
 *   sig  base64 Ed25519 signature of those bytes by the command key
 *
 * id, name and args come from the envelope, never from the outer fields,
 * so no canonical JSON form is needed. The command key itself is trusted
 * when enroll (root) wrote it, or when the server link key the broker
 * pinned signed "eclipse/cmdkey/v1" 0 key.
 */

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

inline constexpr std::int64_t kMaxLifetimeSec = 300;
inline constexpr std::int64_t kSkewSec = 120;
/* How long the ledger remembers a command id it ran. */
inline constexpr std::int64_t kLedgerKeepSec = 900;
inline constexpr std::size_t kLedgerMax = 4096;

struct Envelope {
  std::string agent_id;
  std::string id;
  std::string name;
  std::string args_json;
  nlohmann::json args;
  std::int64_t issued_at = 0;
  std::int64_t expires_at = 0;
};

enum class Verdict {
  Ok,
  Unsigned,     /* no env or sig field */
  NoKey,        /* this agent has no command key yet */
  BadSignature, /* the signature does not check */
  Malformed,    /* bad base64, bad layout, bad numbers, args not an object */
  OtherAgent,
  NameMismatch, /* outer name differs from the signed one */
  Expired,
  Future,
  TooLong /* expires more than kMaxLifetimeSec after issue */
};

const char* verdict_text(Verdict v);

struct Checked {
  Verdict verdict = Verdict::Malformed;
  Envelope env;
};

/* Splits a decoded envelope. nullopt when the layout, the numbers or the
   args JSON are wrong. Exposed for tests and the fuzz target. */
std::optional<Envelope> parse_envelope(std::string_view blob);

/* The bytes the server signs, for tests. */
std::string envelope_bytes(const std::string& agent_id, const std::string& id, const std::string& name,
                           const std::string& args_json, std::int64_t issued_at, std::int64_t expires_at);

/* Checks a COMMAND object. command_key: 32 raw bytes, empty when none. */
Checked check_command(const nlohmann::json& cmd, const std::string& command_key, const std::string& agent_id,
                      std::int64_t now_sec);

/* Whether name needs a signed envelope. Only host.list does not (D277). */
bool needs_signature(const std::string& name);

/* "eclipse/cmdkey/v1" 0 key32: what the link key signs. */
std::string command_key_message(std::string_view key32);

/* True when sig_b64 is the link key's signature over the command key. */
bool check_command_key(const std::string& link_key32, const std::string& command_key32, const std::string& sig_b64);

/* Standard base64 with padding, as Go's StdEncoding. */
std::optional<std::string> b64_decode(std::string_view text);
std::string b64_encode(std::string_view raw);

/* broker/keys.json, root only: the pinned command key. */
class KeyStore {
 public:
  explicit KeyStore(std::string path) : path_(std::move(path)) {}

  /* Reads the file and keeps the key only when link_key32 signed it (or,
     with no link key at all, when enroll wrote it). */
  void load(const std::string& link_key32);

  /* A key from HelloAck: taken when link_key32 signed it. Returns true
     when it is now the pinned key; why says what happened otherwise. */
  bool offer(const std::string& link_key32, const std::string& key_text, const std::string& sig_b64,
             std::string& why);

  /* A key from EnrollResp, written by enroll as root. */
  bool store_from_enroll(const std::string& key_text, const std::string& sig_b64, std::string& err);

  const std::string& key() const { return key_; } /* 32 raw bytes or empty */

 private:
  bool save(const std::string& key_text, const std::string& sig_b64, bool from_enroll, std::string& err);

  std::string path_;
  std::string key_;
};

/* broker/ledger.json: command ids already run and their results. */
class Ledger {
 public:
  explicit Ledger(std::string path) : path_(std::move(path)) {}

  void load(std::int64_t now_sec);

  /* The stored result of id: empty string while it is still running,
     nullopt when it was never seen. */
  std::optional<std::string> find(const std::string& id) const;

  /* Records id as running (result empty) or with its result JSON. */
  void record(const std::string& id, const std::string& result, std::int64_t keep_until, std::int64_t now_sec);

  /* Writes the file when it changed. */
  void flush();

  std::size_t size() const { return items_.size(); }

 private:
  struct Item {
    std::string result;
    std::int64_t until = 0;
  };
  void prune(std::int64_t now_sec);

  std::string path_;
  std::map<std::string, Item> items_;
  bool dirty_ = false;
};

}
