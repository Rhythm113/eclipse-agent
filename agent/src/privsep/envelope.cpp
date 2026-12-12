/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Signed server commands, see envelope.hpp.
 */

#include "privsep/envelope.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <vector>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "transport/esc.hpp"

namespace eclipse::privsep {

namespace {

using nlohmann::json;

constexpr std::string_view kCmdDomain = "eclipse/cmd/v1";
constexpr std::string_view kKeyDomain = "eclipse/cmdkey/v1";
/* An envelope is a few hundred bytes plus the args; commands stay small. */
constexpr std::size_t kMaxEnvelope = std::size_t{256} * 1024;

bool sodium_ok() {
  static const bool ok = sodium_init() >= 0;
  return ok;
}

bool parse_u63(std::string_view s, std::int64_t& out) {
  if (s.empty() || s.size() > 18) return false;
  std::int64_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + (c - '0');
  }
  out = v;
  return true;
}

std::string str_field(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

bool verify(std::string_view msg, const std::string& sig, const std::string& pk) {
  if (!sodium_ok() || sig.size() != crypto_sign_BYTES || pk.size() != crypto_sign_PUBLICKEYBYTES) return false;
  return crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(sig.data()),
                                     reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                                     reinterpret_cast<const unsigned char*>(pk.data())) == 0;
}

}

const char* verdict_text(Verdict v) {
  switch (v) {
    case Verdict::Ok: return "ok";
    case Verdict::Unsigned: return "the command is not signed";
    case Verdict::NoKey: return "this server does not sign commands; update the server";
    case Verdict::BadSignature: return "the command signature is wrong";
    case Verdict::Malformed: return "the command envelope is malformed";
    case Verdict::OtherAgent: return "the command is signed for another agent";
    case Verdict::NameMismatch: return "the command name differs from the signed one";
    case Verdict::Expired: return "the command expired";
    case Verdict::Future: return "the command is dated in the future; check the host clock";
    case Verdict::TooLong: return "the command lifetime is over 300 s";
  }
  return "unknown";
}

std::optional<std::string> b64_decode(std::string_view text) {
  if (!sodium_ok() || text.size() > 2 * kMaxEnvelope) return std::nullopt;
  std::string out(text.size() / 4 * 3 + 3, '\0');
  std::size_t len = 0;
  const char* end = nullptr;
  if (sodium_base642bin(reinterpret_cast<unsigned char*>(out.data()), out.size(), text.data(), text.size(), nullptr,
                        &len, &end, sodium_base64_VARIANT_ORIGINAL) != 0) {
    return std::nullopt;
  }
  if (end != text.data() + text.size()) return std::nullopt;
  out.resize(len);
  return out;
}

std::string b64_encode(std::string_view raw) {
  if (!sodium_ok()) return {};
  std::string out(sodium_base64_ENCODED_LEN(raw.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(out.data(), out.size(), reinterpret_cast<const unsigned char*>(raw.data()), raw.size(),
                    sodium_base64_VARIANT_ORIGINAL);
  out.resize(std::strlen(out.c_str()));
  return out;
}

std::string envelope_bytes(const std::string& agent_id, const std::string& id, const std::string& name,
                           const std::string& args_json, std::int64_t issued_at, std::int64_t expires_at) {
  std::string out(kCmdDomain);
  for (const std::string* p : {&agent_id, &id, &name, &args_json}) {
    out.push_back('\0');
    out += *p;
  }
  out.push_back('\0');
  out += std::to_string(issued_at);
  out.push_back('\0');
  out += std::to_string(expires_at);
  return out;
}

std::optional<Envelope> parse_envelope(std::string_view blob) {
  if (blob.size() > kMaxEnvelope) return std::nullopt;
  std::vector<std::string_view> parts;
  std::size_t at = 0;
  for (;;) {
    const auto nul = blob.find('\0', at);
    if (nul == std::string_view::npos) {
      parts.push_back(blob.substr(at));
      break;
    }
    parts.push_back(blob.substr(at, nul - at));
    at = nul + 1;
    if (parts.size() > 7) return std::nullopt;
  }
  if (parts.size() != 7 || parts[0] != kCmdDomain) return std::nullopt;
  Envelope e;
  e.agent_id = std::string(parts[1]);
  e.id = std::string(parts[2]);
  e.name = std::string(parts[3]);
  e.args_json = std::string(parts[4]);
  if (e.id.empty() || e.id.size() > 64 || e.name.empty() || e.name.size() > 64) return std::nullopt;
  if (!parse_u63(parts[5], e.issued_at) || !parse_u63(parts[6], e.expires_at)) return std::nullopt;
  e.args = json::parse(e.args_json, nullptr, false);
  if (!e.args.is_object()) return std::nullopt;
  return e;
}

bool needs_signature(const std::string& name) { return name != "host.list"; }

Checked check_command(const json& cmd, const std::string& command_key, const std::string& agent_id,
                      std::int64_t now_sec) {
  Checked c;
  const std::string env_text = str_field(cmd, "env");
  const std::string sig_text = str_field(cmd, "sig");
  if (env_text.empty() || sig_text.empty()) {
    c.verdict = command_key.empty() ? Verdict::NoKey : Verdict::Unsigned;
    return c;
  }
  if (command_key.size() != crypto_sign_PUBLICKEYBYTES) {
    c.verdict = Verdict::NoKey;
    return c;
  }
  auto blob = b64_decode(env_text);
  auto sig = b64_decode(sig_text);
  if (!blob || !sig) {
    c.verdict = Verdict::Malformed;
    return c;
  }
  if (!verify(*blob, *sig, command_key)) {
    c.verdict = Verdict::BadSignature;
    return c;
  }
  auto env = parse_envelope(*blob);
  if (!env) {
    c.verdict = Verdict::Malformed;
    return c;
  }
  c.env = std::move(*env);
  if (c.env.agent_id != agent_id) {
    c.verdict = Verdict::OtherAgent;
  } else if (str_field(cmd, "name") != c.env.name) {
    c.verdict = Verdict::NameMismatch;
  } else if (c.env.expires_at < c.env.issued_at || c.env.expires_at - c.env.issued_at > kMaxLifetimeSec) {
    c.verdict = Verdict::TooLong;
  } else if (c.env.issued_at > now_sec + kSkewSec) {
    c.verdict = Verdict::Future;
  } else if (c.env.expires_at + kSkewSec < now_sec) {
    c.verdict = Verdict::Expired;
  } else {
    c.verdict = Verdict::Ok;
  }
  return c;
}

std::string command_key_message(std::string_view key32) {
  std::string m(kKeyDomain);
  m.push_back('\0');
  m.append(key32);
  return m;
}

bool check_command_key(const std::string& link_key32, const std::string& command_key32, const std::string& sig_b64) {
  if (command_key32.size() != crypto_sign_PUBLICKEYBYTES) return false;
  auto sig = b64_decode(sig_b64);
  return sig && verify(command_key_message(command_key32), *sig, link_key32);
}

void KeyStore::load(const std::string& link_key32) {
  key_.clear();
  auto text = fs::read_file(path_, 65536);
  if (!text) return;
  json j = json::parse(*text, nullptr, false);
  if (!j.is_object()) {
    log::warn("privsep: ", path_, " is not valid JSON; no command key");
    return;
  }
  auto key = esc::parse_key(str_field(j, "command_key"));
  if (!key) return;
  /* The file is root only, so its content was checked when it was written;
     a key with a signature is checked again against today's link key. */
  const std::string sig = str_field(j, "command_key_sig");
  if (!sig.empty() && link_key32.size() == 32 && !check_command_key(link_key32, *key, sig) &&
      !j.value("from_enroll", false)) {
    log::warn("privsep: the stored command key is not signed by the pinned server link key; ignored");
    return;
  }
  key_ = *key;
}

bool KeyStore::save(const std::string& key_text, const std::string& sig_b64, bool from_enroll, std::string& err) {
  json j = {{"command_key", key_text}, {"command_key_sig", sig_b64}, {"from_enroll", from_enroll}};
  try {
    const auto slash = path_.rfind('/');
    if (slash != std::string::npos && slash > 0) fs::ensure_dir(path_.substr(0, slash), 0700);
    fs::write_file_atomic(path_, j.dump(2) + "\n", 0600);
  } catch (const std::exception& e) {
    err = e.what();
    return false;
  }
  return true;
}

bool KeyStore::offer(const std::string& link_key32, const std::string& key_text, const std::string& sig_b64,
                     std::string& why) {
  auto key = esc::parse_key(key_text);
  if (!key) {
    why = "malformed command key";
    return false;
  }
  if (*key == key_) return true;
  if (link_key32.size() != 32) {
    why = "no pinned server link key to check the command key with; enroll again";
    return false;
  }
  if (!check_command_key(link_key32, *key, sig_b64)) {
    why = "command key not signed by the pinned server link key";
    return false;
  }
  if (!save(key_text, sig_b64, false, why)) return false;
  key_ = *key;
  return true;
}

bool KeyStore::store_from_enroll(const std::string& key_text, const std::string& sig_b64, std::string& err) {
  auto key = esc::parse_key(key_text);
  if (!key) {
    err = "malformed command key";
    return false;
  }
  if (!save(key_text, sig_b64, true, err)) return false;
  key_ = *key;
  return true;
}

void Ledger::load(std::int64_t now_sec) {
  items_.clear();
  auto text = fs::read_file(path_, 8u << 20);
  if (!text) return;
  json j = json::parse(*text, nullptr, false);
  if (!j.is_object()) return;
  for (auto& [id, v] : j.items()) {
    if (!v.is_object() || id.size() > 64) continue;
    Item it;
    it.until = v.value("until", std::int64_t{0});
    it.result = v.value("result", std::string());
    if (it.until >= now_sec) items_.emplace(id, std::move(it));
  }
  prune(now_sec);
}

std::optional<std::string> Ledger::find(const std::string& id) const {
  auto it = items_.find(id);
  if (it == items_.end()) return std::nullopt;
  return it->second.result;
}

void Ledger::record(const std::string& id, const std::string& result, std::int64_t keep_until, std::int64_t now_sec) {
  auto& it = items_[id];
  it.result = result;
  it.until = std::max({it.until, keep_until, now_sec + kLedgerKeepSec});
  dirty_ = true;
  prune(now_sec);
}

void Ledger::prune(std::int64_t now_sec) {
  for (auto it = items_.begin(); it != items_.end();) {
    if (it->second.until < now_sec) {
      it = items_.erase(it);
      dirty_ = true;
    } else {
      ++it;
    }
  }
  while (items_.size() > kLedgerMax) {
    auto oldest = std::min_element(items_.begin(), items_.end(),
                                   [](const auto& a, const auto& b) { return a.second.until < b.second.until; });
    items_.erase(oldest);
    dirty_ = true;
  }
}

void Ledger::flush() {
  if (!dirty_ || path_.empty()) return;
  json j = json::object();
  for (const auto& [id, it] : items_) j[id] = {{"until", it.until}, {"result", it.result}};
  try {
    fs::write_file_atomic(path_, j.dump() + "\n", 0600);
    dirty_ = false;
  } catch (const std::exception& e) {
    log::warn("privsep: cannot write ", path_, ": ", e.what());
  }
}

}
