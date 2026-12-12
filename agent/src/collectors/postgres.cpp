/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * PostgreSQL change monitor: protocol v3 client, pgoutput decoder and the
 * collector. See postgres.hpp.
 */

#include "collectors/postgres.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "core/load.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors::postgres {

using json = nlohmann::json;

namespace {

constexpr std::size_t kMaxSync = 16u << 20;     /* a reply outside the stream */
constexpr std::size_t kMaxMessage = 64u << 20;  /* one stream message */
constexpr std::size_t kKeepRows = 200;
constexpr std::size_t kMaxStored = 4100;
constexpr std::int64_t kPgEpochMs = 946684800000LL;
/* The SCRAM iteration count comes from the server before it has proved
   anything, and every iteration is two HMACs: 10 million made a spoofed
   server cost several CPU seconds per login. PostgreSQL defaults to 4096. */
constexpr std::uint64_t kMaxScramIterations = 1000000;

void put_be(std::string& s, std::uint64_t v, int n) {
  for (int i = n - 1; i >= 0; --i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void put_cstr(std::string& s, std::string_view v) {
  s.append(v);
  s.push_back('\0');
}

std::string hex(std::string_view s) {
  static const char* d = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(d[c >> 4]);
    out.push_back(d[c & 15]);
  }
  return out;
}

std::string md(const EVP_MD* type, std::string_view data) {
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), out, &len, type, nullptr);
  return std::string(reinterpret_cast<char*>(out), len);
}

std::string hmac256(std::string_view key, std::string_view data) {
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>(data.data()),
       data.size(), out, &len);
  return std::string(reinterpret_cast<char*>(out), len);
}

std::string b64(std::string_view in) {
  std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
  const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size()));
  out.resize(n > 0 ? static_cast<std::size_t>(n) : 0);
  return out;
}

bool unb64(std::string_view in, std::string& out) {
  if (in.empty() || in.size() % 4 != 0 || in.size() > 4096) return false;
  out.assign(in.size() / 4 * 3 + 1, '\0');
  const int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size()));
  if (n < 0) return false;
  std::size_t len = static_cast<std::size_t>(n);
  std::size_t pad = 0;
  if (in.back() == '=') ++pad;
  if (in.size() >= 2 && in[in.size() - 2] == '=') ++pad;
  out.resize(len >= pad ? len - pad : 0);
  return true;
}

/* Value of "k=" in a SCRAM attribute list. */
std::string attr(std::string_view msg, char k) {
  std::size_t at = 0;
  while (at <= msg.size()) {
    auto comma = msg.find(',', at);
    auto part = msg.substr(at, comma == std::string_view::npos ? std::string_view::npos : comma - at);
    if (part.size() >= 2 && part[0] == k && part[1] == '=') return std::string(part.substr(2));
    if (comma == std::string_view::npos) break;
    at = comma + 1;
  }
  return {};
}

/* Large values are kept as a prefix plus their length and a hash, so an
   update of a large value still shows as a change. */
void clip(std::string& s) {
  if (s.size() <= kMaxStored) return;
  std::uint64_t h = 1469598103934665603ull;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ull;
  }
  char tail[48];
  (void)std::snprintf(tail, sizeof tail, "\x01%zu:%016llx", s.size(), static_cast<unsigned long long>(h));
  s.resize(kMaxStored);
  s += tail;
}

void error_fields(std::string_view p, std::string& sqlstate, std::string& message) {
  db::Reader r(p);
  std::string severity, detail;
  while (!r.empty()) {
    const char code = static_cast<char>(r.u8());
    if (code == '\0' || r.bad) break;
    auto v = r.cstr();
    if (r.bad) break;
    if (code == 'C') sqlstate = std::string(v);
    else if (code == 'M') message = std::string(v);
    else if (code == 'V' || (code == 'S' && severity.empty())) severity = std::string(v);
    else if (code == 'D') detail = std::string(v);
  }
  if (message.empty()) message = "server error";
  if (!detail.empty()) message += " (" + detail + ")";
  message = printable(message, 400);
  if (sqlstate.empty()) sqlstate = "XX000";
}

std::string error_text(std::string_view p) {
  std::string state, msg;
  error_fields(p, state, msg);
  return msg + " [" + state + "]";
}

std::string quote(std::string_view s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\'') out.push_back('\'');
    if (c != '\0') out.push_back(c);
  }
  out.push_back('\'');
  return out;
}

std::string val(const std::optional<std::string>& v) { return v ? *v : std::string(); }

std::string slot_name(const std::string& prefix, const std::string& database) {
  std::string s = prefix;
  for (char c : database) {
    if (c >= 'A' && c <= 'Z') s.push_back(static_cast<char>(c - 'A' + 'a'));
    else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') s.push_back(c);
    else s.push_back('_');
  }
  if (s.size() > 63) s.resize(63);
  return s;
}

}

/* ---- authentication ---- */

Scram::Scram(const std::string& user, std::string password, std::string client_nonce)
    : password_(std::move(password)), nonce_(std::move(client_nonce)) {
  for (char c : user) {
    if (c == '=') user_ += "=3D";
    else if (c == ',') user_ += "=2C";
    else user_.push_back(c);
  }
}

std::string Scram::client_first() const { return "n,,n=" + user_ + ",r=" + nonce_; }

bool Scram::client_final(std::string_view server_first, std::string& out, std::string& err) {
  const std::string nonce = attr(server_first, 'r');
  const std::string salt64 = attr(server_first, 's');
  const std::string iter_text = attr(server_first, 'i');
  std::uint64_t iter = 0;
  std::string salt;
  if (nonce.size() <= nonce_.size() || nonce.compare(0, nonce_.size(), nonce_) != 0) {
    err = "SCRAM: the server nonce does not extend ours";
    return false;
  }
  if (!unb64(salt64, salt) || !parse_u64(iter_text, iter) || iter < 1 || iter > kMaxScramIterations) {
    err = "SCRAM: bad salt or iteration count";
    return false;
  }
  unsigned char salted[32];
  if (PKCS5_PBKDF2_HMAC(password_.data(), static_cast<int>(password_.size()),
                        reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()),
                        static_cast<int>(iter), EVP_sha256(), sizeof salted, salted) != 1) {
    err = "SCRAM: key derivation failed";
    return false;
  }
  const std::string_view salted_view(reinterpret_cast<char*>(salted), sizeof salted);
  const std::string client_key = hmac256(salted_view, "Client Key");
  const std::string stored_key = md(EVP_sha256(), client_key);
  const std::string without_proof = "c=biws,r=" + nonce;
  const std::string auth = client_first().substr(3) + "," + std::string(server_first) + "," + without_proof;
  const std::string signature = hmac256(stored_key, auth);
  std::string proof = client_key;
  for (std::size_t i = 0; i < proof.size() && i < signature.size(); ++i) proof[i] = static_cast<char>(proof[i] ^ signature[i]);
  server_signature_ = hmac256(hmac256(salted_view, "Server Key"), auth);
  OPENSSL_cleanse(salted, sizeof salted);
  out = without_proof + ",p=" + b64(proof);
  return true;
}

std::string scram_verifier(std::string_view password, std::string_view salt, int iterations) {
  if (salt.empty() || iterations < 1) return {};
  unsigned char salted[32];
  if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                        reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()), iterations,
                        EVP_sha256(), sizeof salted, salted) != 1) {
    return {};
  }
  const std::string_view salted_view(reinterpret_cast<char*>(salted), sizeof salted);
  const std::string stored_key = md(EVP_sha256(), hmac256(salted_view, "Client Key"));
  const std::string server_key = hmac256(salted_view, "Server Key");
  OPENSSL_cleanse(salted, sizeof salted);
  return "SCRAM-SHA-256$" + std::to_string(iterations) + ":" + b64(salt) + "$" + b64(stored_key) + ":" +
         b64(server_key);
}

bool Scram::verify(std::string_view server_final) const {
  if (!attr(server_final, 'e').empty()) return false;
  std::string sig;
  return !server_signature_.empty() && unb64(attr(server_final, 'v'), sig) && sig == server_signature_;
}

std::string md5_password(std::string_view user, std::string_view password, std::string_view salt) {
  const std::string inner = hex(md(EVP_md5(), std::string(password) + std::string(user)));
  return "md5" + hex(md(EVP_md5(), inner + std::string(salt)));
}

std::string lsn_text(std::uint64_t lsn) {
  char buf[24];
  (void)std::snprintf(buf, sizeof buf, "%X/%X", static_cast<unsigned>(lsn >> 32), static_cast<unsigned>(lsn & 0xffffffffu));
  return buf;
}

bool parse_lsn(std::string_view s, std::uint64_t& out) {
  auto slash = s.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash > 8 || s.size() - slash - 1 == 0 ||
      s.size() - slash - 1 > 8) {
    return false;
  }
  std::uint64_t parts[2] = {0, 0};
  std::string_view halves[2] = {s.substr(0, slash), s.substr(slash + 1)};
  for (int i = 0; i < 2; ++i) {
    for (char c : halves[i]) {
      int d = -1;
      if (c >= '0' && c <= '9') d = c - '0';
      else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
      else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
      if (d < 0) return false;
      parts[i] = parts[i] * 16 + static_cast<std::uint64_t>(d);
    }
  }
  out = (parts[0] << 32) | parts[1];
  return true;
}

std::int64_t pg_time_ms(std::int64_t us) { return us / 1000 + kPgEpochMs; }

bool parse_tuple(db::Reader& r, Tuple& out) {
  const auto n = r.be(2);
  out.values.assign(n, std::nullopt);
  out.unknown.assign(n, false);
  for (std::size_t i = 0; i < n && !r.bad; ++i) {
    const char kind = static_cast<char>(r.u8());
    if (kind == 'n') continue;
    if (kind == 'u') {
      out.unknown[i] = true;
      continue;
    }
    if (kind != 't' && kind != 'b') {
      r.bad = true;
      break;
    }
    const auto len = r.be(4);
    std::string v(r.take(static_cast<std::size_t>(len)));
    clip(v);
    out.values[i] = std::move(v);
  }
  return !r.bad;
}

/* ---- client ---- */

bool Client::send(char type, std::string_view payload, std::int64_t deadline, std::string& err) {
  std::string m;
  m.reserve(payload.size() + 5);
  m.push_back(type);
  put_be(m, payload.size() + 4, 4);
  m.append(payload);
  return conn_.write_all(m, deadline, err);
}

bool Client::read_message(char& type, std::string& payload, std::int64_t deadline, std::string& err) {
  std::string head;
  if (!conn_.read_exact(5, head, deadline, err)) return false;
  type = head[0];
  db::Reader r(std::string_view(head).substr(1));
  const auto len = r.be(4);
  if (len < 4 || len - 4 > kMaxSync) {
    err = "bad message length from the server";
    return false;
  }
  payload.clear();
  return len == 4 || conn_.read_exact(static_cast<std::size_t>(len - 4), payload, deadline, err);
}

void Client::close() {
  if (conn_.is_open()) {
    std::string err;
    send('X', {}, mono_now_ms() + 200, err);
  }
  conn_.close();
}

bool Client::connect(const PgOptions& o, const std::string& database, const std::string& password, bool replication,
                     std::int64_t deadline, std::string& err) {
  close();
  version_.clear();
  version_num_ = 0;
  if (privops::Broker* b = privops::broker()) {
    /* D311: the broker logs in; the password never reaches collect. */
    nlohmann::json facts;
    const int fd = b->db_connect("postgresql", database, replication, facts, err);
    if (fd < 0) return false;
    conn_.adopt(fd);
    version_ = printable(facts.value("version", std::string()), 64);
    version_num_ = facts.value("version_num", 0);
    return true;
  }
  if (!conn_.open(o.socket, o.host, o.port != 0 ? o.port : 5432, deadline, err)) return false;
  std::string body;
  put_be(body, 196608, 4);
  put_cstr(body, "user");
  put_cstr(body, o.user);
  put_cstr(body, "database");
  put_cstr(body, database);
  if (replication) {
    put_cstr(body, "replication");
    put_cstr(body, "database");
  }
  put_cstr(body, "application_name");
  put_cstr(body, "eclipse-agent");
  put_cstr(body, "client_encoding");
  put_cstr(body, "UTF8");
  body.push_back('\0');
  std::string startup;
  put_be(startup, body.size() + 4, 4);
  startup += body;
  if (!conn_.write_all(startup, deadline, err) || !authenticate(o, password, deadline, err)) {
    conn_.close();
    return false;
  }
  for (;;) {
    char t = 0;
    std::string p;
    if (!read_message(t, p, deadline, err)) {
      conn_.close();
      return false;
    }
    if (t == 'Z') return true;
    if (t == 'E') {
      err = error_text(p);
      conn_.close();
      return false;
    }
    if (t == 'S') {
      db::Reader r(p);
      auto k = r.cstr();
      auto v = r.cstr();
      if (!r.bad && k == "server_version") {
        version_ = printable(v, 64);
        std::uint64_t major = 0, minor = 0;
        std::size_t i = 0;
        while (i < v.size() && v[i] >= '0' && v[i] <= '9') major = major * 10 + static_cast<std::uint64_t>(v[i++] - '0');
        if (i < v.size() && v[i] == '.') {
          ++i;
          while (i < v.size() && v[i] >= '0' && v[i] <= '9') minor = minor * 10 + static_cast<std::uint64_t>(v[i++] - '0');
        }
        version_num_ = static_cast<int>(std::min<std::uint64_t>(major, 999) * 10000 + std::min<std::uint64_t>(minor, 9999));
      }
    }
  }
}

bool Client::authenticate(const PgOptions& o, const std::string& password, std::int64_t deadline, std::string& err) {
  std::optional<Scram> scram;
  for (;;) {
    char t = 0;
    std::string p;
    if (!read_message(t, p, deadline, err)) return false;
    if (t == 'E') {
      err = error_text(p);
      return false;
    }
    if (t != 'R') {
      err = std::string("unexpected message '") + printable(std::string(1, t), 1) + "' during login";
      return false;
    }
    db::Reader r(p);
    const auto code = r.be(4);
    if (code == 0) return true;
    if ((code == 3 || code == 5 || code == 10) && password.empty()) {
      err = "the server asks for a password; set password_file";
      return false;
    }
    std::string out;
    if (code == 3) {
      put_cstr(out, password);
    } else if (code == 5) {
      auto salt = r.take(4);
      if (r.bad) {
        err = "bad md5 request";
        return false;
      }
      put_cstr(out, md5_password(o.user, password, salt));
    } else if (code == 10) {
      bool have = false;
      while (!r.empty() && !r.bad) {
        auto m = r.cstr();
        if (m.empty()) break;
        if (m == "SCRAM-SHA-256") have = true;
      }
      if (!have) {
        err = "the server offers no SCRAM-SHA-256 login (TLS channel binding only?)";
        return false;
      }
      unsigned char raw[18];
      if (RAND_bytes(raw, sizeof raw) != 1) {
        err = "no random bytes for the SCRAM nonce";
        return false;
      }
      scram.emplace("", password, b64(std::string_view(reinterpret_cast<char*>(raw), sizeof raw)));
      const std::string first = scram->client_first();
      put_cstr(out, "SCRAM-SHA-256");
      put_be(out, first.size(), 4);
      out += first;
    } else if (code == 11) {
      if (!scram || !scram->client_final(r.s, out, err)) {
        if (err.empty()) err = "unexpected SCRAM message";
        return false;
      }
    } else if (code == 12) {
      if (!scram || !scram->verify(r.s)) {
        err = "SCRAM: the server signature does not match";
        return false;
      }
      continue;
    } else {
      err = "unsupported login method " + std::to_string(code) + " (use scram-sha-256, md5 or password in pg_hba.conf)";
      return false;
    }
    if (!send('p', out, deadline, err)) return false;
  }
}

namespace {

bool collect(Client& c, Client::Result& out, bool copy, std::int64_t deadline, std::string& err) {
  for (;;) {
    char t = 0;
    std::string p;
    if (!c.read_message(t, p, deadline, err)) return false;
    switch (t) {
      case 'T': {
        db::Reader r(p);
        const auto n = r.be(2);
        for (std::size_t i = 0; i < n && !r.bad; ++i) {
          out.names.emplace_back(r.cstr());
          r.take(18);
        }
        break;
      }
      case 'D': {
        db::Reader r(p);
        const auto n = r.be(2);
        std::vector<std::optional<std::string>> row;
        for (std::size_t i = 0; i < n && !r.bad; ++i) {
          const auto len = static_cast<std::int32_t>(r.be(4));
          if (len < 0) row.emplace_back(std::nullopt);
          else row.emplace_back(std::string(r.take(static_cast<std::size_t>(len))));
        }
        if (out.rows.size() < 100000) out.rows.push_back(std::move(row));
        break;
      }
      case 'E':
        error_fields(p, out.sqlstate, out.message);
        break;
      case 'W':
        if (copy) return true;
        err = "unexpected copy response";
        return false;
      case 'G':
      case 'H':
        err = "unexpected copy response";
        return false;
      case 'Z':
        if (copy && out.sqlstate.empty()) {
          err = "the server did not start the stream";
          return false;
        }
        return true;
      default:
        break;
    }
  }
}

}

bool Client::query(const std::string& sql, Result& out, std::int64_t deadline, std::string& err) {
  out = Result{};
  std::string body;
  put_cstr(body, sql);
  return send('Q', body, deadline, err) && collect(*this, out, false, deadline, err);
}

bool Client::start_copy(const std::string& sql, Result& out, std::int64_t deadline, std::string& err) {
  out = Result{};
  std::string body;
  put_cstr(body, sql);
  return send('Q', body, deadline, err) && collect(*this, out, true, deadline, err);
}

/* ---- collector ---- */

PostgresCollector::PostgresCollector(const PgOptions& o, const DatabasesConfig& all, std::string database,
                                     StateStore* state, std::shared_ptr<Shared> shared,
                                     std::shared_ptr<db::DbControl> control)
    : conf_(o),
      opt_(o),
      all_(all),
      policy_(o, all),
      control_(std::move(control)),
      database_(std::move(database)),
      name_("postgresql:" + database_),
      slot_(slot_name(o.slot_prefix, database_)),
      key_("pg." + database_),
      metric_("db.postgresql." + slug(database_, 30)),
      state_(state),
      shared_(std::move(shared)),
      burst_(static_cast<std::uint64_t>(std::max(all.burst_per_minute, 0))) {
  if (state_ != nullptr) {
    auto j = state_->get(key_);
    std::uint64_t lsn = 0;
    if (j.is_object() && j.value("slot", "") == slot_ && parse_lsn(j.value("lsn", ""), lsn)) {
      saved_lsn_ = lsn;
      had_slot_state_ = true;
      slot_dropped_ = j.value("dropped", false);
    }
  }
}

PostgresCollector::~PostgresCollector() = default;

void PostgresCollector::apply_choice() {
  if (!control_) return;
  choice_gen_ = control_->generation();
  const auto c = control_->get("postgresql");
  managed_ = c.managed;
  /* Only the filters change; the connection settings stay. */
  opt_ = db::with_choice(conf_, c);
  policy_ = db::Policy(opt_, all_);
  for (auto& [oid, rel] : relations_) {
    rel.watched = policy_.watched(database_ + "." + rel.schema + "." + rel.table, rel.schema + "." + rel.table);
  }
}

void PostgresCollector::discover(std::int64_t now, std::int64_t wall) {
  last_discover_ = now;
  discovered_ = true;
  if (control_) disc_gen_ = control_->discover_generation("postgresql");
  const auto deadline = mono_now_ms() + 10000;
  if (!control(deadline)) return;
  db::Discovery d;
  d.at = wall;
  d.databases.insert(database_);
  std::vector<std::string> failed;
  Client::Result res;
  std::string err;
  auto run = [&](const std::string& what, const std::string& sql) {
    if (!ctl_.query(sql, res, deadline, err)) {
      ctl_.close();
      failed.push_back(what + " (" + err + ")");
      return false;
    }
    if (!res.sqlstate.empty()) {
      failed.push_back(what + " (" + res.message + ")");
      return false;
    }
    return true;
  };
  if (run("database list", "SELECT datname FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn "
                           "ORDER BY 1 LIMIT 200")) {
    for (const auto& row : res.rows) {
      if (!row.empty()) db::discovery_add(d, val(row[0]), "", -1);
    }
  }
  std::vector<std::pair<std::string, std::string>> rels;
  bool truncated = false;
  if (ctl_.is_open() &&
      run("table list",
          "SELECT n.nspname, c.relname, c.reltuples::bigint FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n "
          "ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition AND n.nspname NOT IN "
          "('pg_catalog', 'information_schema', 'eclipse') AND n.nspname NOT LIKE 'pg\\_%' ORDER BY 1, 2 LIMIT " +
              std::to_string(db::kMaxDiscoveredTables + 1))) {
    for (const auto& row : res.rows) {
      if (row.size() < 3) continue;
      if (rels.size() >= db::kMaxDiscoveredTables) {
        truncated = true;
        break;
      }
      std::int64_t rows = -1;
      if (row[2]) parse_i64(val(row[2]), rows);
      rels.emplace_back(val(row[0]), val(row[1]));
      db::discovery_add(d, database_, val(row[0]) + "." + val(row[1]), rows < 0 ? -1 : rows);
    }
    rels_ = std::move(rels);
    rels_truncated_ = truncated || d.truncated;
    d.truncated = rels_truncated_;
  }
  /* pg_roles shows no passwords. */
  if (ctl_.is_open() &&
      run("account list", "SELECT rolname FROM pg_catalog.pg_roles WHERE rolcanlogin ORDER BY 1 LIMIT " +
                              std::to_string(db::kMaxDiscoveredUsers + 1))) {
    for (const auto& row : res.rows) {
      if (!row.empty() && !val(row[0]).empty()) d.users.insert(val(row[0]));
    }
  }
  if (!failed.empty()) {
    d.error = "could not read the ";
    for (std::size_t i = 0; i < failed.size(); ++i) d.error += (i > 0 ? "; " : "") + failed[i];
  }
  {
    std::lock_guard<std::mutex> lock(shared_->mu);
    shared_->found[database_] = std::move(d);
  }
  if ((managed_ || opt_.sync_publication) && ctl_.is_open() && failed.empty()) sync_publication(deadline);
  reported_.clear(); /* send the section now */
}

void PostgresCollector::sync_publication(std::int64_t deadline) {
  if (opt_.publication != "eclipse") {
    sync_ = "not applied: eclipse.sync_watch() keeps the publication \"eclipse\", this agent reads \"" +
            opt_.publication + "\"";
    return;
  }
  std::string schemas, tables;
  std::size_t n = 0;
  for (const auto& [s, t] : rels_) {
    if (!policy_.watched(database_ + "." + s + "." + t, s + "." + t)) continue;
    schemas += (n > 0 ? ", " : "") + quote(s);
    tables += (n > 0 ? ", " : "") + quote(t);
    ++n;
  }
  /* A cut-off list cannot say which tables to leave out, so nothing is
     unwatched then. */
  const std::string sql = "SELECT eclipse.sync_watch(ARRAY[" + schemas + "]::text[], ARRAY[" + tables + "]::text[], " +
                          (rels_truncated_ ? "false" : "true") + ")";
  Client::Result res;
  std::string err;
  if (!ctl_.query(sql, res, deadline, err)) {
    ctl_.close();
    sync_ = "failed: " + err;
    return;
  }
  if (res.sqlstate == "42883") {
    sync_ = "eclipse.sync_watch() is missing in " + database_ + "; run postgres-setup.sql again";
    return;
  }
  if (!res.sqlstate.empty()) {
    sync_ = "failed: " + res.message;
    return;
  }
  std::int64_t changed = 0;
  if (!res.rows.empty() && !res.rows[0].empty()) parse_i64(val(res.rows[0][0]), changed);
  sync_ = "ok: " + std::to_string(n) + " table(s) chosen, " + std::to_string(changed) + " changed";
  if (changed > 0) {
    log::info("postgresql monitor (", database_, "): publication brought in line with the chosen tables, ", changed,
              " table(s) changed");
  }
  const auto keep = error_;
  if (!check_setup(mono_now_ms(), deadline)) error_ = keep;
}

int PostgresCollector::fd() const { return streaming_ ? repl_.fd() : -1; }

void PostgresCollector::stop(const std::string& why, std::int64_t now) {
  if (streaming_ || status_ != "error" || error_ != why) log::warn("postgresql monitor (", database_, "): ", why);
  ctl_.close();
  repl_.close();
  streaming_ = false;
  pending_.reset();
  relations_.clear();
  in_txn_ = false;
  status_ = "error";
  error_ = why;
  last_limit_check_ = 0; /* read the slot limit again on the next connect */
  next_try_ = now + backoff_;
  backoff_ = std::min<std::int64_t>(backoff_ * 2, 60000);
}

void PostgresCollector::gap(std::int64_t wall, Sink& sink, const std::string& reason) {
  Event e;
  e.ts = wall;
  e.category = "db";
  e.type = "db.gap";
  e.severity = 6;
  e.fields = {{"engine", "postgresql"},
              {"database", database_},
              {"slot", slot_},
              {"from", lsn_text(saved_lsn_)},
              {"reason", reason}};
  e.raw = "PostgreSQL " + database_ + ": replication slot " + slot_ + " " + reason +
          "; changes after " + lsn_text(saved_lsn_) + " may not have been seen";
  sink.event(std::move(e));
}

bool PostgresCollector::control(std::int64_t deadline) {
  if (ctl_.is_open()) return true;
  std::string err;
  if (!ctl_.connect(opt_, database_, password_, false, deadline, err)) {
    log::debug("postgresql monitor (", database_, "): control connection: ", err);
    return false;
  }
  return true;
}

bool PostgresCollector::check_setup(std::int64_t now, std::int64_t deadline) {
  last_check_ = now;
  Client::Result res;
  std::string err;
  auto run = [&](const std::string& sql) {
    if (!ctl_.query(sql, res, deadline, err)) {
      ctl_.close();
      return false;
    }
    return true;
  };
  std::vector<std::string> problems;
  if (!run("SHOW wal_level")) return false;
  wal_level_ = res.rows.empty() || res.rows[0].empty() ? "" : val(res.rows[0][0]);
  if (wal_level_ != "logical") {
    error_ = "wal_level is " + wal_level_ + "; logical decoding needs wal_level = logical";
    return false;
  }
  if (!run("SELECT 1 FROM pg_publication WHERE pubname = " + quote(opt_.publication))) return false;
  if (res.rows.empty()) {
    error_ = "publication " + opt_.publication + " does not exist in " + database_ +
             "; run packaging/postgres-setup.sql";
    return false;
  }
  messages_ok_ = ctl_.server_version_num() >= 140000;
  if (!messages_ok_) problems.push_back("PostgreSQL before 14 cannot pass identity messages; users show as unknown");
  if (!run("SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'eclipse' AND "
           "p.proname = 'identity'")) {
    return false;
  }
  identity_installed_ = !res.rows.empty();
  if (!identity_installed_) problems.push_back("eclipse.identity() is not installed; users show as unknown");
  if (!run("SELECT pt.schemaname || '.' || pt.tablename, c.relreplident, EXISTS (SELECT 1 FROM pg_trigger t WHERE "
           "t.tgrelid = c.oid AND t.tgname = 'eclipse_identity') FROM pg_publication_tables pt JOIN pg_namespace n ON "
           "n.nspname = pt.schemaname JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = pt.tablename WHERE "
           "pt.pubname = " +
           quote(opt_.publication) + " ORDER BY 1")) {
    return false;
  }
  pub_tables_ = res.rows.size();
  not_full_.clear();
  no_trigger_.clear();
  std::size_t not_full = 0, no_trigger = 0;
  for (const auto& row : res.rows) {
    if (row.size() < 3) continue;
    const auto name = printable(val(row[0]), 128);
    if (val(row[1]) != "f" && ++not_full <= 20) not_full_.push_back(name);
    if (val(row[2]) != "t" && ++no_trigger <= 20) no_trigger_.push_back(name);
  }
  if (pub_tables_ == 0) problems.push_back("publication " + opt_.publication + " has no tables");
  if (not_full > 0) {
    problems.push_back(std::to_string(not_full) +
                       " table(s) lack REPLICA IDENTITY FULL; old values of unchanged columns are missing");
  }
  if (no_trigger > 0 && identity_installed_) {
    problems.push_back(std::to_string(no_trigger) + " table(s) lack the eclipse_identity trigger; users show as unknown");
  }
  if (last_limit_check_ == 0 || now - last_limit_check_ >= 600000) read_slot_limit(now, deadline);
  if (slot_limit_ < 0) {
    problems.push_back("max_slot_wal_keep_size is -1 (unbounded): a stopped agent's slot keeps WAL until the disk "
                       "fills; set a limit (ALTER SYSTEM SET max_slot_wal_keep_size = '10GB'; SELECT "
                       "pg_reload_conf()). The agent never changes it");
    if (idle_timeout_off_) {
      problems.push_back("idle_replication_slot_timeout is 0: an idle slot is never invalidated either");
    }
  }
  problems_ = std::move(problems);
  return true;
}

void PostgresCollector::read_slot_limit(std::int64_t now, std::int64_t deadline) {
  last_limit_check_ = now;
  Client::Result res;
  std::string err;
  if (!ctl_.query("SELECT name, setting, COALESCE(unit, '') FROM pg_settings WHERE name IN "
                  "('max_slot_wal_keep_size', 'idle_replication_slot_timeout')",
                  res, deadline, err) ||
      !res.sqlstate.empty()) {
    return;
  }
  slot_limit_ = 0;
  idle_timeout_off_ = false;
  for (const auto& row : res.rows) {
    if (row.size() < 3) continue;
    const auto name = val(row[0]);
    const auto setting = val(row[1]);
    if (name == "max_slot_wal_keep_size") {
      std::int64_t b = 0;
      if (setting == "-1") slot_limit_ = -1;
      else if (db::parse_pg_size(setting + " " + val(row[2]), b) && b > 0) slot_limit_ = b;
    } else if (name == "idle_replication_slot_timeout") {
      idle_timeout_off_ = ctl_.server_version_num() >= 180000 && setting == "0";
    }
  }
}

void PostgresCollector::slot_events(std::int64_t now, std::int64_t wall, Sink& sink) {
  if (slot_limit_ < 0 && (last_unbounded_ == 0 || now - last_unbounded_ >= 600000)) {
    last_unbounded_ = now;
    Event e;
    e.ts = wall;
    e.category = "db";
    e.type = "db.slot.unbounded";
    e.severity = 7;
    e.fields = {{"engine", "postgresql"},
                {"database", database_},
                {"slot", slot_},
                {"setting", "max_slot_wal_keep_size"},
                {"value", -1}};
    if (slot_bytes_ >= 0) e.fields["slot_bytes"] = slot_bytes_;
    e.raw = "PostgreSQL " + database_ + ": max_slot_wal_keep_size is -1, so replication slot " + slot_ +
            " can keep WAL until the disk fills if the agent stops; set a limit (the agent never changes it)";
    if (idle_timeout_off_) {
      e.fields["hint"] = "idle_replication_slot_timeout is 0: an idle slot is never invalidated either";
      e.raw += "; idle_replication_slot_timeout is 0 too";
    }
    sink.event(std::move(e));
  }
  const int sev = db::slot_high_severity(slot_bytes_, slot_limit_);
  if (sev > 0 && (last_high_ == 0 || now - last_high_ >= 600000)) {
    last_high_ = now;
    const double pct =
        std::round(static_cast<double>(slot_bytes_) * 1000.0 / static_cast<double>(slot_limit_)) / 10.0;
    Event e;
    e.ts = wall;
    e.category = "db";
    e.type = "db.slot.high";
    e.severity = sev;
    e.fields = {{"engine", "postgresql"},
                {"database", database_},
                {"slot", slot_},
                {"slot_bytes", slot_bytes_},
                {"limit_bytes", slot_limit_},
                {"percent", pct}};
    char buf[32];
    (void)std::snprintf(buf, sizeof buf, "%.1f", pct);
    e.raw = "PostgreSQL " + database_ + ": replication slot " + slot_ + " keeps " + std::to_string(slot_bytes_) +
            " bytes of WAL, " + buf + "% of max_slot_wal_keep_size; past it the slot is lost and changes are missed";
    sink.event(std::move(e));
  }
}

bool PostgresCollector::ensure_slot(std::int64_t now, std::int64_t wall, Sink& sink, std::int64_t deadline) {
  (void)now;
  Client::Result res;
  std::string err;
  const std::string where = " FROM pg_replication_slots WHERE slot_name = " + quote(slot_);
  if (!ctl_.query("SELECT plugin, database, wal_status" + where, res, deadline, err)) {
    error_ = "query: " + err;
    return false;
  }
  if (!res.sqlstate.empty() && !ctl_.query("SELECT plugin, database, NULL" + where, res, deadline, err)) {
    error_ = "query: " + err;
    return false;
  }
  if (!res.sqlstate.empty()) {
    error_ = "reading replication slots: " + res.message;
    return false;
  }
  bool exists = !res.rows.empty() && res.rows[0].size() >= 3;
  if (exists) {
    const auto& row = res.rows[0];
    if (val(row[0]) != "pgoutput" || val(row[1]) != database_) {
      error_ = "replication slot " + slot_ + " exists for another plugin or database; set slot_prefix";
      return false;
    }
    if (val(row[2]) == "lost") {
      gap(wall, sink, "lost its WAL (max_slot_wal_keep_size) and was made again");
      if (!repl_.query("DROP_REPLICATION_SLOT " + slot_, res, deadline, err) || !res.sqlstate.empty()) {
        error_ = "dropping the lost slot: " + (err.empty() ? res.message : err);
        return false;
      }
      exists = false;
      had_slot_state_ = false;
    }
  }
  if (exists) {
    slot_dropped_ = false;
    return true;
  }
  if (had_slot_state_) gap(wall, sink, slot_dropped_ ? "slot dropped at removal" : "was missing and was made again");
  slot_dropped_ = false;
  /* Making a slot waits for the transactions running now to end. */
  if (!repl_.query("CREATE_REPLICATION_SLOT " + slot_ + " LOGICAL pgoutput NOEXPORT_SNAPSHOT", res,
                   mono_now_ms() + 60000, err)) {
    error_ = "creating the slot: " + err;
    return false;
  }
  if (!res.sqlstate.empty()) {
    error_ = "creating the slot (the account needs the REPLICATION attribute): " + res.message;
    return false;
  }
  std::uint64_t lsn = 0;
  if (!res.rows.empty() && res.rows[0].size() >= 2) parse_lsn(val(res.rows[0][1]), lsn);
  saved_lsn_ = lsn;
  had_slot_state_ = true;
  if (state_ != nullptr) state_->set(key_, {{"slot", slot_}, {"lsn", lsn_text(saved_lsn_)}});
  log::info("postgresql monitor (", database_, "): made replication slot ", slot_, " at ", lsn_text(lsn));
  return true;
}

bool PostgresCollector::start(std::int64_t now, std::int64_t wall, Sink& sink) {
  std::string err;
  password_.clear();
  /* In the collect process the broker reads the file and logs in (D311). */
  if (!privops::broker() && !opt_.password_file.empty() && !db::read_password(opt_.password_file, password_, err)) {
    stop("password file: " + err, now);
    return false;
  }
  const auto deadline = mono_now_ms() + 10000;
  if (!ctl_.connect(opt_, database_, password_, false, deadline, err)) {
    stop("connect: " + err, now);
    return false;
  }
  error_.clear();
  if (!check_setup(now, deadline)) {
    stop(error_.empty() ? "control connection lost" : error_, now);
    return false;
  }
  slot_events(now, wall, sink);
  if (!repl_.connect(opt_, database_, password_, true, deadline, err)) {
    stop("replication connect (the account needs the REPLICATION attribute): " + err, now);
    return false;
  }
  if (!ensure_slot(now, wall, sink, deadline)) {
    stop(error_, now);
    return false;
  }
  std::string sql = "START_REPLICATION SLOT " + slot_ + " LOGICAL " + lsn_text(saved_lsn_) +
                    " (proto_version '1', publication_names " + quote(opt_.publication);
  if (messages_ok_) sql += ", messages 'true'";
  sql += ")";
  Client::Result res;
  if (!repl_.start_copy(sql, res, deadline, err)) {
    stop("start replication: " + err, now);
    return false;
  }
  if (!res.sqlstate.empty()) {
    stop("start replication: " + res.message, now);
    return false;
  }
  streaming_ = true;
  status_ = "streaming";
  error_.clear();
  backoff_ = 5000;
  last_rx_ = now;
  last_status_ = now;
  in_.clear();
  skip_ = 0;
  relations_.clear();
  in_txn_ = false;
  pending_.reset();
  received_ = flushed_ = saved_lsn_;
  log::info("postgresql monitor (", database_, "): streaming slot ", slot_, " from ", lsn_text(saved_lsn_),
            " (PostgreSQL ", repl_.server_version(), ")");
  return true;
}

void PostgresCollector::send_status(bool reply, std::int64_t now) {
  std::string m;
  m.push_back('r');
  put_be(m, received_, 8);
  put_be(m, flushed_, 8);
  put_be(m, flushed_, 8);
  put_be(m, static_cast<std::uint64_t>((wall_now_ms() - kPgEpochMs) * 1000), 8);
  m.push_back(reply ? '\x01' : '\0');
  std::string err;
  last_status_ = now;
  if (!repl_.send('d', m, mono_now_ms() + 3000, err)) stop("replication stream: " + err, now);
}

void PostgresCollector::primary_key(std::uint32_t oid, Relation& rel) {
  rel.key.assign(rel.columns.size(), false);
  if (!control(mono_now_ms() + 3000)) return;
  Client::Result res;
  std::string err;
  if (!ctl_.query("SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = "
                  "ANY(i.indkey) WHERE i.indrelid = " +
                      std::to_string(oid) + " AND i.indisprimary",
                  res, mono_now_ms() + 3000, err)) {
    ctl_.close();
    return;
  }
  for (const auto& row : res.rows) {
    if (row.empty()) continue;
    const auto name = val(row[0]);
    for (std::size_t i = 0; i < rel.columns.size(); ++i) {
      if (rel.columns[i] == name) rel.key[i] = true;
    }
  }
}

void PostgresCollector::flush_pending(Sink& sink) {
  if (!pending_) return;
  if (!policy_.user_watched(pending_->who.user)) {
    ++skipped_users_;
    pending_.reset();
    return;
  }
  counters_.add(*pending_);
  /* D162: past db.burst_per_minute the rest of the minute is folded into
     one db.change.burst. The stream itself is read at every load level. */
  const bool bulk = pending_->row_count >= policy_.bulk_rows();
  if (burst_.admit(*pending_, bulk, load::level(), mono_now_ms(), wall_now_ms(), sink)) {
    sink.event(db::make_change_event(*pending_, policy_));
    last_event_wall_ = wall_now_ms();
  } else {
    load::count_shed("db_burst", 1);
  }
  pending_.reset();
}

void PostgresCollector::add_row(std::uint32_t oid, const std::string& op, db::RowChange row, Sink& sink) {
  auto it = relations_.find(oid);
  if (it == relations_.end() || !it->second.watched) return;
  const auto& rel = it->second;
  /* Unchanged TOAST values are not sent; with the old row they are known. */
  for (std::size_t i = 0; i < row.unknown_after.size(); ++i) {
    if (row.unknown_after[i] && row.has_before && i < row.before.size() &&
        !(i < row.unknown_before.size() && row.unknown_before[i])) {
      row.after[i] = row.before[i];
      row.unknown_after[i] = false;
    }
  }
  if (pending_ && (pending_oid_ != oid || pending_->op != op)) flush_pending(sink);
  if (!pending_) {
    db::TableChange c;
    c.engine = "postgresql";
    c.database = database_;
    c.schema = rel.schema;
    c.table = rel.table;
    c.op = op;
    c.columns = rel.columns;
    c.key = rel.key;
    c.ts = commit_ts_;
    c.position = lsn_text(final_lsn_);
    c.who = who_;
    pending_ = std::move(c);
    pending_oid_ = oid;
  }
  ++pending_->row_count;
  if (pending_->rows.size() < kKeepRows) pending_->rows.push_back(std::move(row));
}

void PostgresCollector::handle_logical(std::string_view m, std::int64_t wall, Sink& sink) {
  (void)wall;
  db::Reader r(m);
  const char t = static_cast<char>(r.u8());
  switch (t) {
    case 'B': {
      final_lsn_ = r.be(8);
      commit_ts_ = pg_time_ms(static_cast<std::int64_t>(r.be(8)));
      xid_ = static_cast<std::uint32_t>(r.be(4));
      in_txn_ = true;
      pending_.reset();
      who_ = db::Identity{};
      who_.source = messages_ok_ ? "unknown" : "unavailable";
      return;
    }
    case 'C': {
      r.u8();
      r.be(8);
      const auto end = r.be(8);
      flush_pending(sink);
      in_txn_ = false;
      if (txn_damaged_) {
        txn_damaged_ = false;
        log::warn("postgresql monitor (", database_, "): transaction ", xid_, " had a message over ",
                  kMaxMessage >> 20, " MB that was skipped");
      }
      if (end > flushed_) flushed_ = end;
      saved_lsn_ = flushed_;
      if (state_ != nullptr) state_->set(key_, {{"slot", slot_}, {"lsn", lsn_text(saved_lsn_)}});
      lag_sec_ = std::max<std::int64_t>(0, (wall_now_ms() - commit_ts_) / 1000);
      return;
    }
    case 'R': {
      const auto oid = static_cast<std::uint32_t>(r.be(4));
      Relation rel;
      rel.schema = std::string(r.cstr());
      rel.table = std::string(r.cstr());
      rel.identity = static_cast<char>(r.u8());
      const auto n = r.be(2);
      for (std::size_t i = 0; i < n && !r.bad; ++i) {
        const auto flags = r.u8();
        rel.columns.emplace_back(r.cstr());
        r.be(4);
        r.be(4);
        rel.ident.push_back((flags & 1) != 0);
      }
      if (r.bad) return;
      if (rel.schema.empty()) rel.schema = "pg_catalog";
      rel.watched = policy_.watched(database_ + "." + rel.schema + "." + rel.table, rel.schema + "." + rel.table);
      if (pending_ && pending_oid_ == oid) flush_pending(sink);
      /* With REPLICA IDENTITY FULL every column is flagged; the primary key
         is looked up instead. */
      if (rel.identity == 'f') primary_key(oid, rel);
      else rel.key = rel.ident;
      relations_[oid] = std::move(rel);
      return;
    }
    case 'M': {
      r.u8();
      r.be(8);
      const auto prefix = r.cstr();
      const auto len = r.be(4);
      const auto content = r.take(static_cast<std::size_t>(len));
      if (r.bad || !in_txn_ || prefix != "eclipse") return;
      flush_pending(sink);
      auto j = json::parse(content, nullptr, false);
      if (!j.is_object()) return;
      auto str = [&](const char* k) {
        auto it = j.find(k);
        if (it == j.end() || it->is_null()) return std::string();
        return it->is_string() ? it->get<std::string>() : it->dump();
      };
      db::Identity w;
      const auto user = printable(str("user"), 64);
      const auto role = printable(str("role"), 64);
      w.user = role.empty() || role == user ? user : user + " (as " + role + ")";
      w.client = printable(str("client"), 64);
      if (w.client.empty()) w.client = "local";
      w.app = printable(str("app"), 64);
      w.conn = printable(str("pid"), 16);
      w.statement = str("statement");
      clip(w.statement);
      w.source = "trigger";
      who_ = std::move(w);
      return;
    }
    case 'I': {
      const auto oid = static_cast<std::uint32_t>(r.be(4));
      if (r.u8() != 'N') return;
      Tuple nt;
      if (!parse_tuple(r, nt)) return;
      db::RowChange row;
      row.after = std::move(nt.values);
      row.unknown_after = std::move(nt.unknown);
      row.has_after = true;
      add_row(oid, "insert", std::move(row), sink);
      return;
    }
    case 'U':
    case 'D': {
      const auto oid = static_cast<std::uint32_t>(r.be(4));
      char k = static_cast<char>(r.u8());
      db::RowChange row;
      if (k == 'K' || k == 'O') {
        Tuple old;
        if (!parse_tuple(r, old)) return;
        row.before = std::move(old.values);
        row.unknown_before = std::move(old.unknown);
        row.has_before = true;
        if (k == 'K') {
          /* A key-only old row: the other columns are not known. */
          auto it = relations_.find(oid);
          for (std::size_t i = 0; i < row.unknown_before.size(); ++i) {
            const bool ident = it != relations_.end() && i < it->second.ident.size() && it->second.ident[i];
            if (!ident) row.unknown_before[i] = true;
          }
        }
        if (t == 'U') k = static_cast<char>(r.u8());
      }
      if (t == 'U') {
        if (k != 'N') return;
        Tuple nt;
        if (!parse_tuple(r, nt)) return;
        row.after = std::move(nt.values);
        row.unknown_after = std::move(nt.unknown);
        row.has_after = true;
      } else if (!row.has_before) {
        return;
      }
      add_row(oid, t == 'U' ? "update" : "delete", std::move(row), sink);
      return;
    }
    case 'T': {
      const auto n = r.be(4);
      r.u8();
      flush_pending(sink);
      for (std::size_t i = 0; i < n && !r.bad; ++i) {
        const auto oid = static_cast<std::uint32_t>(r.be(4));
        auto it = relations_.find(oid);
        if (r.bad || it == relations_.end() || !it->second.watched) continue;
        db::TableChange c;
        c.engine = "postgresql";
        c.database = database_;
        c.schema = it->second.schema;
        c.table = it->second.table;
        c.op = "truncate";
        c.ts = commit_ts_;
        c.position = lsn_text(final_lsn_);
        c.who = who_;
        pending_ = std::move(c);
        pending_oid_ = oid;
        flush_pending(sink);
      }
      return;
    }
    default:
      return; /* 'Y' type, 'O' origin */
  }
}

void PostgresCollector::handle_copy(std::string_view m, std::int64_t wall, Sink& sink) {
  db::Reader r(m);
  const char kind = static_cast<char>(r.u8());
  if (kind == 'w') {
    const auto start = r.be(8);
    const auto end = r.be(8);
    r.be(8);
    if (r.bad) return;
    received_ = std::max({received_, start, end});
    handle_logical(r.s, wall, sink);
  } else if (kind == 'k') {
    const auto end = r.be(8);
    r.be(8);
    const bool reply = r.u8() != 0;
    if (r.bad) return;
    received_ = std::max(received_, end);
    /* Between transactions everything up to the server's position has
       been seen, so the slot may move on. */
    if (!in_txn_ && end > flushed_) flushed_ = end;
    if (!in_txn_) lag_sec_ = 0;
    if (reply) send_status(false, mono_now_ms());
  }
}

void PostgresCollector::on_readable(std::int64_t wall, Sink& sink) {
  if (!streaming_) return;
  std::string err;
  const bool alive = repl_.conn().read_some(in_, 1u << 20, err);
  const auto now = mono_now_ms();
  std::size_t off = 0;
  while (streaming_) {
    if (skip_ > 0) {
      const auto n = std::min<std::uint64_t>(skip_, in_.size() - off);
      off += static_cast<std::size_t>(n);
      skip_ -= n;
      if (skip_ > 0) break;
      continue;
    }
    if (in_.size() - off < 5) break;
    const char type = in_[off];
    db::Reader h(std::string_view(in_).substr(off + 1, 4));
    const auto len = h.be(4);
    if (len < 4) {
      stop("bad message from the server", now);
      break;
    }
    const auto body = len - 4;
    last_rx_ = now;
    if (body > kMaxMessage) {
      ++dropped_;
      txn_damaged_ = true;
      skip_ = body;
      off += 5;
      continue;
    }
    if (in_.size() - off - 5 < body) break;
    const std::string_view m = std::string_view(in_).substr(off + 5, static_cast<std::size_t>(body));
    off += 5 + static_cast<std::size_t>(body);
    if (type == 'd') {
      handle_copy(m, wall, sink);
    } else if (type == 'E') {
      stop("replication stream: " + error_text(m), now);
    } else if (type == 'c') {
      stop("the server ended the replication stream", now);
    }
  }
  if (!streaming_) {
    in_.clear();
    return;
  }
  in_.erase(0, off);
  if (!alive) stop("replication stream: " + err, now);
}

void PostgresCollector::report(Sink& sink, bool notify) {
  json j = {{"status", status_},
            {"slot", slot_},
            {"publication", opt_.publication},
            {"server_version", repl_.server_version().empty() ? ctl_.server_version() : repl_.server_version()},
            {"position", lsn_text(flushed_ != 0 ? flushed_ : saved_lsn_)},
            {"identity", identity_installed_ && messages_ok_ ? "trigger" : "unavailable"},
            {"wal_level", wal_level_},
            {"problems", problems_},
            {"publication_tables", pub_tables_},
            {"without_full_identity", not_full_},
            {"without_trigger", no_trigger_},
            {"dropped_messages", dropped_},
            {"tables", opt_.tables},
            {"ignore_tables", opt_.ignore_tables},
            {"users", opt_.users},
            {"ignore_users", opt_.ignore_users},
            {"managed", managed_},
            {"sync_publication", managed_ || opt_.sync_publication},
            {"skipped_by_user", skipped_users_}};
  if (!error_.empty()) j["error"] = error_;
  if (!sync_.empty()) j["sync"] = sync_;
  if (slot_bytes_ >= 0) j["slot_retained_bytes"] = slot_bytes_;
  if (slot_limit_ != 0) j["slot_limit_bytes"] = slot_limit_; /* -1: unbounded */
  if (last_event_wall_ > 0) j["last_event"] = last_event_wall_;
  json section = {{"databases", json::object()}};
  {
    std::lock_guard<std::mutex> lock(shared_->mu);
    shared_->databases[database_] = std::move(j);
    for (const auto& [name, v] : shared_->databases) section["databases"][name] = v;
    /* One list for the Database page: the server's databases and
       accounts, and the tables of each watched database. */
    if (!shared_->found.empty()) {
      db::Discovery all;
      std::vector<std::string> errors;
      for (const auto& [name, f] : shared_->found) {
        all.at = std::max(all.at, f.at);
        for (const auto& d : f.databases) db::discovery_add(all, d, "", -1);
        if (auto it = f.tables.find(name); it != f.tables.end()) {
          for (const auto& [t, rows] : it->second) db::discovery_add(all, name, t, rows);
        }
        all.users.insert(f.users.begin(), f.users.end());
        all.truncated = all.truncated || f.truncated;
        if (!f.error.empty()) errors.push_back(name + ": " + f.error);
      }
      for (std::size_t i = 0; i < errors.size(); ++i) all.error += (i > 0 ? "; " : "") + errors[i];
      section["discovery"] = db::discovery_json(all);
    }
  }
  sink.set_section("db_postgresql", std::move(section), notify);
  last_report_ = mono_now_ms();
  reported_ = status_ + "|" + error_ + "|" + std::to_string(problems_.size());
  reported_event_ = last_event_wall_;
}

void PostgresCollector::tick(std::int64_t wall, Sink& sink) {
  const auto now = mono_now_ms();
  if (control_ && control_->generation() != choice_gen_) {
    apply_choice();
    reported_.clear();
  }
  burst_.flush(now, wall, sink);
  if (streaming_) {
    const bool asked = control_ && control_->discover_generation("postgresql") != disc_gen_;
    const bool due = all_.discover_hours > 0 && now - last_discover_ >= std::int64_t{all_.discover_hours} * 3600000;
    if (!discovered_ || asked || due) discover(now, wall);
  }
  if (!streaming_) {
    if (now >= next_try_) start(now, wall, sink);
  } else if (now - last_rx_ > 60000) {
    stop("no data from the server for 60 s", now);
  } else if (now - last_status_ >= 10000) {
    /* Asking for a reply keeps data flowing, so silence means trouble. */
    send_status(true, now);
  }
  if (streaming_ && !in_txn_ && flushed_ > saved_lsn_) {
    saved_lsn_ = flushed_;
    if (state_ != nullptr) state_->set(key_, {{"slot", slot_}, {"lsn", lsn_text(saved_lsn_)}});
  }
  if (last_minute_ == 0 || now - last_minute_ >= 60000) {
    last_minute_ = now;
    counters_.flush(wall, metric_, sink);
    sink.sample(wall, metric_ + ".connected", streaming_ ? 1.0 : 0.0);
    sink.sample(wall, metric_ + ".lag_sec", static_cast<double>(streaming_ ? lag_sec_ : 0));
    if (streaming_ && control(mono_now_ms() + 3000)) {
      Client::Result res;
      std::string err;
      if (ctl_.query("SELECT (pg_current_wal_lsn() - confirmed_flush_lsn)::bigint FROM pg_replication_slots WHERE "
                     "slot_name = " +
                         quote(slot_),
                     res, mono_now_ms() + 3000, err)) {
        std::int64_t v = 0;
        if (!res.rows.empty() && !res.rows[0].empty() && parse_i64(val(res.rows[0][0]), v)) {
          slot_bytes_ = std::max<std::int64_t>(v, 0);
          sink.sample(wall, metric_ + ".slot_bytes", static_cast<double>(slot_bytes_));
        }
      } else {
        ctl_.close();
      }
      if (now - last_check_ >= 300000 && ctl_.is_open()) {
        const auto keep = error_;
        if (!check_setup(now, mono_now_ms() + 5000)) {
          problems_.push_back(error_.empty() ? "setup check failed" : error_);
          error_ = keep;
        }
      }
      slot_events(now, wall, sink);
    }
  }
  const std::string state = status_ + "|" + error_ + "|" + std::to_string(problems_.size());
  if (state != reported_ || (last_event_wall_ != reported_event_ && now - last_report_ >= 60000)) {
    /* A new change shows on the dashboard within about a minute. */
    report(sink, true);
  } else if (now - last_report_ >= 300000) {
    report(sink, false);
  }
}


/* ---- removal (D180) ---- */

namespace {

/* One word of a shell command line. */
std::string sh_quote(const std::string& s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\'') out += "'\\''";
    else out.push_back(c);
  }
  return out + "'";
}

std::string ident(std::string_view s) {
  std::string out = "\"";
  for (char c : s) {
    if (c == '"') out += "\"\"";
    else out.push_back(c);
  }
  return out + "\"";
}

std::string by_hand(const std::string& database, const std::string& sql) {
  return "  run by hand as a superuser: sudo -u postgres psql -d " + sh_quote(database) + " -c " + sh_quote(sql);
}

}

int cleanup(const PgOptions& o, bool all, StateStore* state, std::vector<std::string>& out) {
  int failed = 0;
  std::string password;
  std::string perr;
  const bool have_password = o.password_file.empty() || db::read_password(o.password_file, password, perr);
  for (const auto& database : o.databases) {
    const std::string slot = slot_name(o.slot_prefix, database);
    const std::string drop_sql =
        "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = " + quote(slot);
    const std::string owner_sql =
        "DROP PUBLICATION IF EXISTS " + ident(o.publication) + "; DROP SCHEMA IF EXISTS eclipse CASCADE";
    const std::string manual = all ? drop_sql + "; " + owner_sql : drop_sql;
    auto fail = [&](const std::string& why, const std::string& sql) {
      ++failed;
      out.push_back("! PostgreSQL " + database + ": " + why);
      out.push_back(by_hand(database, sql));
    };
    if (!have_password) {
      fail("password file: " + perr, manual);
      continue;
    }
    Client c;
    std::string err;
    const auto deadline = mono_now_ms() + 10000;
    if (!c.connect(o, database, password, false, deadline, err)) {
      fail("connect: " + err, manual);
      continue;
    }
    Client::Result res;
    auto run = [&](const std::string& sql) {
      res = Client::Result{};
      err.clear();
      return c.query(sql, res, deadline, err) && res.sqlstate.empty();
    };
    auto why = [&]() { return err.empty() ? res.message : err; };

    if (!run("SELECT active, active_pid, confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = " +
             quote(slot))) {
      fail("reading replication slots: " + why(), manual);
      c.close();
      continue;
    }
    if (res.rows.empty() || res.rows[0].size() < 3) {
      out.push_back("PostgreSQL " + database + ": no replication slot " + slot);
    } else if (val(res.rows[0][0]) == "t") {
      fail("replication slot " + slot + " is in use (pid " + val(res.rows[0][1]) + "); stop the agent first",
           drop_sql);
    } else {
      const std::string confirmed = val(res.rows[0][2]);
      if (!run("SELECT pg_drop_replication_slot(" + quote(slot) + ")")) {
        fail("dropping replication slot " + slot + ": " + why(), drop_sql);
      } else {
        out.push_back("PostgreSQL " + database + ": dropped replication slot " + slot);
        if (state != nullptr) {
          /* A later install reports one db.gap from here. */
          const std::string key = "pg." + database;
          auto j = state->get(key);
          std::uint64_t lsn = 0;
          if (!(j.is_object() && j.value("slot", "") == slot && parse_lsn(j.value("lsn", ""), lsn))) {
            lsn = 0;
            (void)parse_lsn(confirmed, lsn);
          }
          if (lsn != 0) state->set(key, {{"slot", slot}, {"lsn", lsn_text(lsn)}, {"dropped", true}});
        }
      }
    }
    if (all) {
      /* sync_watch with no tables and prune unwatches every table; the
         publication and the schema belong to the superuser who ran the
         setup file, so the agent's account is usually refused there. */
      std::string refused;
      if (run("SELECT eclipse.sync_watch('{}'::text[], '{}'::text[], true)")) {
        const auto n = res.rows.empty() || res.rows[0].empty() ? std::string("0") : val(res.rows[0][0]);
        out.push_back("PostgreSQL " + database + ": stopped watching " + n + " table(s)");
      } else {
        refused = "unwatching the tables: " + why();
      }
      if (run("DROP PUBLICATION IF EXISTS " + ident(o.publication))) {
        out.push_back("PostgreSQL " + database + ": dropped publication " + o.publication);
      } else if (refused.empty()) {
        refused = "dropping publication " + o.publication + ": " + why();
      }
      if (run("DROP SCHEMA IF EXISTS eclipse CASCADE")) {
        out.push_back("PostgreSQL " + database + ": dropped schema eclipse");
      } else if (refused.empty()) {
        refused = "dropping schema eclipse: " + why();
      }
      if (!refused.empty()) fail(refused, owner_sql);
    }
    c.close();
  }
  if (!password.empty()) OPENSSL_cleanse(password.data(), password.size());
  return failed;
}

/* The broker's side of db_connect (D311): log in as the collector would
   and hand over the socket, idle after ReadyForQuery. */
int broker_login(const PgOptions& o, const std::string& database, bool replication, nlohmann::json& facts,
                 std::string& err) {
  std::string password;
  if (!o.password_file.empty() && !db::read_password(o.password_file, password, err)) {
    err = "password file: " + err;
    return -1;
  }
  Client c;
  const bool ok = c.connect(o, database, password, replication, mono_now_ms() + 10000, err);
  if (!password.empty()) OPENSSL_cleanse(password.data(), password.size());
  if (!ok) return -1;
  facts = {{"version", c.server_version()}, {"version_num", c.server_version_num()}};
  return c.conn().release();
}

}
