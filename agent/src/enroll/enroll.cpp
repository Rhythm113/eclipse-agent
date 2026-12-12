/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Enrollment implementation.
 */

#include "enroll/enroll.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/system.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "privsep/envelope.hpp"
#include "transport/frame.hpp"
#include "transport/pki.hpp"
#include "transport/tls.hpp"
#include "transport/ws.hpp"
#include "transport/wss.hpp"

namespace eclipse::enroll {

namespace {

using nlohmann::json;
using ojson = nlohmann::ordered_json;

constexpr int kEnrollTimeoutMs = 20000;

bool is_hex32(const std::string& s) {
  if (s.size() != 32) return false;
  for (char c : s) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

std::string str_field(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

std::string now_iso() {
  auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::tm tm{};
  gmtime_r(&t, &tm);
  char buf[32];
  /* On failure strftime returns 0 and the buffer is undefined. */
  return std::string(buf, std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm));
}

int fail(const std::string& msg) {
  (void)std::fprintf(stderr, "enroll: %s\n", msg.c_str());
  return 1;
}

}

bool validate_response(const std::string& payload, const std::string& key_pem, const std::string& pin_hex,
                       std::string& agent_id, std::string& cert_pem, std::string& ca_pem, std::string& err) {
  json j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    err = "malformed response";
    return false;
  }
  auto ok = j.find("ok");
  if (ok == j.end() || !ok->is_boolean() || !ok->get<bool>()) {
    std::string e = str_field(j, "error");
    err = "server refused enrollment: " + (e.empty() ? std::string("no reason given") : e);
    return false;
  }
  agent_id = str_field(j, "agent_id");
  cert_pem = str_field(j, "cert_pem");
  ca_pem = str_field(j, "ca_pem");
  if (!is_hex32(agent_id)) {
    err = "server returned an invalid agent id";
    return false;
  }
  if (!pki::cert_matches_key(cert_pem, key_pem, err)) return false;
  auto ca_fp = pki::fingerprint_pem(ca_pem);
  if (!ca_fp || *ca_fp != pin_hex) {
    err = "returned CA certificate does not match the pinned fingerprint";
    return false;
  }
  return true;
}

std::string response_status(const std::string& payload) {
  json j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return {};
  std::string s = str_field(j, "status");
  return s == "active" || s == "pending" ? s : std::string{};
}

std::optional<std::string> response_link_key(const std::string& payload) {
  json j = json::parse(payload, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return std::string{};
  auto it = j.find("link_key");
  if (it == j.end() || it->is_null()) return std::string{};
  if (!it->is_string()) return std::nullopt;
  const auto& text = it->get_ref<const std::string&>();
  if (text.empty()) return std::string{};
  return esc::parse_key(text);
}

const char* transport_name(Transport t) { return t == Transport::Wss ? "wss" : "tls"; }

std::vector<Transport> enroll_order(const Options& o, std::string& err) {
  const bool server = !o.server.empty();
  const bool ws = !o.ws_url.empty();
  const bool key = !o.server_key.empty();
  if (o.transport.empty()) {
    if (server == ws) {
      err = "give either --server or --ws-url with --server-key (both together need --transport auto or tls)";
    } else if (ws && !key) {
      err = "--ws-url needs --server-key";
    } else {
      return {ws ? Transport::Wss : Transport::Tls};
    }
  } else if (o.transport == "tls") {
    if (server) return {Transport::Tls};
    err = "--transport tls needs --server";
  } else if (o.transport == "wss") {
    if (server) {
      err = "--transport wss takes --ws-url, not --server";
    } else if (!ws || !key) {
      err = "--transport wss needs --ws-url and --server-key";
    } else {
      return {Transport::Wss};
    }
  } else if (o.transport == "auto") {
    if (server && ws && key) return {Transport::Tls, Transport::Wss};
    err = "--transport auto needs --server, --ws-url and --server-key";
  } else {
    err = "--transport must be tls, wss or auto";
  }
  return {};
}

bool transport_usable(const Identity& id, Transport t) {
  if (t == Transport::Tls) return id.has_server;
  return !id.ws_url.empty() && id.server_link_key.size() == 32 && id.link_key.pk.size() == 32;
}

std::unique_ptr<Link> connect_link(const Identity& id, const Config& cfg, Transport t, int timeout_ms,
                                   std::string& err) {
  if (!transport_usable(id, t)) {
    err = std::string("the ") + transport_name(t) + " transport is not set up";
    return nullptr;
  }
  if (t == Transport::Tls) {
    TlsOptions to;
    to.ca_file = id.ca_file;
    to.cert_file = id.cert_file;
    to.key_file = id.key_file;
    to.timeout_ms = timeout_ms;
    return TlsConn::connect(id.server, to, err);
  }
  auto url = ws::parse_url(id.ws_url);
  if (!url) {
    err = "invalid ws_url " + id.ws_url;
    return nullptr;
  }
  WssOptions wo;
  wo.ca_file = cfg.ws_ca_file;
  wo.server_pk = id.server_link_key;
  wo.key = id.link_key;
  wo.mode = esc::kModeSession;
  wo.agent_id = id.agent_id;
  wo.timeout_ms = timeout_ms;
  return WssConn::connect(*url, wo, err);
}

bool pin_server_key(Identity& id, const std::string& key, std::string& err) {
  if (key.size() != 32) {
    err = "bad server link key";
    return false;
  }
  auto text = fs::read_file(id.state_file, 65536);
  json j = text ? json::parse(*text, nullptr, false) : json();
  if (j.is_discarded() || !j.is_object()) {
    err = id.state_file + " is not valid JSON";
    return false;
  }
  j["server_link_key"] = esc::format_key(key);
  try {
    fs::write_file_atomic(id.state_file, j.dump(2) + "\n", 0600);
  } catch (const std::exception& e) {
    err = std::string("write ") + id.state_file + ": " + e.what();
    return false;
  }
  id.server_link_key = key;
  return true;
}

bool set_config_transport(const std::string& path, const std::string& transport, const std::string& ws_url,
                          std::string& err) {
  if (transport != "wss" && transport != "auto") {
    err = "transport must be wss or auto";
    return false;
  }
  ojson doc = ojson::object();
  auto old = fs::read_file(path, 1u << 20);
  if (old) {
    doc = ojson::parse(*old, nullptr, false, true);
    if (doc.is_discarded() || !doc.is_object()) {
      err = path + " is not valid JSON";
      return false;
    }
  }
  doc["transport"] = transport;
  doc["ws_url"] = ws_url;
  const std::string text = std::string("/*\n"
                                       " * Eclipse - Security Operations Center\n"
                                       " * Author: Rhythm113\n"
                                       " *\n"
                                       " * eclipse-agent configuration; \"eclipse-agent enroll --ws-url\" set transport\n"
                                       " * and ws_url on ") +
                           now_iso() +
                           ".\n"
                           " * Every key is explained in /usr/share/eclipse-agent/agent.conf.example.\n"
                           " */\n" +
                           doc.dump(2) + "\n";
  try {
    (void)parse_config(text);
  } catch (const std::exception& e) {
    err = e.what();
    return false;
  }
  try {
    if (old) fs::write_file_atomic(path + ".bak", *old, 0600);
    fs::write_file_atomic(path, text, 0600);
  } catch (const std::exception& e) {
    err = std::string("write ") + path + ": " + e.what();
    return false;
  }
  return true;
}

int run(const Options& opts) {
  const std::string config_path = opts.config_path.empty() ? kDefaultConfigPath : opts.config_path;
  Config cfg;
  try {
    cfg = load_config(config_path);
  } catch (const std::exception& e) {
    return fail(e.what());
  }

  std::string err;
  const std::vector<Transport> order = enroll_order(opts, err);
  if (order.empty()) return fail(err);
  std::optional<Endpoint> ep;
  std::optional<ws::Url> url;
  std::string server_pk;
  if (!opts.server.empty()) {
    ep = parse_endpoint(opts.server);
    if (!ep) return fail("invalid --server address: " + opts.server);
  }
  if (!opts.ws_url.empty()) {
    url = ws::parse_url(opts.ws_url);
    if (!url) return fail("invalid --ws-url, expected wss://HOST[:PORT]/agent: " + opts.ws_url);
  }
  if (!opts.server_key.empty()) {
    auto k = esc::parse_key(opts.server_key);
    if (!k) return fail("invalid --server-key, expected ed25519:<43 base64 characters>");
    server_pk = *k;
  }
  auto pin = pki::parse_fingerprint(opts.ca_fingerprint);
  if (!pin) return fail("invalid --ca-fingerprint, expected SHA256:<64 hex digits>");
  if (opts.token.empty() || opts.token.size() > 256) return fail("enrollment token missing or too long");

  const std::string& dir = cfg.state_dir;
  const std::string state_file = fs::join(dir, "enrollment.json");
  if (fs::exists(state_file) && !opts.force) {
    return fail("already enrolled (" + state_file + "); use --force to enroll again");
  }

  const std::string hostname = collectors::local_hostname();
  pki::KeyAndCsr kc;
  try {
    kc = pki::generate_key_and_csr(hostname);
    fs::ensure_dir(dir, 0700);
  } catch (const std::exception& e) {
    return fail(e.what());
  }
  auto link_key = esc::LinkKey::load_or_create(fs::join(dir, "link.key"), err);
  if (!link_key) return fail(err);

  /* With --transport auto the WebSocket is tried only when port 8443
     cannot be reached; an answer of the server (even a refusal) ends it. */
  std::string where;
  std::string failures;
  std::unique_ptr<Link> conn;
  Transport used = order.front();
  for (std::size_t i = 0; i < order.size() && !conn; ++i) {
    err.clear();
    if (order[i] == Transport::Wss && url) {
      where = url->str();
      WssOptions wo;
      wo.ca_file = cfg.ws_ca_file;
      wo.server_pk = server_pk;
      wo.key = *link_key;
      wo.mode = esc::kModeEnroll;
      wo.timeout_ms = kEnrollTimeoutMs;
      conn = WssConn::connect(*url, wo, err);
    } else if (ep) {
      where = ep->str();
      TlsOptions to;
      to.pin_sha256 = *pin;
      to.timeout_ms = kEnrollTimeoutMs;
      conn = TlsConn::connect(*ep, to, err);
    } else {
      where = transport_name(order[i]);
      err = "no address given for this transport";
    }
    if (conn) {
      used = order[i];
      break;
    }
    failures += (failures.empty() ? "connect to " : "; connect to ") + where + ": " + err;
    if (i + 1 < order.size()) {
      (void)std::fprintf(stderr, "enroll: connect to %s failed (%s); trying %s\n", where.c_str(), err.c_str(),
                         transport_name(order[i + 1]));
    }
  }
  if (!conn) return fail(failures);
  const bool over_ws = used == Transport::Wss;

  json req = {{"token", opts.token}, {"csr_pem", kc.csr_pem}, {"hostname", hostname}};
  if (!conn->send_blocking(proto::encode(proto::kChanControl, proto::Type::EnrollReq, req.dump()), kEnrollTimeoutMs)) {
    return fail("send request: " + conn->error());
  }

  proto::FrameReader reader;
  proto::Frame resp;
  if (!conn->recv_frame_blocking(reader, resp, kEnrollTimeoutMs)) return fail("read response: " + conn->error());
  conn->shutdown();
  if (resp.type == static_cast<std::uint8_t>(proto::Type::Error)) {
    json e = json::parse(resp.payload, nullptr, false);
    return fail("server error: " + (e.is_object() ? str_field(e, "message") : std::string("unknown")));
  }
  if (resp.type != static_cast<std::uint8_t>(proto::Type::EnrollResp)) return fail("unexpected response frame");

  std::string agent_id, cert_pem, ca_pem;
  if (!validate_response(resp.payload, kc.key_pem, *pin, agent_id, cert_pem, ca_pem, err)) return fail(err);
  auto sent_key = response_link_key(resp.payload);
  if (!sent_key) return fail("server sent a malformed link_key");
  if (!sent_key->empty() && !server_pk.empty() && *sent_key != server_pk) {
    return fail("the server link key does not match --server-key");
  }
  /* Over 8443 the key is trusted like the CA it came with: the server
     proved it holds the private key of the pinned CA certificate. */
  if (server_pk.empty()) server_pk = *sent_key;

  try {
    fs::write_file_atomic(fs::join(dir, "agent.key"), kc.key_pem, 0600);
    fs::write_file_atomic(fs::join(dir, "agent.crt"), cert_pem, 0644);
    fs::write_file_atomic(fs::join(dir, "ca.pem"), ca_pem, 0644);
    json st = json::object();
    if (ep) st["server"] = ep->str();
    if (url) st["ws_url"] = url->str();
    st["agent_id"] = agent_id;
    st["enrolled_at"] = now_iso();
    if (!server_pk.empty()) st["server_link_key"] = esc::format_key(server_pk);
    fs::write_file_atomic(state_file, st.dump(2) + "\n", 0600);
  } catch (const std::exception& e) {
    return fail(std::string("write state: ") + e.what());
  }
  /* PLAN 14.23 D283: the command key the broker checks commands with.
     A new enrollment forgets the old key and the ids already run (a new
     server numbers its commands from 1 again). */
  {
    const std::string broker = fs::join(dir, "broker");
    (void)::unlink(fs::join(broker, "keys.json").c_str());
    (void)::unlink(fs::join(broker, "ledger.json").c_str());
    json r = json::parse(resp.payload, nullptr, false);
    const std::string ck = r.is_object() ? str_field(r, "command_key") : std::string();
    const std::string sig = r.is_object() ? str_field(r, "command_key_sig") : std::string();
    if (!ck.empty()) {
      auto raw = esc::parse_key(ck);
      std::string kerr;
      if (!raw || (!server_pk.empty() && !privsep::check_command_key(server_pk, *raw, sig))) {
        std::printf("warning: the server's command key is not signed by its link key; host actions stay refused\n");
      } else if (!privsep::KeyStore(fs::join(broker, "keys.json")).store_from_enroll(ck, sig, kerr)) {
        std::printf("warning: cannot store the server command key: %s\n", kerr.c_str());
      }
    } else {
      std::printf("note: this server does not sign commands; host actions and setters are refused until it does\n");
    }
  }
  /* --transport tls leaves the config alone (ws_url is kept in
     enrollment.json); a WebSocket enrollment sets wss, auto sets auto. */
  std::string new_transport;
  if (opts.transport == "auto") new_transport = "auto";
  else if (opts.transport == "wss" || (opts.transport.empty() && over_ws)) new_transport = "wss";
  if (!new_transport.empty() && url && (cfg.transport != new_transport || cfg.ws_url != url->str())) {
    if (!set_config_transport(config_path, new_transport, url->str(), err)) {
      return fail("enrolled as agent " + agent_id + ", but " + config_path + " was not updated (" + err +
                  "); set \"transport\": \"" + new_transport + "\" and \"ws_url\": \"" + url->str() + "\" there");
    }
    std::printf("set transport %s and ws_url %s in %s\n", new_transport.c_str(), url->str().c_str(),
                config_path.c_str());
  }

  std::printf("enrolled as agent %s with %s\n", agent_id.c_str(), where.c_str());
  const std::string status = response_status(resp.payload);
  if (status == "active") {
    std::printf("the agent is approved and starts reporting once it runs\n");
  } else if (status == "pending") {
    std::printf("the agent stays pending until an administrator approves it (Agents page, or: eclipse agents approve %s)\n",
                agent_id.c_str());
  } else {
    std::printf("the agent stays pending until an administrator approves it, unless the token auto-approves\n");
  }
  /* install-agent.sh sets ECLIPSE_INSTALLER and starts the service itself. */
  if (std::getenv("ECLIPSE_INSTALLER") == nullptr) {
    std::printf("start the service with: systemctl enable --now eclipse-agent\n");
  }
  return 0;
}

std::optional<Identity> load_identity(const Config& cfg, std::string& err) {
  const std::string state_file = fs::join(cfg.state_dir, "enrollment.json");
  auto text = fs::read_file(state_file, 65536);
  if (!text) {
    err = "not enrolled (" + state_file +
          " missing); run: eclipse-agent enroll --server HOST:PORT (or --ws-url wss://HOST/agent --server-key KEY)"
          " --token TOKEN --ca-fingerprint SHA256:HEX";
    return std::nullopt;
  }
  json j = json::parse(*text, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    err = state_file + " is not valid JSON";
    return std::nullopt;
  }
  Identity id;
  id.state_file = state_file;
  id.agent_id = str_field(j, "agent_id");
  if (!is_hex32(id.agent_id)) {
    err = state_file + " has no valid agent_id";
    return std::nullopt;
  }
  const std::string server = cfg.server.empty() ? str_field(j, "server") : cfg.server;
  if (!server.empty()) {
    auto ep = parse_endpoint(server);
    if (!ep) {
      err = "invalid server address \"" + server + "\" in config or " + state_file;
      return std::nullopt;
    }
    id.server = *ep;
    id.has_server = true;
  }
  id.ws_url = cfg.ws_url.empty() ? str_field(j, "ws_url") : cfg.ws_url;
  if (!id.ws_url.empty() && !ws::parse_url(id.ws_url)) {
    err = "invalid ws_url \"" + id.ws_url + "\" in " + state_file;
    return std::nullopt;
  }
  if (const std::string k = str_field(j, "server_link_key"); !k.empty()) {
    auto raw = esc::parse_key(k);
    if (!raw) {
      err = state_file + " has a malformed server_link_key";
      return std::nullopt;
    }
    id.server_link_key = *raw;
  }
  id.ca_file = fs::join(cfg.state_dir, "ca.pem");
  id.cert_file = fs::join(cfg.state_dir, "agent.crt");
  id.key_file = fs::join(cfg.state_dir, "agent.key");
  for (const auto* f : {&id.ca_file, &id.cert_file, &id.key_file}) {
    if (!fs::exists(*f)) {
      err = *f + " missing; enroll again with --force";
      return std::nullopt;
    }
  }
  std::string kerr;
  if (auto k = esc::LinkKey::load_or_create(fs::join(cfg.state_dir, "link.key"), kerr)) {
    id.link_key = std::move(*k);
  } else {
    log::warn("agent link key: ", kerr, "; the WebSocket transport cannot be used");
  }

  if (cfg.transport == "tls" && !id.has_server) {
    err = "no server address in config or " + state_file +
          " (the agent was enrolled through the WebSocket; set \"transport\": \"wss\" or add \"server\")";
    return std::nullopt;
  }
  if (cfg.transport == "wss" && !transport_usable(id, Transport::Wss)) {
    if (id.ws_url.empty()) {
      err = "transport wss needs \"ws_url\" in the config";
    } else if (id.server_link_key.empty()) {
      err = "no server link key pinned in " + state_file +
            "; connect once over port 8443 (transport tls or auto) or enroll again with --ws-url and --server-key";
    } else {
      err = "the agent link key is missing, so the WebSocket transport cannot be used";
    }
    return std::nullopt;
  }
  if (cfg.transport == "auto" && !id.has_server && !transport_usable(id, Transport::Wss)) {
    err = "neither transport can be used: no server address, and no ws_url with a pinned server link key";
    return std::nullopt;
  }
  return id;
}

int forget(const Config& cfg) {
  std::string err;
  auto id = load_identity(cfg, err);
  if (!id) {
    (void)std::fprintf(stderr, "forget: %s\n", err.c_str());
    return 1;
  }
  std::vector<Transport> order;
  if (cfg.transport != "wss" && transport_usable(*id, Transport::Tls)) order.push_back(Transport::Tls);
  if (cfg.transport != "tls" && transport_usable(*id, Transport::Wss)) order.push_back(Transport::Wss);
  std::unique_ptr<Link> conn;
  for (Transport t : order) {
    conn = connect_link(*id, cfg, t, kEnrollTimeoutMs, err);
    if (conn) break;
    (void)std::fprintf(stderr, "forget: connect over %s: %s\n", transport_name(t), err.c_str());
  }
  if (!conn) return 1;
  json req = {{"reason", "agent removed from the host"}};
  if (!conn->send_blocking(proto::encode(proto::kChanControl, proto::Type::Forget, req.dump()), kEnrollTimeoutMs)) {
    (void)std::fprintf(stderr, "forget: send: %s\n", conn->error().c_str());
    return 1;
  }
  proto::FrameReader reader;
  proto::Frame resp;
  if (!conn->recv_frame_blocking(reader, resp, kEnrollTimeoutMs)) {
    (void)std::fprintf(stderr, "forget: read: %s\n", conn->error().c_str());
    return 1;
  }
  conn->shutdown();
  json j = json::parse(resp.payload, nullptr, false);
  if (resp.type == static_cast<std::uint8_t>(proto::Type::ForgetAck)) {
    (void)std::printf("the server marked agent %s removed\n", id->agent_id.c_str());
    return 0;
  }
  if (resp.type == static_cast<std::uint8_t>(proto::Type::Error)) {
    (void)std::fprintf(stderr, "forget: server error: %s\n", j.is_object() ? str_field(j, "message").c_str() : "unknown");
    return 1;
  }
  (void)std::fprintf(stderr, "forget: unexpected response frame\n");
  return 1;
}

}
