/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * One-time enrollment (docs/PROTOCOL.md section 4.1) and loading of the
 * resulting identity from the state directory.
 *
 * State directory layout (0700):
 *   ca.pem           server CA, the only trust anchor for sessions (0644)
 *   agent.key        EC P-256 private key (0600)
 *   agent.crt        client certificate signed by the server CA (0644)
 *   link.key         the agent link key, a 32 byte Ed25519 seed (0600),
 *                    made at enrollment or on the first start after it
 *   enrollment.json  {server, ws_url, agent_id, enrolled_at,
 *                    server_link_key} (0600); server is missing after an
 *                    enrollment through the WebSocket only, ws_url after
 *                    one through port 8443 without --ws-url,
 *                    server_link_key when the server did not send one yet
 */

#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "core/config.hpp"
#include "transport/endpoint.hpp"
#include "transport/esc.hpp"
#include "transport/link.hpp"

namespace eclipse::enroll {

struct Options {
  std::string server;     /* host:port, enrollment through port 8443 */
  std::string ws_url;     /* or wss://HOST/agent ... */
  std::string server_key; /* ... with the server link key, ed25519:BASE64 */
  /* --transport: empty (exactly one of server and ws_url), "tls", "wss"
     or "auto", see enroll_order. */
  std::string transport;
  std::string token;
  std::string ca_fingerprint;
  std::string config_path;
  bool force = false;
};

struct Identity {
  std::string agent_id;
  Endpoint server;
  bool has_server = false; /* server is set (port 8443 usable) */
  std::string ws_url;      /* empty: the WebSocket is not usable */
  std::string server_link_key; /* pinned, 32 raw bytes; empty when none yet */
  esc::LinkKey link_key;       /* empty pk when link.key could not be made */
  std::string ca_file;
  std::string cert_file;
  std::string key_file;
  std::string state_file; /* enrollment.json */
};

enum class Transport { Tls, Wss };

const char* transport_name(Transport t);

/* The transports enroll tries, in order, for the flags in o; empty with
   err when the combination is not allowed:
     (none)  --server, or --ws-url with --server-key (not both)   one try
     tls     --server; --ws-url and --server-key are optional     8443
     wss     --ws-url and --server-key, no --server               WebSocket
     auto    --server, --ws-url and --server-key                  8443, and
             the WebSocket when 8443 cannot be reached
   The flags' values are not parsed here. */
std::vector<Transport> enroll_order(const Options& o, std::string& err);

/* True when id holds what t needs: a server address for Tls, a ws_url, a
   pinned server link key and the agent's link key for Wss. */
bool transport_usable(const Identity& id, Transport t);

/* Runs enrollment and prints the outcome. Returns a process exit code. */
int run(const Options& opts);

/* Reads the identity written by run(). The config "server" and "ws_url"
   values, when set, override the ones recorded at enrollment. Makes
   link.key when it is missing (agents enrolled before the WebSocket
   transport). Fails when the configured transport cannot be used. */
std::optional<Identity> load_identity(const Config& cfg, std::string& err);

/* Opens a session link over t: mutual TLS to id.server, or the WebSocket
   with the secure channel in session mode. */
std::unique_ptr<Link> connect_link(const Identity& id, const Config& cfg, Transport t, int timeout_ms,
                                   std::string& err);

/* Pins key (32 raw bytes) as the server link key in enrollment.json and
   in id. Only for a key the server sent over mutual TLS. */
bool pin_server_key(Identity& id, const std::string& key, std::string& err);

/* Sets "transport" (wss or auto) and "ws_url" in the config file at path
   (made when missing). Comments of the old file are not kept; it is saved
   as path.bak first. */
bool set_config_transport(const std::string& path, const std::string& transport, const std::string& ws_url,
                          std::string& err);

/* Asks the server to forget this agent (FORGET, docs/PROTOCOL.md): it is
   marked removed there and its certificate refused from then on. Used by
   install-agent.sh --remove before the package is purged. Returns a
   process exit code. */
int forget(const Config& cfg);

/* Validates an EnrollResp payload against the generated key and the pin.
   Exposed for tests. */
bool validate_response(const std::string& payload, const std::string& key_pem, const std::string& pin_hex,
                       std::string& agent_id, std::string& cert_pem, std::string& ca_pem, std::string& err);

/* The agent's status from an EnrollResp payload: "active" when the token
   approved it, "pending" when an administrator still has to, and empty for
   anything else (older servers do not send it). Exposed for tests. */
std::string response_status(const std::string& payload);

/* The server link key of an EnrollResp or HelloAck payload as 32 raw
   bytes; empty when it has none, nullopt when it is malformed. Exposed
   for tests. */
std::optional<std::string> response_link_key(const std::string& payload);

}
