/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for what the agent reads from the server and the network
 * outside the frame layer: the enrollment response, command arguments
 * of master.set (argon2id hash, Ed25519 sign key and proof), server endpoints and pinned
 * fingerprints from the config, and the TERM value of an emergency
 * shell. The first byte picks the mode.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "enroll/enroll.hpp"
#include "fuzz.hpp"
#include "ssh/master.hpp"
#include "ssh/shell.hpp"
#include "transport/endpoint.hpp"
#include "transport/pki.hpp"
#include "transport/session.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse;
  fuzz::Input in(data, size);
  const auto mode = in.u8() % 5;
  const std::string text = fuzz::own(in.rest());

  switch (mode) {
    case 0: {
      std::string id, cert, ca, err;
      (void)enroll::validate_response(text, "", "00", id, cert, ca, err);
      break;
    }
    case 1: {
      auto j = nlohmann::json::parse(text, nullptr, false);
      if (!j.is_object()) break;
      auto num = [&](const char* k) {
        auto it = j.find(k);
        return it != j.end() && it->is_number_integer() ? it->get<int>() : 0;
      };
      auto iv = clamp_intervals(num("heartbeat_sec"), num("metrics_sec"), num("inventory_sec"));
      if (iv.heartbeat_ms < 5000 || iv.metrics_ms < 1000 || iv.inventory_ms < 60000) __builtin_trap();
      auto args = j.find("args");
      if (args == j.end() || !args->is_object()) break;
      auto hash = args->find("hash");
      auto sign = args->find("sign_key");
      auto proof = args->find("proof");
      if (hash == args->end() || !hash->is_string()) break;
      auto h = ssh::parse_hash(hash->get<std::string>());
      std::string why;
      if (h) (void)ssh::acceptable(*h, why);
      if (sign == args->end() || !sign->is_string()) break;
      const std::string sk = sign->get<std::string>();
      (void)ssh::parse_sign_key(sk);
      if (proof != args->end() && proof->is_string()) {
        /* The agent checks against its stored key; the fuzzed key stands
           in for both the stored and the new one. */
        (void)ssh::check_proof(sk, "0123456789abcdef0123456789abcdef", hash->get<std::string>(), sk,
                               proof->get<std::string>());
      }
      break;
    }
    case 2: {
      auto h = ssh::parse_hash(text);
      std::string why;
      if (h) (void)ssh::acceptable(*h, why);
      if (auto raw = ssh::b64_decode(text)) {
        auto again = ssh::b64_decode(ssh::b64_encode(*raw));
        if (!again || *again != *raw) __builtin_trap();
      }
      break;
    }
    case 3:
      if (auto e = parse_endpoint(text)) (void)is_ip_literal(e->host);
      (void)pki::parse_fingerprint(text);
      break;
    default:
      (void)ssh::sanitize_term(text);
      (void)pki::fingerprint_pem(text);
      break;
  }
  return 0;
}
