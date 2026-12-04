/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Endpoint, fingerprint, backoff, interval and enrollment response tests.
 */

#include <nlohmann/json.hpp>

#include "check.hpp"
#include "enroll/enroll.hpp"
#include "transport/endpoint.hpp"
#include "transport/pki.hpp"
#include "transport/session.hpp"

using namespace eclipse;

TEST_CASE("endpoint: forms") {
  auto a = parse_endpoint("soc.example.net:9000");
  CHECK(a && a->host == "soc.example.net" && a->port == "9000");
  auto b = parse_endpoint("10.0.0.5");
  CHECK(b && b->host == "10.0.0.5" && b->port == "8443");
  auto c = parse_endpoint("[2001:db8::1]:8443");
  CHECK(c && c->host == "2001:db8::1" && c->port == "8443");
  if (c) CHECK_EQ(c->str(), std::string("[2001:db8::1]:8443"));
  CHECK(!parse_endpoint(""));
  CHECK(!parse_endpoint("host:0"));
  CHECK(!parse_endpoint("host:70000"));
  CHECK(!parse_endpoint("ho st:1"));
  CHECK(!parse_endpoint("[::1"));
  CHECK(is_ip_literal("127.0.0.1"));
  CHECK(is_ip_literal("::1"));
  CHECK(!is_ip_literal("localhost"));
}

TEST_CASE("pki: fingerprint parsing") {
  const std::string hex = "07bef430a29d28a31fc581845977f18ba77aa50df91a5eb6b2d553ea0e6136a5";
  CHECK_EQ(pki::parse_fingerprint("SHA256:" + hex).value_or(""), hex);
  CHECK_EQ(pki::parse_fingerprint("sha256:07:BE:F4:30:a29d28a31fc581845977f18ba77aa50df91a5eb6b2d553ea0e6136a5").value_or(""), hex);
  CHECK(!pki::parse_fingerprint(hex));
  CHECK(!pki::parse_fingerprint("SHA256:" + hex.substr(2)));
  CHECK(!pki::parse_fingerprint("SHA256:" + hex.substr(1) + "g"));
}

TEST_CASE("pki: key, csr and mismatched cert") {
  auto kc = pki::generate_key_and_csr("host-1");
  CHECK(kc.key_pem.find("PRIVATE KEY") != std::string::npos);
  CHECK(kc.csr_pem.find("CERTIFICATE REQUEST") != std::string::npos);
  std::string err;
  CHECK(!pki::cert_matches_key("not a cert", kc.key_pem, err));
  CHECK(!err.empty());
  CHECK(!pki::fingerprint_pem("garbage"));
}

TEST_CASE("session: backoff") {
  CHECK_EQ(backoff_ms(0, 0.0), 1000);
  CHECK_EQ(backoff_ms(1, 0.0), 2000);
  CHECK_EQ(backoff_ms(5, 0.0), 32000);
  CHECK_EQ(backoff_ms(6, 0.0), 60000);
  CHECK_EQ(backoff_ms(400, 0.0), 60000);
  CHECK_EQ(backoff_ms(-3, 0.0), 1000);
  CHECK(backoff_ms(6, 0.99) <= 75000);
  CHECK(backoff_ms(6, 0.99) > 60000);
  CHECK(backoff_ms(0, 5.0) < 1250);
}

TEST_CASE("session: interval clamping") {
  auto d = clamp_intervals(0, 0, 0);
  CHECK_EQ(d.heartbeat_ms, 30000);
  CHECK_EQ(d.metrics_ms, 10000);
  auto lo = clamp_intervals(1, -5, 2);
  CHECK_EQ(lo.heartbeat_ms, 5000);
  CHECK_EQ(lo.metrics_ms, 10000);
  CHECK_EQ(lo.inventory_ms, 60000);
  auto hi = clamp_intervals(100000, 100000, 1000000);
  CHECK_EQ(hi.heartbeat_ms, 300000);
  CHECK_EQ(hi.metrics_ms, 3600000);
  CHECK_EQ(hi.inventory_ms, 86400000);
}

TEST_CASE("enroll: response validation refusals") {
  auto kc = pki::generate_key_and_csr("host-1");
  std::string id, cert, ca, err;
  const std::string pin(64, 'a');
  CHECK(!enroll::validate_response("nope", kc.key_pem, pin, id, cert, ca, err));
  CHECK(!enroll::validate_response(R"({"ok":false,"error":"token expired"})", kc.key_pem, pin, id, cert, ca, err));
  CHECK(err.find("token expired") != std::string::npos);
  CHECK(!enroll::validate_response(R"({"ok":true,"agent_id":"XYZ"})", kc.key_pem, pin, id, cert, ca, err));
  CHECK(!enroll::validate_response(R"({"ok":true,"agent_id":"0123456789abcdef0123456789abcdef","cert_pem":"x"})",
                                   kc.key_pem, pin, id, cert, ca, err));
}

TEST_CASE("enroll: response status") {
  CHECK_EQ(enroll::response_status(R"({"ok":true,"status":"active"})"), std::string("active"));
  CHECK_EQ(enroll::response_status(R"({"ok":true,"status":"pending"})"), std::string("pending"));
  CHECK_EQ(enroll::response_status(R"({"ok":true})"), std::string());
  CHECK_EQ(enroll::response_status(R"({"ok":true,"status":"rejected"})"), std::string());
  CHECK_EQ(enroll::response_status(R"({"ok":true,"status":7})"), std::string());
  CHECK_EQ(enroll::response_status("nope"), std::string());
}
