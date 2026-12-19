/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Endpoint, fingerprint, backoff, interval and enrollment response tests.
 */

#include <algorithm>
#include <limits>
#include <vector>

#include <nlohmann/json.hpp>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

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

namespace {

/* A certificate for the key in key_pem, valid from now + from_s to now +
   to_s (seconds), signed by that key. */
std::string cert_for(const std::string& key_pem, long from_s, long to_s) {
  BIO* kb = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
  EVP_PKEY* key = kb ? PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr) : nullptr;
  if (kb) BIO_free(kb);
  X509* x = X509_new();
  std::string out;
  if (key && x) {
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), from_s);
    X509_gmtime_adj(X509_getm_notAfter(x), to_s);
    X509_set_pubkey(x, key);
    /* A name of its own: OpenSSL 4.0 returns the certificate's as const. */
    X509_NAME* n = X509_NAME_new();
    if (n) {
      X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("host-1"), -1, -1, 0);
      X509_set_subject_name(x, n);
      X509_set_issuer_name(x, n);
      X509_NAME_free(n);
    }
    const EVP_MD* md = EVP_PKEY_id(key) == EVP_PKEY_ED25519 ? nullptr : EVP_sha256();
    BIO* ob = BIO_new(BIO_s_mem());
    if (ob && X509_sign(x, key, md) > 0 && PEM_write_bio_X509(ob, x) == 1) {
      char* p = nullptr;
      const long len = BIO_get_mem_data(ob, &p);
      if (p && len > 0) out.assign(p, static_cast<std::size_t>(len));
    }
    if (ob) BIO_free(ob);
  }
  if (x) X509_free(x);
  if (key) EVP_PKEY_free(key);
  return out;
}

}

TEST_CASE("pki: a certificate past its end is refused, one not yet started is taken") {
  auto kc = pki::generate_key_and_csr("host-1");
  std::string err;
  const auto valid = cert_for(kc.key_pem, -3600, 3600);
  const auto expired = cert_for(kc.key_pem, -7200, -3600);
  const auto ahead = cert_for(kc.key_pem, 600, 7200);
  CHECK(!valid.empty() && !expired.empty() && !ahead.empty());
  if (valid.empty() || expired.empty() || ahead.empty()) return;
  CHECK(pki::cert_matches_key(valid, kc.key_pem, err));
  err.clear();
  CHECK(!pki::cert_matches_key(expired, kc.key_pem, err));
  CHECK_EQ(err, std::string("certificate is already expired"));
  /* This host's clock may be behind the server's: only the end counts. */
  err.clear();
  CHECK(pki::cert_matches_key(ahead, kc.key_pem, err));
  /* A certificate for another key is refused before its times are read. */
  auto other = pki::generate_key_and_csr("host-2");
  err.clear();
  CHECK(!pki::cert_matches_key(cert_for(other.key_pem, -3600, 3600), kc.key_pem, err));
  CHECK_EQ(err, std::string("certificate does not match the generated key"));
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

TEST_CASE("session: loop wait, every combination of a boundary grid") {
  /* docs/research/phase26-proofs.md P2. Over every combination of the
     offsets below (deadlines before, at and after now, around the 50 ms
     restart floor and the 2000 ms beat):
     W1 0 <= w <= kLoopMaxMs;
     W2 the loop is never late: w is at most each bound;
     W3 it never wakes early: w equals the smallest bound (or the beat);
     W4 no busy loop: when every deadline is after now, w >= 1. */
  const std::int64_t now = 1000000000;
  const std::int64_t M = std::numeric_limits<std::int64_t>::max();
  const std::vector<std::int64_t> off{-100000, -1, 0, 1, 49, 50, 51, 99, 100, 101, 1999, 2000, 2001, 100000};
  std::vector<std::int64_t> dues{M};
  for (auto o : off) dues.push_back(now + o);
  std::uint64_t cases = 0, w1 = 0, w2 = 0, w3 = 0, w4 = 0;
  for (auto d : off)
    for (auto s : off)
      for (int net = 0; net < 3; ++net) /* up, lost but alive, down */
        for (auto ns : off)
          for (auto cd : dues)
            for (auto bd : dues) {
              LoopClock c;
              c.now = now;
              c.next_drain = now + d;
              c.next_status = now + s;
              c.net_up = net == 0;
              c.net_alive = net == 1;
              c.net_next_start = now + ns;
              c.collect_due = cd;
              c.bpf_due = bd;
              const std::int64_t w = loop_wait(c);
              ++cases;
              std::vector<std::int64_t> bound{kLoopMaxMs, std::max<std::int64_t>(0, std::min(d, s))};
              if (net == 1) bound.push_back(kLoopReapMs);
              if (net == 2) bound.push_back(std::max<std::int64_t>(0, ns));
              for (auto due : {cd, bd})
                if (due != M) bound.push_back(std::max<std::int64_t>(kLoopRestartMinMs, due - now));
              if (w < 0 || w > kLoopMaxMs) ++w1;
              for (auto b : bound)
                if (w > b) ++w2;
              if (w != *std::min_element(bound.begin(), bound.end())) ++w3;
              const bool all_later = d > 0 && s > 0 && (net != 2 || ns > 0) && (cd == M || cd > now) &&
                                     (bd == M || bd > now);
              if (all_later && w < 1) ++w4;
            }
  CHECK(cases > 1000000);
  CHECK_EQ(w1, 0u);
  CHECK_EQ(w2, 0u);
  CHECK_EQ(w3, 0u);
  CHECK_EQ(w4, 0u);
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
