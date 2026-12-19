/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * PKI helper implementation.
 */

#include "transport/pki.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <ctime>
#include <memory>
#include <stdexcept>

namespace eclipse::pki {

namespace {

struct BioFree {
  void operator()(BIO* b) const { BIO_free(b); }
};
struct X509Free {
  void operator()(X509* x) const { X509_free(x); }
};
struct PkeyFree {
  void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
struct ReqFree {
  void operator()(X509_REQ* r) const { X509_REQ_free(r); }
};

using BioPtr = std::unique_ptr<BIO, BioFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using ReqPtr = std::unique_ptr<X509_REQ, ReqFree>;

std::string bio_string(BIO* b) {
  char* data = nullptr;
  long n = BIO_get_mem_data(b, &data);
  if (n <= 0 || data == nullptr) return {};
  return std::string(data, static_cast<std::size_t>(n));
}

X509Ptr parse_cert(const std::string& pem) {
  BioPtr b(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!b) return nullptr;
  return X509Ptr(PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr));
}

PkeyPtr parse_key(const std::string& pem) {
  BioPtr b(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!b) return nullptr;
  return PkeyPtr(PEM_read_bio_PrivateKey(b.get(), nullptr, nullptr, nullptr));
}

[[noreturn]] void fail(const std::string& what) { throw std::runtime_error(what + ": " + openssl_errors()); }

}

std::string openssl_errors() {
  std::string out;
  char buf[256];
  unsigned long e;
  while ((e = ERR_get_error()) != 0) {
    ERR_error_string_n(e, buf, sizeof buf);
    if (!out.empty()) out += "; ";
    out += buf;
  }
  return out.empty() ? "no OpenSSL error recorded" : out;
}

std::optional<std::string> parse_fingerprint(std::string_view text) {
  constexpr std::string_view prefix = "SHA256:";
  if (text.size() < prefix.size()) return std::nullopt;
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    char c = text[i];
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    if (c != prefix[i]) return std::nullopt;
  }
  std::string hex;
  for (char c : text.substr(prefix.size())) {
    if (c == ':') continue;
    if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return std::nullopt;
    hex += c;
  }
  if (hex.size() != 64) return std::nullopt;
  return hex;
}

std::string fingerprint(X509* cert) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (X509_digest(cert, EVP_sha256(), md, &len) != 1) return {};
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(std::size_t{len} * 2);
  for (unsigned i = 0; i < len; ++i) {
    out += digits[md[i] >> 4];
    out += digits[md[i] & 0x0F];
  }
  return out;
}

std::optional<std::string> fingerprint_pem(const std::string& pem) {
  auto cert = parse_cert(pem);
  if (!cert) {
    ERR_clear_error();
    return std::nullopt;
  }
  return fingerprint(cert.get());
}

KeyAndCsr generate_key_and_csr(const std::string& common_name) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  PkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
#else
  /* OpenSSL 1.1 (the Ubuntu 18.04 build) has no EVP_PKEY_Q_keygen. */
  PkeyPtr key;
  {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY* raw = nullptr;
    if (kctx && EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) == 1 &&
        EVP_PKEY_CTX_set_ec_param_enc(kctx, OPENSSL_EC_NAMED_CURVE) == 1 && EVP_PKEY_keygen(kctx, &raw) == 1) {
      key.reset(raw);
    }
    EVP_PKEY_CTX_free(kctx);
  }
#endif
  if (!key) fail("generate EC P-256 key");

  ReqPtr req(X509_REQ_new());
  if (!req || X509_REQ_set_version(req.get(), 0) != 1) fail("create CSR");
  /*
   * The subject is built on its own and copied in: OpenSSL 4 returns the
   * request's own name as const, so it can no longer be changed in place.
   */
  std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
  if (!name ||
      X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_UTF8,
                                 reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0) != 1 ||
      X509_REQ_set_subject_name(req.get(), name.get()) != 1) {
    fail("set CSR subject");
  }
  if (X509_REQ_set_pubkey(req.get(), key.get()) != 1) fail("set CSR key");
  if (X509_REQ_sign(req.get(), key.get(), EVP_sha256()) <= 0) fail("sign CSR");

  BioPtr kb(BIO_new(BIO_s_mem()));
  BioPtr rb(BIO_new(BIO_s_mem()));
  if (!kb || !rb) fail("allocate BIO");
  if (PEM_write_bio_PrivateKey(kb.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) fail("encode key");
  if (PEM_write_bio_X509_REQ(rb.get(), req.get()) != 1) fail("encode CSR");

  return KeyAndCsr{bio_string(kb.get()), bio_string(rb.get())};
}

bool cert_matches_key(const std::string& cert_pem, const std::string& key_pem, std::string& err) {
  auto cert = parse_cert(cert_pem);
  if (!cert) {
    err = "certificate does not parse: " + openssl_errors();
    return false;
  }
  auto key = parse_key(key_pem);
  if (!key) {
    err = "private key does not parse: " + openssl_errors();
    return false;
  }
  if (X509_check_private_key(cert.get(), key.get()) != 1) {
    err = "certificate does not match the generated key";
    ERR_clear_error();
    return false;
  }
  /* Only the end of the validity is checked: a certificate whose start is a
     little ahead of this host's clock is still taken. ASN1_TIME_cmp_time_t
     returns 1 only when notAfter is later than now (-2 on a bad time); it
     replaces X509_cmp_current_time, deprecated in OpenSSL 4.0. */
  if (ASN1_TIME_cmp_time_t(X509_get0_notAfter(cert.get()), std::time(nullptr)) != 1) {
    err = "certificate is already expired";
    return false;
  }
  return true;
}

}
