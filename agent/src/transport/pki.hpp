/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Key, CSR and certificate helpers on top of OpenSSL 3.
 */

#pragma once

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/types.h>
#else
#include <openssl/ossl_typ.h>
#endif

#include <optional>
#include <string>
#include <string_view>

namespace eclipse::pki {

/* "SHA256:<64 hex>" (colons inside the hex allowed) to lowercase hex. */
std::optional<std::string> parse_fingerprint(std::string_view text);

/* Lowercase hex SHA-256 over the DER encoding of a certificate. */
std::string fingerprint(X509* cert);

/* Same, for the first certificate in a PEM string. nullopt if unparsable. */
std::optional<std::string> fingerprint_pem(const std::string& pem);

struct KeyAndCsr {
  std::string key_pem;
  std::string csr_pem;
};

/* Generates an EC P-256 key and a SHA-256 signed CSR with CN = common_name.
   Throws std::runtime_error. */
KeyAndCsr generate_key_and_csr(const std::string& common_name);

/* True if cert_pem parses, is not expired, and holds the public half of
   key_pem. */
bool cert_matches_key(const std::string& cert_pem, const std::string& key_pem, std::string& err);

/* Drains the OpenSSL error queue into one string. */
std::string openssl_errors();

}
