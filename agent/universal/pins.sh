: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Source pins of the universal agent build (PLAN 13.5, D95): crosstool-NG
 * and the libraries linked statically into every universal binary. One
 * NAME=value per line, no spaces, no quotes, so sh, bash and the Dockerfile
 * can read it. NAME_URL is where fetch.sh downloads from, NAME_SHA256 the
 * digest every build checks before using the file. The toolchain sources
 * crosstool-NG itself needs (GCC, binutils, glibc, musl, Linux headers,
 * gmp, mpfr, mpc, isl) are pinned in toolchain.sha256 next to this file.
 * NFPM is the package builder of package.sh (Phase 22b), a static
 * linux/amd64 binary run in the packing container; its digest is the one
 * in that release's checksums.txt.
 * Change a pin in its own commit, together with its digest.
 */
HEADER
SOURCES=CTNG,ZLIB,ELFUTILS,OPENSSL,LIBSSH,SODIUM,LIBBPF,JSON,NFPM
CTNG_VERSION=1.29.0
CTNG_URL=https://github.com/crosstool-ng/crosstool-ng/releases/download/crosstool-ng-1.29.0/crosstool-ng-1.29.0.tar.xz
CTNG_SHA256=1e0c5efcf2af674993b74a1783fe78727c8d34b500ebab07eb1bb0a45c8fcc87
ZLIB_VERSION=1.3.2
ZLIB_URL=https://github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz
ZLIB_SHA256=bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16
ELFUTILS_VERSION=0.197
ELFUTILS_URL=https://sourceware.org/elfutils/ftp/0.197/elfutils-0.197.tar.bz2
ELFUTILS_SHA256=1fdf525f22dcf796d99a99ba3ea00a1f7b1ae5421bc62e8443a708920b99b904
OPENSSL_VERSION=3.5.9
OPENSSL_URL=https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz
OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
LIBSSH_VERSION=0.11.5
LIBSSH_URL=https://www.libssh.org/files/0.11/libssh-0.11.5.tar.xz
LIBSSH_SHA256=6898ba9dd836d618b71dc7a4bb786a502c173cef5cafbf20fe5e0567ba4ea30c
SODIUM_VERSION=1.0.22
SODIUM_URL=https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz
SODIUM_SHA256=adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
LIBBPF_VERSION=1.8.0
LIBBPF_URL=https://github.com/libbpf/libbpf/archive/refs/tags/v1.8.0.tar.gz
LIBBPF_FILE=libbpf-1.8.0.tar.gz
LIBBPF_SHA256=b7a1e685f90f6a63ead0dd85d053694b222975da8d09c1a966041cff6f0055ff
JSON_VERSION=3.11.3
JSON_URL=https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
JSON_FILE=nlohmann-json-3.11.3.tar.xz
JSON_SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
NFPM_VERSION=2.48.0
NFPM_URL=https://github.com/goreleaser/nfpm/releases/download/v2.48.0/nfpm_2.48.0_Linux_x86_64.tar.gz
NFPM_SHA256=6d7f9a28b2f397934403950fcbba83f598b08d02edbe79a0815b3b4897341750
