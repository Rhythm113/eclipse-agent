/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Package inventory (Phase 7, part C; other distributions in Phase 22d).
 * Reads the host's package database and publishes the installed packages
 * as the "packages" inventory section:
 *
 *   {"format": "dpkg", "digest": "<sha256 of the list>", "count": N,
 *    "list": [[name, version, arch], ...]}
 *
 * format is dpkg (/var/lib/dpkg/status), rpm (rpm -qa, any rpmdb
 * backend), apk (/lib/apk/db/installed) or pacman (/var/lib/pacman/local),
 * and "unknown" with an empty list on a host with none of them. The
 * database is read again only when its files change. The server matches
 * the list against the Ubuntu CVE feed. Because the list
 * is large, the session sends it only in the first inventory of a
 * connection and when the digest changes; other inventories carry the
 * digest and count alone.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"

namespace eclipse::collectors {

/* rpm -qa's query format; the broker's run table matches it (D314). */
inline constexpr const char* kRpmQueryFormat = "%{NAME}\\t%{EPOCH}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n";

struct Package {
  std::string name;
  std::string version;
  std::string arch;
};

/* Installed packages of a dpkg status file, sorted by name and arch.
   Entries whose Status is not "... installed" are skipped. */
std::vector<Package> parse_dpkg_status(std::string_view text, std::size_t max = 20000);

/* rpm -qa --qf with kRpmQueryFormat: name TAB epoch:version-release TAB
   arch per line. An epoch of "(none)" is dropped, and gpg-pubkey entries
   (imported keys, not packages) are skipped. */
std::vector<Package> parse_rpm_qa(std::string_view text, std::size_t max = 20000);

/* apk's installed database: stanzas split by blank lines, P: name,
   V: version, A: arch. */
std::vector<Package> parse_apk_installed(std::string_view text, std::size_t max = 20000);

/* One pacman local/NAME-VERSION/desc file: %NAME%, %VERSION% and %ARCH%
   headers, each followed by its value on the next line. */
std::optional<Package> parse_pacman_desc(std::string_view text);

/* Lower case hex sha256 of the canonical list text. */
std::string packages_digest(const std::vector<Package>& pkgs);

class PackagesCollector : public Collector {
 public:
  PackagesCollector(PackagesOptions opt, std::string root = "");
  const char* name() const override { return "packages"; }
  std::int64_t interval_ms() const override { return static_cast<std::int64_t>(opt_.interval_sec) * 1000; }
  bool stretchable() const override { return true; }
  std::int64_t first_delay_ms() const override { return 3000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

 private:
  PackagesOptions opt_;
  std::string root_;
  std::string format_;   /* dpkg, rpm, apk, pacman or unknown; set on the first tick */
  std::string rpm_;      /* rpm binary when format_ is rpm */
  std::string sig_;      /* mtimes and sizes of the database files last read */
  std::string digest_;

  std::string signature() const;
  std::optional<std::vector<Package>> read_list();
};

}
