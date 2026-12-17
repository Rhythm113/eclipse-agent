/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Updates collector: package changes from /var/log/apt/history.log (who
 * ran what, when), pending and security updates from a simulated
 * "apt-get dist-upgrade", the last "apt update" time and whether a
 * reboot is required. The expensive simulation only runs when dpkg or
 * the package lists change, or every interval_sec.
 *
 * Phase 22d: the same section on other package managers, from their
 * cached metadata only (nothing is downloaded):
 *   dnf, yum  check-update; updateinfo for the security ones;
 *             needs-restarting -r for the reboot
 *   zypper    list-updates; list-patches --category security gives the
 *             count of security patches (not which packages);
 *             /run/reboot-needed for the reboot
 *   apk       version -l '<'; Alpine has no security metadata
 *   others    manager "" and an error saying so
 * security_known says whether "security" can be trusted.
 */

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

struct PkgChange {
  std::string name;
  std::string from;
  std::string to;
};

struct AptAction {
  std::string action; /* install, upgrade, remove, purge, downgrade, reinstall */
  std::vector<PkgChange> packages;
};

struct AptTransaction {
  std::int64_t start_ms = 0;
  std::int64_t end_ms = 0;
  std::string commandline;
  std::string requested_by;
  std::vector<AptAction> actions;
};

struct AptHistory {
  std::vector<AptTransaction> transactions;
  std::size_t consumed = 0; /* bytes of complete stanzas */
};

/* Parses complete stanzas (Start-Date ... End-Date). Dates are local time. */
AptHistory parse_apt_history(std::string_view text);

/* "pkg:amd64 (1.0, 1.1), other:amd64 (2.0, automatic)" */
std::vector<PkgChange> parse_apt_packages(std::string_view action, std::string_view list);

struct PendingUpdate {
  std::string name;
  std::string from;
  std::string to;
  bool security = false;
};

/* "Inst" lines of "apt-get -s dist-upgrade". */
std::vector<PendingUpdate> parse_apt_simulation(std::string_view text);

/* dnf or yum check-update -q: "name.arch  [epoch:]version-release  repo".
   A long name wraps onto its own line. Stops at "Obsoleting Packages". */
std::vector<PendingUpdate> parse_dnf_check_update(std::string_view text);

/* Package names in "updateinfo list --security" (dnf 4 and 5) or
   "updateinfo list security" (yum): the NEVRA token of each line. */
std::vector<std::string> parse_dnf_updateinfo(std::string_view text);

/* name of a NEVRA without its arch ("openssl-1:3.0.7-25.el9.x86_64"
   gives "openssl"), "" when it has no version-release. */
std::string nevra_name(std::string_view nevra);

/* zypper list-updates table, columns found by the header. */
std::vector<PendingUpdate> parse_zypper_updates(std::string_view text);

/* Rows of a zypper table (list-patches). */
std::size_t count_zypper_rows(std::string_view text);

/* apk version -l '<': "name-ver-rN < newver". */
std::vector<PendingUpdate> parse_apk_version(std::string_view text);

std::vector<Event> apt_events(const AptTransaction& t);

class UpdatesCollector : public Collector {
 public:
  UpdatesCollector(UpdatesOptions opt, StateStore* state, std::string root = "");
  const char* name() const override { return "updates"; }
  std::int64_t interval_ms() const override { return 60000; }
  bool stretchable() const override { return true; }
  std::int64_t first_delay_ms() const override { return 5000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

 private:
  std::string p(const char* path) const { return root_ + path; }
  void read_history(std::int64_t wall_ms, Sink& sink);
  void check_pending(std::int64_t wall_ms);
  void detect_manager();
  void check_apt();
  void check_dnf();
  void check_zypper();
  void check_apk();
  std::int64_t metadata_mtime() const;
  std::string db_signature() const;

  UpdatesOptions opt_;
  StateStore* state_;
  std::string root_;
  std::string apt_get_ = "/usr/bin/apt-get";
  std::string manager_;      /* apt, dnf, yum, zypper, apk or ""; set on the first tick */
  std::string tool_;         /* its binary */
  bool detected_ = false;
  bool security_known_ = true;
  bool reboot_checked_ = false; /* reboot_ came from needs-restarting */
  bool reboot_ = false;
  std::size_t security_patches_ = 0; /* zypper: security patches, not packages */

  std::string signature_;
  std::int64_t last_check_ = 0;
  std::int64_t checked_at_ = 0;
  std::vector<PendingUpdate> pending_;
  std::string error_;
  nlohmann::json last_change_;
  std::string last_section_sig_;
  bool history_loaded_ = false;
};

}
