/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Package inventory implementation.
 */

#include "collectors/packages.hpp"

#include <dirent.h>
#include <openssl/evp.h>
#include <sys/stat.h>

#include <algorithm>
#include <memory>

#include "collectors/distro.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/process.hpp"

namespace eclipse::collectors {

namespace {

constexpr std::size_t kMaxStatusBytes = 64u << 20;
constexpr std::size_t kMaxListed = 8000;

bool installed(std::string_view status) {
  auto w = words(status);
  return !w.empty() && w.back() == "installed";
}

void sort_packages(std::vector<Package>& out) {
  std::sort(out.begin(), out.end(), [](const Package& a, const Package& b) {
    if (a.name != b.name) return a.name < b.name;
    if (a.arch != b.arch) return a.arch < b.arch;
    return a.version < b.version;
  });
}

std::vector<std::string_view> split_tabs(std::string_view line) {
  std::vector<std::string_view> f;
  std::size_t start = 0;
  while (true) {
    auto tab = line.find('\t', start);
    f.push_back(line.substr(start, tab == std::string_view::npos ? std::string_view::npos : tab - start));
    if (tab == std::string_view::npos) break;
    start = tab + 1;
  }
  return f;
}

/* "mtime:size;" of one path, "-;" when it is missing. */
void stat_into(std::string& sig, const std::string& path) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) {
    sig += "-;";
    return;
  }
  sig += std::to_string(static_cast<long long>(st.st_mtime)) + ":" + std::to_string(static_cast<long long>(st.st_size)) + ";";
}

}

const char* const kRpmQueryFormat = "%{NAME}\\t%{EPOCH}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n";

std::vector<Package> parse_rpm_qa(std::string_view text, std::size_t max) {
  std::vector<Package> out;
  for (auto line : lines(text)) {
    if (out.size() >= max) break;
    auto f = split_tabs(line);
    if (f.size() != 3) continue;
    auto name = fs::trim(f[0]);
    std::string ver = fs::trim(f[1]);
    if (name.empty() || name == "gpg-pubkey") continue;
    if (ver.rfind("(none):", 0) == 0) ver.erase(0, 7);
    if (ver.empty() || ver.front() == '-' || ver.back() == '-') continue;
    auto arch = fs::trim(f[2]);
    if (arch == "(none)") arch.clear();
    out.push_back({printable(name, 128), printable(ver, 128), printable(arch, 32)});
  }
  sort_packages(out);
  return out;
}

std::vector<Package> parse_apk_installed(std::string_view text, std::size_t max) {
  std::vector<Package> out;
  Package cur;
  auto flush = [&]() {
    if (!cur.name.empty() && !cur.version.empty() && out.size() < max) out.push_back(cur);
    cur = Package{};
  };
  for (auto line : lines(text)) {
    if (line.empty()) {
      flush();
      continue;
    }
    if (line.size() < 2 || line[1] != ':') continue;
    auto value = line.substr(2);
    switch (line[0]) {
      case 'P': cur.name = printable(value, 128); break;
      case 'V': cur.version = printable(value, 128); break;
      case 'A': cur.arch = printable(value, 32); break;
      default: break;
    }
  }
  flush();
  sort_packages(out);
  return out;
}

std::optional<Package> parse_pacman_desc(std::string_view text) {
  Package p;
  std::string_view want;
  for (auto line : lines(text)) {
    if (line.size() > 2 && line.front() == '%' && line.back() == '%') {
      want = line;
      continue;
    }
    if (want.empty() || line.empty()) {
      want = {};
      continue;
    }
    if (want == "%NAME%") p.name = printable(line, 128);
    else if (want == "%VERSION%") p.version = printable(line, 128);
    else if (want == "%ARCH%") p.arch = printable(line, 32);
    want = {};
  }
  if (p.name.empty() || p.version.empty()) return std::nullopt;
  return p;
}

std::vector<Package> parse_dpkg_status(std::string_view text, std::size_t max) {
  std::vector<Package> out;
  Package cur;
  bool ok = false;
  auto flush = [&]() {
    if (ok && !cur.name.empty() && !cur.version.empty() && out.size() < max) out.push_back(cur);
    cur = Package{};
    ok = false;
  };
  for (auto line : lines(text)) {
    if (line.empty()) {
      flush();
      continue;
    }
    if (line.front() == ' ' || line.front() == '\t') continue; /* continuation */
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    auto key = line.substr(0, colon);
    auto value = fs::trim(line.substr(colon + 1));
    if (key == "Package") cur.name = printable(value, 128);
    else if (key == "Version") cur.version = printable(value, 128);
    else if (key == "Architecture") cur.arch = printable(value, 32);
    else if (key == "Status") ok = installed(value);
  }
  flush();
  sort_packages(out);
  return out;
}

std::string packages_digest(const std::vector<Package>& pkgs) {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) return {};
  for (const auto& p : pkgs) {
    std::string line = p.name + " " + p.version + " " + p.arch + "\n";
    EVP_DigestUpdate(ctx.get(), line.data(), line.size());
  }
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  if (EVP_DigestFinal_ex(ctx.get(), md, &n) != 1) return {};
  static const char* hex = "0123456789abcdef";
  std::string s;
  for (unsigned int i = 0; i < n; ++i) {
    s.push_back(hex[md[i] >> 4]);
    s.push_back(hex[md[i] & 15]);
  }
  return s;
}

PackagesCollector::PackagesCollector(PackagesOptions opt, std::string root)
    : opt_(opt), root_(std::move(root)) {}

std::string PackagesCollector::signature() const {
  std::string sig;
  if (format_ == "dpkg") {
    stat_into(sig, root_ + "/var/lib/dpkg/status");
  } else if (format_ == "apk") {
    stat_into(sig, root_ + "/lib/apk/db/installed");
  } else if (format_ == "pacman") {
    stat_into(sig, root_ + "/var/lib/pacman/local");
  } else if (format_ == "rpm") {
    /* The bdb, ndb and sqlite backends, in either database folder. */
    for (const char* dir : {"/var/lib/rpm", "/usr/lib/sysimage/rpm"}) {
      const std::string d = root_ + dir;
      stat_into(sig, d);
      for (const char* f : {"/Packages", "/Packages.db", "/rpmdb.sqlite", "/rpmdb.sqlite-wal"}) stat_into(sig, d + f);
    }
  }
  return sig;
}

std::optional<std::vector<Package>> PackagesCollector::read_list() {
  if (format_ == "dpkg") {
    auto text = fs::read_file(root_ + "/var/lib/dpkg/status", kMaxStatusBytes);
    if (!text) return std::nullopt;
    return parse_dpkg_status(*text);
  }
  if (format_ == "apk") {
    auto text = fs::read_file(root_ + "/lib/apk/db/installed", kMaxStatusBytes);
    if (!text) return std::nullopt;
    return parse_apk_installed(*text);
  }
  if (format_ == "pacman") {
    const std::string dir = root_ + "/var/lib/pacman/local";
    DIR* d = ::opendir(dir.c_str());
    if (!d) return std::nullopt;
    std::vector<Package> out;
    while (auto* e = ::readdir(d)) {
      if (e->d_name[0] == '.' || out.size() >= 20000) continue;
      auto text = fs::read_file(dir + "/" + e->d_name + "/desc", 1u << 20);
      if (!text) continue;
      if (auto p = parse_pacman_desc(*text)) out.push_back(std::move(*p));
    }
    ::closedir(d);
    sort_packages(out);
    return out;
  }
  if (format_ == "rpm") {
    if (rpm_.empty()) return std::nullopt;
    std::vector<std::string> argv{rpm_, "-qa", "--qf", kRpmQueryFormat};
    if (!root_.empty()) argv.insert(argv.begin() + 1, {"--root", root_});
    auto r = proc::run(argv, 120000, kMaxStatusBytes);
    if (!r.started || r.timed_out || r.exit_code != 0) {
      log::warn("rpm -qa failed: ", r.error.empty() ? "exit " + std::to_string(r.exit_code) : r.error);
      return std::nullopt;
    }
    return parse_rpm_qa(r.out);
  }
  return std::nullopt;
}

void PackagesCollector::tick(std::int64_t wall_ms, Sink& sink) {
  if (!opt_.enabled) return;
  if (format_.empty()) {
    auto info = distro::detect(root_);
    format_ = info.pkg_db.empty() ? "unknown" : info.pkg_db;
    if (format_ == "rpm") {
      for (const char* b : {"/usr/bin/rpm", "/bin/rpm"}) {
        if (fs::exists(root_ + b)) {
          rpm_ = root_ + b;
          break;
        }
      }
    }
    if (format_ == "unknown") {
      /* Said once, so the console can show why there is no list. */
      sink.set_section("packages", {{"format", "unknown"}, {"digest", ""}, {"count", 0}, {"truncated", false},
                                    {"updated_at", wall_ms}, {"list", nlohmann::json::array()}}, true);
      return;
    }
  }
  if (format_ == "unknown") return;
  auto sig = signature();
  if (sig == sig_) return;
  auto pkgs = read_list();
  if (!pkgs) return;
  sig_ = sig;
  auto digest = packages_digest(*pkgs);
  if (digest == digest_) return;
  const bool first = digest_.empty();
  digest_ = digest;

  nlohmann::json list = nlohmann::json::array();
  for (const auto& p : *pkgs) {
    if (list.size() >= kMaxListed) break;
    list.push_back({p.name, p.version, p.arch});
  }
  nlohmann::json section = {{"format", format_},
                            {"digest", digest},
                            {"count", pkgs->size()},
                            {"truncated", pkgs->size() > kMaxListed},
                            {"updated_at", wall_ms},
                            {"list", std::move(list)}};
  sink.sample(wall_ms, "packages.installed", static_cast<double>(pkgs->size()));
  if (!first) log::info("package inventory changed (", pkgs->size(), " installed)");
  sink.set_section("packages", std::move(section), true);
}

}
