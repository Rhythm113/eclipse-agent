/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Distribution detection (Phase 22d).
 */

#include "collectors/distro.hpp"

#include <dirent.h>

#include <cstring>

#if defined(__GLIBC__)
#include <gnu/libc-version.h>
#endif

#include "collectors/collector.hpp"
#include "collectors/system.hpp"
#include "core/fsutil.hpp"

namespace eclipse::collectors::distro {

namespace {

const char* family_of_word(std::string_view w) {
  struct Entry {
    const char* word;
    const char* family;
  };
  static const Entry kTable[] = {
      {"debian", "debian"},      {"ubuntu", "debian"},
      {"raspbian", "debian"},    {"rhel", "rhel"},
      {"centos", "rhel"},        {"rocky", "rhel"},
      {"almalinux", "rhel"},     {"ol", "rhel"},
      {"scientific", "rhel"},    {"cloudlinux", "rhel"},
      {"fedora", "fedora"},      {"amzn", "amazon"},
      {"suse", "suse"},          {"sles", "suse"},
      {"sled", "suse"},          {"opensuse", "suse"},
      {"opensuse-leap", "suse"}, {"opensuse-tumbleweed", "suse"},
      {"sle-micro", "suse"},     {"alpine", "alpine"},
      {"arch", "arch"},          {"archarm", "arch"},
      {"manjaro", "arch"},
  };
  for (const auto& e : kTable) {
    if (w == e.word) return e.family;
  }
  return nullptr;
}

std::string unquote(std::string_view s) {
  if (s.size() >= 2 && (s.front() == '"' || s.front() == '\'') && s.back() == s.front()) s = s.substr(1, s.size() - 2);
  return std::string(s);
}

bool any_exists(const std::string& root, std::initializer_list<const char*> paths) {
  for (const char* p : paths) {
    if (fs::exists(root + p)) return true;
  }
  return false;
}

bool has(const std::string& root, const char* db) {
  const std::string d = db;
  if (d == "dpkg") return fs::exists(root + "/var/lib/dpkg/status");
  if (d == "rpm") {
    return any_exists(root, {"/usr/bin/rpm", "/bin/rpm"}) &&
           any_exists(root, {"/var/lib/rpm", "/usr/lib/sysimage/rpm"});
  }
  if (d == "apk") return fs::exists(root + "/lib/apk/db/installed");
  if (d == "pacman") return fs::exists(root + "/var/lib/pacman/local");
  return false;
}

bool musl_loader(const std::string& root) {
  DIR* d = ::opendir((root + "/lib").c_str());
  if (!d) return false;
  bool found = false;
  while (auto* e = ::readdir(d)) {
    if (std::strncmp(e->d_name, "ld-musl-", 8) == 0) {
      found = true;
      break;
    }
  }
  ::closedir(d);
  return found;
}

}

std::string family_of(std::string_view id, std::string_view id_like) {
  const std::string i = unquote(id);
  if (const char* f = family_of_word(i)) return f;
  const std::string like = unquote(id_like);
  for (auto w : words(like)) {
    if (const char* f = family_of_word(w)) return f;
  }
  return "other";
}

std::string package_db(const std::string& root, const std::string& family) {
  const char* want = family == "debian"                                                         ? "dpkg"
                     : family == "rhel" || family == "fedora" || family == "amazon" || family == "suse" ? "rpm"
                     : family == "alpine"                                                       ? "apk"
                     : family == "arch"                                                         ? "pacman"
                                                                                                : nullptr;
  if (want && has(root, want)) return want;
  for (const char* db : {"dpkg", "rpm", "apk", "pacman"}) {
    if (has(root, db)) return db;
  }
  return "";
}

Info detect(const std::string& root) {
  Info in;
  auto text = fs::read_file(root + "/etc/os-release", 65536);
  if (!text) text = fs::read_file(root + "/usr/lib/os-release", 65536);
  if (text) {
    auto os = parse_os_release(*text);
    in.id = os["ID"];
    in.like = os["ID_LIKE"];
    in.version_id = os["VERSION_ID"];
  } else if (fs::exists(root + "/etc/redhat-release")) {
    in.id = "rhel";
  } else if (fs::exists(root + "/etc/SuSE-release")) {
    in.id = "suse";
  } else if (fs::exists(root + "/etc/alpine-release")) {
    in.id = "alpine";
  }
  in.family = family_of(in.id, in.like);
  in.pkg_db = package_db(root, in.family);
  if (musl_loader(root)) {
    in.libc = "musl";
  } else {
#if defined(__GLIBC__)
    in.libc = root.empty() ? std::string("glibc ") + ::gnu_get_libc_version() : "glibc";
#else
    in.libc = "glibc";
#endif
  }
  if (fs::exists(root + "/run/systemd/system")) in.init = "systemd";
  else if (any_exists(root, {"/sbin/openrc-run", "/usr/sbin/openrc-run", "/sbin/openrc", "/run/openrc"})) in.init = "openrc";
  else in.init = "none";
  return in;
}

const Info& host() {
  static const Info info = detect("");
  return info;
}

}
