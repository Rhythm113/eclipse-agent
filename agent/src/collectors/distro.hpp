/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * What kind of Linux the agent runs on (Phase 22d): the family from
 * /etc/os-release (ID, then ID_LIKE), the package database, the C library
 * and the init system. Collectors and actions pick their tools by it, and
 * the host inventory reports it. Everything is read under root, so the
 * tests can build a fake host in a folder.
 */

#pragma once

#include <string>
#include <string_view>

namespace eclipse::collectors::distro {

/* debian (Ubuntu too), rhel (CentOS, Rocky, AlmaLinux, Oracle), fedora,
   amazon, suse, alpine, arch or other. */
std::string family_of(std::string_view id, std::string_view id_like);

struct Info {
  std::string id;         /* os-release ID, "" when unknown */
  std::string like;       /* ID_LIKE */
  std::string version_id; /* VERSION_ID */
  std::string family;     /* family_of(id, like) */
  std::string pkg_db;     /* dpkg, rpm, apk, pacman or "" */
  std::string libc;       /* "glibc 2.39", "glibc", "musl" or "" */
  std::string init;       /* systemd, openrc or none */
};

/* The package database of a family, and on an unknown family the first
   one found (dpkg, rpm, apk, pacman). "" when there is none. */
std::string package_db(const std::string& root, const std::string& family);

Info detect(const std::string& root = "");

/* detect("") once, for code that has no root to pass. */
const Info& host();

}
