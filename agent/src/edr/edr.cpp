/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * EDR logic without eBPF: record decoding, argument masking, write
 * classification, learning tables, profiles and the edr.set control
 * state. See edr.hpp.
 */

#include "edr/edr.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

#include "collectors/collector.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "edr_events.h"

namespace eclipse::edr {

using nlohmann::json;

namespace {

std::string lower(std::string_view s) {
  std::string out(s);
  for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

bool starts(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

bool ends(std::string_view s, std::string_view p) {
  return s.size() >= p.size() && s.substr(s.size() - p.size()) == p;
}

std::string cstr(const char* p, std::size_t max) {
  std::size_t n = 0;
  while (n < max && p[n] != 0) ++n;
  return std::string(p, n);
}

std::string addr_text(int family, const __u8* raw) {
  char buf[INET6_ADDRSTRLEN] = {0};
  if (family == AF_INET) {
    if (!inet_ntop(AF_INET, raw, buf, sizeof(buf))) return {};
    return buf;
  }
  /* An IPv4 address on an IPv6 socket (::ffff:a.b.c.d) is shown as IPv4. */
  static const std::array<__u8, 12> mapped = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (std::memcmp(raw, mapped.data(), mapped.size()) == 0) {
    if (!inet_ntop(AF_INET, raw + 12, buf, sizeof(buf))) return {};
    return buf;
  }
  if (!inet_ntop(AF_INET6, raw, buf, sizeof(buf))) return {};
  return buf;
}

/* Option and variable names whose value is a secret. */
bool secret_name(std::string_view raw) {
  std::string n = lower(raw);
  while (!n.empty() && (n.front() == '-' || n.front() == '/')) n.erase(n.begin());
  if (n.empty()) return false;
  static const char* exact[] = {"p",    "pass",  "pw",  "pwd",       "key",           "auth",
                                "cred", "creds", "pin", "passphrase", "authorization"};
  for (const char* e : exact) {
    if (n == e) return n != "p"; /* -p alone is handled per tool */
  }
  static const char* parts[] = {"password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
                                "private_key", "private-key", "privatekey", "credential", "access_key",
                                "access-key", "session_key", "auth_key", "authkey"};
  for (const char* p : parts) {
    if (n.find(p) != std::string::npos) return true;
  }
  return false;
}

std::string base_name(std::string_view p) {
  auto s = p.rfind('/');
  return std::string(s == std::string_view::npos ? p : p.substr(s + 1));
}

/* user:password@host in a URL becomes user:***@host. */
std::string mask_url(std::string a) {
  std::size_t from = 0;
  while (true) {
    auto s = a.find("://", from);
    if (s == std::string::npos) break;
    std::size_t auth = s + 3;
    std::size_t end = a.find_first_of("/?# ", auth);
    if (end == std::string::npos) end = a.size();
    auto at = a.rfind('@', end);
    if (at != std::string::npos && at > auth) {
      auto colon = a.find(':', auth);
      if (colon != std::string::npos && colon < at) a.replace(colon + 1, at - colon - 1, "***");
    }
    from = auth;
  }
  return a;
}

/* "Authorization: Bearer X", "X-Api-Key: X" and "Bearer X" style values. */
std::string mask_header(const std::string& a) {
  std::string l = lower(a);
  auto b = l.find("bearer ");
  if (b != std::string::npos) return a.substr(0, b + 7) + "***";
  b = l.find("basic ");
  if (b != std::string::npos && l.find("authorization") != std::string::npos) return a.substr(0, b + 6) + "***";
  auto c = a.find(':');
  if (c != std::string::npos && c > 0 && c < 64 && a.find("://") == std::string::npos && secret_name(a.substr(0, c))) {
    return a.substr(0, c + 1) + " ***";
  }
  return a;
}

bool mysql_like(const std::string& tool) {
  return tool == "mysql" || tool == "mysqldump" || tool == "mysqladmin" || tool == "mysqlcheck" ||
         tool == "mysqlimport" || tool == "mysqlshow" || tool == "mariadb" || tool == "mariadb-dump" ||
         tool == "mariadb-admin" || tool == "sshpass";
}

std::size_t comps(std::string_view p, std::vector<std::string_view>& out) {
  out.clear();
  std::size_t i = 0;
  while (i < p.size()) {
    while (i < p.size() && p[i] == '/') ++i;
    std::size_t j = i;
    while (j < p.size() && p[j] != '/') ++j;
    if (j > i) out.push_back(p.substr(i, j - i));
    i = j;
  }
  return out.size();
}

bool any_prefix(std::string_view t, std::initializer_list<std::string_view> list) {
  for (auto p : list) {
    if (ends(p, "/") ? starts(t, p) : t == p) return true;
  }
  return false;
}

bool parse_cidr(std::string_view s, int& family, std::array<unsigned char, 16>& addr, int& bits) {
  std::string a(s);
  bits = -1;
  auto slash = a.find('/');
  if (slash != std::string::npos) {
    std::string b = a.substr(slash + 1);
    a.resize(slash);
    if (b.empty() || b.size() > 3 || !std::all_of(b.begin(), b.end(), [](char c) { return c >= '0' && c <= '9'; })) {
      return false;
    }
    bits = std::stoi(b);
  }
  addr.fill(0);
  if (inet_pton(AF_INET, a.c_str(), addr.data()) == 1) {
    family = AF_INET;
    if (bits < 0) bits = 32;
    return bits <= 32;
  }
  if (inet_pton(AF_INET6, a.c_str(), addr.data()) == 1) {
    family = AF_INET6;
    if (bits < 0) bits = 128;
    return bits <= 128;
  }
  return false;
}

bool valid_port_pattern(std::string_view p) {
  if (p == "*") return true;
  auto dash = p.find('-');
  auto num = [](std::string_view s) {
    if (s.empty() || s.size() > 5) return -1;
    int v = 0;
    for (char c : s) {
      if (c < '0' || c > '9') return -1;
      v = v * 10 + (c - '0');
    }
    return v <= 65535 ? v : -1;
  };
  if (dash == std::string_view::npos) return num(p) >= 0;
  int lo = num(p.substr(0, dash)), hi = num(p.substr(dash + 1));
  return lo >= 0 && hi >= lo;
}

std::string field(const json& j, const char* name) {
  auto it = j.find(name);
  if (it == j.end() || it->is_null()) return "*";
  if (it->is_number_integer()) return std::to_string(it->get<std::int64_t>());
  if (!it->is_string()) throw std::invalid_argument(std::string(name) + " must be a string");
  auto s = it->get<std::string>();
  if (s.empty()) return "*";
  if (s.size() > kMaxPattern) throw std::invalid_argument(std::string(name) + " is too long");
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) throw std::invalid_argument(std::string(name) + " has control characters");
  }
  return s;
}

std::string key_str(const json& key, const char* name) {
  auto it = key.find(name);
  if (it == key.end()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number_integer()) return std::to_string(it->get<std::int64_t>());
  return {};
}

bool any(std::string_view p) { return p == "*" || p.empty(); }

/* The kernel names terminals "pts0" and "tty1"; ps and who write pts/0. */
std::string tty_name(const std::string& raw) {
  std::string s = collectors::printable(raw, EDR_TTY_MAX);
  if (s.size() > 3 && s.compare(0, 3, "pts") == 0 && s[3] >= '0' && s[3] <= '9') s.insert(3, "/");
  return s;
}

/* The kernel's rule for a set-id program (fs/attr.c): setgid without group
   execute does nothing. */
bool setid_bits(std::uint32_t mode) {
  return (mode & S_ISUID) != 0 || (mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP);
}

/* "job\0cron.d\0etc\0" is /etc/cron.d/job. Empty when a name is missing
   its end or is empty or holds a slash, which no real name does. */
std::string join_names(const char* names, std::size_t len) {
  std::string out;
  std::size_t end = len; /* one past the NUL of the next name */
  while (end > 0) {
    if (names[end - 1] != 0) return {};
    std::size_t begin = end - 1;
    while (begin > 0 && names[begin - 1] != 0) --begin;
    const std::string_view name(names + begin, end - 1 - begin);
    if (name.empty() || name.find('/') != std::string_view::npos) return {};
    out.push_back('/');
    out.append(name);
    end = begin;
  }
  return out;
}

}

bool decode(const void* data, std::size_t size, Record& out) {
  if (size < sizeof(edr_head)) return false;
  edr_head h{};
  std::memcpy(&h, data, sizeof(h));
  out = Record{};
  out.pid = h.pid;
  out.ppid = h.ppid;
  out.uid = h.uid;
  out.ts_ns = h.ts;
  out.comm = collectors::printable(cstr(h.comm, sizeof(h.comm)), EDR_COMM_MAX);
  out.maint_tool = h.maint_tool;
  out.maint_pid = h.maint_pid;
  out.container = h.container != 0;
  switch (h.type) {
    case EDR_EV_EXEC: {
      if (size < sizeof(edr_exec)) return false;
      edr_exec e{};
      std::memcpy(&e, data, sizeof(e));
      out.kind = Kind::Exec;
      out.path = cstr(e.path, sizeof(e.path));
      out.argv = split_args(e.args, std::min<std::size_t>(e.args_len, sizeof(e.args)));
      out.euid = e.euid;
      out.auid = e.auid;
      out.ses = e.ses;
      out.tty = tty_name(cstr(e.tty, sizeof(e.tty)));
      return true;
    }
    case EDR_EV_EXIT: {
      if (size < sizeof(edr_exit)) return false;
      edr_exit x{};
      std::memcpy(&x, data, sizeof(x));
      out.kind = Kind::Exit;
      out.exit_code = x.code;
      out.auid = x.auid;
      out.ses = x.ses;
      return true;
    }
    case EDR_EV_CONNECT:
    case EDR_EV_LISTEN:
    case EDR_EV_ACCEPT: {
      if (size < sizeof(edr_net)) return false;
      edr_net n{};
      std::memcpy(&n, data, sizeof(n));
      out.kind = h.type == EDR_EV_CONNECT ? Kind::Connect : h.type == EDR_EV_LISTEN ? Kind::Listen : Kind::Accept;
      if (n.family != AF_INET && n.family != AF_INET6) return false;
      out.laddr = addr_text(n.family, n.laddr);
      out.raddr = addr_text(n.family, n.raddr);
      out.family = out.laddr.find(':') == std::string::npos ? 4 : 6;
      out.lport = n.lport;
      out.rport = n.rport;
      out.count = n.count ? n.count : 1;
      return true;
    }
    case EDR_EV_FILE: {
      if (size < sizeof(edr_file)) return false;
      edr_file f{};
      std::memcpy(&f, data, sizeof(f));
      out.kind = Kind::File;
      out.path = cstr(f.path, sizeof(f.path));
      out.op = "write";
      out.mode = f.mode & 07777;
      out.setid = setid_bits(f.mode);
      return !out.path.empty();
    }
    case EDR_EV_CHANGE: {
      if (size < sizeof(edr_change)) return false;
      edr_change c{};
      std::memcpy(&c, data, sizeof(c));
      switch (c.op) {
        case EDR_OP_RENAME: out.op = "rename"; break;
        case EDR_OP_LINK: out.op = "link"; break;
        case EDR_OP_SYMLINK: out.op = "symlink"; break;
        case EDR_OP_MODE: out.op = "mode"; break;
        default: return false;
      }
      out.kind = Kind::File;
      out.mode = c.mode & 07777;
      out.owner = c.owner;
      out.setid = (c.flags & EDR_CHG_SETID) != 0;
      out.holds = (c.flags & EDR_CHG_HOLDS) != 0;
      out.source = (c.flags & EDR_CHG_SOURCE) != 0;
      out.path = join_names(c.names, std::min<std::size_t>(c.len, sizeof(c.names)));
      /* The names stop before the root: say so, never invent a root. */
      if (!out.path.empty() && (c.flags & EDR_CHG_PARTIAL)) out.path.insert(0, "/...");
      return !out.path.empty();
    }
    case EDR_EV_DNS: {
      if (size < sizeof(edr_dns)) return false;
      edr_dns d{};
      std::memcpy(&d, data, sizeof(d));
      out.kind = Kind::Dns;
      if (d.family != AF_INET && d.family != AF_INET6) return false;
      out.raddr = addr_text(d.family, d.raddr);
      out.family = out.raddr.find(':') == std::string::npos ? 4 : 6;
      out.rport = d.rport;
      out.proto = d.proto == IPPROTO_TCP ? "tcp" : "udp";
      std::size_t len = std::min<std::size_t>(d.len, sizeof(d.data));
      std::size_t off = 0;
      if (d.prefixed) off = 2;
      if (len <= off) return false;
      out.payload.assign(d.data + off, d.data + len);
      return true;
    }
    default:
      return false;
  }
}

std::vector<std::string> split_args(const char* buf, std::size_t len) {
  std::vector<std::string> out;
  std::size_t i = 0;
  while (i < len && out.size() < 128) {
    std::size_t j = i;
    while (j < len && buf[j] != 0) ++j;
    out.emplace_back(buf + i, std::min<std::size_t>(j - i, 256));
    i = j + 1;
  }
  return out;
}

std::string mask_args(const std::vector<std::string>& argv, std::size_t max) {
  std::string out;
  const std::string tool = argv.empty() ? std::string() : base_name(argv[0]);
  const bool short_p = mysql_like(tool);
  bool hide_next = false;
  for (std::size_t i = 0; i < argv.size(); ++i) {
    std::string a = argv[i];
    if (hide_next) {
      a = "***";
      hide_next = false;
    } else if (i > 0) {
      auto eq = a.find('=');
      const bool option = !a.empty() && a[0] == '-';
      if (eq != std::string::npos && eq > 0 && secret_name(a.substr(0, eq))) {
        a.replace(eq + 1, std::string::npos, "***");
      } else if (short_p && starts(a, "-p") && !starts(a, "--")) {
        if (a.size() > 2) {
          a = "-p***";
        } else if (tool == "sshpass") {
          hide_next = true;
        }
      } else if (option && eq == std::string::npos && secret_name(a)) {
        /* --password VALUE; a following option is not a value. */
        if (i + 1 < argv.size() && !(argv[i + 1].size() > 1 && argv[i + 1][0] == '-')) hide_next = true;
      } else {
        a = mask_header(mask_url(a));
      }
    }
    if (!out.empty()) out.push_back(' ');
    out += a;
    if (out.size() > max) break;
  }
  return collectors::printable(out, max);
}

std::string mask_text(std::string_view text, std::size_t max) {
  std::string out;
  out.reserve(std::min(text.size(), max));
  bool hide_next = false;
  std::size_t i = 0;
  while (i < text.size() && out.size() < max) {
    if (text[i] == ' ') {
      out.push_back(' ');
      ++i;
      continue;
    }
    std::size_t j = text.find(' ', i);
    if (j == std::string_view::npos) j = text.size();
    std::string w(text.substr(i, j - i));
    i = j;
    const std::string l = lower(w);
    if (l == "bearer" || l == "basic") {
      hide_next = true; /* "Authorization: Bearer X": the scheme stays, X goes */
    } else if (hide_next) {
      w = "***";
      hide_next = false;
    } else {
      const auto eq = w.find_first_of("=:");
      if (eq != std::string::npos && eq > 0 && secret_name(w.substr(0, eq))) {
        if (eq + 1 == w.size()) hide_next = true; /* "password: X", "token= X" */
        else w.replace(eq + 1, std::string::npos, "***");
      } else if (w.size() > 1 && w[0] == '-' && eq == std::string::npos && secret_name(w)) {
        hide_next = true; /* --password X */
      } else {
        w = mask_url(std::move(w));
      }
    }
    out += w;
  }
  return collectors::printable(out, max);
}

std::string normalise_target(std::string_view path) {
  std::string t(path);
  auto slash = t.rfind('/');
  std::string dir = slash == std::string::npos ? std::string() : t.substr(0, slash + 1);
  std::string name = slash == std::string::npos ? t : t.substr(slash + 1);
  /* emacs lock and backup names: .#file and #file# */
  if (starts(name, ".#")) name.erase(0, 2);
  if (name.size() > 2 && name.front() == '#' && name.back() == '#') name = name.substr(1, name.size() - 2);
  static const char* suffixes[] = {".dpkg-new", ".dpkg-tmp", ".dpkg-dist", ".dpkg-old", ".dpkg-bak", ".ucf-new",
                                   ".ucf-old",  ".ucf-dist", ".swp",       ".swx",      ".tmp",      ".lock",
                                   ".bak",      ".orig",     ".new",       ".old",      ".edit",     "~",
                                   "+",         "-"};
  bool swap = false;
  for (bool again = true; again;) {
    again = false;
    for (const char* s : suffixes) {
      if (name.size() > std::strlen(s) + 1 && ends(name, s)) {
        if (std::strcmp(s, ".swp") == 0 || std::strcmp(s, ".swx") == 0) swap = true;
        name.resize(name.size() - std::strlen(s));
        again = true;
      }
    }
    /*
     * shadow-utils and others write FILE.PID next to FILE; the PID changes
     * every run. Shared object versions (libssl.so.3) are not PIDs.
     */
    const auto dot = name.rfind('.');
    if (dot != std::string::npos && dot > 0 && name.size() - dot - 1 >= 1 && name.size() - dot - 1 <= 10 &&
        name.find_first_not_of("0123456789", dot + 1) == std::string::npos &&
        name.find(".so.") == std::string::npos && !ends(std::string_view(name).substr(0, dot), ".so")) {
      name.resize(dot);
      again = true;
    }
  }
  /* vim swap files are hidden: .file.swp */
  if (swap && name.size() > 1 && name.front() == '.') name.erase(0, 1);
  return dir + name;
}

WriteClass classify(std::string_view path) {
  WriteClass w;
  const std::string t = normalise_target(path);
  std::string_view v(t);
  auto persist = [&](const char* what) {
    w.kind = "persist";
    w.what = what;
    w.target = t;
    return w;
  };
  /* Home directories: only what makes a login or a shell run something. */
  std::string home_rest;
  if (starts(v, "/root/")) {
    home_rest = t.substr(6);
  } else if (starts(v, "/home/")) {
    auto s = t.find('/', 6);
    if (s == std::string::npos) return w;
    home_rest = t.substr(s + 1);
  }
  const bool home = starts(v, "/root/") || starts(v, "/home/");
  if (home) {
    if (starts(home_rest, ".ssh/authorized_keys")) return persist("ssh_key");
    if (starts(home_rest, ".config/systemd/")) return persist(ends(v, ".timer") ? "timer" : "service");
    if (starts(home_rest, ".config/autostart/") || home_rest == ".bashrc" || home_rest == ".profile" ||
        home_rest == ".bash_profile" || home_rest == ".bash_login" || home_rest == ".bash_logout" ||
        home_rest == ".zshrc" || home_rest == ".zprofile") {
      return persist("startup");
    }
    return w;
  }
  if (any_prefix(v, {"/etc/systemd/system/", "/etc/systemd/user/", "/usr/lib/systemd/system/",
                     "/usr/lib/systemd/user/", "/lib/systemd/system/", "/lib/systemd/user/"})) {
    return persist(ends(v, ".timer") ? "timer" : "service");
  }
  if (any_prefix(v, {"/etc/crontab", "/etc/anacrontab", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
                     "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/"})) {
    return persist("cron");
  }
  if (any_prefix(v, {"/etc/rc.local", "/etc/init.d/", "/etc/profile", "/etc/profile.d/", "/etc/bash.bashrc",
                     "/etc/environment", "/etc/update-motd.d/", "/etc/xdg/autostart/", "/etc/zsh/zshrc"})) {
    return persist("startup");
  }
  if (t == "/etc/ld.so.preload") return persist("preload");
  if (any_prefix(v, {"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/"})) {
    return persist("account");
  }
  if (starts(v, "/var/spool/")) return w;
  w.kind = "file";
  if (starts(v, "/etc/") || any_prefix(v, {"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/bin/",
                                           "/sbin/"})) {
    w.target = t;
    return w;
  }
  std::vector<std::string_view> c;
  const std::size_t n = comps(v, c);
  if (n <= 1) {
    w.target = "/*";
  } else if (n <= 3) {
    w.target = t.substr(0, t.rfind('/')) + "/*";
  } else {
    w.target = "/" + std::string(c[0]) + "/" + std::string(c[1]) + "/" + std::string(c[2]) + "/*";
  }
  return w;
}

namespace {

/* n characters from [A-Za-z0-9] that no word has: a digit or a capital. */
bool random_part(std::string_view s, std::size_t n) {
  if (s.size() != n) return false;
  bool odd = false;
  for (const char c : s) {
    const bool digit = c >= '0' && c <= '9', upper = c >= 'A' && c <= 'Z';
    if (!digit && !upper && !(c >= 'a' && c <= 'z')) return false;
    odd = odd || digit || upper;
  }
  return odd;
}

/*
 * The names tools make up for a moment before they rename a file into place,
 * new every time: .NAME.XXXXXX (rsync), CuXXXXXX (ln -f, cp -f), and
 * .#NAME and 16 hex digits (systemd). The made-up part becomes *, never the
 * real name: a profile that lists NAME does not cover them.
 */
std::string fold_temp(std::string_view path) {
  const auto slash = path.rfind('/');
  const std::string_view dir = path.substr(0, slash == std::string_view::npos ? 0 : slash + 1);
  const std::string_view name = path.substr(dir.size());
  std::size_t keep = 0;
  if (name.size() > 8 && name[0] == '.' && name[name.size() - 7] == '.' && random_part(name.substr(name.size() - 6), 6)) {
    keep = name.size() - 6;
  } else if (name.size() == 8 && starts(name, "Cu") && random_part(name.substr(2), 6)) {
    keep = 2;
  } else if (name.size() > 18 && starts(name, ".#") &&
             name.substr(name.size() - 16).find_first_not_of("0123456789abcdef") == std::string_view::npos) {
    keep = name.size() - 16;
  }
  if (keep == 0) return std::string(path);
  return std::string(dir) + std::string(name.substr(0, keep)) + "*";
}

/*
 * File names are bytes, and a target goes into JSON: where they are not
 * UTF-8, every byte above 0x7e becomes '?'.
 */
std::string json_safe(std::string s) {
  try {
    (void)nlohmann::json(s).dump();
    return s;
  } catch (const std::exception&) {
    for (char& c : s) {
      if (static_cast<unsigned char>(c) > 0x7e) c = '?';
    }
    return s;
  }
}

/* The folders above and at the places classify() lists: what a folder or a
   symbolic link put there may hold, or nullptr. */
const char* holds_what(const std::string& t) {
  std::vector<std::string_view> c;
  const std::size_t n = comps(t, c);
  if (t == "/var" || t == "/var/spool") return "cron";
  if (t == "/etc" || t == "/etc/systemd" || t == "/usr/lib/systemd" || t == "/lib/systemd") return "service";
  /* A home folder: its shell start files and keys come with it. */
  if (t == "/root" || t == "/home" || (n == 2 && c[0] == "home")) return "startup";
  return nullptr;
}

WriteClass classify_change(const Record& r);

} // namespace

std::string setid_target(std::string_view path) {
  const std::string t = normalise_target(path);
  std::vector<std::string_view> c;
  const std::size_t n = comps(t, c);
  std::string out;
  for (std::size_t i = 0; i < n; ++i) {
    std::string_view p = c[i];
    out.push_back('/');
    if (i + 1 < n) {
      const std::size_t digits = p.size() - (p.find_last_not_of("0123456789") + 1);
      if (p.size() >= 12 && p.find_first_not_of("0123456789abcdef") == std::string_view::npos) {
        out.push_back('*');
        continue;
      }
      /* containerd-mount1234567, snapshots/1234 */
      if (digits >= 4 || (digits > 0 && digits == p.size())) {
        out.append(p.substr(0, p.size() - digits));
        out.push_back('*');
        continue;
      }
    }
    out.append(p);
  }
  return out;
}

WriteClass classify(const Record& r) {
  WriteClass w = classify_change(r);
  w.target = json_safe(std::move(w.target));
  return w;
}

namespace {

WriteClass classify_change(const Record& r) {
  if (r.setid) return {"persist", "setuid", setid_target(fold_temp(r.path))};
  /* A write keeps the target it always had: deployed profiles list it. */
  const std::string path = r.op == "write" ? r.path : fold_temp(r.path);
  WriteClass w = classify(path);
  if (r.holds && w.kind != "persist") {
    const std::string t = normalise_target(path);
    if (const char* what = holds_what(t)) return {"persist", what, t};
    /* Only what lies directly in these folders matters to classify(), so
       one made-up name below tells what they hold. */
    std::string probe = t + "/x";
    if (ends(t, "/.ssh")) probe = t + "/authorized_keys";
    if (ends(t, "/.config")) probe = t + "/systemd/user/x";
    WriteClass in = classify(probe);
    if (in.kind == "persist") {
      in.target = t;
      return in;
    }
  }
  if (r.source && w.kind != "persist") return {};
  return w;
}

} // namespace

bool glob(std::string_view p, std::string_view s) {
  std::size_t pi = 0, si = 0, star = std::string_view::npos, mark = 0;
  while (si < s.size()) {
    if (pi < p.size() && (p[pi] == '?' || p[pi] == s[si])) {
      ++pi;
      ++si;
    } else if (pi < p.size() && p[pi] == '*') {
      star = pi++;
      mark = si;
    } else if (star != std::string_view::npos) {
      pi = star + 1;
      si = ++mark;
    } else {
      return false;
    }
  }
  while (pi < p.size() && p[pi] == '*') ++pi;
  return pi == p.size();
}

bool addr_match(std::string_view pattern, std::string_view addr) {
  if (any(pattern)) return true;
  int pf = 0, af = 0, bits = 0, ab = 0;
  std::array<unsigned char, 16> pa{}, aa{};
  if (!parse_cidr(pattern, pf, pa, bits) || !parse_cidr(addr, af, aa, ab) || pf != af) return false;
  for (int i = 0; i < bits; i += 8) {
    const int left = bits - i;
    const unsigned char mask = left >= 8 ? 0xff : static_cast<unsigned char>(0xff << (8 - left));
    if ((pa[i / 8] & mask) != (aa[i / 8] & mask)) return false;
  }
  return true;
}

bool port_match(std::string_view p, std::uint16_t port) {
  if (any(p)) return true;
  if (!valid_port_pattern(p)) return false;
  auto dash = p.find('-');
  if (dash == std::string_view::npos) return std::stoi(std::string(p)) == port;
  return port >= std::stoi(std::string(p.substr(0, dash))) && port <= std::stoi(std::string(p.substr(dash + 1)));
}

void Learner::add(const Item& it, std::int64_t wall_ms, const std::string& sample, std::uint64_t n) {
  std::string k = it.kind;
  k.push_back('\n');
  k += it.key.dump();
  auto f = items_.find(k);
  if (f == items_.end()) {
    if (items_.size() >= kMaxLearnItems) {
      ++overflow_;
      return;
    }
    Entry e;
    e.item = it;
    e.first = wall_ms;
    f = items_.emplace(std::move(k), std::move(e)).first;
  }
  auto& e = f->second;
  e.count += n ? n : 1;
  e.last = wall_ms;
  if (!sample.empty() && e.samples.size() < kMaxArgSamples &&
      std::find(e.samples.begin(), e.samples.end(), sample) == e.samples.end()) {
    e.samples.push_back(sample);
  }
}

std::vector<json> Learner::take() {
  std::vector<json> out;
  out.reserve(items_.size());
  for (auto& [k, e] : items_) {
    json j = e.item.key;
    j["kind"] = e.item.kind;
    j["count"] = e.count;
    j["first"] = e.first;
    j["last"] = e.last;
    if (!e.samples.empty()) j["samples"] = e.samples;
    out.push_back(std::move(j));
  }
  items_.clear();
  return out;
}

std::uint64_t Learner::take_overflow() {
  auto n = overflow_;
  overflow_ = 0;
  return n;
}

std::optional<Profile> Profile::parse(const json& j, std::string& error) {
  if (!j.is_object()) {
    error = "profile must be an object";
    return std::nullopt;
  }
  if (j.dump().size() > kMaxProfileBytes) {
    error = "profile is larger than " + std::to_string(kMaxProfileBytes) + " bytes";
    return std::nullopt;
  }
  Profile p;
  try {
    auto v = j.find("version");
    if (v == j.end() || !v->is_number_integer() || v->get<std::int64_t>() < 1) {
      throw std::invalid_argument("version must be a positive integer");
    }
    p.version = v->get<std::int64_t>();
    if (auto k = j.find("kinds"); k != j.end()) {
      if (!k->is_object()) throw std::invalid_argument("kinds must be an object");
      auto flag = [&](const char* name, bool& out) {
        auto f = k->find(name);
        if (f == k->end()) return;
        if (!f->is_boolean()) throw std::invalid_argument(std::string("kinds.") + name + " must be true or false");
        out = f->get<bool>();
      };
      flag("exec", p.exec_on);
      flag("net", p.net_on);
      flag("file", p.file_on);
      flag("persist", p.persist_on);
    }
    auto list = [&](const char* name) -> const json* {
      auto f = j.find(name);
      if (f == j.end() || f->is_null()) return nullptr;
      if (!f->is_array()) throw std::invalid_argument(std::string(name) + " must be a list");
      for (const auto& e : *f) {
        if (!e.is_object()) throw std::invalid_argument(std::string(name) + " entries must be objects");
      }
      return &*f;
    };
    if (auto l = list("exec")) {
      for (const auto& e : *l) p.exec.push_back({field(e, "path"), field(e, "sha256"), field(e, "parent"), field(e, "user")});
    }
    if (auto l = list("net")) {
      for (const auto& e : *l) {
        Net n{field(e, "dir"), field(e, "path"), field(e, "addr"), field(e, "port"), field(e, "user")};
        if (n.dir != "*" && n.dir != "connect" && n.dir != "accept" && n.dir != "listen") {
          throw std::invalid_argument("net dir must be connect, accept, listen or *");
        }
        int fam = 0, bits = 0;
        std::array<unsigned char, 16> a{};
        if (n.addr != "*" && !parse_cidr(n.addr, fam, a, bits)) {
          throw std::invalid_argument("net addr '" + collectors::printable(n.addr, 64) + "' is not an address or range");
        }
        if (!valid_port_pattern(n.port)) {
          throw std::invalid_argument("net port '" + collectors::printable(n.port, 32) + "' is not a port or range");
        }
        p.net.push_back(std::move(n));
      }
    }
    if (auto l = list("file")) {
      for (const auto& e : *l) p.file.push_back({field(e, "path"), field(e, "target")});
    }
    if (auto l = list("persist")) {
      for (const auto& e : *l) p.persist.push_back({field(e, "path"), field(e, "target"), field(e, "what")});
    }
  } catch (const std::exception& e) {
    error = e.what();
    return std::nullopt;
  }
  if (p.entries() > kMaxProfileEntries) {
    error = "profile has more than " + std::to_string(kMaxProfileEntries) + " entries";
    return std::nullopt;
  }
  return p;
}

json Profile::to_json() const {
  json j = {{"version", version},
            {"kinds", {{"exec", exec_on}, {"net", net_on}, {"file", file_on}, {"persist", persist_on}}},
            {"exec", json::array()},
            {"net", json::array()},
            {"file", json::array()},
            {"persist", json::array()}};
  for (const auto& e : exec) j["exec"].push_back({{"path", e.path}, {"sha256", e.sha256}, {"parent", e.parent}, {"user", e.user}});
  for (const auto& n : net) {
    j["net"].push_back({{"dir", n.dir}, {"path", n.path}, {"addr", n.addr}, {"port", n.port}, {"user", n.user}});
  }
  for (const auto& f : file) j["file"].push_back({{"path", f.path}, {"target", f.target}});
  for (const auto& p : persist) j["persist"].push_back({{"path", p.path}, {"target", p.target}, {"what", p.what}});
  return j;
}

bool Profile::deviates(const Item& it) const {
  const auto& k = it.key;
  const std::string path = key_str(k, "path");
  if (it.kind == "exec") {
    if (!exec_on) return false;
    const std::string sha = key_str(k, "sha256"), parent = key_str(k, "parent"), user = key_str(k, "user");
    for (const auto& e : exec) {
      if (glob(e.path, path) && (any(e.sha256) || e.sha256 == sha) && glob(e.parent, parent) && glob(e.user, user)) {
        return false;
      }
    }
    return true;
  }
  if (it.kind == "connect" || it.kind == "accept" || it.kind == "listen") {
    if (!net_on) return false;
    const std::string user = key_str(k, "user"), addr = key_str(k, "addr");
    const std::string port_s = key_str(k, "port");
    const auto port = static_cast<std::uint16_t>(port_s.empty() ? 0 : std::stoi(port_s));
    for (const auto& n : net) {
      if ((n.dir == "*" || n.dir == it.kind) && glob(n.path, path) && glob(n.user, user) &&
          (it.kind == "accept" || addr_match(n.addr, addr)) && port_match(n.port, port)) {
        return false;
      }
    }
    return true;
  }
  if (it.kind == "file") {
    if (!file_on) return false;
    const std::string target = key_str(k, "target");
    for (const auto& f : file) {
      if (glob(f.path, path) && glob(f.target, target)) return false;
    }
    return true;
  }
  if (it.kind == "persist") {
    if (!persist_on) return false;
    const std::string target = key_str(k, "target"), what = key_str(k, "what");
    for (const auto& p : persist) {
      if (glob(p.path, path) && glob(p.target, target) && glob(p.what, what)) return false;
    }
    return true;
  }
  return false;
}

void Control::load() {
  auto text = fs::read_file(path_, kMaxProfileBytes * 2);
  if (!text) return;
  try {
    const json j = json::parse(*text);
    Settings s;
    s.learning = j.value("learning", false);
    s.changed = j.value("changed", std::int64_t{0});
    if (auto p = j.find("profile"); p != j.end() && !p->is_null()) {
      std::string error;
      s.profile = Profile::parse(*p, error);
      if (!s.profile) log::warn("edr: stored profile ignored: ", error);
    }
    std::lock_guard<std::mutex> lk(mu_);
    s_ = std::move(s);
    ++gen_;
  } catch (const std::exception& e) {
    log::warn("edr: cannot read ", path_, ": ", e.what());
  }
}

json Control::apply(const json& args, std::string& error) {
  Settings next;
  {
    std::lock_guard<std::mutex> lk(mu_);
    next = s_;
  }
  if (auto l = args.find("learning"); l != args.end()) {
    if (!l->is_boolean()) {
      error = "learning must be true or false";
      return {};
    }
    next.learning = l->get<bool>();
  }
  if (auto p = args.find("profile"); p != args.end()) {
    if (p->is_null()) {
      next.profile.reset();
    } else {
      auto parsed = Profile::parse(*p, error);
      if (!parsed) return {};
      next.profile = std::move(parsed);
    }
  }
  next.changed = collectors::wall_now_ms();
  std::lock_guard<std::mutex> lk(mu_);
  const Settings old = s_;
  s_ = std::move(next);
  try {
    store_locked();
  } catch (const std::exception& e) {
    s_ = old;
    error = std::string("cannot store edr.json: ") + e.what();
    return {};
  }
  ++gen_;
  json st = {{"learning", s_.learning},
             {"profile_version", s_.profile ? s_.profile->version : 0},
             {"profile_entries", s_.profile ? s_.profile->entries() : 0}};
  return st;
}

void Control::store_locked() const {
  json j = {{"learning", s_.learning}, {"changed", s_.changed}, {"profile", nullptr}};
  if (s_.profile) j["profile"] = s_.profile->to_json();
  fs::write_file_atomic(path_, j.dump(), 0600);
}

Control::Settings Control::get() const {
  std::lock_guard<std::mutex> lk(mu_);
  return s_;
}

std::uint64_t Control::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

json Control::status() const {
  std::lock_guard<std::mutex> lk(mu_);
  return {{"learning", s_.learning},
          {"profile_version", s_.profile ? s_.profile->version : 0},
          {"profile_entries", s_.profile ? s_.profile->entries() : 0},
          {"changed", s_.changed}};
}

}
