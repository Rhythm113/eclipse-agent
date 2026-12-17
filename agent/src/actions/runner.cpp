/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host actions: the worker (Phase 21). The session hands the commands
 * below to submit() and sends what take_results() returns; everything
 * else runs on the Runner's thread, which also expires address blocks and
 * follows a running package update every two seconds.
 *
 * Every action raises an event of category "action" on success, with the
 * dashboard user who asked for it in "by"; the server keeps the audit
 * entry for failures too.
 */

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#include <map>
#include <set>
#include <string_view>
#include <vector>

#include "actions/actions.hpp"
#include "collectors/php.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "memf/collect.hpp"

namespace eclipse::actions {

namespace php = collectors::php;

namespace {

using nlohmann::json;

/* Block expiry and scheduled updates; 5 s since Phase 26b (nftables and
   ufw expire blocks on their own). */
constexpr std::int64_t kTickMs = 5000;
constexpr std::size_t kMaxSessions = 200;
constexpr std::size_t kMaxOwnerFds = 200000;

std::string str(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

bool int_arg(const json& j, const char* key, std::int64_t& out) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_number_integer()) return false;
  out = it->get<std::int64_t>();
  return true;
}

/* Clock ticks since boot to wall time, through btime in /proc/stat. */
std::int64_t start_wall_ms(const std::string& proc_root, std::uint64_t ticks) {
  static const long hz = ::sysconf(_SC_CLK_TCK);
  auto st = fs::read_file(proc_root + "/stat", 1u << 20);
  if (!st || hz <= 0) return 0;
  for (auto line : collectors::lines(*st)) {
    auto w = collectors::words(line);
    std::int64_t btime = 0;
    if (w.size() == 2 && w[0] == "btime" && collectors::parse_i64(w[1], btime)) {
      return btime * 1000 + static_cast<std::int64_t>(ticks * 1000 / static_cast<std::uint64_t>(hz));
    }
  }
  return 0;
}

bool hex12(std::string_view s) {
  return s.size() == 12 && std::all_of(s.begin(), s.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}

void who(json& fields, const json& args) {
  const auto by = collectors::printable(str(args, "by"), 64);
  const auto reason = collectors::printable(str(args, "reason"), 200);
  if (!by.empty()) fields["by"] = by;
  if (!reason.empty()) fields["reason"] = reason;
}

}

bool Runner::handles(std::string_view name) {
  return name == "host.list" || name == "ssh.kill" || name == "tcp.kill" || name == "net.block" ||
         name == "net.unblock" || name == "php.kill" || name == "webshell.delete" || name == "pkg.update";
}

Runner::Runner(Options o, collectors::Sink& sink)
    : o_(std::move(o)),
      sink_(sink),
      blocks_(o_.state_dir + "/blocks.json", o_.tools),
      updates_(o_.state_dir + "/updates", o_.tools, o_.host_root) {}

Runner::~Runner() { stop(); }

void Runner::start() {
  if (thread_.joinable()) return;
  stop_ = false;
  thread_ = std::thread([this] {
    log::name_thread("ecl-actions");
    loop();
  });
}

void Runner::stop() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    stop_ = true;
  }
  cv_.notify_all();
  if (thread_.joinable()) thread_.join();
}

bool Runner::submit(std::string id, std::string name, json args) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (queue_.size() >= kMaxQueue) return false;
    queue_.push_back(Job{std::move(id), std::move(name), std::move(args)});
  }
  cv_.notify_all();
  return true;
}

std::vector<std::string> Runner::take_results() {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::string> out;
  out.swap(results_);
  return out;
}

void Runner::loop() {
  std::int64_t last_tick = 0;
  while (true) {
    std::optional<Job> job;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait_for(lk, std::chrono::milliseconds(kTickMs), [&] { return stop_.load() || !queue_.empty(); });
      if (stop_) return;
      if (!queue_.empty()) {
        job = std::move(queue_.front());
        queue_.pop_front();
      }
    }
    if (job) {
      std::string err;
      json data;
      try {
        data = run(job->name, job->args, err);
      } catch (const std::exception& e) {
        err = std::string("internal error: ") + e.what();
      }
      json res = {{"id", job->id}, {"ok", err.empty()}};
      if (!err.empty()) {
        res["error"] = err;
      } else if (!data.is_null()) {
        res["data"] = std::move(data);
      }
      log::info("action ", job->name, " (", collectors::printable(job->id, 64),
                "): ", err.empty() ? std::string("ok") : err);
      std::lock_guard<std::mutex> lk(mu_);
      results_.push_back(res.dump());
      /* The session sends the results; a server that went away gets none. */
      if (results_.size() > 64) results_.erase(results_.begin());
    }
    const auto now = collectors::wall_now_ms();
    if (now - last_tick >= kTickMs || now < last_tick) {
      last_tick = now;
      try {
        tick(now);
      } catch (const std::exception& e) {
        log::warn("actions: tick failed: ", e.what());
      }
    }
  }
}

void Runner::event(const char* type, int severity, json fields, std::string raw) {
  collectors::Event e;
  e.ts = collectors::wall_now_ms();
  e.category = "action";
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  e.raw = std::move(raw);
  sink_.event(std::move(e));
}

void Runner::tick(std::int64_t now_ms) {
  if (!loaded_) {
    loaded_ = true;
    blocks_.load(now_ms);
    updates_.load();
  }
  for (const auto& b : blocks_.expire(now_ms)) {
    json f = {{"address", b.address}, {"via", b.via}};
    if (!b.by.empty()) f["by"] = b.by;
    event("action.net.block_expired", 3, f, "address block on " + b.address + " ended");
  }
  updates_.tick(now_ms, sink_);
}

json Runner::run(const std::string& name, const json& args, std::string& err) {
  const auto now = collectors::wall_now_ms();
  if (!loaded_) tick(now);
  if (name == "host.list") return host_list(err);
  if (name == "ssh.kill") return ssh_kill(args, err);
  if (name == "tcp.kill") return tcp_kill(args, err);
  if (name == "php.kill") return php_kill(args, err);
  if (name == "webshell.delete") return webshell_delete(args, err);
  if (name == "net.block") {
    json data = blocks_.add(args, own_peers(), now, err);
    if (!err.empty()) return {};
    json f = {{"address", data["address"]}, {"until", data["until"]}, {"via", data["via"]}};
    who(f, args);
    event("action.net.block", 6, f, "address " + data["address"].get<std::string>() + " blocked");
    return data;
  }
  if (name == "net.unblock") {
    json data = blocks_.remove(args, now, err);
    if (!err.empty()) return {};
    json f = {{"address", data["address"]}, {"via", data["via"]}};
    who(f, args);
    event("action.net.unblock", 4, f, "address block on " + data["address"].get<std::string>() + " removed");
    return data;
  }
  if (name == "pkg.update") return updates_.start(args, now, sink_, err);
  err = "unknown command";
  return {};
}

std::vector<std::string> Runner::own_peers() {
  std::vector<std::string> out;
  std::vector<TcpConn> conns;
  std::string err;
  if (!tcp_dump(conns, err)) return out;
  const auto mine = socket_inodes(o_.proc_root, static_cast<int>(::getpid()));
  const std::set<std::uint64_t> own(mine.begin(), mine.end());
  for (const auto& c : conns) {
    if (own.count(c.inode) && std::find(out.begin(), out.end(), c.remote) == out.end()) out.push_back(c.remote);
  }
  return out;
}

json Runner::host_list(std::string& err) {
  (void)err;
  const auto now = collectors::wall_now_ms();
  json out = json::object();

  std::vector<TcpConn> conns;
  std::string tcp_err;
  const bool tcp_ok = tcp_dump(conns, tcp_err);
  std::map<std::uint64_t, const TcpConn*> by_inode;
  for (const auto& c : conns) by_inode.emplace(c.inode, &c);

  /* SSH sessions, their source from the socket the session holds. */
  const auto table = read_procs(o_.proc_root);
  auto sessions = find_ssh_sessions(table);
  json sj = json::array();
  for (auto& s : sessions) {
    if (sj.size() >= kMaxSessions) break;
    for (int pid : {s.pid, s.user_pid}) {
      if (!s.source.empty()) break;
      for (auto ino : socket_inodes(o_.proc_root, pid)) {
        auto it = by_inode.find(ino);
        if (it == by_inode.end()) continue;
        s.source = it->second->remote;
        s.source_port = it->second->rport;
        break;
      }
    }
    s.start_ms = start_wall_ms(o_.proc_root, s.start);
    sj.push_back({{"pid", s.pid},
                  {"start", s.start},
                  {"start_ms", s.start_ms},
                  {"user", s.user},
                  {"tty", s.tty},
                  {"source", s.source},
                  {"source_port", s.source_port},
                  {"root", s.root},
                  {"processes", s.processes}});
  }
  out["ssh_sessions"] = std::move(sj);

  /* TCP connections, established ones first. */
  json cj = json::array();
  if (tcp_ok) {
    const auto owners = socket_owners(o_.proc_root, kMaxOwnerFds);
    const auto mine = socket_inodes(o_.proc_root, static_cast<int>(::getpid()));
    const std::set<std::uint64_t> own(mine.begin(), mine.end());
    std::stable_sort(conns.begin(), conns.end(), [](const TcpConn& a, const TcpConn& b) {
      return (a.state == 1) > (b.state == 1);
    });
    for (const auto& c : conns) {
      if (cj.size() >= kMaxConns) break;
      json r = {{"family", c.family == AF_INET6 ? 6 : 4},
                {"local", c.local},
                {"lport", c.lport},
                {"remote", c.remote},
                {"rport", c.rport},
                {"state", tcp_state_name(c.state)},
                {"uid", c.uid}};
      auto o = owners.find(c.inode);
      if (o != owners.end()) {
        r["pid"] = o->second.pid;
        r["process"] = o->second.comm;
      }
      if (own.count(c.inode)) r["agent"] = true;
      cj.push_back(std::move(r));
    }
  } else {
    out["tcp_error"] = tcp_err;
  }
  out["connections"] = std::move(cj);
  out["connections_total"] = conns.size();
  out["connections_truncated"] = conns.size() > kMaxConns;

  out["blocks"] = blocks_.list(now);
  out["firewall"] = blocks_.backend();
  out["firewall_reason"] = blocks_.backend_reason();
  out["updates"] = {{"manager", detect_manager(o_.host_root)}, {"current", updates_.current()}};
  out["php_sessions"] = o_.mode == "php-apache" || o_.mode == "php-nginx";
  out["ts"] = now;
  return out;
}

json Runner::ssh_kill(const json& args, std::string& err) {
  std::int64_t pid = 0, start = 0;
  if (!int_arg(args, "pid", pid) || !int_arg(args, "start", start) || pid <= 1 || pid > 0x3fffffff || start < 0) {
    err = "pid and start are required";
    return {};
  }
  if (pid == ::getpid()) {
    err = "refusing to end the agent itself";
    return {};
  }
  auto same = [&](const ProcTable& t) {
    for (const auto& s : find_ssh_sessions(t)) {
      if (s.pid == pid && s.start == static_cast<std::uint64_t>(start)) return true;
    }
    return false;
  };
  auto table = read_procs(o_.proc_root);
  SshSession found;
  for (auto& s : find_ssh_sessions(table)) {
    if (s.pid == pid && s.start == static_cast<std::uint64_t>(start)) found = s;
  }
  if (found.pid == 0) {
    err = "this SSH session has ended";
    return {};
  }
  /* Stop the whole tree first so nothing forks away while it is killed,
     then look again for children started in between. Every signal goes
     through memf::signal_checked with the start time read from the table:
     a pid that ended and was reused by another process in the meantime
     is left alone (D170, a pidfd where the kernel has one). */
  std::map<int, std::uint64_t> stopped;
  auto signal_one = [&](int p, std::uint64_t st, int sig) { return memf::signal_checked(o_.proc_root, p, st, sig); };
  const int self = static_cast<int>(::getpid());
  for (int round = 0; round < 4; ++round) {
    if (round > 0) {
      table = read_procs(o_.proc_root);
      if (!same(table)) break;
    }
    bool more = false;
    for (int p : process_tree(table, static_cast<int>(pid))) {
      if (p <= 1 || p == self || stopped.count(p)) continue;
      const auto it = table.find(p);
      if (it == table.end()) continue;
      const std::uint64_t st = it->second.st.start;
      errno = 0;
      if (signal_one(p, st, SIGSTOP)) {
        stopped.emplace(p, st);
        more = true;
      } else if (errno == EPERM) {
        err = "not allowed to signal the session (needs CAP_KILL)";
        for (const auto& [q, qs] : stopped) signal_one(q, qs, SIGCONT);
        return {};
      }
    }
    if (!more) break;
  }
  int killed = 0;
  for (const auto& [p, st] : stopped) killed += signal_one(p, st, SIGKILL) ? 1 : 0;
  if (killed == 0) {
    err = "this SSH session has ended";
    return {};
  }
  json f = {{"pid", found.pid}, {"user", found.user}, {"tty", found.tty}, {"processes", killed}, {"root", found.root}};
  who(f, args);
  event("action.ssh.kill", 6, f, "SSH session of " + found.user + " on " + found.tty + " ended");
  return {{"user", found.user}, {"processes", killed}};
}

json Runner::tcp_kill(const json& args, std::string& err) {
  const std::string local = str(args, "local"), remote = str(args, "remote");
  std::int64_t lport = 0, rport = 0;
  if (local.empty() || remote.empty() || !int_arg(args, "lport", lport) || !int_arg(args, "rport", rport) ||
      lport < 1 || lport > 65535 || rport < 1 || rport > 65535) {
    err = "local, lport, remote and rport are required";
    return {};
  }
  std::vector<TcpConn> conns;
  if (!tcp_dump(conns, err)) return {};
  const TcpConn* c = nullptr;
  for (const auto& x : conns) {
    if (x.local == local && x.lport == lport && x.remote == remote && x.rport == rport) {
      c = &x;
      break;
    }
  }
  if (!c) {
    err = "this connection has ended";
    return {};
  }
  const auto mine = socket_inodes(o_.proc_root, static_cast<int>(::getpid()));
  if (std::find(mine.begin(), mine.end(), c->inode) != mine.end()) {
    err = "this is the agent's own connection";
    return {};
  }
  const TcpConn target = *c;
  if (!tcp_destroy(target, err)) return {};
  json data = {{"ended", true}};
  json f = {{"local", local}, {"lport", lport}, {"remote", remote}, {"rport", rport}};
  std::int64_t minutes = 0;
  if (int_arg(args, "block_minutes", minutes) && minutes > 0) {
    json b = {{"address", remote}, {"minutes", minutes}, {"by", str(args, "by")}, {"reason", str(args, "reason")}};
    std::string berr;
    json blocked = blocks_.add(b, own_peers(), collectors::wall_now_ms(), berr);
    if (berr.empty()) {
      data["block"] = blocked;
      f["blocked_until"] = blocked["until"];
      f["block_via"] = blocked["via"];
    } else {
      data["block_error"] = berr;
      f["block_error"] = berr;
    }
  }
  who(f, args);
  event("action.tcp.kill", 6, f,
        "TCP connection " + local + ":" + std::to_string(lport) + " - " + remote + ":" + std::to_string(rport) +
            " ended");
  return data;
}

namespace {

/* sha256_fd hashes an open file as 64 lowercase hex digits; false if it cannot be read. */
bool sha256_fd(int fd, std::string& hex) {
  constexpr std::uint64_t kMaxBytes = 64ull << 20;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (!ctx) return false;
  bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
  std::vector<unsigned char> buf(1u << 16);
  std::uint64_t total = 0;
  while (ok) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0 && errno == EINTR) continue;
    if (n == 0) break;
    if (n < 0) {
      ok = false;
      break;
    }
    total += static_cast<std::uint64_t>(n);
    if (total > kMaxBytes) {
      ok = false;
      break;
    }
    ok = EVP_DigestUpdate(ctx, buf.data(), static_cast<std::size_t>(n)) == 1;
  }
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  ok = ok && EVP_DigestFinal_ex(ctx, md, &len) == 1;
  EVP_MD_CTX_free(ctx);
  if (!ok) return false;
  static const char* kHex = "0123456789abcdef";
  hex.clear();
  for (unsigned int i = 0; i < len; ++i) {
    hex.push_back(kHex[md[i] >> 4]);
    hex.push_back(kHex[md[i] & 15]);
  }
  return true;
}

/* sha256_ok: exactly 64 lowercase hex digits. */
bool sha256_ok(std::string_view s) {
  return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}

/* script_ext: the extensions a web server runs as code (the same list the server checks). */
bool script_ext(std::string_view name) {
  const auto dot = name.rfind('.');
  if (dot == std::string_view::npos || dot == 0) return false;
  std::string ext;
  for (char c : name.substr(dot + 1)) ext.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  static const std::set<std::string> kExt = {"php",  "phtml", "php3", "php4", "php5", "php7",
                                             "php8", "phar",  "jsp",  "jspx", "asp",  "aspx"};
  return kExt.count(ext) > 0;
}

}  // namespace

/*
 * webshell.delete removes one script under the web root, and only when its
 * SHA-256 is the one the alert reported (D242). A file that changed since the
 * alert stays where it is.
 */
json Runner::webshell_delete(const json& args, std::string& err) {
  if (o_.mode != "php-apache" && o_.mode != "php-nginx" && o_.mode != "java-tomcat") {
    err = "web shells are removed only on the web modes (php-apache, php-nginx, java-tomcat)";
    return {};
  }
  const std::string path = str(args, "path"), want = str(args, "sha256");
  if (path.size() < 2 || path.size() > 4096 || path.front() != '/' || path.back() == '/' || !sha256_ok(want)) {
    err = "path and sha256 are required";
    return {};
  }
  /* The same root the web status scan watches: java-tomcat scans the webapps folder by default. */
  std::string root = o_.web.webroot;
  if (o_.mode == "java-tomcat" && root == "/var/www") root = o_.web.catalina_base + "/webapps";
  while (root.size() > 1 && root.back() == '/') root.pop_back();
  if (path.size() <= root.size() + 1 || path.compare(0, root.size() + 1, root + "/") != 0) {
    err = "this file is not under the web root; nothing was removed";
    return {};
  }
  std::vector<std::string> parts;
  const std::string_view rest = std::string_view(path).substr(root.size() + 1);
  for (std::size_t pos = 0; pos <= rest.size();) {
    std::size_t slash = rest.find('/', pos);
    if (slash == std::string_view::npos) slash = rest.size();
    const std::string_view p = rest.substr(pos, slash - pos);
    if (p.empty() || p == "." || p == "..") {
      err = "the path has a part that is not allowed; nothing was removed";
      return {};
    }
    parts.emplace_back(p);
    pos = slash + 1;
  }
  if (!script_ext(parts.back())) {
    err = "only script files (php, phtml, phar, jsp, asp) are removed; nothing was removed";
    return {};
  }

  /* Walk the folders without following links, then work on the file by name in its folder. */
  const std::string dir = o_.host_root + root;
  int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    err = "cannot open " + root + ": " + std::strerror(errno);
    return {};
  }
  for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
    const int nfd = ::openat(dfd, parts[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const int saved = errno;
    ::close(dfd);
    if (nfd < 0) {
      err = std::string("cannot open a folder on the way to the file (") + std::strerror(saved) +
            "); nothing was removed";
      return {};
    }
    dfd = nfd;
  }
  const std::string& base = parts.back();
  struct stat st {};
  if (::fstatat(dfd, base.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) {
    ::close(dfd);
    err = "the file is missing or not a regular file; nothing was removed";
    return {};
  }
  const int ffd = ::openat(dfd, base.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (ffd < 0) {
    ::close(dfd);
    err = "cannot read the file; nothing was removed";
    return {};
  }
  struct stat fst {};
  const bool same = ::fstat(ffd, &fst) == 0 && fst.st_dev == st.st_dev && fst.st_ino == st.st_ino;
  std::string got;
  const bool hashed = same && sha256_fd(ffd, got);
  ::close(ffd);
  if (!hashed) {
    ::close(dfd);
    err = "the file cannot be read and hashed; nothing was removed";
    return {};
  }
  if (got != want) {
    ::close(dfd);
    err = "the file has changed since the alert (its SHA-256 differs); nothing was removed";
    return {};
  }
  struct stat now {};
  if (::fstatat(dfd, base.c_str(), &now, AT_SYMLINK_NOFOLLOW) != 0 || now.st_dev != st.st_dev ||
      now.st_ino != st.st_ino) {
    ::close(dfd);
    err = "the file was replaced while it was checked; nothing was removed";
    return {};
  }
  const int rc = ::unlinkat(dfd, base.c_str(), 0);
  const int saved = errno;
  ::close(dfd);
  if (rc != 0) {
    err = saved == EROFS ? "the folder is read-only for the agent; add it to ReadWritePaths in a drop-in for "
                           "eclipse-agent.service (ACTIONS.md)"
                         : std::string("cannot remove the file: ") + std::strerror(saved);
    return {};
  }
  json f = {{"path", path}, {"sha256", want}};
  who(f, args);
  event("action.webshell.delete", 5, f, "web shell " + path + " removed (sha256 " + want + ")");
  return {{"deleted", true}, {"path", path}, {"sha256", want}};
}

json Runner::php_kill(const json& args, std::string& err) {
  if (o_.mode != "php-apache" && o_.mode != "php-nginx") {
    err = "PHP sessions are watched only in the php-apache and php-nginx modes";
    return {};
  }
  const std::string path = str(args, "path"), id = str(args, "id");
  if (!hex12(id) || path.empty() || path.front() != '/') {
    err = "path and id are required";
    return {};
  }
  const auto installs = php::discover(o_.host_root);
  const auto list = php::watch_list(installs, o_.web.php_versions, o_.web.php_session_path,
                                    o_.web.php_session_path != WebConfig{}.php_session_path);
  const bool watched = std::any_of(list.begin(), list.end(),
                                   [&](const php::Target& t) { return t.path == path && t.note.empty(); });
  if (!watched) {
    err = "this folder is not one of the watched PHP session folders";
    return {};
  }
  const std::string dir = o_.host_root + path;
  const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dfd < 0) {
    err = "cannot open " + path + ": " + std::strerror(errno);
    return {};
  }
  const int lfd = ::dup(dfd);
  DIR* d = lfd >= 0 ? ::fdopendir(lfd) : nullptr;
  if (!d) {
    if (lfd >= 0) ::close(lfd);
    ::close(dfd);
    err = "cannot list " + path;
    return {};
  }
  std::vector<std::string> match;
  while (auto* e = ::readdir(d)) {
    std::string_view n = e->d_name;
    if (n.size() <= 5 || n.substr(0, 5) != "sess_") continue;
    if (php::session_hash(n.substr(5)) == id) match.emplace_back(n);
  }
  ::closedir(d);
  if (match.size() != 1) {
    ::close(dfd);
    err = match.empty() ? "this session has ended" : "more than one session file matches; nothing was removed";
    return {};
  }
  struct stat st {};
  if (::fstatat(dfd, match[0].c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) {
    ::close(dfd);
    err = "the session file is not a regular file; nothing was removed";
    return {};
  }
  const int rc = ::unlinkat(dfd, match[0].c_str(), 0);
  const int saved = errno;
  ::close(dfd);
  if (rc != 0) {
    err = saved == EROFS ? "the folder is read-only for the agent; add it to ReadWritePaths in a drop-in for "
                           "eclipse-agent.service (ACTIONS.md)"
                         : std::string("cannot remove the session file: ") + std::strerror(saved);
    return {};
  }
  json f = {{"path", path}, {"id", id}};
  who(f, args);
  event("action.php.kill", 5, f, "PHP session " + id + " in " + path + " ended");
  return {{"ended", true}};
}

}
