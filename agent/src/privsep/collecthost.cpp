/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker's side of the collect process, see collecthost.hpp.
 */

#include "privsep/collecthost.hpp"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>
#include <stdexcept>

#include "collectors/audit.hpp"
#include "collectors/mysql.hpp"
#include "collectors/php.hpp"
#include "collectors/postgres.hpp"
#include "collectors/scripts.hpp"
#include "core/fsutil.hpp"
#include "core/http.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"
#include "core/process.hpp"
#include "core/state.hpp"
#include "memf/collect.hpp"
#include "privsep/bpfhost.hpp"
#include "privsep/bpfproc.hpp"
#include "privsep/runtable.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

constexpr std::int64_t kStableMs = 60000;
constexpr std::size_t kMaxRuns = 16;
constexpr std::size_t kMaxQueued = 32;
constexpr std::size_t kListPage = 1200;
constexpr std::size_t kMaxFdLinks = 2000;
constexpr std::size_t kMaxReply = 200u << 10;
constexpr std::int64_t kDnsTtlMs = 300000;
constexpr std::size_t kMaxDnsNames = 64;

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t backoff(int failures) {
  if (failures <= 0) return 1000;
  return failures >= 6 ? 60000 : std::min<std::int64_t>(60000, 1000LL << failures);
}

json fail(int e) { return {{"ok", false}, {"errno", e}, {"error", std::strerror(e)}}; }
json fail(const std::string& why) { return {{"ok", false}, {"error", why}}; }

/* The real path of an open fd. */
std::string real_of(int fd) {
  char buf[4096];
  const std::string link = "/proc/self/fd/" + std::to_string(fd);
  const ssize_t n = ::readlink(link.c_str(), buf, sizeof buf - 1);
  if (n <= 0) return {};
  return std::string(buf, static_cast<std::size_t>(n));
}

json stat_json(const struct stat& st) {
  return json::array({st.st_mode, st.st_uid, st.st_gid, static_cast<std::uint64_t>(st.st_size),
                      static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(st.st_dev),
                      static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec,
                      static_cast<std::int64_t>(st.st_ctim.tv_sec) * 1000000000 + st.st_ctim.tv_nsec,
                      static_cast<std::uint64_t>(st.st_nlink)});
}

std::string dirname_of(const std::string& p) {
  const auto slash = p.rfind('/');
  if (slash == std::string::npos || slash == 0) return "/";
  return p.substr(0, slash);
}

/* Resolves symbolic links of an allowlist entry so it compares with the
   real paths the kernel reports; a missing path is kept as written. */
std::string resolved(const std::string& p) {
  char buf[4096];
  if (::realpath(p.c_str(), buf)) return buf;
  return p;
}

std::uint64_t num(const json& a, const char* k) {
  return a.contains(k) && a.at(k).is_number_unsigned() ? a.at(k).get<std::uint64_t>() : 0;
}

}

/* ---- the allowlist ---- */

void FileAllow::add_file(const std::string& path) {
  if (path.empty() || path[0] != '/') return;
  files_.insert(path);
  files_.insert(resolved(path));
}

void FileAllow::add_dir(const std::string& path) {
  if (path.empty() || path[0] != '/' || path == "/") return;
  std::string p = path;
  while (p.size() > 1 && p.back() == '/') p.pop_back();
  dirs_.insert(p);
  dirs_.insert(resolved(p));
}

bool FileAllow::file_ok(const std::string& real) const {
  if (files_.count(real)) return true;
  for (const auto& d : dirs_) {
    if (real.size() > d.size() && real.compare(0, d.size(), d) == 0 && real[d.size()] == '/') return true;
  }
  return false;
}

bool FileAllow::dir_ok(const std::string& real) const {
  if (dirs_.count(real)) return true;
  return file_ok(real);
}

void FileAllow::clear() {
  files_.clear();
  dirs_.clear();
}

json FileAllow::to_json() const { return {{"files", files_.size()}, {"dirs", dirs_.size()}}; }

FileAllow build_allowlist(const Config& cfg, const std::vector<std::string>& php_dirs) {
  FileAllow a;
  /* Login and system logs. */
  for (const char* f : {"/var/log/auth.log", "/var/log/secure", "/var/log/messages", "/var/log/syslog"}) a.add_file(f);
  a.add_file(cfg.collectors.ssh.auth_log);
  for (const auto& f : cfg.collectors.syslog.files) a.add_file(f);
  /* The kernel log (dmesg_restrict) and two root-only sysctls (memsec). */
  a.add_file("/dev/kmsg");
  a.add_file("/proc/sys/fs/protected_symlinks");
  a.add_file("/proc/sys/fs/protected_hardlinks");
  /* Web logs: the web servers' own folders, Tomcat's, and the folders of
     configured logs. */
  for (const char* d : {"/var/log/apache2", "/var/log/httpd", "/var/log/nginx"}) a.add_dir(d);
  a.add_dir(cfg.web.catalina_base + "/logs");
  if (!cfg.web.access_log.empty()) a.add_dir(dirname_of(cfg.web.access_log));
  if (!cfg.web.error_log.empty()) a.add_dir(dirname_of(cfg.web.error_log));
  /* The web root and the PHP session folders. */
  a.add_dir(cfg.web.webroot);
  a.add_dir(cfg.web.catalina_base + "/webapps");
  a.add_dir(cfg.web.php_session_path);
  for (const auto& d : php_dirs) a.add_dir(d);
  return a;
}

/* ---- CollectHost ---- */

bool CollectHost::Bucket::take(std::int64_t now) {
  if (at == 0) at = now;
  tokens = std::min(burst, tokens + per_sec * static_cast<double>(now - at) / 1000.0);
  at = now;
  if (tokens < 1) return false;
  tokens -= 1;
  return true;
}

CollectHost::CollectHost(Deps d) : d_(std::move(d)) {
  dir_ = d_.cfg.state_dir + "/collect";
  for (int i = 0; i < 2; ++i) workers_.emplace_back([this] { work(); });
  if (d_.cfg.collectors.scripts.enabled) {
    const std::string sp = d_.cfg.state_dir + "/broker/scripts-state.json";
    const bool fresh = !fs::exists(sp);
    scripts_state_ = std::make_unique<StateStore>(sp);
    if (fresh) {
      /* The hashes of the scripts the root agent saw, so an upgrade does
         not report every script as added. */
      StateStore old(d_.cfg.state_dir + "/collector-state.json");
      json h = old.get("scripts.hashes");
      if (h.is_object()) scripts_state_->set("scripts.hashes", h);
    }
    scripts_ = std::make_unique<collectors::scripts::ScriptsCollector>(d_.cfg.collectors.scripts, scripts_state_.get());
  }
}

CollectHost::~CollectHost() {
  stop(3000);
  {
    std::lock_guard<std::mutex> lk(work_mu_);
    work_stop_ = true;
  }
  work_cv_.notify_all();
  for (auto& t : workers_) {
    if (t.joinable()) t.join();
  }
  kill_runs();
  if (audit_ctl_ >= 0) ::close(audit_ctl_);
  if (scripts_state_) scripts_state_->flush();
}

pid_t CollectHost::pid() {
  std::lock_guard<std::mutex> lk(mu_);
  return pid_;
}

std::int64_t CollectHost::restart_due() {
  std::lock_guard<std::mutex> lk(mu_);
  return pid_ > 0 ? std::numeric_limits<std::int64_t>::max() : next_start_;
}

void CollectHost::prepare_dir() {
  std::string err;
  if (::geteuid() == 0) {
    auto a = ensure_account(kCollectUser, "Eclipse agent collectors", err);
    if (!a) throw std::runtime_error(err);
    account_ = *a;
    change_user_ = true;
  } else {
    account_ = {::getuid(), ::getgid()};
    change_user_ = false;
  }
  const bool first = !fs::exists(dir_);
  fs::ensure_dir(dir_, 0700);
  (void)::chmod(dir_.c_str(), 0700);
  /* A file that is gone by now (ENOENT) needs no owner. Other failures are
     counted and logged once below: collect cannot update such a file. */
  std::size_t not_owned = 0;
  int own_errno = 0;
  std::string own_first;
  auto own = [&](const std::string& p) {
    if (!change_user_ || ::lchown(p.c_str(), account_.uid, account_.gid) == 0) return true;
    const int e = errno;
    if (e == ENOENT) return true;
    if (not_owned++ == 0) {
      own_errno = e;
      own_first = p;
    }
    return false;
  };
  /* Collect cannot run without its own folder: the caller reports this and
     tries again later. */
  if (!own(dir_)) throw std::runtime_error(std::string("cannot give the folder to ") + kCollectUser + ": " + std::strerror(own_errno));
  if (first) {
    /* D316: the collectors' files are copied once; the root originals stay
       for a downgrade. The bundles move. */
    for (const char* f : {"collector-state.json", "edr.json", "dns.json", "commands.json", "syslog.json",
                          "memf-control.json", "databases.json", "load.json", "webroot-baseline.json",
                          "memforensics.json", "memf.heartbeat"}) {
      const std::string from = fs::join(d_.cfg.state_dir, f);
      auto text = fs::read_file(from, 256u << 20);
      if (!text) continue;
      const std::string to = fs::join(dir_, f);
      fs::write_file_atomic(to, *text, 0600);
      own(to);
    }
    const std::string bundles = fs::join(d_.cfg.state_dir, "memforensics");
    if (fs::exists(bundles)) (void)::rename(bundles.c_str(), fs::join(dir_, "memforensics").c_str());
    log::info("privsep: the collectors' state moved to ", dir_);
  }
  /* Everything under the folder belongs to collect, also after a root
     dead-man run or an older agent wrote there. */
  std::vector<std::string> stack{dir_};
  std::size_t seen = 0;
  while (!stack.empty() && seen < 100000) {
    const std::string d = stack.back();
    stack.pop_back();
    DIR* dp = ::opendir(d.c_str());
    if (!dp) continue;
    while (dirent* e = ::readdir(dp)) {
      if (std::strcmp(e->d_name, ".") == 0 || std::strcmp(e->d_name, "..") == 0) continue;
      ++seen;
      const std::string p = fs::join(d, e->d_name);
      struct stat st {};
      if (::lstat(p.c_str(), &st) != 0) continue;
      if (change_user_ && (st.st_uid != account_.uid || st.st_gid != account_.gid)) own(p);
      if (S_ISDIR(st.st_mode)) stack.push_back(p);
    }
    ::closedir(dp);
  }
  if (not_owned > 0) {
    log::warn("privsep: ", not_owned, " file(s) under ", dir_, " could not be given to ", kCollectUser, ", first ", own_first,
              ": ", std::strerror(own_errno));
  }
  dir_ready_ = true;
}

bool CollectHost::start_child(std::int64_t now, std::string& err) {
  if (!dir_ready_) {
    try {
      prepare_dir();
    } catch (const std::exception& e) {
      err = std::string("preparing ") + dir_ + ": " + e.what();
      return false;
    }
  }
  SpawnSpec spec;
  spec.args = {"child", "collect", "."};
  spec.cwd = dir_;
  spec.account = account_;
  spec.change_user = change_user_;
  spec.seqpacket = true;
  spec.host_view = true;
  /* The journal files are 0640 root:systemd-journal; the group reads them
     and nothing else (Phase 26a, D348). */
  if (change_user_) {
    if (auto g = find_group("systemd-journal")) spec.groups.push_back(*g);
  }
  auto child = spawn(spec, err);
  if (!child) return false;
  /* The server thread blocks on the channel itself. */
  (void)::fcntl(child->fd, F_SETFL, ::fcntl(child->fd, F_GETFL) & ~O_NONBLOCK);
  {
    std::lock_guard<std::mutex> lk(mu_);
    pid_ = child->pid;
    fd_ = child->fd;
  }
  started_ = now;
  error_.clear();
  std::vector<int> pids{static_cast<int>(::getpid()), child->pid};
  for (int p : privops::agent_pids()) {
    if (std::find(pids.begin(), pids.end(), p) == pids.end()) pids.push_back(p);
  }
  const json cfg_msg = {{"ev", "config"},
                        {"conf", d_.conf_text},
                        {"log_level", d_.log_level},
                        {"pids", pids},
                        {"mode", d_.cfg.mode}};
  if (!send_packet(child->fd, cfg_msg.dump(-1, ' ', false, json::error_handler_t::replace), {})) {
    err = "the config could not be sent";
    return false;
  }
  server_ = std::thread([this, fd = child->fd] {
    log::name_thread("ecl-collect-srv");
    serve(fd);
  });
  log::info("privsep: collect started as pid ", child->pid,
            change_user_ ? " (user eclipse-collect, no capabilities)" : " (same user)");
  return true;
}

void CollectHost::gone(const std::string& why, std::int64_t now) {
  int fd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fd = fd_;
    fd_ = -1;
    pid_ = -1;
  }
  if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
  if (server_.joinable()) server_.join();
  if (fd >= 0) ::close(fd);
  kill_runs();
  ++restarts_;
  if (now - started_ >= kStableMs) failures_ = 0;
  const auto wait = backoff(failures_++);
  next_start_ = now + wait;
  error_ = why;
  log::warn("privsep: collect ", why, "; restarting it in ", wait / 1000, " s");
  std::lock_guard<std::mutex> lk(res_mu_);
  restart_reasons_.push_back(why);
}

void CollectHost::poll(std::int64_t now) {
  pid_t p;
  {
    std::lock_guard<std::mutex> lk(mu_);
    p = pid_;
  }
  if (p > 0) {
    int status = 0;
    if (::waitpid(p, &status, WNOHANG) == p) {
      std::string why = "exited";
      if (WIFEXITED(status)) why = "exited with code " + std::to_string(WEXITSTATUS(status));
      if (WIFSIGNALED(status)) why = "was killed by signal " + std::to_string(WTERMSIG(status));
      gone(why, now);
      p = -1;
    }
  }
  if (p <= 0 && now >= next_start_) {
    std::string err;
    if (!start_child(now, err)) {
      error_ = err;
      next_start_ = now + backoff(failures_++);
      log::error("privsep: cannot start collect: ", err);
    }
  }
  reap_runs();
  refresh_allow(now);
}

void CollectHost::refresh_allow(std::int64_t now) {
  if (now < next_allow_) return;
  next_allow_ = now + 3600000;
  std::vector<std::string> dirs;
  for (const auto& t : collectors::php::watch_list(collectors::php::discover(""), d_.cfg.web.php_versions,
                                                   d_.cfg.web.php_session_path,
                                                   d_.cfg.web.php_session_path != WebConfig{}.php_session_path)) {
    if (!t.path.empty()) dirs.push_back(t.path);
  }
  FileAllow a = build_allowlist(d_.cfg, dirs);
  std::lock_guard<std::mutex> lk(allow_mu_);
  allow_ = std::move(a);
}

bool CollectHost::send_command(const std::string& cid, const std::string& name, const json& args) {
  return send_event(json{{"ev", "command"}, {"cid", cid}, {"name", name}, {"args", args}});
}

bool CollectHost::send_event(const json& ev) {
  int fd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fd = fd_;
  }
  if (fd < 0) return false;
  std::lock_guard<std::mutex> lk(send_mu_);
  return send_packet(fd, ev.dump(-1, ' ', false, json::error_handler_t::replace), {});
}

std::vector<std::pair<std::string, json>> CollectHost::take_results() {
  std::lock_guard<std::mutex> lk(res_mu_);
  std::vector<std::pair<std::string, json>> out;
  out.swap(results_);
  return out;
}

std::vector<std::string> CollectHost::take_restarts() {
  std::lock_guard<std::mutex> lk(res_mu_);
  std::vector<std::string> out;
  out.swap(restart_reasons_);
  return out;
}

json CollectHost::facts() {
  json j = {{"running", false}, {"restarts", restarts_}};
  const pid_t p = pid();
  if (p > 0) {
    json f = process_facts(p);
    j["running"] = true;
    j["pid"] = p;
    j["uid"] = f.value("uid", -1L);
    j["cap_eff"] = f.value("cap_eff", std::string());
    j["no_new_privs"] = f.value("no_new_privs", false);
    j["seccomp"] = f.value("seccomp", std::string());
    j["namespaces"] = f.value("namespaces", json::array());
  }
  if (!error_.empty()) j["error"] = error_;
  {
    std::lock_guard<std::mutex> lk(count_mu_);
    j["requests"] = counts_;
    j["refused"] = refused_;
    j["limited"] = limited_;
    if (!last_refusal_.empty()) j["last_refusal"] = last_refusal_;
  }
  {
    std::lock_guard<std::mutex> lk(allow_mu_);
    j["allowlist"] = allow_.to_json();
  }
  return j;
}

void CollectHost::stop(int wait_ms) {
  const pid_t p = pid();
  if (p <= 0) return;
  (void)send_event(json{{"ev", "stop"}});
  const auto end = mono_ms() + wait_ms;
  int status = 0;
  bool exited = false;
  while (mono_ms() < end) {
    if (::waitpid(p, &status, WNOHANG) == p) {
      exited = true;
      break;
    }
    ::poll(nullptr, 0, 50);
  }
  if (!exited) {
    (void)::kill(p, SIGKILL);
    (void)::waitpid(p, &status, 0);
  }
  int fd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fd = fd_;
    fd_ = -1;
    pid_ = -1;
  }
  if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
  if (server_.joinable()) server_.join();
  if (fd >= 0) ::close(fd);
  kill_runs();
}

void CollectHost::attach_for_test(pid_t pid, int fd) {
  (void)::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) & ~O_NONBLOCK);
  {
    std::lock_guard<std::mutex> lk(mu_);
    pid_ = pid;
    fd_ = fd;
  }
  refresh_allow(mono_ms());
  next_start_ = mono_ms() + 3600000; /* never starts a real collect */
  server_ = std::thread([this, fd] {
    log::name_thread("ecl-collect-srv");
    serve(fd);
  });
}

/* ---- the server ---- */

bool CollectHost::reply(std::uint64_t id, json resp, const std::vector<int>& fds) {
  int fd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fd = fd_;
  }
  if (fd < 0) return false;
  resp["id"] = id;
  std::string text = resp.dump(-1, ' ', false, json::error_handler_t::replace);
  if (text.size() > kBpfMaxMsg) text = json{{"id", id}, {"ok", false}, {"error", "answer too large"}}.dump();
  std::lock_guard<std::mutex> lk(send_mu_);
  return send_packet(fd, text, fds);
}

void CollectHost::serve(int fd) {
  std::string msg, err;
  std::vector<int> in;
  for (;;) {
    /* stop() shuts the socket down, which ends the wait (Phase 26b: it
       was a 1 s timeout for nothing). */
    const int r = recv_packet(fd, msg, in, 60000, err);
    if (r == 0) {
      if (d_.wake) d_.wake(); /* the child is gone: the loop restarts it */
      break;
    }
    if (r < 0) {
      if (err == "timeout") continue;
      if (d_.wake) d_.wake();
      break;
    }
    for (int f : in) ::close(f);
    CollectRequest req;
    if (!parse_collect_request(msg, req, err)) {
      {
        std::lock_guard<std::mutex> lk(count_mu_);
        ++refused_;
        last_refusal_ = err;
      }
      const json j = json::parse(msg, nullptr, false);
      const std::uint64_t id = j.is_object() && j.contains("id") && j.at("id").is_number_unsigned() ? j.at("id").get<std::uint64_t>() : 0;
      (void)reply(id, fail(err), {});
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(count_mu_);
      ++counts_[collect_op_name(req.op)];
    }
    std::vector<int> out;
    bool slow = false;
    json resp = handle(req, out, slow);
    if (slow) {
      std::lock_guard<std::mutex> lk(work_mu_);
      if (work_q_.size() >= kMaxQueued) {
        resp = fail("busy: too many slow requests are waiting");
      } else {
        work_q_.push_back(std::move(req));
        work_cv_.notify_one();
        continue;
      }
    }
    if (!(resp.contains("ok") && resp.at("ok").is_boolean() && resp.at("ok").get<bool>())) {
      /* A process or file that is gone is an answer, the rate limit is
         counted apart; the rest are refusals. */
      const int e = resp.value("errno", 0);
      std::lock_guard<std::mutex> lk(count_mu_);
      if (e == EAGAIN) {
        ++limited_;
      } else if (e != ENOENT && e != ESRCH) {
        ++refused_;
        last_refusal_ = std::string(collect_op_name(req.op)) + ": " + resp.value("error", std::string());
      }
    }
    const bool sent = reply(req.id, std::move(resp), out);
    for (int f : out) ::close(f);
    if (!sent) break;
  }
}

void CollectHost::work() {
  for (;;) {
    CollectRequest req;
    {
      std::unique_lock<std::mutex> lk(work_mu_);
      work_cv_.wait(lk, [this] { return work_stop_ || !work_q_.empty(); });
      if (work_stop_) return;
      req = std::move(work_q_.front());
      work_q_.pop_front();
    }
    std::vector<int> out;
    json resp = handle_slow(req, out);
    (void)reply(req.id, std::move(resp), out);
    for (int f : out) ::close(f);
  }
}

json CollectHost::handle(const CollectRequest& r, std::vector<int>& fds, bool& slow) {
  const json& a = r.args;
  const auto now = mono_ms();
  switch (r.op) {
    case CollectOp::FileOpen:
    case CollectOp::FileList:
    case CollectOp::FileStat: {
      {
        std::lock_guard<std::mutex> lk(rate_mu_);
        if (!files_.take(now)) return fail(EAGAIN);
      }
      const std::string path = a.at("path").get<std::string>();
      if (r.op == CollectOp::FileOpen) return file_open(path, fds);
      if (r.op == CollectOp::FileList) return file_list(path, num(a, "from"));
      return file_stat(path, a.at("follow").get<bool>());
    }
    case CollectOp::ProcLink:
    case CollectOp::ProcFds:
    case CollectOp::ProcOpen:
      return proc_op(r, fds);
    case CollectOp::Signal:
      return signal_op(r);
    case CollectOp::RunStart: {
      std::vector<std::string> argv;
      for (const auto& v : a.at("argv")) argv.push_back(v.get<std::string>());
      return run_start(argv, fds);
    }
    case CollectOp::RunWait: {
      std::lock_guard<std::mutex> lk(run_mu_);
      auto it = runs_.find(a.at("handle").get<std::uint64_t>());
      if (it == runs_.end()) return fail("no such run");
      Run& run = it->second;
      if (!run.done) {
        int st = 0;
        if (::waitpid(run.pid, &st, WNOHANG) == run.pid) {
          run.done = true;
          run.status = st;
        }
      }
      json out = {{"ok", true}, {"done", run.done}, {"status", run.status}};
      if (run.done) runs_.erase(it);
      return out;
    }
    case CollectOp::RunKill: {
      std::lock_guard<std::mutex> lk(run_mu_);
      auto it = runs_.find(a.at("handle").get<std::uint64_t>());
      if (it == runs_.end()) return fail("no such run");
      if (!it->second.done) proc::kill_tree(it->second.pid);
      return {{"ok", true}};
    }
    case CollectOp::ScriptList:
    case CollectOp::ScriptRun:
      return script_op(r, fds);
    case CollectOp::AuditRules:
    case CollectOp::AuditRead:
      return audit_op(r, fds);
    case CollectOp::DbConnect:
    case CollectOp::StatusConnect:
    case CollectOp::Resolve:
      slow = true;
      return {};
    case CollectOp::BpfPeer: {
      if (!d_.bpf) return fail("there is no bpf process");
      std::string err;
      const int fd = d_.bpf->new_peer(err);
      if (fd < 0) return fail(err.empty() ? std::string("the bpf process is not running") : err);
      fds.push_back(fd);
      return {{"ok", true}};
    }
    case CollectOp::NetPeer: {
      if (!d_.net_peer) return fail("there is no net process");
      std::string err;
      const int fd = d_.net_peer(err);
      if (fd < 0) return fail(err.empty() ? std::string("the net process is not running") : err);
      fds.push_back(fd);
      return {{"ok", true}};
    }
    case CollectOp::MfHeartbeat:
      if (d_.bpf) d_.bpf->mf_heartbeat();
      return {{"ok", true}};
    case CollectOp::MfFreezeMax:
      if (d_.bpf) d_.bpf->mf_freeze_max(static_cast<int>(a.at("ms").get<std::uint64_t>()));
      return {{"ok", true}};
    case CollectOp::MfFrozen: {
      json list = json::array();
      if (d_.bpf) {
        for (const auto& e : d_.bpf->mf_frozen()) {
          if (list.size() >= 4096) break;
          list.push_back({{"pid", e.pid}, {"start_time", e.start_time}, {"ts", e.ts}});
        }
      }
      return {{"ok", true}, {"entries", list}};
    }
    case CollectOp::MfUnfreeze:
      if (d_.bpf) d_.bpf->mf_unfreeze(static_cast<std::uint32_t>(a.at("pid").get<std::uint64_t>()));
      return {{"ok", true}};
    case CollectOp::MfResumed: {
      json list = json::array();
      if (d_.bpf) {
        for (const auto& e : d_.bpf->mf_take_resumed())
          list.push_back({{"pid", e.pid}, {"reason", e.reason}, {"resumed", e.resumed}});
      }
      return {{"ok", true}, {"entries", list}};
    }
    case CollectOp::MfShutdown:
      if (d_.bpf) d_.bpf->mf_shutdown();
      return {{"ok", true}};
    case CollectOp::CommandResult: {
      std::lock_guard<std::mutex> lk(res_mu_);
      if (results_.size() < 256) results_.emplace_back(a.at("cid").get<std::string>(), a.at("result"));
      if (d_.wake) d_.wake();
      return {{"ok", true}};
    }
  }
  return fail("unknown request");
}

json CollectHost::handle_slow(const CollectRequest& r, std::vector<int>& fds) {
  switch (r.op) {
    case CollectOp::DbConnect:
      return db_connect(r, fds);
    case CollectOp::StatusConnect:
      return status_connect(r, fds);
    case CollectOp::Resolve:
      return resolve(r.args.at("host").get<std::string>());
    default:
      return fail("not a slow request");
  }
}

/* ---- files ---- */

json CollectHost::file_open(const std::string& path, std::vector<int>& fds) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
  if (fd < 0) return fail(errno);
  struct stat st {};
  const std::string real = real_of(fd);
  bool ok = ::fstat(fd, &st) == 0 && !real.empty();
  if (ok) {
    std::lock_guard<std::mutex> lk(allow_mu_);
    ok = allow_.file_ok(real) && (S_ISREG(st.st_mode) || (S_ISCHR(st.st_mode) && real == "/dev/kmsg"));
  }
  if (!ok) {
    ::close(fd);
    return fail(EACCES);
  }
  fds.push_back(fd);
  return {{"ok", true}};
}

json CollectHost::file_list(const std::string& path, std::uint64_t from) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return fail(errno);
  const std::string real = real_of(fd);
  bool ok = !real.empty();
  if (ok) {
    std::lock_guard<std::mutex> lk(allow_mu_);
    ok = allow_.dir_ok(real);
  }
  DIR* d = ok ? ::fdopendir(fd) : nullptr;
  if (!d) {
    ::close(fd);
    return fail(EACCES);
  }
  json list = json::array();
  std::uint64_t index = 0;
  bool more = false;
  std::size_t bytes = 0;
  while (dirent* e = ::readdir(d)) {
    if (std::strcmp(e->d_name, ".") == 0 || std::strcmp(e->d_name, "..") == 0) continue;
    if (index++ < from) continue;
    if (list.size() >= kListPage || bytes > kMaxReply) {
      more = true;
      break;
    }
    struct stat st {};
    json ent = json::array({e->d_name});
    if (::fstatat(::dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0) ent.push_back(stat_json(st));
    bytes += std::strlen(e->d_name) + 96;
    list.push_back(std::move(ent));
  }
  ::closedir(d);
  return {{"ok", true}, {"entries", list}, {"more", more}};
}

json CollectHost::file_stat(const std::string& path, bool follow) {
  const int fd = ::open(path.c_str(), O_PATH | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW));
  if (fd < 0) return fail(errno);
  struct stat st {};
  const std::string real = real_of(fd);
  bool ok = ::fstat(fd, &st) == 0 && !real.empty();
  ::close(fd);
  if (ok) {
    std::lock_guard<std::mutex> lk(allow_mu_);
    ok = allow_.dir_ok(real);
  }
  if (!ok) return fail(EACCES);
  return {{"ok", true}, {"stat", stat_json(st)}};
}

/* ---- processes ---- */

json CollectHost::proc_op(const CollectRequest& r, std::vector<int>& fds) {
  const json& a = r.args;
  const int pid = static_cast<int>(a.at("pid").get<std::uint64_t>());
  const std::uint64_t start = a.at("start").get<std::uint64_t>();
  const std::string what = a.contains("what") ? a.at("what").get<std::string>() : std::string("fd");
  const bool sensitive = what == "mem" || what == "environ";
  {
    std::lock_guard<std::mutex> lk(rate_mu_);
    const auto now = mono_ms();
    if (!proc_.take(now) || (what == "mem" && !mem_.take(now))) return fail(EAGAIN);
  }
  /* The agent's own memory and environment stay its own. */
  if (sensitive && (pid <= 1 || privops::is_agent_pid(pid))) return fail(EPERM);
  if (privops::proc_start("/proc", pid) != start) return fail(ESRCH);
  const std::string base = "/proc/" + std::to_string(pid);
  json out = {{"ok", true}};
  if (r.op == CollectOp::ProcLink) {
    char buf[4096];
    const ssize_t n = ::readlink((base + "/" + what).c_str(), buf, sizeof buf);
    if (n < 0) return fail(errno);
    out["link"] = std::string(buf, static_cast<std::size_t>(n));
  } else if (r.op == CollectOp::ProcFds) {
    std::vector<std::pair<int, std::string>> links;
    if (!privops::proc_fd_links("/proc", pid, links)) return fail(errno != 0 ? errno : ESRCH);
    std::sort(links.begin(), links.end());
    json list = json::array();
    std::size_t bytes = 0;
    for (const auto& [n, l] : links) {
      if (list.size() >= kMaxFdLinks || bytes > kMaxReply) {
        out["truncated"] = true;
        break;
      }
      bytes += l.size() + 16;
      list.push_back(json::array({n, l}));
    }
    out["fds"] = std::move(list);
  } else {
    const int fd = ::open((base + "/" + what).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fail(errno);
    fds.push_back(fd);
  }
  /* The pid could have been reused meanwhile. */
  if (privops::proc_start("/proc", pid) != start) {
    for (int f : fds) ::close(f);
    fds.clear();
    return fail(ESRCH);
  }
  return out;
}

json CollectHost::signal_op(const CollectRequest& r) {
  const json& a = r.args;
  const int pid = static_cast<int>(a.at("pid").get<std::uint64_t>());
  const std::uint64_t start = a.at("start").get<std::uint64_t>();
  const int sig = static_cast<int>(a.at("sig").get<std::uint64_t>());
  if (pid <= 1 || privops::is_agent_pid(pid)) return fail(EPERM);
  {
    std::lock_guard<std::mutex> lk(run_mu_);
    for (const auto& [h, run] : runs_) {
      if (run.pid == pid) return fail(EPERM); /* the agent's own tools */
    }
  }
  /* No kernel thread (they have no exe), no process of another namespace's
     init. */
  struct stat st {};
  if (::stat(("/proc/" + std::to_string(pid) + "/exe").c_str(), &st) != 0) return fail(EPERM);
  if (sig == SIGSTOP) {
    std::lock_guard<std::mutex> lk(rate_mu_);
    if (!stop_.take(mono_ms())) return fail(EAGAIN);
  }
  if (!memf::signal_checked("/proc", pid, start, sig)) return fail(ESRCH);
  return {{"ok", true}};
}

/* ---- programs and scripts ---- */

json CollectHost::run_start(const std::vector<std::string>& argv, std::vector<int>& fds) {
  std::string why;
  if (!run_allowed(argv, why)) return fail(why);
  if (argv[0] == "/usr/sbin/smartctl" && argv.size() == 8) {
    struct stat st {};
    if (::stat(argv[7].c_str(), &st) != 0 || !(S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode))) {
      return fail(argv[7] + " is not a device");
    }
  }
  {
    std::lock_guard<std::mutex> lk(run_mu_);
    if (runs_.size() >= kMaxRuns) return fail("busy: too many programs are running");
  }
  int fd = -1;
  std::string err;
  const pid_t pid = proc::spawn_piped(argv, fd, err);
  if (pid < 0) return fail(err);
  std::lock_guard<std::mutex> lk(run_mu_);
  const std::uint64_t h = next_run_++;
  runs_[h] = Run{pid, false, 0, false, mono_ms()};
  fds.push_back(fd);
  return {{"ok", true}, {"handle", h}};
}

json CollectHost::script_op(const CollectRequest& r, std::vector<int>& fds) {
  if (!scripts_ || !d_.sink) return fail("custom scripts are off in the agent configuration");
  std::lock_guard<std::mutex> lk(scripts_mu_);
  if (r.op == CollectOp::ScriptList) {
    json snap = scripts_->snapshot(*d_.sink);
    if (scripts_state_) scripts_state_->flush_if_due(mono_ms());
    return {{"ok", true}, {"snapshot", std::move(snap)}};
  }
  {
    std::lock_guard<std::mutex> rl(run_mu_);
    if (runs_.size() >= kMaxRuns) return fail("busy: too many programs are running");
  }
  pid_t pid = -1;
  int out = -1, err_fd = -1;
  std::string err;
  if (!scripts_->spawn(r.args.at("name").get<std::string>(), *d_.sink, pid, out, err_fd, err)) return fail(err);
  std::lock_guard<std::mutex> rl(run_mu_);
  const std::uint64_t h = next_run_++;
  runs_[h] = Run{pid, false, 0, true, mono_ms()};
  fds.push_back(out);
  fds.push_back(err_fd);
  return {{"ok", true}, {"handle", h}};
}

void CollectHost::reap_runs() {
  std::lock_guard<std::mutex> lk(run_mu_);
  const auto now = mono_ms();
  for (auto it = runs_.begin(); it != runs_.end();) {
    Run& run = it->second;
    if (!run.done) {
      int st = 0;
      if (::waitpid(run.pid, &st, WNOHANG) == run.pid) {
        run.done = true;
        run.status = st;
        run.started = now; /* kept a minute for run_wait */
      }
    }
    if (run.done && now - run.started > 60000) {
      it = runs_.erase(it);
    } else {
      ++it;
    }
  }
}

void CollectHost::kill_runs() {
  std::lock_guard<std::mutex> lk(run_mu_);
  for (auto& [h, run] : runs_) {
    if (run.done) continue;
    proc::kill_tree(run.pid);
    int st = 0;
    (void)::waitpid(run.pid, &st, 0);
  }
  runs_.clear();
}

/* ---- audit ---- */

json CollectHost::audit_op(const CollectRequest& r, std::vector<int>& fds) {
  std::lock_guard<std::mutex> lk(audit_mu_);
  if (r.op == CollectOp::AuditRead) {
    collectors::audit::Sockets s;
    std::string err;
    if (!collectors::audit::open(s, err)) return fail(err);
    fds.push_back(s.mcast);
    if (audit_ctl_ >= 0) ::close(audit_ctl_);
    audit_ctl_ = s.ctl;
    return {{"ok", true}, {"locked", s.locked}, {"enabled_now", s.enabled_now}};
  }
  const json& p = r.args.at("params");
  std::vector<std::uint64_t> calls;
  for (const auto& n : p.at("syscalls")) calls.push_back(n.get<std::uint64_t>());
  std::vector<collectors::audit::RuleField> fields;
  for (const auto& f : p.at("fields")) {
    fields.push_back({f[0].get<std::uint32_t>(), f[1].get<std::uint32_t>(), f[2].get<std::uint32_t>()});
  }
  const auto arch = p.at("arch").get<std::uint32_t>();
  const std::string key = p.at("key").get<std::string>();
  if (!collectors::audit::rule_allowed(arch, calls, fields, key)) return fail("not one of the collectors' audit rules");
  if (audit_ctl_ < 0) {
    audit_ctl_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
    if (audit_ctl_ < 0) return fail(errno);
    timeval tv{2, 0};
    (void)::setsockopt(audit_ctl_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  }
  const int rc = collectors::audit::exit_rule(audit_ctl_, p.at("remove").get<bool>(), arch, calls, fields, key);
  if (rc != 0) return fail(rc);
  return {{"ok", true}};
}

/* ---- databases, status pages and names ---- */

json CollectHost::db_connect(const CollectRequest& r, std::vector<int>& fds) {
  const std::string engine = r.args.at("engine").get<std::string>();
  json facts;
  std::string err;
  int fd = -1;
  if (engine == "mysql") {
    if (!d_.cfg.databases.mysql.enabled) return fail("MySQL monitoring is off in the agent configuration");
    fd = collectors::mysql::broker_login(d_.cfg.databases.mysql, facts, err);
  } else {
    if (!d_.cfg.databases.postgresql.enabled) return fail("PostgreSQL monitoring is off in the agent configuration");
    fd = collectors::postgres::broker_login(d_.cfg.databases.postgresql, r.args.at("database").get<std::string>(),
                                            r.args.at("replication").get<bool>(), facts, err);
  }
  if (fd < 0) return fail(err);
  fds.push_back(fd);
  return {{"ok", true}, {"facts", facts}};
}

json CollectHost::status_connect(const CollectRequest& r, std::vector<int>& fds) {
  const json& a = r.args;
  const WebConfig& w = d_.cfg.web;
  const auto deadline = mono_ms() + 5000;
  std::string err;
  if (a.at("kind").get<std::string>() == "unix") {
    const std::string path = a.at("path").get<std::string>();
    std::string fpm_path;
    if (w.fpm_status_url.rfind("fcgi:/", 0) == 0) fpm_path = w.fpm_status_url.substr(5);
    const bool php_sock = path.rfind("/run/php/", 0) == 0 && path.size() > 14 &&
                          path.compare(path.size() - 5, 5, ".sock") == 0 &&
                          path.find('/', 9) == std::string::npos;
    struct stat st {};
    if ((!php_sock && path != fpm_path) || ::lstat(path.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode)) {
      return fail("not a php-fpm status socket");
    }
    const int fd = http::open_stream(path, "", 0, deadline, err);
    if (fd < 0) return fail(err);
    fds.push_back(fd);
    return {{"ok", true}};
  }
  const std::string host = a.at("host").get<std::string>();
  const int port = static_cast<int>(a.at("port").get<std::uint64_t>());
  if (!http::is_loopback(host)) return fail("only loopback addresses are allowed");
  /* The ports of the configured status pages and the defaults. */
  std::set<int> ports{80, 8080, 9000};
  for (const auto* u : {&w.apache_status_url, &w.fpm_status_url, &w.manager_url}) {
    http::Url pu;
    if (http::parse_url(*u, pu)) ports.insert(pu.port);
    if (u->rfind("fcgi:", 0) == 0) {
      const auto colon = u->rfind(':');
      if (colon != std::string::npos && colon > 5) {
        int p = 0;
        bool digits = colon + 1 < u->size() && u->size() - colon - 1 <= 5;
        for (std::size_t i = colon + 1; i < u->size() && digits; ++i) {
          digits = (*u)[i] >= '0' && (*u)[i] <= '9';
          if (digits) p = p * 10 + ((*u)[i] - '0');
        }
        if (digits && p > 0 && p <= 65535) ports.insert(p);
      }
    }
  }
  if (!ports.count(port)) return fail("not the port of a configured status page");
  const bool auth = a.at("auth").get<bool>();
  std::string request;
  if (auth) {
    /* Tomcat's manager: the two pages the collector reads, with the
       password only the broker holds (D314). */
    http::Url m;
    if (w.manager_user.empty() || !http::parse_url(w.manager_url, m) || m.port != port) {
      return fail("not the configured Tomcat manager");
    }
    std::string status_url = w.manager_url;
    if (status_url.size() >= 5 && status_url.compare(status_url.size() - 5, 5, "/text") == 0)
      status_url.resize(status_url.size() - 5);
    status_url += "/status?XML=true";
    http::Url list_u, status_u;
    (void)http::parse_url(w.manager_url + "/list", list_u);
    (void)http::parse_url(status_url, status_u);
    const std::string target = a.at("target").get<std::string>();
    if (target != list_u.target && target != status_u.target) return fail("not a Tomcat manager page the agent reads");
    std::string password, perr;
    if (!collectors::db::read_password(w.manager_password_file, password, perr) || password.empty()) {
      return fail(perr.empty() ? std::string("manager_password_file is empty") : perr);
    }
    http::Url u = m;
    u.target = target;
    request = http::request_text(u, w.manager_user, password);
    std::fill(password.begin(), password.end(), '\0');
  }
  const int fd = http::open_stream("", host, port, deadline, err);
  if (fd < 0) return fail(err);
  if (!request.empty()) {
    std::size_t off = 0;
    while (off < request.size()) {
      if (!http::wait_ready(fd, POLLOUT, deadline)) {
        ::close(fd);
        return fail("the status page did not take the request");
      }
      const ssize_t n = ::send(fd, request.data() + off, request.size() - off, MSG_NOSIGNAL);
      if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
      if (n <= 0) {
        ::close(fd);
        return fail(errno);
      }
      off += static_cast<std::size_t>(n);
    }
    std::fill(request.begin(), request.end(), '\0');
  }
  fds.push_back(fd);
  return {{"ok", true}, {"sent", !request.empty()}};
}

json CollectHost::resolve(const std::string& host) {
  const auto now = mono_ms();
  {
    std::lock_guard<std::mutex> lk(dns_mu_);
    for (auto it = dns_cache_.begin(); it != dns_cache_.end();) {
      if (now - it->second.first > kDnsTtlMs) {
        it = dns_cache_.erase(it);
      } else {
        ++it;
      }
    }
    if (auto it = dns_cache_.find(host); it != dns_cache_.end()) return {{"ok", true}, {"addrs", it->second.second}};
    if (dns_cache_.size() >= kMaxDnsNames) return fail(EAGAIN);
  }
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  std::vector<std::string> out;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
    for (auto* ai = res; ai && out.size() < 16; ai = ai->ai_next) {
      char buf[INET6_ADDRSTRLEN] = {};
      if (ai->ai_family == AF_INET) {
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(ai->ai_addr)->sin_addr, buf, sizeof buf);
      } else if (ai->ai_family == AF_INET6) {
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(ai->ai_addr)->sin6_addr, buf, sizeof buf);
      } else {
        continue;
      }
      if (std::find(out.begin(), out.end(), buf) == out.end()) out.emplace_back(buf);
    }
    ::freeaddrinfo(res);
  }
  std::lock_guard<std::mutex> lk(dns_mu_);
  dns_cache_[host] = {now, out};
  return {{"ok", true}, {"addrs", out}};
}

}
