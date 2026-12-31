/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * EDR collector, see edr.hpp.
 */

#include "collectors/edr.hpp"

#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <set>

#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"
#include "core/profile.hpp"
#include "edr_events.h"

namespace eclipse::collectors {

using nlohmann::json;
namespace L = edr_limits;

namespace {

/* Set when the broker's rate limit refused a /proc lookup (D311). */
bool g_limited = false;

std::string read_link(const std::string& p) {
  /* /proc/PID/exe and cwd of another user's process come from the broker
     in the collect process (D314). */
  if (p.rfind("/proc/", 0) == 0) {
    const auto slash = p.find('/', 6);
    if (slash != std::string::npos && slash > 6 && p.find('/', slash + 1) == std::string::npos) {
      const std::string num = p.substr(6, slash - 6);
      if (num.size() <= 9 && num.find_first_not_of("0123456789") == std::string::npos) {
        const std::string what = p.substr(slash + 1);
        std::string out = privops::proc_link("/proc", std::stoi(num), what.c_str());
        if (privops::limited()) g_limited = true;
        return out;
      }
    }
  }
  char buf[4096];
  const ssize_t n = ::readlink(p.c_str(), buf, sizeof(buf) - 1);
  if (n <= 0) return {};
  return std::string(buf, static_cast<std::size_t>(n));
}

std::string group_of(const std::string& kind) {
  if (kind == "connect" || kind == "accept" || kind == "listen") return "net";
  return kind;
}

int severity_of(const std::string& group) {
  if (group == "persist") return 7;
  if (group == "file") return 6;
  return 5;
}

std::string key_text(const json& k, const char* name) {
  auto it = k.find(name);
  if (it == k.end()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number()) return it->dump();
  return {};
}

/* Deviations with a budget of their own, sent under load too. */
bool is_guarded(const edr::Item& it) { return it.kind == "file" || it.kind == "persist"; }

std::string host_port(const std::string& addr, const std::string& port) {
  if (addr.find(':') != std::string::npos) return "[" + addr + "]:" + port;
  return addr + ":" + port;
}

std::string message(const edr::Item& it) {
  const auto& k = it.key;
  const std::string path = key_text(k, "path");
  if (it.kind == "exec") {
    std::string m = "unusual program " + path;
    const std::string parent = key_text(k, "parent");
    if (!parent.empty()) m += " started by " + parent;
    return m + " as " + key_text(k, "user");
  }
  if (it.kind == "connect") return "unusual connection from " + path + " to " + host_port(key_text(k, "addr"), key_text(k, "port"));
  if (it.kind == "accept") return "unusual inbound connection to " + path + " on port " + key_text(k, "port");
  if (it.kind == "listen") return path + " listens on unusual " + host_port(key_text(k, "addr"), key_text(k, "port"));
  if (it.kind == "persist" && key_text(k, "what") == "setuid") return "setuid file " + key_text(k, "target") + " made or changed by " + path;
  if (it.kind == "persist") return "unusual " + key_text(k, "what") + " change " + key_text(k, "target") + " by " + path;
  return "unusual write to " + key_text(k, "target") + " by " + path;
}

}

std::vector<json> learn_batches(std::vector<json> items, std::size_t max_items, std::size_t max_bytes,
                                std::size_t& dropped) {
  std::vector<json> out(1, json::array());
  std::size_t bytes = 2; /* [] */
  for (auto& item : items) {
    const std::size_t n = item.dump().size() + 1; /* and a comma */
    if (n + 2 > max_bytes) {
      ++dropped;
      continue;
    }
    if (!out.back().empty() && (out.back().size() >= max_items || bytes + n > max_bytes)) {
      out.emplace_back(json::array());
      bytes = 2;
    }
    out.back().push_back(std::move(item));
    bytes += n;
  }
  return out;
}

std::vector<std::string> passwd_names(std::string_view text) {
  std::vector<std::string> out;
  for (auto line : lines(text)) {
    if (line.empty() || line[0] == '#') continue;
    const auto c = line.find(':');
    if (c == std::string_view::npos || c == 0) continue;
    out.emplace_back(printable(line.substr(0, c), 64));
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

bool EdrCollector::HashKey::operator<(const HashKey& o) const {
  if (dev != o.dev) return dev < o.dev;
  if (ino != o.ino) return ino < o.ino;
  if (size != o.size) return size < o.size;
  return mtime_ns < o.mtime_ns;
}

EdrCollector::EdrCollector(const EdrOptions& opt, std::shared_ptr<edr::Control> control,
                           std::shared_ptr<edr::DnsControl> dns, std::shared_ptr<cmdmon::Engine> cmd)
    : opt_(opt), control_(std::move(control)), dns_(std::move(dns)), cmd_(std::move(cmd)) {
  const auto p = profile::current();
  max_procs_ = std::clamp<std::size_t>(p.edr_procs, 256, L::kMaxProcs);
  max_hashes_ = std::clamp<std::size_t>(p.edr_hashes, 128, L::kMaxHashes);
}

EdrCollector::~EdrCollector() = default;

void EdrCollector::set_probe(std::unique_ptr<edr::Probe> p) {
  probe_ = std::move(p);
  opened_ = true;
  kinds_dirty_ = true;
  maint_gen_ = 0;
  cmd_told_ = false;
}

int EdrCollector::fd() const { return probe_ ? probe_->fd() : -1; }

void EdrCollector::tick(std::int64_t wall_ms, Sink& sink) {
  const bool dns_want = dns_ && dns_->enabled();
  const bool cmd_want = cmd_ && cmd_->enabled();
  if (!opt_.enabled && !dns_want && !cmd_want) {
    /* EDR, DNS logging and command monitoring are off: no probes. */
    if (probe_) log::info("edr: eBPF probes unloaded, nothing uses them");
    cmd_told_ = false;
    probe_.reset();
    opened_ = false;
    kinds_ = 0;
    kinds_dirty_ = true;
    dns_on_ = false;
    dns_log_.clear();
    update_dns_state();
    publish_dns(sink);
    return;
  }
  if (!opened_) {
    opened_ = true;
    kinds_dirty_ = true;
    maint_gen_ = 0;
    cmd_told_ = false;
    probe_ = edr::Probe::open(reason_);
    if (probe_) {
      log::info("edr: eBPF probes loaded");
    } else {
      log::warn("edr: unavailable: ", reason_);
    }
  }
  if (cmd_ && !cmd_told_) {
    /* Commands come from the probes when exec and exit are attached. */
    bool exec_ok = false, exit_ok = false;
    std::string why = reason_;
    if (probe_) {
      for (const auto& ps : probe_->probes()) {
        if (ps.name == "exec") exec_ok = ps.attached;
        if (ps.name == "exit") exit_ok = ps.attached;
        if (!ps.attached && (ps.name == "exec" || ps.name == "exit") && why.empty()) why = ps.name + ": " + ps.error;
      }
    }
    cmd_->set_ebpf(exec_ok && exit_ok, exec_ok && exit_ok ? std::string() : why);
    cmd_told_ = true;
  }
  if (opt_.enabled) {
    if (!accounts_known_) {
      if (auto t = fs::read_file("/etc/passwd")) accounts_ = passwd_names(*t);
      accounts_known_ = true;
    }
    if (control_ && gen_ != control_->generation()) {
      const bool was = settings_.learning;
      apply_control();
      if (was && !settings_.learning) flush_learner(wall_ms, sink);
      if (!was && settings_.learning) last_flush_ = wall_ms;
    }
  }
  update_maint();
  update_kinds(false);
  update_dns_state();
  /* Ring buffer drops since start feed the load guard (D155). */
  if (probe_) load::note_ring_drops("edr", probe_->drops());
  if (opt_.enabled) {
    check_accounts(wall_ms, sink);
    if (settings_.learning &&
        (wall_ms - last_flush_ >= L::kLearnFlushMs || learner_.size() + L::kLearnBatch >= edr::kMaxLearnItems)) {
      flush_learner(wall_ms, sink);
    }
    if (suppressed_ > 0 && wall_ms / 60000 != suppressed_from_) {
      Event e;
      e.ts = wall_ms;
      e.category = "edr";
      e.type = "edr.suppressed";
      e.severity = 4;
      e.fields = {{"count", suppressed_}, {"limit_per_minute", opt_.alerts_per_minute}};
      e.raw = std::to_string(suppressed_) + " EDR deviations over the per-minute limit were not reported";
      if (const std::uint64_t guarded = guarded_.over(); guarded > 0) {
        e.severity = 6;
        e.fields["guarded"] = guarded;
        e.fields["over"] = guarded_.take_over();
        e.raw += "; " + std::to_string(guarded) + " of them change files or persistence";
        sink.keep_event(std::move(e));
      } else {
        sink.event(std::move(e));
      }
      suppressed_ = 0;
    }
  }
  if (dns_on_) {
    std::vector<Event> out;
    dns_log_.tick(wall_ms, out);
    for (auto& e : out) sink.event(std::move(e));
  }
  if (wall_ms - last_prune_ >= 60000) {
    prune(wall_ms);
    last_prune_ = wall_ms;
  }
  if (opt_.enabled) publish(sink);
  publish_dns(sink);
}

void EdrCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  if (!probe_) return;
  probe_->consume([&](const void* data, std::size_t size) {
    /* An error stays with its record. Were it to leave consume(), the ring
       buffer would hand out the same record again for ever, and one file
       name could silence EDR and command monitoring (found 2026-12-30). */
    try {
      edr::Record r;
      if (edr::decode(data, size, r)) handle(r, wall_ms, sink);
    } catch (const std::exception& ex) {
      if (bad_records_++ % 1000 == 0) log::warn("edr: a record was skipped: ", ex.what());
    }
  });
}

void EdrCollector::apply_control() {
  gen_ = control_->generation();
  settings_ = control_->get();
  if (!settings_.profile) alerted_.clear();
}

void EdrCollector::update_kinds(bool force) {
  std::uint32_t k = 0;
  if (opt_.enabled) {
    if (settings_.learning) k = EDR_KIND_EXEC | EDR_KIND_NET | EDR_KIND_FILE;
    if (settings_.profile) {
      const auto& p = *settings_.profile;
      if (p.exec_on) k |= EDR_KIND_EXEC;
      if (p.net_on) k |= EDR_KIND_NET;
      if (p.file_on || p.persist_on) k |= EDR_KIND_FILE;
    }
  }
  if (dns_ && dns_->enabled()) k |= EDR_KIND_DNS;
  if (cmd_ && cmd_->enabled()) k |= EDR_KIND_CMD;
  if (probe_ && (force || kinds_dirty_ || k != kinds_)) {
    if (!probe_->set_kinds(k)) log::warn("edr: cannot update the probe config: ", std::strerror(errno));
    kinds_dirty_ = false;
  }
  kinds_ = k;
  const bool on = probe_ && (k & EDR_KIND_DNS) != 0;
  if (on != dns_on_) {
    log::info("edr: DNS query logging ", on ? "on" : "off");
    if (!on) dns_log_.clear();
    dns_on_ = on;
  }
}

void EdrCollector::update_maint() {
  auto& reg = maint::registry();
  reg.refresh(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
                  .count());
  const auto gen = reg.generation();
  if (!probe_ || gen == maint_gen_) return;
  /* A new probe did not see what is already running start. */
  const auto seeds = maint_gen_ == 0 ? reg.running() : std::vector<maint::Seed>{};
  maint_gen_ = gen;
  /* Not tried again: a bpf process that was away gets them when it is back
     (privsep/bpfclient.cpp), and a kernel that refuses will refuse again. */
  maint_ok_ = probe_->set_maint(reg.tools(), seeds);
  if (!maint_ok_) log::warn("edr: the kernel did not take the package managers; events have no maintenance tag");
}

void EdrCollector::update_dns_state() {
  if (!dns_) return;
  if (!probe_) {
    if (opened_) {
      dns_->set_available(false, reason_);
    } else if (!edr::kernel_btf()) {
      dns_->set_available(false, "the kernel has no BTF type information (/sys/kernel/btf/vmlinux)");
    } else {
      dns_->set_available(true, {});
    }
    return;
  }
  bool ok = false;
  std::string err;
  for (const auto& p : probe_->dns_probes()) {
    if (p.attached || p.error == edr::kDnsProbeOff) {
      ok = true;
    } else if (err.empty()) {
      err = p.name + ": " + p.error;
    }
  }
  if (err.empty()) err = "the eBPF object has no DNS probes";
  dns_->set_available(ok, err);
}

void EdrCollector::publish_dns(Sink& sink) {
  if (!dns_) return;
  json probes = json::array();
  bool attached = false;
  if (probe_) {
    for (const auto& p : probe_->dns_probes()) {
      json j = {{"name", p.name}, {"attached", p.attached}};
      if (!p.error.empty()) j["error"] = p.error;
      attached = attached || p.attached;
      probes.push_back(std::move(j));
    }
  }
  const bool enabled = dns_->enabled();
  const bool available = dns_->available();
  const bool active = dns_on_ && attached;
  json s = {{"enabled", enabled},
            {"available", available},
            {"active", active},
            {"probes", std::move(probes)},
            {"sent", dns_log_.sent()},
            {"suppressed", dns_log_.dropped_total()},
            {"tracked", dns_log_.tracked()},
            {"unparsed", dns_unparsed_}};
  if (!available) s["error"] = dns_->reason();
  const std::string key =
      std::to_string(enabled) + "/" + std::to_string(available) + "/" + std::to_string(active);
  const bool notify = key != dns_notified_;
  dns_notified_ = key;
  sink.set_section("dns", std::move(s), notify);
}

void EdrCollector::publish(Sink& sink) {
  json probes = json::array();
  if (probe_) {
    for (const auto& p : probe_->probes()) {
      json j = {{"name", p.name}, {"attached", p.attached}};
      if (!p.error.empty()) j["error"] = p.error;
      probes.push_back(std::move(j));
    }
  }
  const std::int64_t version = settings_.profile ? settings_.profile->version : 0;
  json s = {{"available", probe_ != nullptr},
            {"kernel", edr::kernel_release()},
            {"btf", edr::kernel_btf()},
            {"learning", settings_.learning},
            {"profile_version", version},
            {"profile_entries", settings_.profile ? settings_.profile->entries() : 0},
            {"probes", std::move(probes)},
            {"drops", probe_ ? probe_->drops() : 0},
            {"suppressed", suppressed_total_},
            {"skipped", bad_records_},
            {"learn_items", learner_.size()},
            {"learn_overflow", learner_.overflow()},
            {"maintenance", {{"kernel", probe_ && maint_ok_}, {"tools", maint::registry().tools().size()}}}};
  if (!probe_) s["reason"] = reason_;
  const std::string key = std::to_string(probe_ != nullptr) + "/" + std::to_string(settings_.learning) + "/" +
                          std::to_string(version);
  const bool notify = key != last_notified_;
  last_notified_ = key;
  sink.set_section("edr", std::move(s), notify);
}

void EdrCollector::flush_learner(std::int64_t wall_ms, Sink& sink) {
  auto overflow = learner_.take_overflow();
  auto items = learner_.take();
  const std::int64_t from = last_flush_;
  last_flush_ = wall_ms;
  /* An empty batch still reports the period, so the server can count
     learning time on a quiet host. */
  if (from <= 0 || wall_ms <= from) return;
  std::size_t too_big = 0;
  auto batches = learn_batches(std::move(items), L::kLearnBatch, L::kLearnBytes, too_big);
  overflow += too_big;
  bool first = true;
  for (auto& batch : batches) {
    Event e;
    e.ts = wall_ms;
    e.category = "edr";
    e.type = "edr.learn";
    e.severity = 1;
    e.fields = {{"items", std::move(batch)}, {"from", from}, {"to", wall_ms}};
    if (first && overflow > 0) e.fields["overflow"] = overflow;
    first = false;
    sink.event(std::move(e));
  }
}

void EdrCollector::check_accounts(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  std::vector<std::string> added;
  if (accounts_dirty_) {
    accounts_dirty_ = false;
    if (auto t = fs::read_file("/etc/passwd")) {
      auto names = passwd_names(*t);
      std::set_difference(names.begin(), names.end(), accounts_.begin(), accounts_.end(), std::back_inserter(added));
      accounts_ = std::move(names);
    }
    if (added.size() > 20) added.resize(20);
  }
  for (auto& e : pending_) {
    if (!added.empty()) {
      e.fields["new_users"] = added;
      std::string list;
      for (const auto& a : added) list += (list.empty() ? "" : ", ") + a;
      e.raw += "; new account: " + list;
    }
    sink.keep_event(std::move(e));
  }
  pending_.clear();
}

void EdrCollector::prune(std::int64_t wall_ms) {
  for (auto it = procs_.begin(); it != procs_.end();) {
    if (wall_ms - it->second.seen > 60000 && !fs::exists("/proc/" + std::to_string(it->first))) {
      it = procs_.erase(it);
    } else {
      ++it;
    }
  }
  if (procs_.size() > max_procs_) {
    std::vector<std::pair<std::int64_t, std::uint32_t>> age;
    age.reserve(procs_.size());
    for (const auto& [pid, p] : procs_) age.emplace_back(p.seen, pid);
    std::sort(age.begin(), age.end());
    for (std::size_t i = 0; i < age.size() - max_procs_ * 3 / 4; ++i) procs_.erase(age[i].second);
  }
  for (auto it = alerted_.begin(); it != alerted_.end();) {
    if (wall_ms - it->second >= L::kDedupeMs) {
      it = alerted_.erase(it);
    } else {
      ++it;
    }
  }
}

const EdrCollector::Proc* EdrCollector::proc(std::uint32_t pid, std::int64_t wall_ms) {
  if (pid == 0) return nullptr;
  if (auto it = procs_.find(pid); it != procs_.end()) return &it->second;
  const std::string base = "/proc/" + std::to_string(pid);
  struct stat st {};
  if (::stat(base.c_str(), &st) != 0) return nullptr;
  Proc p;
  p.uid = st.st_uid;
  p.seen = wall_ms;
  p.path = read_link(base + "/exe");
  if (auto cl = fs::read_file(base + "/cmdline", 64u << 10)) {
    auto argv = edr::split_args(cl->data(), cl->size());
    if (p.path.empty() && !argv.empty()) p.path = "[" + printable(argv[0], 64) + "]";
    p.args = edr::mask_args(argv);
  }
  if (auto stt = fs::read_file(base + "/stat", 4096)) {
    const auto close = stt->rfind(')');
    if (close != std::string::npos) {
      auto w = words(std::string_view(*stt).substr(close + 1));
      std::uint64_t ppid = 0;
      if (w.size() >= 2 && parse_u64(w[1], ppid)) p.ppid = static_cast<std::uint32_t>(ppid);
      if (p.path.empty()) {
        const auto open = stt->find('(');
        if (open != std::string::npos && open < close) p.path = "[" + printable(stt->substr(open + 1, close - open - 1), 32) + "]";
      }
    }
  }
  if (procs_.size() >= max_procs_) prune(wall_ms);
  return &procs_.emplace(pid, std::move(p)).first->second;
}

std::string EdrCollector::exec_path(const edr::Record& r) const {
  if (!r.path.empty() && r.path[0] == '/') return printable(r.path, edr::kMaxPattern);
  const std::string base = "/proc/" + std::to_string(r.pid);
  if (!r.path.empty()) {
    const std::string cwd = read_link(base + "/cwd");
    if (!cwd.empty() && cwd[0] == '/') {
      std::string rel = r.path;
      while (rel.rfind("./", 0) == 0) rel.erase(0, 2);
      return printable(cwd == "/" ? "/" + rel : cwd + "/" + rel, edr::kMaxPattern);
    }
  }
  const std::string exe = read_link(base + "/exe");
  if (!exe.empty()) return printable(exe, edr::kMaxPattern);
  return "[" + (r.path.empty() ? r.comm : printable(r.path, 64)) + "]";
}

std::string EdrCollector::user(std::uint32_t uid) {
  if (auto it = users_.find(uid); it != users_.end()) return it->second;
  std::string name = std::to_string(uid);
  passwd pw{};
  passwd* res = nullptr;
  std::vector<char> buf(16384);
  if (::getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) == 0 && res && res->pw_name) {
    name = printable(res->pw_name, 64);
  }
  if (users_.size() > 4096) users_.clear();
  users_.emplace(uid, name);
  return name;
}

std::string EdrCollector::sha256_file(const std::string& path, std::uint32_t pid) {
  if (path.empty() || path[0] != '/') return {};
  struct stat st {};
  int fd = -1;
  if (::stat(path.c_str(), &st) != 0) {
    /* A binary this user cannot reach: the running process's own exe,
       opened by the broker in the collect process (D314). */
    if ((errno != EACCES && errno != EPERM) || pid == 0) return {};
    fd = privops::proc_open("/proc", static_cast<int>(pid), "exe");
    if (privops::limited()) g_limited = true;
    if (fd < 0) return {};
    if (::fstat(fd, &st) != 0) {
      ::close(fd);
      return {};
    }
  }
  if (!S_ISREG(st.st_mode) || static_cast<std::uint64_t>(st.st_size) > L::kMaxHashBytes) {
    if (fd >= 0) ::close(fd);
    return {};
  }
  const HashKey key{st.st_dev, st.st_ino, st.st_size,
                    static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec};
  if (auto it = hashes_.find(key); it != hashes_.end()) {
    if (fd >= 0) ::close(fd);
    return it->second;
  }
  if (fd < 0) fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
  if (fd < 0 && (errno == EACCES || errno == EPERM) && pid != 0) {
    fd = privops::proc_open("/proc", static_cast<int>(pid), "exe");
    if (privops::limited()) g_limited = true;
  }
  if (fd < 0) return {};
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
  std::vector<char> buf(1u << 16);
  std::uint64_t total = 0;
  while (ok) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) ok = false;
    if (n <= 0) break;
    total += static_cast<std::uint64_t>(n);
    if (total > L::kMaxHashBytes) ok = false;
    if (ok && EVP_DigestUpdate(ctx, buf.data(), static_cast<std::size_t>(n)) != 1) ok = false;
  }
  ::close(fd);
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (ok) ok = EVP_DigestFinal_ex(ctx, md, &len) == 1;
  if (ctx) EVP_MD_CTX_free(ctx);
  if (!ok) return {};
  static const char* hex = "0123456789abcdef";
  std::string s;
  s.reserve(static_cast<std::size_t>(len) * 2);
  for (unsigned int i = 0; i < len; ++i) {
    s.push_back(hex[md[i] >> 4]);
    s.push_back(hex[md[i] & 15]);
  }
  if (hashes_.size() >= max_hashes_) hashes_.clear();
  hashes_.emplace(key, s);
  return s;
}

json EdrCollector::tree(std::uint32_t pid, std::int64_t wall_ms) {
  json t = json::array();
  std::uint32_t cur = pid;
  for (int i = 0; i < L::kTreeDepth && cur > 0; ++i) {
    const Proc* p = proc(cur, wall_ms);
    if (!p) break;
    t.push_back({{"pid", cur}, {"path", p->path}, {"args", p->args}, {"user", user(p->uid)}});
    if (p->ppid == cur) break;
    cur = p->ppid;
  }
  return t;
}

void EdrCollector::handle(const edr::Record& r, std::int64_t wall_ms, Sink& sink) {
  const std::string who = user(r.uid);
  const maint::Lineage m{r.maint_tool, r.maint_pid};
  /* A package manager that starts: what started it can be read now. */
  if (r.kind == edr::Kind::Exec && m.id != 0 && m.pid == r.pid) (void)maint::registry().describe(m, "kernel");
  switch (r.kind) {
    case edr::Kind::Exec: {
      g_limited = false;
      Proc p;
      p.path = exec_path(r);
      p.args = edr::mask_args(r.argv);
      p.ppid = r.ppid;
      p.uid = r.uid;
      p.seen = wall_ms;
      if (procs_.size() >= max_procs_) prune(wall_ms);
      const Proc* pp = proc(r.ppid, wall_ms);
      const std::string parent = pp ? pp->path : std::string();
      const std::string path = p.path, args = p.args;
      procs_[r.pid] = std::move(p);
      if (cmd_ && r.auid != edr::kNoAuid) {
        cmdmon::Exec c;
        c.ts = wall_ms;
        c.pid = r.pid;
        c.ppid = r.ppid;
        c.uid = r.uid;
        c.euid = r.euid;
        c.auid = r.auid;
        c.ses = r.ses;
        c.tty = r.tty;
        /* A short command is gone before this runs; its shell is in the
           same directory. */
        c.cwd = read_link("/proc/" + std::to_string(r.pid) + "/cwd");
        if (c.cwd.empty()) c.cwd = read_link("/proc/" + std::to_string(r.ppid) + "/cwd");
        c.path = path;
        c.argv = r.argv;
        c.parent = parent;
        c.source = "ebpf";
        if (m.id != 0) c.maint = maint::registry().describe(m, "kernel");
        cmd_->exec(c, sink);
      }
      if (!(kinds_ & EDR_KIND_EXEC)) return;
      edr::Item it{"exec", {{"path", path}, {"sha256", sha256_file(path, r.pid)}, {"parent", parent}, {"user", who}}};
      json extra = {{"args", args}};
      /* D311: the broker's rate limit kept /proc from confirming the
         kernel's view; the path is the one the kernel event carried. */
      if (g_limited) extra["proc_info"] = "limited";
      observe(it, extra, r, args, wall_ms, sink);
      return;
    }
    case edr::Kind::Connect:
    case edr::Kind::Accept:
    case edr::Kind::Listen: {
      const Proc* p = proc(r.pid, wall_ms);
      const std::string path = p ? p->path : "[" + r.comm + "]";
      edr::Item it;
      if (r.kind == edr::Kind::Connect) {
        it = {"connect", {{"path", path}, {"user", who}, {"addr", r.raddr}, {"port", r.rport}}};
      } else if (r.kind == edr::Kind::Accept) {
        it = {"accept", {{"path", path}, {"user", who}, {"port", r.lport}}};
      } else {
        it = {"listen", {{"path", path}, {"user", who}, {"addr", r.laddr}, {"port", r.lport}}};
      }
      json extra = {{"laddr", r.laddr}, {"lport", r.lport}, {"raddr", r.raddr}, {"rport", r.rport}};
      if (r.kind != edr::Kind::Listen) extra["count"] = r.count;
      observe(it, extra, r, {}, wall_ms, sink);
      return;
    }
    case edr::Kind::File: {
      const auto wc = edr::classify(r);
      if (wc.kind.empty()) return;
      const Proc* p = proc(r.pid, wall_ms);
      const std::string path = p ? p->path : "[" + r.comm + "]";
      edr::Item it;
      if (wc.kind == "persist") {
        it = {"persist", {{"path", path}, {"target", wc.target}, {"what", wc.what}}};
        if (wc.what == "account" && wc.target.rfind("/etc/passwd", 0) == 0) accounts_dirty_ = true;
      } else {
        it = {"file", {{"path", path}, {"target", wc.target}}};
      }
      json extra = {{"file", printable(r.path, edr::kMaxPattern)}, {"op", r.op}};
      if (r.setid || r.op == "mode") {
        char mode[8];
        (void)std::snprintf(mode, sizeof(mode), "%04o", r.mode & 07777u);
        extra["mode"] = mode;
        if (r.op == "mode") extra["owner"] = user(r.owner);
      }
      observe(it, extra, r, {}, wall_ms, sink);
      return;
    }
    case edr::Kind::Dns:
      dns_query(r, who, wall_ms, sink);
      return;
    case edr::Kind::Exit:
      if (cmd_) cmd_->exit_status(r.pid, r.exit_code, wall_ms, sink);
      return;
  }
}

void EdrCollector::dns_query(const edr::Record& r, const std::string& who, std::int64_t wall_ms, Sink& sink) {
  if (!dns_on_) return;
  std::string qname;
  std::uint16_t qtype = 0;
  if (!edr::parse_dns_query(r.payload.data(), r.payload.size(), qname, qtype)) {
    ++dns_unparsed_;
    return;
  }
  edr::DnsQuery q;
  q.qname = std::move(qname);
  q.qtype = edr::qtype_name(qtype);
  /* The program now, not a cached one: without EDR exec events a pid
     that has since run another program would keep its old path. */
  q.path = read_link("/proc/" + std::to_string(r.pid) + "/exe");
  if (!q.path.empty()) {
    q.path = printable(q.path, edr::kMaxPattern);
  } else if (auto it = procs_.find(r.pid); it != procs_.end()) {
    q.path = it->second.path;
  } else {
    q.path = "[" + r.comm + "]";
  }
  q.comm = r.comm;
  q.pid = r.pid;
  q.uid = r.uid;
  q.user = who;
  q.server = r.raddr;
  q.port = r.rport;
  q.proto = r.proto;
  std::vector<Event> out;
  dns_log_.add(q, wall_ms, out);
  for (auto& e : out) sink.event(std::move(e));
}

void EdrCollector::observe(const edr::Item& item, const json& extra, const edr::Record& r, const std::string& sample,
                           std::int64_t wall_ms, Sink& sink) {
  if (settings_.learning) {
    /* At load level 2 and above learning pauses (D157): the sightings are
       counted as shed; deviations below still fire. */
    if (load::level() >= 2)
      load::count_shed("edr_learn", r.count);
    else
      learner_.add(item, wall_ms, item.kind == "exec" ? sample : std::string(), r.count);
  }
  if (settings_.profile && settings_.profile->deviates(item)) deviation(item, extra, r, wall_ms, sink);
}

bool EdrCollector::in_budget(const edr::Item& item, const edr::Record& r, std::int64_t wall_ms) {
  const std::int64_t minute = wall_ms / 60000;
  if (minute != minute_) {
    minute_ = minute;
    minute_count_ = 0;
  }
  bool ok = true;
  if (is_guarded(item)) {
    /* What fills a budget raises the alert it could hide, for the same user
       (Phase 27h). A package upgrade raises none, and neither does a
       container, whose root has the user id of the host's: both are apart. */
    std::string key = item.kind == "file" ? item.kind : key_text(item.key, "what");
    key += " by " + budget_user(r.uid, user(r.uid));
    if (r.maint_tool != 0) key += " in a package upgrade";
    if (r.container) key += " in a container";
    ok = guarded_.take(key, r.uid == 0 ? opt_.alerts_per_minute : std::max(1, opt_.alerts_per_minute / 3), wall_ms);
  } else {
    ok = minute_count_ < opt_.alerts_per_minute;
    if (ok) ++minute_count_;
  }
  if (!ok) {
    if (suppressed_ == 0) suppressed_from_ = minute;
    ++suppressed_;
    ++suppressed_total_;
  }
  return ok;
}

void EdrCollector::deviation(const edr::Item& item, const json& extra, const edr::Record& r, std::int64_t wall_ms,
                             Sink& sink) {
  const maint::Lineage m{r.maint_tool, r.maint_pid};
  const bool guarded = is_guarded(item);
  /* The same item is news again outside maintenance, and below a package
     manager that something else started (Phase 27a). */
  json md = m.id != 0 ? maint::registry().describe(m, "kernel") : json();
  std::string id = item.kind + "\n" + item.key.dump();
  if (m.id != 0) id += "\nmaint " + (md.is_object() && md.contains("started_by") ? md["started_by"].dump() : std::string());
  /* So is a file or persistence change by someone else, or to someone
     else's file: the first one must not hide the second (Phase 27h). */
  if (guarded) {
    id += "\nuid " + std::to_string(r.uid) + (r.container ? " container" : "");
    if (extra.contains("owner")) id += "\nowner " + extra["owner"].dump();
  }
  if (auto it = alerted_.find(id); it != alerted_.end() && wall_ms - it->second < L::kDedupeMs) return;
  if (!in_budget(item, r, wall_ms)) return;
  if (alerted_.size() >= L::kMaxDedupe) prune(wall_ms);
  if (alerted_.size() >= L::kMaxDedupe) alerted_.clear();
  alerted_[id] = wall_ms;

  const std::string group = group_of(item.kind);
  Event e;
  e.ts = wall_ms;
  e.category = "edr";
  e.type = "edr.deviation." + group;
  e.severity = severity_of(group);
  e.fields = item.key;
  e.fields["kind"] = item.kind;
  for (auto it = extra.begin(); it != extra.end(); ++it) e.fields[it.key()] = it.value();
  e.fields["pid"] = r.pid;
  e.fields["uid"] = r.uid;
  if (!e.fields.contains("user")) e.fields["user"] = user(r.uid);
  if (r.container) e.fields["container"] = true;
  json t = tree(r.pid, wall_ms);
  if (t.size() > 1) e.fields["ppid"] = t[1]["pid"];
  e.fields["tree"] = std::move(t);
  if (m.id != 0) {
    if (md.is_object()) e.fields["maint"] = std::move(md);
  }
  e.fields["profile_version"] = settings_.profile ? settings_.profile->version : 0;
  e.raw = message(item);
  if (item.kind == "persist" && key_text(item.key, "what") == "account" && accounts_dirty_) {
    pending_.push_back(std::move(e));
  } else if (guarded) {
    sink.keep_event(std::move(e));
  } else {
    sink.event(std::move(e));
  }
}

}
