/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Kernel module collector implementation. Audit netlink structures come
 * from <linux/audit.h>; nothing here links against libaudit.
 */

#include "collectors/modules.hpp"

#include "collectors/audit.hpp"

#include <linux/audit.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <set>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr const char* kRuleKey = "eclipse_mod";
constexpr std::int64_t kRetryMs = 300000;
constexpr std::int64_t kRuleRefreshMs = 300000;
constexpr std::int64_t kRecordWaitMs = 2000;
constexpr std::int64_t kDedupMs = 30000;
constexpr std::size_t kMaxPending = 256;

using audit::kArchAarch64;
using audit::kArchI386;
using audit::kArchX86_64;

constexpr int kTypeSyscall = 1300;
constexpr int kTypeEoe = 1320;
constexpr int kTypeKernModule = 1330;

struct ArchCalls {
  std::uint32_t arch;
  std::uint64_t init, del, finit;
};

constexpr ArchCalls kArches[] = {
    {kArchX86_64, 175, 176, 313},
    {kArchI386, 128, 129, 350},
    {kArchAarch64, 105, 106, 273},
};

std::string err_text(int e) { return std::strerror(e); }

json num_or_str(const std::map<std::string, std::string>& f, const char* key) {
  auto it = f.find(key);
  if (it == f.end()) return nullptr;
  std::int64_t v = 0;
  if (parse_i64(it->second, v)) return v;
  return printable(it->second, 256);
}

}

std::vector<ModuleInfo> parse_proc_modules(std::string_view text) {
  std::vector<ModuleInfo> out;
  for (auto line : lines(text)) {
    auto w = words(line);
    if (w.size() < 5) continue;
    ModuleInfo m;
    m.name = printable(w[0], 64);
    parse_u64(w[1], m.size);
    parse_u64(w[2], m.instances);
    if (w[3] != "-") {
      std::string_view deps = w[3];
      while (!deps.empty()) {
        auto c = deps.find(',');
        auto d = deps.substr(0, c);
        if (!d.empty() && m.used_by.size() < 64) m.used_by.push_back(printable(d, 64));
        if (c == std::string_view::npos) break;
        deps.remove_prefix(c + 1);
      }
    }
    m.state = printable(w[4], 16);
    if (w.size() >= 7 && w[6].size() > 2 && w[6].front() == '(' && w[6].back() == ')') {
      m.flags = printable(w[6].substr(1, w[6].size() - 2), 16);
    }
    if (!m.name.empty()) out.push_back(std::move(m));
  }
  return out;
}

std::string taint_letters(std::uint64_t value) {
  static constexpr char kLetters[] = "PFSRMBUDAWCIOELKXTN";
  std::string out;
  for (std::size_t i = 0; i + 1 < sizeof kLetters; ++i) {
    if (value & (1ull << i)) out.push_back(kLetters[i]);
  }
  return out;
}

constexpr std::int64_t kMaxAuditSec = 253402300799; /* 9999-12-31T23:59:59Z */

bool parse_audit_header(std::string_view msg, std::int64_t& ts_ms, std::uint64_t& serial, std::string_view& rest) {
  if (msg.substr(0, 6) != "audit(") return false;
  auto close = msg.find("):");
  if (close == std::string_view::npos) return false;
  auto inner = msg.substr(6, close - 6);
  auto colon = inner.find(':');
  auto dot = inner.find('.');
  if (colon == std::string_view::npos || dot == std::string_view::npos || dot > colon) return false;
  std::int64_t sec = 0, frac = 0;
  if (!parse_i64(inner.substr(0, dot), sec) || !parse_i64(inner.substr(dot + 1, colon - dot - 1), frac)) return false;
  if (!parse_u64(inner.substr(colon + 1), serial)) return false;
  /* Found by fuzz_logs: sec * 1000 overflowed for huge values. Real audit
     stamps are positive and before year 10000. */
  if (sec < 0 || sec > kMaxAuditSec || frac < 0) return false;
  const auto frac_len = colon - dot - 1;
  std::int64_t ms = frac;
  for (std::size_t i = frac_len; i < 3; ++i) ms *= 10;
  for (std::size_t i = 3; i < frac_len; ++i) ms /= 10;
  ts_ms = sec * 1000 + ms;
  rest = msg.substr(close + 2);
  while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1);
  return true;
}

std::map<std::string, std::string> parse_audit_fields(std::string_view s) {
  static const std::set<std::string_view> kHexFields = {"comm", "exe", "name", "key", "proctitle", "cwd"};
  std::map<std::string, std::string> out;
  std::size_t i = 0;
  while (i < s.size() && out.size() < 64) {
    while (i < s.size() && s[i] == ' ') ++i;
    auto eq = s.find('=', i);
    if (eq == std::string_view::npos) break;
    auto key = s.substr(i, eq - i);
    /* An AppArmor label holds a space (subj=NAME (enforce) msg='...'): the
       key is the last word, or the field behind the label would be lost. */
    if (const auto sp = key.rfind(' '); sp != std::string_view::npos) key.remove_prefix(sp + 1);
    std::size_t j = eq + 1;
    std::string value;
    bool quoted = false;
    if (j < s.size() && s[j] == '"') {
      auto end = s.find('"', j + 1);
      if (end == std::string_view::npos) end = s.size();
      value = std::string(s.substr(j + 1, end - j - 1));
      i = end + 1;
      quoted = true;
    } else if (j < s.size() && s[j] == '\'') {
      /* Nested message (msg='...') is kept as one value. It is the last
         field, and a command in it may hold a quote. */
      auto end = key == "msg" ? s.rfind('\'') : s.find('\'', j + 1);
      if (end == std::string_view::npos || end <= j) end = s.size();
      value = std::string(s.substr(j + 1, end - j - 1));
      i = end + 1;
      quoted = true;
    } else {
      auto end = s.find(' ', j);
      if (end == std::string_view::npos) end = s.size();
      value = std::string(s.substr(j, end - j));
      i = end;
    }
    if (key.empty()) continue;
    if (!quoted && kHexFields.count(key) && audit::is_hex(value)) value = audit::hex_decode(value);
    /* The result of a user record stands at the end of msg (Phase 27h); the
       kernel cuts the text at 8560 characters. */
    out[std::string(key)] = printable(value, key == "msg" ? 16384 : 512);
  }
  return out;
}

std::string module_syscall(std::uint32_t arch, std::uint64_t syscall) {
  for (const auto& a : kArches) {
    if (a.arch != arch) continue;
    if (syscall == a.init) return "init_module";
    if (syscall == a.finit) return "finit_module";
    if (syscall == a.del) return "delete_module";
  }
  return "";
}

ModulesCollector::ModulesCollector(ModulesOptions opt, StateStore* state, std::string proc_root)
    : opt_(opt), state_(state), proc_(std::move(proc_root)) {}

ModulesCollector::~ModulesCollector() { close_audit(); }

void ModulesCollector::close_audit() {
  if (ctl_fd_ >= 0) ::close(ctl_fd_);
  if (mcast_fd_ >= 0) ::close(mcast_fd_);
  ctl_fd_ = mcast_fd_ = -1;
}

bool ModulesCollector::add_rules(std::string& err) {
  const auto native = audit::native_arches();
  bool any = false;
  for (const auto& a : kArches) {
    if (std::find(native.begin(), native.end(), a.arch) == native.end()) continue;
    any = true;
    const int rc = audit::exit_rule(ctl_fd_, false, a.arch, {a.init, a.del, a.finit}, {}, kRuleKey);
    if (rc != 0) {
      err = "cannot add audit rule: " + err_text(rc);
      return false;
    }
  }
  if (!any) {
    err = "unsupported architecture";
    return false;
  }
  return true;
}

void ModulesCollector::setup_audit() {
  close_audit();
  last_setup_ = mono_now_ms();
  if (!opt_.audit) {
    audit_status_ = "disabled in config";
    return;
  }
  audit::Sockets sk;
  std::string err;
  if (!audit::open(sk, err)) {
    audit_status_ = "unavailable: " + err;
    return;
  }
  ctl_fd_ = sk.ctl;
  mcast_fd_ = sk.mcast;
  if (sk.enabled_now) log::info("kernel audit was disabled, enabled it for module events");
  const bool locked = sk.locked;
  if (!locked && !add_rules(err)) {
    audit_status_ = "unavailable: " + err;
    close_audit();
    return;
  }
  last_rule_ = mono_now_ms();
  audit_status_ = locked ? "active (rules locked, relying on existing rules)" : "active";
  log::info("kernel module audit ", audit_status_);
}

void ModulesCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  std::string err;
  const bool ok = audit::read(mcast_fd_, [&](int type, std::string_view text) {
    if (type >= 1300) handle_audit(type, text, sink);
  }, err);
  if (!ok) {
    audit_status_ = "unavailable: " + err;
    close_audit();
    return;
  }
  flush_audit(false, sink);
}

void ModulesCollector::handle_audit(int type, std::string_view text, Sink& sink) {
  std::int64_t ts = 0;
  std::uint64_t serial = 0;
  std::string_view rest;
  if (!parse_audit_header(text, ts, serial, rest)) return;

  if (type == kTypeSyscall) {
    auto f = parse_audit_fields(rest);
    std::uint64_t arch = 0, nr = 0;
    auto a = f.find("arch");
    auto s = f.find("syscall");
    if (a == f.end() || s == f.end() || !parse_u64(s->second, nr)) return;
    try {
      arch = std::stoull(a->second, nullptr, 16);
    } catch (...) {
      return;
    }
    auto call = module_syscall(static_cast<std::uint32_t>(arch), nr);
    if (call.empty()) return;
    if (pending_.size() >= kMaxPending) flush_audit(true, sink);
    Pending p;
    p.ts = ts;
    p.created = mono_now_ms();
    p.action = call;
    p.syscall = std::move(f);
    pending_[serial] = std::move(p);
    return;
  }
  auto it = pending_.find(serial);
  if (it == pending_.end()) return;
  if (type == kTypeKernModule) {
    auto f = parse_audit_fields(rest);
    if (auto n = f.find("name"); n != f.end()) it->second.module = printable(n->second, 64);
  } else if (type == kTypeEoe) {
    emit(it->second, sink);
    pending_.erase(it);
  }
}

void ModulesCollector::flush_audit(bool all, Sink& sink) {
  const auto now = mono_now_ms();
  for (auto it = pending_.begin(); it != pending_.end();) {
    if (all || now - it->second.created >= kRecordWaitMs) {
      emit(it->second, sink);
      it = pending_.erase(it);
    } else {
      ++it;
    }
  }
}

void ModulesCollector::emit(const Pending& p, Sink& sink) {
  const auto& f = p.syscall;
  const bool ok = f.count("success") && f.at("success") == "yes";
  const bool unload = p.action == "delete_module";
  if (unload && !ok) return;

  Event e;
  e.ts = p.ts;
  e.category = "kernel";
  if (unload) {
    e.type = "kernel.module.unload";
    e.severity = 6;
  } else if (ok) {
    e.type = "kernel.module.load";
    e.severity = 7;
  } else {
    e.type = "kernel.module.load_failed";
    e.severity = 9;
  }
  e.fields = {{"module", p.module},
              {"source", "audit"},
              {"pid", num_or_str(f, "pid")},
              {"ppid", num_or_str(f, "ppid")},
              {"uid", num_or_str(f, "uid")},
              {"auid", num_or_str(f, "auid")},
              {"comm", f.count("comm") ? f.at("comm") : ""},
              {"exe", f.count("exe") ? f.at("exe") : ""},
              {"syscall", p.action}};
  if (!ok) e.fields["exit"] = num_or_str(f, "exit");
  if (!p.module.empty()) audit_seen_[p.module + (unload ? "-" : "+")] = mono_now_ms();
  sink.event(std::move(e));
}

void ModulesCollector::tick(std::int64_t wall_ms, Sink& sink) {
  const auto now = mono_now_ms();
  const bool active = mcast_fd_ >= 0;
  if (!active && (last_setup_ == 0 || now - last_setup_ >= kRetryMs)) {
    if (opt_.audit || last_setup_ == 0) setup_audit();
  } else if (active && ctl_fd_ >= 0 && now - last_rule_ >= kRuleRefreshMs) {
    std::string err;
    if (!add_rules(err)) log::warn("kernel module audit: ", err);
    last_rule_ = now;
  }
  flush_audit(false, sink);
  for (auto it = audit_seen_.begin(); it != audit_seen_.end();) {
    it = now - it->second > 2 * kDedupMs ? audit_seen_.erase(it) : std::next(it);
  }

  auto text = fs::read_file(fs::join(proc_, "modules"), 4u << 20);
  if (!text) throw std::runtime_error("cannot read " + fs::join(proc_, "modules"));
  std::map<std::string, ModuleInfo> cur;
  for (auto& m : parse_proc_modules(*text)) cur[m.name] = std::move(m);

  auto recently = [&](const std::string& key) {
    auto it = audit_seen_.find(key);
    return it != audit_seen_.end() && now - it->second <= kDedupMs;
  };
  if (!first_) {
    for (const auto& [name, m] : cur) {
      if (modules_.count(name) || recently(name + "+")) continue;
      Event e;
      e.ts = wall_ms;
      e.category = "kernel";
      e.type = "kernel.module.load";
      e.severity = 7;
      e.fields = {{"module", name}, {"source", "proc"}, {"size", m.size}};
      sink.event(std::move(e));
    }
    for (const auto& [name, m] : modules_) {
      if (cur.count(name) || recently(name + "-")) continue;
      Event e;
      e.ts = wall_ms;
      e.category = "kernel";
      e.type = "kernel.module.unload";
      e.severity = 6;
      e.fields = {{"module", name}, {"source", "proc"}, {"size", m.size}};
      sink.event(std::move(e));
    }
  }
  modules_ = std::move(cur);

  std::uint64_t taint = 0;
  if (auto t = fs::read_file(fs::join(proc_, "sys/kernel/tainted"), 64)) parse_u64(fs::trim(*t), taint);
  if (state_) {
    auto prev = state_->get("kernel_taint");
    if (prev.is_number_unsigned() || prev.is_number_integer()) {
      const auto before = prev.get<std::uint64_t>();
      const auto added = taint & ~before;
      if (added != 0) {
        Event e;
        e.ts = wall_ms;
        e.category = "kernel";
        e.type = "kernel.taint";
        e.severity = 9;
        e.fields = {{"value", taint},
                    {"previous", before},
                    {"flags", taint_letters(taint)},
                    {"new_flags", taint_letters(added)}};
        sink.event(std::move(e));
      }
    }
    state_->set("kernel_taint", taint);
  }

  sink.sample(wall_ms, "kernel.modules", static_cast<double>(modules_.size()));
  sink.sample(wall_ms, "kernel.tainted", static_cast<double>(taint));

  json list = json::array();
  std::string signature = std::to_string(taint) + ":" + audit_status_ + ":";
  for (const auto& [name, m] : modules_) {
    list.push_back({{"name", m.name},
                    {"size", m.size},
                    {"instances", m.instances},
                    {"used_by", m.used_by},
                    {"state", m.state},
                    {"flags", m.flags}});
    signature += name + ",";
  }
  json section = {{"count", modules_.size()},
                  {"tainted", taint},
                  {"taint_flags", taint_letters(taint)},
                  {"audit", audit_status_},
                  {"modules", std::move(list)}};
  const bool notify = signature != last_signature_;
  last_signature_ = signature;
  sink.set_section("kernel_modules", std::move(section), notify);
  first_ = false;
}

}
