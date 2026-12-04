/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Syslog forwarding implementation. The journal child is started with
 * --priority so journald drops the less urgent messages before they reach
 * the agent; the other filters run here. A settings change restarts the
 * child from the saved cursor, so nothing is lost or repeated.
 */

#include "collectors/syslog.hpp"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <regex>

#include "collectors/crash.hpp"
#include "collectors/ssh.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "edr/edr.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kMaxBuffer = 4u << 20;
constexpr std::size_t kFileChunk = 1u << 20;
constexpr std::int64_t kMinuteMs = 60000;
constexpr std::size_t kMaxSeen = 500;
constexpr std::size_t kShownSeen = 30;
constexpr std::size_t kMaxList = 64;

const char* const kPriorities[] = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"};
const char* const kFacilities[] = {"kern",     "user",   "mail",   "daemon", "auth",   "syslog", "lpr",    "news",
                                   "uucp",     "cron",   "authpriv", "ftp",  "ntp",    "security", "console", "clock",
                                   "local0",   "local1", "local2", "local3", "local4", "local5", "local6", "local7"};

std::string lower(std::string_view s) {
  std::string out(s);
  for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

std::string field_string(const json& j) {
  if (j.is_string()) return j.get<std::string>();
  if (j.is_array()) {
    /* journald sends non UTF-8 messages as a byte array. */
    std::string out;
    for (const auto& b : j) {
      if (b.is_number_unsigned() || b.is_number_integer()) out.push_back(static_cast<char>(b.get<int>() & 0xff));
      if (out.size() >= 8192) break;
    }
    return out;
  }
  return {};
}

int field_int(const json& j, const char* key, int fallback) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_string()) return fallback;
  std::int64_t v = 0;
  if (!parse_i64(it->get<std::string>(), v) || v < 0 || v > 1000000000) return fallback;
  return static_cast<int>(v);
}

bool any_glob(const std::vector<std::string>& patterns, std::string_view text) {
  for (const auto& p : patterns) {
    if (edr::glob(p, text)) return true;
  }
  return false;
}

bool program_list(const json& v, const char* key, std::vector<std::string>& out, std::string& error) {
  if (!v.is_array() || v.size() > kMaxList) {
    error = std::string(key) + " must be a list of at most 64 program names";
    return false;
  }
  std::vector<std::string> list;
  for (const auto& x : v) {
    if (!x.is_string()) {
      error = std::string(key) + " must be a list of program names";
      return false;
    }
    const auto s = x.get<std::string>();
    const bool ok = !s.empty() && s.size() <= 128 && std::all_of(s.begin(), s.end(), [](char c) {
      return c > 0x20 && c < 0x7f;
    });
    if (!ok) {
      error = std::string(key) + ": program names are 1 to 128 printable characters without spaces";
      return false;
    }
    list.push_back(s);
  }
  out = std::move(list);
  return true;
}

}

const char* syslog_priority_name(int priority) {
  return priority >= 0 && priority < 8 ? kPriorities[priority] : "";
}

int syslog_priority_of(std::string_view name) {
  if (name.size() == 1 && name[0] >= '0' && name[0] <= '7') return name[0] - '0';
  const auto n = lower(name);
  if (n == "panic") return 0;
  if (n == "error") return 3;
  if (n == "warn") return 4;
  for (int i = 0; i < 8; ++i) {
    if (n == kPriorities[i]) return i;
  }
  return -1;
}

const char* syslog_facility_name(int facility) {
  return facility >= 0 && facility < 24 ? kFacilities[facility] : "";
}

int syslog_facility_of(std::string_view name) {
  for (int i = 0; i < 24; ++i) {
    if (name == kFacilities[i]) return i;
  }
  return -1;
}

SyslogSettings syslog_from_options(const SyslogOptions& o) {
  SyslogSettings s;
  s.enabled = o.enabled;
  s.min_priority = o.min_priority;
  s.facilities = o.facilities;
  s.programs = o.programs;
  s.ignore_programs = o.ignore_programs;
  s.max_per_minute = o.max_per_minute;
  return s;
}

json syslog_settings_json(const SyslogSettings& s) {
  return {{"enabled", s.enabled},
          {"min_priority", s.min_priority},
          {"facilities", s.facilities},
          {"programs", s.programs},
          {"ignore_programs", s.ignore_programs},
          {"max_per_minute", s.max_per_minute}};
}

bool syslog_merge(const json& args, SyslogSettings& s, std::string& error) {
  if (!args.is_object()) {
    error = "arguments must be an object";
    return false;
  }
  for (auto it = args.begin(); it != args.end(); ++it) {
    const auto& k = it.key();
    const auto& v = it.value();
    if (k == "enabled") {
      if (!v.is_boolean()) {
        error = "enabled must be true or false";
        return false;
      }
      s.enabled = v.get<bool>();
    } else if (k == "min_priority") {
      int p = -1;
      if (v.is_number_integer() && v.get<std::int64_t>() >= 0 && v.get<std::int64_t>() <= 7) p = v.get<int>();
      else if (v.is_string()) p = syslog_priority_of(v.get<std::string>());
      if (p < 0) {
        error = "min_priority must be 0 to 7 or a priority name (emerg .. debug)";
        return false;
      }
      s.min_priority = p;
    } else if (k == "facilities") {
      if (!v.is_array() || v.size() > 24) {
        error = "facilities must be a list of facility names";
        return false;
      }
      std::vector<std::string> list;
      for (const auto& x : v) {
        if (!x.is_string() || syslog_facility_of(x.get<std::string>()) < 0) {
          error = "facilities: unknown facility " + (x.is_string() ? printable(x.get<std::string>(), 32) : "");
          return false;
        }
        if (std::find(list.begin(), list.end(), x.get<std::string>()) == list.end()) list.push_back(x.get<std::string>());
      }
      s.facilities = std::move(list);
    } else if (k == "programs" || k == "ignore_programs") {
      if (!program_list(v, k.c_str(), k == "programs" ? s.programs : s.ignore_programs, error)) return false;
    } else if (k == "max_per_minute") {
      if (!v.is_number_integer() || v.get<std::int64_t>() < 10 || v.get<std::int64_t>() > 10000) {
        error = "max_per_minute must be 10 to 10000";
        return false;
      }
      s.max_per_minute = v.get<int>();
    } else {
      error = "unknown setting " + printable(k, 64);
      return false;
    }
  }
  return true;
}

/* ---- settings ---- */

SyslogControl::SyslogControl(std::string path) : path_(std::move(path)) {}

void SyslogControl::load(const SyslogOptions& defaults) {
  SyslogSettings s = syslog_from_options(defaults);
  if (auto t = fs::read_file(path_, 64u << 10)) {
    std::string err;
    SyslogSettings saved = s;
    bool ok = false;
    try {
      ok = syslog_merge(json::parse(*t), saved, err);
    } catch (const std::exception& e) {
      err = e.what();
    }
    if (ok) s = std::move(saved);
    else log::warn("syslog: ignoring ", path_, ": ", err);
  }
  std::lock_guard<std::mutex> lk(mu_);
  s_ = std::move(s);
  ++gen_;
}

json SyslogControl::apply(const json& args, std::string& error) {
  std::lock_guard<std::mutex> lk(mu_);
  SyslogSettings s = s_;
  if (!syslog_merge(args, s, error)) return nullptr;
  try {
    fs::write_file_atomic(path_, syslog_settings_json(s).dump(), 0600);
  } catch (const std::exception& e) {
    error = std::string("cannot save the settings: ") + e.what();
    return nullptr;
  }
  s_ = std::move(s);
  ++gen_;
  return syslog_settings_json(s_);
}

SyslogSettings SyslogControl::get() const {
  std::lock_guard<std::mutex> lk(mu_);
  return s_;
}

std::uint64_t SyslogControl::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

/* ---- filters ---- */

SyslogVerdict syslog_check(const SyslogRecord& r, const SyslogSettings& s, bool crashes_on) {
  if (!s.enabled) return SyslogVerdict::Filtered;
  /* The audit collectors read the audit socket themselves. */
  if (r.transport == "audit") return SyslogVerdict::Duplicate;
  if (r.priority > s.min_priority) return SyslogVerdict::Filtered;
  if (!s.facilities.empty()) {
    const std::string f = syslog_facility_name(r.facility);
    if (f.empty() || std::find(s.facilities.begin(), s.facilities.end(), f) == s.facilities.end()) {
      return SyslogVerdict::Filtered;
    }
  }
  if (!s.programs.empty() && !any_glob(s.programs, r.program)) return SyslogVerdict::Filtered;
  if (any_glob(s.ignore_programs, r.program)) return SyslogVerdict::Filtered;
  if (crashes_on) {
    CrashContext ctx;
    ctx.ts = r.ts;
    ctx.kernel = r.transport == "kernel" || (r.source != "journal" && r.program == "kernel");
    ctx.root = r.root;
    ctx.identifier = r.program;
    ctx.comm = r.program;
    ctx.unit = r.unit;
    ctx.pid = r.pid;
    if (parse_crash_message(r.message, ctx)) return SyslogVerdict::Duplicate;
  }
  return SyslogVerdict::Send;
}

int syslog_guess_priority(std::string_view message) {
  const auto m = lower(message.substr(0, 512));
  auto has = [&m](const char* w) { return m.find(w) != std::string::npos; };
  if (has("panic") || has("fatal") || has("critical") || has("emergency")) return 2;
  if (has("error") || has("fail") || has("denied") || has("refused") || has("segfault") || has("cannot ") ||
      has("unable to") || has("out of memory")) {
    return 3;
  }
  if (has("warn")) return 4;
  return 6;
}

Event syslog_event(const SyslogRecord& r) {
  static const int kSeverity[] = {8, 8, 7, 5, 4, 3, 2, 1};
  const int p = r.priority >= 0 && r.priority < 8 ? r.priority : 6;
  Event e;
  e.ts = r.ts;
  e.category = "syslog";
  e.type = std::string("syslog.") + syslog_priority_name(p);
  e.severity = kSeverity[p];
  const std::string msg = edr::mask_text(r.message, kSyslogMaxMessage);
  e.fields = {{"program", printable(r.program, 128)}, {"priority", p}, {"source", r.source}, {"message", msg}};
  if (r.pid > 0) e.fields["pid"] = r.pid;
  if (const std::string f = syslog_facility_name(r.facility); !f.empty()) e.fields["facility"] = f;
  if (!r.unit.empty()) e.fields["unit"] = printable(r.unit, 256);
  if (r.priority_guessed) e.fields["priority_guessed"] = true;
  e.raw = msg;
  return e;
}

/* ---- collector ---- */

SyslogCollector::SyslogCollector(std::shared_ptr<SyslogControl> control, SyslogOptions opt, bool crashes_on,
                                 StateStore* state)
    : control_(std::move(control)), opt_(std::move(opt)), crashes_on_(crashes_on), state_(state) {
  s_ = control_->get();
  gen_ = control_->generation();
}

void SyslogCollector::choose_source() {
  last_choose_ = mono_now_ms();
  const bool journal_ok = ::access("/usr/bin/journalctl", X_OK) == 0 && fs::exists("/run/systemd/journal/socket");
  std::string file;
  for (const auto& f : opt_.files) {
    if (fs::exists(f)) {
      file = f;
      break;
    }
  }
  std::string next = "none";
  if (opt_.source == "journal") next = journal_ok ? "journal" : "none";
  else if (opt_.source == "file") next = file.empty() ? "none" : "file";
  else if (journal_ok) next = "journal";
  else if (!file.empty()) next = "file";
  if (next != source_ || (next == "file" && file != file_)) {
    log::info("syslog collector source: ", next == "file" ? file : next);
  }
  source_ = next;
  file_ = next == "file" ? file : std::string();
}

void SyslogCollector::start_journal() {
  static const std::regex kCursor("^[A-Za-z0-9=;_-]{1,512}$");
  std::vector<std::string> argv = {
      "/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager",
      "--output-fields=MESSAGE,PRIORITY,SYSLOG_FACILITY,SYSLOG_IDENTIFIER,_PID,_COMM,_UID,_TRANSPORT,_SYSTEMD_UNIT",
      "--priority=" + std::to_string(s_.min_priority)};
  std::string cursor;
  if (state_) {
    auto c = state_->get("syslog_journal_cursor");
    if (c.is_string()) cursor = c.get<std::string>();
  }
  if (!cursor.empty() && std::regex_match(cursor, kCursor)) argv.push_back("--after-cursor=" + cursor);
  else argv.push_back("--lines=0");
  std::string err;
  child_ = proc::Child::spawn(argv, err);
  buf_.clear();
  if (!child_) {
    log::warn("syslog collector: cannot start journalctl: ", err);
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  }
}

void SyslogCollector::stop_journal() {
  child_.reset();
  buf_.clear();
  restart_at_ = 0;
}

void SyslogCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (!child_) return;
  const bool alive = child_->read_some(buf_, kMaxBuffer);
  std::size_t pos = 0;
  while (true) {
    auto nl = buf_.find('\n', pos);
    if (nl == std::string::npos) break;
    handle_journal_line(std::string_view(buf_).substr(pos, nl - pos), sink);
    pos = nl + 1;
  }
  buf_.erase(0, pos);
  if (buf_.size() >= kMaxBuffer) buf_.clear();
  if (!alive) {
    child_.reset();
    log::warn("syslog collector: journalctl exited, restarting in ", backoff_ms_ / 1000, " s");
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  } else {
    backoff_ms_ = 5000;
  }
}

void SyslogCollector::handle_journal_line(std::string_view line, Sink& sink) {
  auto j = json::parse(line, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return;
  SyslogRecord r;
  r.source = "journal";
  r.ts = wall_now_ms();
  if (auto it = j.find("__REALTIME_TIMESTAMP"); it != j.end() && it->is_string()) {
    std::int64_t us = 0;
    if (parse_i64(it->get<std::string>(), us)) r.ts = us / 1000;
  }
  if (auto it = j.find("MESSAGE"); it != j.end()) r.message = field_string(*it);
  r.priority = std::min(field_int(j, "PRIORITY", 6), 7);
  r.facility = field_int(j, "SYSLOG_FACILITY", -1);
  if (auto it = j.find("SYSLOG_IDENTIFIER"); it != j.end()) r.program = printable(field_string(*it), 128);
  if (r.program.empty()) {
    if (auto it = j.find("_COMM"); it != j.end()) r.program = printable(field_string(*it), 128);
  }
  r.pid = field_int(j, "_PID", 0);
  if (auto it = j.find("_SYSTEMD_UNIT"); it != j.end()) r.unit = field_string(*it);
  if (auto it = j.find("_TRANSPORT"); it != j.end()) r.transport = field_string(*it);
  r.root = field_int(j, "_UID", -1) == 0;
  if (r.transport == "kernel") r.root = true;
  if (!r.message.empty()) handle(std::move(r), sink);
  if (state_) {
    if (auto it = j.find("__CURSOR"); it != j.end() && it->is_string() && it->get<std::string>().size() <= 512) {
      state_->set("syslog_journal_cursor", it->get<std::string>());
    }
  }
}

void SyslogCollector::tail_file(Sink& sink) {
  json cursor = state_ ? state_->get("syslog_file") : json();
  auto probe = read_slice(file_, ~0ull, 0);
  if (!probe.ok) return;
  std::uint64_t offset = probe.size; /* first run or another file: start at the end */
  if (cursor.is_object() && cursor.value("path", "") == file_ && cursor.contains("inode") &&
      cursor.contains("offset") && cursor["inode"].is_number_unsigned() && cursor["offset"].is_number_unsigned()) {
    const auto ino = cursor["inode"].get<std::uint64_t>();
    const auto off = cursor["offset"].get<std::uint64_t>();
    offset = ino == probe.inode && off <= probe.size ? off : 0;
  }
  const auto now = wall_now_ms();
  for (int round = 0; round < 16 && offset < probe.size; ++round) {
    auto slice = read_slice(file_, offset, kFileChunk);
    if (!slice.ok || slice.data.empty()) break;
    std::string_view data = slice.data;
    auto last_nl = data.rfind('\n');
    if (last_nl == std::string_view::npos) {
      if (data.size() >= kFileChunk) offset += data.size();
      break;
    }
    for (auto line : lines(data.substr(0, last_nl))) {
      SyslogLine sl;
      if (!parse_syslog_line(line, now, sl)) continue;
      SyslogRecord r;
      r.ts = sl.ts;
      r.program = printable(sl.tag, 128);
      r.message = std::string(sl.message.substr(0, 8192));
      r.priority = syslog_guess_priority(sl.message);
      r.priority_guessed = true;
      r.source = file_;
      /* The files are written by the syslog daemon from what any user
         sent; only the kernel tag is the kernel's own. */
      r.root = r.program == "kernel";
      handle(std::move(r), sink);
    }
    offset += last_nl + 1;
  }
  if (state_) state_->set("syslog_file", {{"path", file_}, {"inode", probe.inode}, {"offset", offset}});
}

void SyslogCollector::handle(SyslogRecord r, Sink& sink) {
  if (!s_.enabled) return;
  if (r.program.empty()) r.program = "unknown";
  const auto v = syslog_check(r, s_, crashes_on_);
  if (v == SyslogVerdict::Duplicate) {
    ++duplicates_;
    return;
  }
  if (r.priority <= s_.min_priority) {
    auto it = seen_.find(r.program);
    if (it != seen_.end()) ++it->second;
    else if (seen_.size() < kMaxSeen) seen_.emplace(r.program, 1);
  }
  if (v == SyslogVerdict::Filtered) {
    ++filtered_;
    return;
  }
  if (minute_sent_ >= s_.max_per_minute) {
    ++minute_suppressed_;
    ++suppressed_;
    return;
  }
  ++minute_sent_;
  ++sent_;
  sink.event(syslog_event(r));
}

void SyslogCollector::report(std::int64_t wall_ms, Sink& sink) {
  if (minute_suppressed_ > 0) {
    Event e;
    e.ts = wall_ms;
    e.category = "syslog";
    e.type = "syslog.suppressed";
    e.severity = 3;
    e.fields = {{"count", minute_suppressed_}, {"max_per_minute", s_.max_per_minute}};
    e.raw = std::to_string(minute_suppressed_) + " syslog messages over the limit of " +
            std::to_string(s_.max_per_minute) + " a minute were not sent";
    sink.event(std::move(e));
  }
  minute_sent_ = 0;
  minute_suppressed_ = 0;

  std::vector<std::pair<std::string, std::uint64_t>> top(seen_.begin(), seen_.end());
  std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) {
    return a.second != b.second ? a.second > b.second : a.first < b.first;
  });
  if (top.size() > kShownSeen) top.resize(kShownSeen);
  json seen = json::array();
  for (const auto& [program, count] : top) seen.push_back({{"program", program}, {"count", count}});

  json section = syslog_settings_json(s_);
  section["source"] = source_;
  if (!file_.empty()) section["file"] = file_;
  section["sent"] = sent_;
  section["filtered"] = filtered_;
  section["duplicates"] = duplicates_;
  section["suppressed"] = suppressed_;
  section["seen"] = std::move(seen);
  const std::string signature = syslog_settings_json(s_).dump() + ";" + source_ + ";" + file_;
  const bool notify = signature != last_signature_;
  last_signature_ = signature;
  sink.set_section("syslog", std::move(section), notify);
}

void SyslogCollector::tick(std::int64_t wall_ms, Sink& sink) {
  const auto now = mono_now_ms();
  if (const auto g = control_->generation(); g != gen_) {
    const int old_priority = s_.min_priority;
    s_ = control_->get();
    gen_ = g;
    /* journalctl filters the priority; a new one needs a new child. */
    if (child_ && s_.min_priority != old_priority) stop_journal();
    last_choose_ = 0;
  }
  if (!s_.enabled) {
    if (child_) stop_journal();
    if (source_ != "off" && state_) {
      /* Turned on again later, it starts with new messages. */
      state_->set("syslog_journal_cursor", nullptr);
      state_->set("syslog_file", nullptr);
    }
    source_ = "off";
    file_.clear();
  } else {
    if (last_choose_ == 0 || (source_ == "none" && now - last_choose_ >= kMinuteMs)) choose_source();
    if (source_ == "journal") {
      if (!child_ && now >= restart_at_) start_journal();
    } else {
      if (child_) stop_journal();
      if (source_ == "file") tail_file(sink);
    }
  }
  if (last_minute_ == 0 || now - last_minute_ >= kMinuteMs) {
    last_minute_ = now;
    report(wall_ms, sink);
  }
}

}
