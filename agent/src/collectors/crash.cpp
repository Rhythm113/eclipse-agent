/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Crash and overflow detection implementation.
 */

#include "collectors/crash.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <regex>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kMaxBuffer = 4u << 20;
constexpr std::size_t kMaxMessage = 2048;
constexpr std::int64_t kMinuteMs = 60000;
constexpr int kMaxEventsPerMinute = 120;

/* Lines worth a look. Upper case letters keep journalctl's --grep case
   sensitive. */
const char* kGrep =
    "segfault at |general protection|traps: |stack smashing detected|buffer overflow detected|"
    "free\\(\\)|malloc|realloc\\(\\)|munmap_chunk|corrupted |double free|tcache|Error in |"
    "dumped core|called for pid|code=dumped|code=killed|KASAN|KFENCE|UBSAN|Oops|BUG|"
    "stack-protector|detected buffer overflow|field-spanning write";

bool has(std::string_view s, std::string_view needle) { return s.find(needle) != std::string_view::npos; }
bool starts(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

std::string field_string(const json& j) {
  if (j.is_string()) return j.get<std::string>();
  if (j.is_array()) {
    /* journald sends non UTF-8 values as a byte array. */
    std::string out;
    for (const auto& b : j) {
      if (b.is_number_unsigned() || b.is_number_integer()) out.push_back(static_cast<char>(b.get<int>() & 0xff));
      if (out.size() >= kMaxMessage) break;
    }
    return out;
  }
  return {};
}

/* Text after key up to the next space or comma. */
std::string word_after(std::string_view s, std::string_view key) {
  auto p = s.find(key);
  if (p == std::string_view::npos) return {};
  auto rest = s.substr(p + key.size());
  auto e = rest.find_first_of(" ,");
  return std::string(rest.substr(0, e));
}

/* "comm[pid]" ending just before end. */
bool comm_pid_before(std::string_view s, std::size_t end, std::string& comm, long& pid) {
  if (end < 2 || end > s.size() || s[end - 1] != ']') return false;
  auto open = s.rfind('[', end - 1);
  if (open == std::string_view::npos || open == 0) return false;
  std::int64_t n = 0;
  if (!parse_i64(s.substr(open + 1, end - 2 - open), n) || n <= 0) return false;
  auto sp = s.rfind(' ', open);
  const std::size_t start = sp == std::string_view::npos ? 0 : sp + 1;
  comm = printable(s.substr(start, open - start), 64);
  pid = static_cast<long>(n);
  return !comm.empty();
}

Event make(const CrashContext& ctx, const char* type, int sev, std::string_view msg) {
  Event e;
  e.ts = ctx.ts;
  e.category = "crash";
  e.type = type;
  e.severity = sev;
  e.raw = printable(msg, 1000);
  e.fields = {{"source", ctx.source}};
  return e;
}

std::string module_of(std::string_view msg) {
  auto in = word_after(msg, " in ");
  return in.empty() ? in : printable(std::string_view(in).substr(0, in.find('[')), 128);
}

std::optional<Event> kernel_user_fault(std::string_view msg, const CrashContext& ctx) {
  std::string comm;
  long pid = 0;
  if (auto p = msg.find(": segfault at "); p != std::string_view::npos && comm_pid_before(msg, p, comm, pid)) {
    Event e = make(ctx, "crash.process.segfault", 6, msg);
    e.fields["process"] = comm;
    e.fields["pid"] = pid;
    e.fields["addr"] = word_after(msg, "segfault at ");
    e.fields["ip"] = word_after(msg, " ip ");
    e.fields["error"] = word_after(msg, " error ");
    auto mod = module_of(msg);
    if (!mod.empty()) e.fields["module"] = mod;
    return e;
  }
  if (starts(msg, "traps: ")) {
    for (std::string_view kind : {std::string_view("] general protection fault"), std::string_view("] trap ")}) {
      auto p = msg.find(kind);
      if (p == std::string_view::npos || !comm_pid_before(msg, p + 1, comm, pid)) continue;
      const bool gpf = kind[2] == 'g';
      Event e = make(ctx, gpf ? "crash.process.gpf" : "crash.process.trap", gpf ? 7 : 5, msg);
      e.fields["process"] = comm;
      e.fields["pid"] = pid;
      e.fields["ip"] = word_after(msg, " ip:");
      if (!gpf) {
        auto rest = msg.substr(p + kind.size());
        e.fields["trap"] = printable(rest.substr(0, rest.find(" ip:")), 64);
      }
      auto mod = module_of(msg);
      if (!mod.empty()) e.fields["module"] = mod;
      return e;
    }
  }
  return std::nullopt;
}

std::optional<Event> kernel_memory_error(std::string_view msg, const CrashContext& ctx) {
  auto with = [&](const char* type, int sev, const char* tool) {
    Event e = make(ctx, type, sev, msg);
    e.fields["process"] = "kernel";
    e.fields["tool"] = tool;
    return e;
  };
  if (has(msg, "BUG: KASAN: ")) {
    Event e = with("crash.kernel.kasan", 9, "kasan");
    e.fields["kind"] = printable(word_after(msg, "BUG: KASAN: "), 64);
    return e;
  }
  if (has(msg, "BUG: KFENCE: ")) {
    Event e = with("crash.kernel.kasan", 9, "kfence");
    e.fields["kind"] = printable(word_after(msg, "BUG: KFENCE: "), 64);
    return e;
  }
  if (has(msg, "stack-protector: Kernel stack is corrupted")) return with("crash.kernel.stack_smash", 10, "stack-protector");
  if (has(msg, "detected buffer overflow")) return with("crash.kernel.fortify", 10, "fortify");
  if (has(msg, "detected field-spanning write")) return with("crash.kernel.fortify", 6, "fortify");
  if (starts(msg, "UBSAN: ")) {
    Event e = with("crash.kernel.ubsan", 6, "ubsan");
    e.fields["kind"] = printable(word_after(msg, "UBSAN: "), 64);
    return e;
  }
  if (starts(msg, "Oops: ") || starts(msg, "general protection fault")) return with("crash.kernel.oops", 8, "oops");
  if (starts(msg, "kernel BUG at ") || starts(msg, "BUG: unable to handle") ||
      starts(msg, "BUG: kernel NULL pointer dereference") || starts(msg, "BUG: Bad page")) {
    return with("crash.kernel.bug", 7, "bug");
  }
  return std::nullopt;
}

std::optional<Event> glibc_abort(std::string_view msg, const CrashContext& ctx) {
  if (msg.size() > 512) return std::nullopt; /* glibc messages are short */
  const char* type = nullptr;
  int sev = 0;
  if (has(msg, "*** stack smashing detected ***")) {
    type = "crash.process.stack_smash";
    sev = 10;
  } else if (has(msg, "*** buffer overflow detected ***")) {
    type = "crash.process.fortify";
    sev = 10;
  } else {
    std::string_view m = msg;
    /* glibc before 2.26: "*** Error in `./prog': double free or corruption (out): 0x... ***" */
    if (starts(m, "*** Error in ")) {
      auto p = m.find("': ");
      if (p != std::string_view::npos) m = m.substr(p + 3);
    }
    static const std::string_view kHeap[] = {
        "free(): ", "double free or corruption", "malloc(): ", "realloc(): ", "munmap_chunk(): ",
        "malloc_consolidate(): ", "corrupted size vs. prev_size", "corrupted double-linked list",
        "_int_malloc(): ", "_int_free(): ", "tcache_thread_shutdown(): ", "Fatal glibc error: malloc"};
    for (auto h : kHeap) {
      if (starts(m, h)) {
        type = "crash.process.heap";
        sev = 9;
        break;
      }
    }
  }
  if (!type) return std::nullopt;
  /* Anyone can write these words to the journal (logger, systemd-cat).
     From root or a system service they keep their weight; from anyone
     else the event stays but cannot raise an alert by itself. */
  const bool trusted = ctx.root || ctx.service;
  if (!trusted) sev = 5;
  Event e = make(ctx, type, sev, msg);
  if (!trusted) e.fields["sender"] = "unverified";
  std::string process = !ctx.identifier.empty() ? ctx.identifier : ctx.comm;
  e.fields["process"] = printable(process.empty() ? std::string("unknown") : process, 64);
  if (ctx.pid > 0) e.fields["pid"] = ctx.pid;
  if (!ctx.comm.empty()) e.fields["comm"] = printable(ctx.comm, 64);
  if (!ctx.exe.empty()) e.fields["exe"] = printable(ctx.exe, 512);
  if (!ctx.unit.empty()) e.fields["unit"] = printable(ctx.unit, 128);
  return e;
}

std::string cd(const CrashContext& ctx, const char* key) {
  if (!ctx.coredump.is_object() || !ctx.coredump.contains(key)) return {};
  return field_string(ctx.coredump[key]);
}

std::optional<Event> coredump(std::string_view msg, const CrashContext& ctx) {
  if (!ctx.root) return std::nullopt;
  if (ctx.identifier == "systemd-coredump" && starts(msg, "Process ") && has(msg, " dumped core.")) {
    auto first = msg.substr(0, msg.find('\n'));
    Event e = make(ctx, "crash.coredump", 5, first);
    std::string comm = cd(ctx, "COREDUMP_COMM");
    if (comm.empty()) {
      auto o = first.find(" ("), c = first.find(") of user ");
      if (o != std::string_view::npos && c != std::string_view::npos && c > o) comm = std::string(first.substr(o + 2, c - o - 2));
    }
    e.fields["process"] = printable(comm.empty() ? std::string("unknown") : comm, 64);
    std::int64_t n = 0;
    std::string pid = cd(ctx, "COREDUMP_PID");
    if (pid.empty()) pid = word_after(first, "Process ");
    if (parse_i64(pid, n)) e.fields["pid"] = n;
    if (parse_i64(cd(ctx, "COREDUMP_UID"), n)) e.fields["uid"] = n;
    if (parse_i64(cd(ctx, "COREDUMP_SIGNAL"), n)) e.fields["signal"] = n;
    auto sn = cd(ctx, "COREDUMP_SIGNAL_NAME");
    if (!sn.empty()) e.fields["signal_name"] = printable(sn, 16);
    auto exe = cd(ctx, "COREDUMP_EXE");
    if (!exe.empty()) e.fields["exe"] = printable(exe, 512);
    auto unit = cd(ctx, "COREDUMP_UNIT");
    if (!unit.empty()) e.fields["unit"] = printable(unit, 128);
    return e;
  }
  if (has(msg, "called for pid ") && (ctx.identifier == "apport" || ctx.comm == "apport")) {
    Event e = make(ctx, "crash.coredump", 5, msg);
    e.fields["source"] = "apport";
    std::int64_t n = 0;
    if (parse_i64(word_after(msg, "called for pid "), n)) e.fields["pid"] = n;
    if (parse_i64(word_after(msg, "signal "), n)) e.fields["signal"] = n;
    auto exe = word_after(msg, "executable: ");
    e.fields["process"] = printable(exe.empty() ? std::string("unknown") : exe.substr(exe.rfind('/') + 1), 64);
    if (!exe.empty()) e.fields["exe"] = printable(exe, 512);
    return e;
  }
  return std::nullopt;
}

std::optional<Event> service_dump(std::string_view msg, const CrashContext& ctx) {
  if (!ctx.root || !(ctx.identifier == "systemd" || ctx.pid == 1)) return std::nullopt;
  auto p = msg.find(": Main process exited, code=");
  if (p == std::string_view::npos) return std::nullopt;
  const std::string code = word_after(msg, "code=");
  const std::string status = word_after(msg, "status=");
  auto slash = status.find('/');
  const std::string sig = slash == std::string::npos ? std::string() : status.substr(slash + 1);
  static const char* kBad[] = {"SEGV", "BUS", "ILL", "ABRT", "FPE", "SYS", "TRAP"};
  bool bad = code == "dumped";
  if (code == "killed") {
    for (const char* b : kBad) bad = bad || sig == b;
  }
  if (!bad) return std::nullopt;
  Event e = make(ctx, "crash.service", 6, msg);
  const std::string unit = printable(msg.substr(0, p), 128);
  e.fields["unit"] = unit;
  e.fields["process"] = unit;
  e.fields["code"] = code;
  e.fields["status"] = printable(status, 32);
  if (!sig.empty()) e.fields["signal_name"] = "SIG" + printable(sig, 12);
  return e;
}

}

std::optional<Event> parse_crash_message(std::string_view msg, const CrashContext& ctx) {
  if (msg.empty()) return std::nullopt;
  if (msg.size() > kMaxMessage) msg = msg.substr(0, kMaxMessage);
  if (ctx.kernel) {
    if (auto e = kernel_user_fault(msg, ctx)) return e;
    return kernel_memory_error(msg, ctx);
  }
  if (auto e = glibc_abort(msg, ctx)) return e;
  if (auto e = coredump(msg, ctx)) return e;
  return service_dump(msg, ctx);
}

bool parse_kmsg_record(std::string_view rec, KmsgRecord& out) {
  auto semi = rec.find(';');
  if (semi == std::string_view::npos) return false;
  auto head = rec.substr(0, semi);
  std::string_view parts[4];
  std::size_t n = 0, start = 0;
  for (std::size_t i = 0; i <= head.size() && n < 4; ++i) {
    if (i == head.size() || head[i] == ',') {
      parts[n++] = head.substr(start, i - start);
      start = i + 1;
    }
  }
  if (n < 3) return false;
  std::int64_t pri = 0;
  if (!parse_i64(parts[0], pri) || pri < 0 || !parse_u64(parts[1], out.seq) || !parse_u64(parts[2], out.usec)) return false;
  out.priority = static_cast<int>(pri);
  auto text = rec.substr(semi + 1);
  text = text.substr(0, text.find('\n'));
  /* The kernel escapes control bytes as \xNN, so the text stays one line. */
  out.text = printable(text, kMaxMessage);
  return true;
}

CrashCollector::CrashCollector(CrashOptions opt, StateStore* state) : opt_(std::move(opt)), state_(state) {}

CrashCollector::~CrashCollector() {
  if (kmsg_fd_ >= 0) ::close(kmsg_fd_);
}

int CrashCollector::fd() const {
  if (child_) return child_->fd();
  return kmsg_fd_;
}

void CrashCollector::choose_source() {
  last_choose_ = mono_now_ms();
  const bool journal_ok = ::access("/usr/bin/journalctl", X_OK) == 0 && fs::exists("/run/systemd/journal/socket");
  const bool kmsg_ok = ::access("/dev/kmsg", R_OK) == 0;
  std::string next = "none";
  if (opt_.source == "journal") next = journal_ok ? "journal" : "none";
  else if (opt_.source == "kmsg") next = kmsg_ok ? "kmsg" : "none";
  else if (journal_ok) next = "journal";
  else if (kmsg_ok) next = "kmsg";
  if (next != source_) {
    log::info("crash collector source: ", next);
    child_.reset();
    if (kmsg_fd_ >= 0) {
      ::close(kmsg_fd_);
      kmsg_fd_ = -1;
    }
    if (next == "journal") {
      auto v = proc::run({"/usr/bin/journalctl", "--version"}, 5000, 4096);
      grep_ = v.exit_code == 0 && has(v.out, "+PCRE2");
    }
  }
  source_ = next;
}

void CrashCollector::start_journal() {
  static const std::regex kCursor("^[A-Za-z0-9=;_-]{1,512}$");
  std::vector<std::string> argv = {
      "/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager",
      std::string("--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID,_UID,_COMM,_EXE,_SYSTEMD_UNIT,_TRANSPORT,") +
          "COREDUMP_PID,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_SIGNAL_NAME,COREDUMP_EXE,COREDUMP_COMM,COREDUMP_UNIT"};
  std::string cursor;
  if (state_) {
    auto c = state_->get("crash_journal_cursor");
    if (c.is_string()) cursor = c.get<std::string>();
  }
  if (!cursor.empty() && std::regex_match(cursor, kCursor)) argv.push_back("--after-cursor=" + cursor);
  else argv.push_back("--lines=0");
  if (grep_) argv.push_back(std::string("--grep=") + kGrep);
  std::string err;
  child_ = proc::Child::spawn(argv, err);
  buf_.clear();
  if (!child_) {
    log::warn("crash collector: cannot start journalctl: ", err);
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  }
}

void CrashCollector::open_kmsg() {
  kmsg_fd_ = ::open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (kmsg_fd_ < 0) {
    log::warn("crash collector: cannot open /dev/kmsg: ", std::strerror(errno));
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
    return;
  }
  auto t = fs::read_file("/proc/sys/kernel/random/boot_id", 128);
  boot_id_ = t ? fs::trim(*t) : std::string();
  json saved = state_ ? state_->get("crash_kmsg") : json();
  kmsg_last_seq_ = 0;
  if (!boot_id_.empty() && saved.is_object() && saved.value("boot_id", std::string()) == boot_id_ &&
      saved.contains("seq") && saved["seq"].is_number_unsigned()) {
    kmsg_last_seq_ = saved["seq"].get<std::uint64_t>(); /* same boot: replay what was missed */
  } else {
    ::lseek(kmsg_fd_, 0, SEEK_END); /* first run or new boot: only new records */
  }
}

void CrashCollector::read_kmsg(Sink& sink) {
  char rec[8192];
  bool advanced = false;
  for (int i = 0; i < 4096; ++i) {
    const ssize_t n = ::read(kmsg_fd_, rec, sizeof rec);
    if (n < 0) {
      if (errno == EINTR || errno == EPIPE) continue; /* EPIPE: records were overwritten */
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      log::warn("crash collector: /dev/kmsg read failed: ", std::strerror(errno));
      ::close(kmsg_fd_);
      kmsg_fd_ = -1;
      restart_at_ = mono_now_ms() + backoff_ms_;
      break;
    }
    if (n == 0) break;
    KmsgRecord r;
    if (!parse_kmsg_record(std::string_view(rec, static_cast<std::size_t>(n)), r)) continue;
    if (kmsg_last_seq_ != 0 && r.seq <= kmsg_last_seq_) continue;
    kmsg_last_seq_ = r.seq;
    advanced = true;
    CrashContext ctx;
    ctx.ts = wall_now_ms();
    ctx.kernel = (r.priority >> 3) == 0; /* facility 0: the kernel itself */
    ctx.root = ctx.kernel;
    ctx.source = "kmsg";
    if (auto e = parse_crash_message(r.text, ctx)) emit(std::move(*e), sink);
  }
  if (advanced && state_) state_->set("crash_kmsg", json{{"boot_id", boot_id_}, {"seq", kmsg_last_seq_}});
}

void CrashCollector::roll_window(Sink& sink) {
  const auto now = mono_now_ms();
  if (now - window_start_ < kMinuteMs) return;
  if (suppressed_ > 0) {
    Event s;
    s.ts = wall_now_ms();
    s.category = "crash";
    s.type = "crash.suppressed";
    s.severity = 6;
    s.fields = {{"count", suppressed_}};
    s.raw = std::to_string(suppressed_) + " crash events were not sent (more than " +
            std::to_string(kMaxEventsPerMinute) + " in a minute)";
    sink.event(std::move(s));
    suppressed_ = 0;
  }
  window_start_ = now;
  window_count_ = 0;
}

void CrashCollector::emit(Event e, Sink& sink) {
  roll_window(sink);
  if (++window_count_ > kMaxEventsPerMinute) {
    ++suppressed_;
    return;
  }
  sink.event(std::move(e));
}

void CrashCollector::handle_journal_line(std::string_view line, Sink& sink) {
  auto j = json::parse(line, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return;
  if (state_ && j.contains("__CURSOR") && j["__CURSOR"].is_string()) {
    auto c = j["__CURSOR"].get<std::string>();
    if (c.size() <= 512) state_->set("crash_journal_cursor", c);
  }
  std::string msg = j.contains("MESSAGE") ? field_string(j["MESSAGE"]) : std::string();
  if (msg.empty()) return;
  CrashContext ctx;
  ctx.ts = wall_now_ms();
  if (j.contains("__REALTIME_TIMESTAMP") && j["__REALTIME_TIMESTAMP"].is_string()) {
    std::int64_t us = 0;
    if (parse_i64(j["__REALTIME_TIMESTAMP"].get<std::string>(), us)) ctx.ts = us / 1000;
  }
  auto str = [&](const char* k) { return j.contains(k) ? field_string(j[k]) : std::string(); };
  ctx.kernel = str("_TRANSPORT") == "kernel";
  ctx.root = ctx.kernel || str("_UID") == "0";
  ctx.identifier = str("SYSLOG_IDENTIFIER");
  ctx.comm = str("_COMM");
  ctx.exe = str("_EXE");
  ctx.unit = str("_SYSTEMD_UNIT");
  ctx.service = str("_TRANSPORT") == "stdout" && ctx.unit.size() > 8 &&
                ctx.unit.compare(ctx.unit.size() - 8, 8, ".service") == 0 && !starts(ctx.unit, "user@");
  std::int64_t pid = 0;
  if (parse_i64(str("_PID"), pid)) ctx.pid = static_cast<long>(pid);
  for (auto it = j.begin(); it != j.end(); ++it) {
    if (starts(it.key(), "COREDUMP_")) ctx.coredump[it.key()] = it.value();
  }
  if (auto e = parse_crash_message(msg, ctx)) emit(std::move(*e), sink);
}

void CrashCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (kmsg_fd_ >= 0) {
    read_kmsg(sink);
    return;
  }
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
    log::warn("crash collector: journalctl exited, restarting in ", backoff_ms_ / 1000, " s");
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  } else {
    backoff_ms_ = 5000;
  }
}

void CrashCollector::tick(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (!opt_.enabled) return;
  const auto now = mono_now_ms();
  if (last_choose_ == 0 || (source_ == "none" && now - last_choose_ >= kMinuteMs)) choose_source();
  if (source_ == "journal" && !child_ && now >= restart_at_) start_journal();
  if (source_ == "kmsg" && kmsg_fd_ < 0 && now >= restart_at_) open_kmsg();
  roll_window(sink); /* reports suppressed events even when no new crash comes */
}

}
