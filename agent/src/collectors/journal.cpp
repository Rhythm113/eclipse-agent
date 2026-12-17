/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The shared journal reader (Phase 26a, D348); see journal.hpp.
 */

#include "collectors/journal.hpp"

#include <dirent.h>
#include <dlfcn.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::collectors::journal {

using nlohmann::json;

namespace {

/* At most this many entries per wakeup; the rest follow 20 ms later, so a
   long catch-up after a stop does not hold the fast lane (D348). */
constexpr int kBatch = 2000;
constexpr std::size_t kMaxBuffer = 4u << 20;
/* While catching up over every journal file, reopened this often, which
   drops the file windows sd-journal keeps mapped. */
constexpr std::int64_t kReopenMs = std::int64_t{3600} * 1000;

/* The sd-journal calls Eclipse uses; all exist since systemd 196
   (CentOS 7 has 219, Ubuntu 18.04 237). */
struct sd_journal;
struct Api {
  int (*open)(sd_journal**, int) = nullptr;
  void (*close)(sd_journal*) = nullptr;
  int (*get_fd)(sd_journal*) = nullptr;
  int (*process)(sd_journal*) = nullptr;
  int (*next)(sd_journal*) = nullptr;
  int (*previous)(sd_journal*) = nullptr;
  int (*seek_tail)(sd_journal*) = nullptr;
  int (*seek_cursor)(sd_journal*, const char*) = nullptr;
  int (*test_cursor)(sd_journal*, const char*) = nullptr;
  int (*get_cursor)(sd_journal*, char**) = nullptr;
  int (*get_data)(sd_journal*, const char*, const void**, std::size_t*) = nullptr;
  int (*get_realtime_usec)(sd_journal*, std::uint64_t*) = nullptr;
  int (*set_data_threshold)(sd_journal*, std::size_t) = nullptr;
  /* systemd 205 and later; without it the Feed keeps every file open. */
  int (*open_files)(sd_journal**, const char**, int) = nullptr;
};
constexpr int kLocalOnly = 1; /* SD_JOURNAL_LOCAL_ONLY */
constexpr int kInvalidate = 2; /* SD_JOURNAL_INVALIDATE */

std::once_flag g_once;
Api* g_api = nullptr;

template <typename F>
bool sym(void* h, const char* name, F& out) {
  void* p = ::dlsym(h, name);
  if (!p) return false;
  out = reinterpret_cast<F>(p);
  return true;
}

void load_api() {
  void* h = ::dlopen("libsystemd.so.0", RTLD_NOW | RTLD_LOCAL);
  if (!h) return;
  static Api a;
  const bool ok = sym(h, "sd_journal_open", a.open) && sym(h, "sd_journal_close", a.close) &&
                  sym(h, "sd_journal_get_fd", a.get_fd) && sym(h, "sd_journal_process", a.process) &&
                  sym(h, "sd_journal_next", a.next) && sym(h, "sd_journal_previous", a.previous) &&
                  sym(h, "sd_journal_seek_tail", a.seek_tail) && sym(h, "sd_journal_seek_cursor", a.seek_cursor) &&
                  sym(h, "sd_journal_test_cursor", a.test_cursor) && sym(h, "sd_journal_get_cursor", a.get_cursor) &&
                  sym(h, "sd_journal_get_data", a.get_data) &&
                  sym(h, "sd_journal_get_realtime_usec", a.get_realtime_usec) &&
                  sym(h, "sd_journal_set_data_threshold", a.set_data_threshold);
  if (!ok) {
    ::dlclose(h);
    return;
  }
  (void)sym(h, "sd_journal_open_files", a.open_files);
  g_api = &a;
}

bool cursor_ok(const std::string& c) {
  if (c.empty() || c.size() > 512) return false;
  for (char ch : c) {
    const bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '=' ||
                    ch == ';' || ch == '_' || ch == '-';
    if (!ok) return false;
  }
  return true;
}

/* The field names of kFields. */
const std::vector<std::string>& field_names() {
  static const std::vector<std::string> names = [] {
    std::vector<std::string> out;
    std::string_view s(kFields);
    s.remove_prefix(std::strlen("--output-fields="));
    while (!s.empty()) {
      const auto comma = s.find(',');
      out.emplace_back(s.substr(0, comma));
      if (comma == std::string_view::npos) break;
      s.remove_prefix(comma + 1);
    }
    return out;
  }();
  return names;
}

/* The fields the pre-filters look at, read first. */
constexpr const char* kFirst[] = {"MESSAGE", "SYSLOG_IDENTIFIER", "PRIORITY"};

bool is_first(const std::string& f) {
  return std::any_of(std::begin(kFirst), std::end(kFirst), [&](const char* k) { return f == k; });
}

struct ActiveSet {
  std::vector<std::string> dirs;
  std::vector<std::string> files;
};

ActiveSet active_files() {
  ActiveSet out;
  for (const char* base : {"/var/log/journal", "/run/log/journal"}) {
    DIR* d = ::opendir(base);
    if (!d) continue;
    while (auto* e = ::readdir(d)) {
      const std::string id = e->d_name;
      if (id.size() != 32 || id.find_first_not_of("0123456789abcdef") != std::string::npos) continue;
      const std::string dir = std::string(base) + "/" + id;
      DIR* m = ::opendir(dir.c_str());
      if (!m) continue;
      out.dirs.push_back(dir);
      while (auto* f = ::readdir(m)) {
        if (active_name(f->d_name) && out.files.size() < 256) out.files.push_back(dir + "/" + f->d_name);
      }
      ::closedir(m);
    }
    ::closedir(d);
  }
  std::sort(out.files.begin(), out.files.end());
  return out;
}

}

bool preload() {
  std::call_once(g_once, load_api);
  return g_api != nullptr;
}

/* The journal files journald writes to now: system.journal and
   user-UID.journal in each machine folder of the persistent and the
   volatile journal. Archived files (NAME@...journal) are left out. */
bool active_name(const std::string& n) {
  if (n == "system.journal") return true;
  if (n.rfind("user-", 0) != 0 || n.size() <= 13 || n.compare(n.size() - 8, 8, ".journal") != 0) return false;
  const std::string uid = n.substr(5, n.size() - 13);
  return !uid.empty() && uid.size() <= 10 && uid.find_first_not_of("0123456789") == std::string::npos;
}

bool host_has_journal() { return fs::exists("/run/systemd/journal/socket"); }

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

std::string field_of(const json& entry, const char* key) {
  auto it = entry.find(key);
  return it == entry.end() ? std::string() : field_string(*it);
}

/* ---- the sd-journal backend ---- */

class Feed::Sd {
 public:
  explicit Sd(sd_journal* j) : j_(j) {}
  ~Sd() {
    g_api->close(j_);
    if (ino >= 0) ::close(ino);
  }
  Sd(const Sd&) = delete;
  Sd& operator=(const Sd&) = delete;
  sd_journal* j() const { return j_; }
  int fd = -1;       /* what the hub waits on */
  bool follow = false; /* the active files only, watched by ino */
  int ino = -1;
  std::vector<int> file_watches;

 private:
  sd_journal* j_;
};

bool active_set_supported() { return preload() && g_api->open_files != nullptr; }

Feed::Feed(StateStore* state, bool allow_sd) : state_(state), allow_sd_(allow_sd) {}

Feed::~Feed() { close(); }

std::int64_t Feed::interval_ms() const {
  if (backlog_) return 20;
  /* Open, the journal's fd wakes it; the tick only reopens and catches
     file systems where inotify says nothing. */
  return sd_ || child_ ? 2000 : 1000;
}

int Feed::fd() const {
  if (sd_) return sd_->fd;
  if (child_) return child_->fd();
  return -1;
}

const char* Feed::backend() const {
  if (sd_) return "sd-journal";
  if (child_) return "journalctl";
  return "none";
}

bool Feed::available() const {
  if (!host_has_journal()) return false;
  return (allow_sd_ && preload()) || ::access("/usr/bin/journalctl", X_OK) == 0;
}

void Feed::subscribe(Who who, Filter filter, Handler handler) {
  auto& s = subs_[static_cast<int>(who)];
  s.on = true;
  s.filter = std::move(filter);
  s.handler = std::move(handler);
}

void Feed::unsubscribe(Who who) {
  auto& s = subs_[static_cast<int>(who)];
  s.on = false;
  s.filter = nullptr;
  s.handler = nullptr;
}

bool Feed::subscribed(Who who) const { return subs_[static_cast<int>(who)].on; }

bool Feed::any_subscriber() const {
  return std::any_of(std::begin(subs_), std::end(subs_), [](const Sub& s) { return s.on; });
}

std::string Feed::saved_cursor() const {
  if (!state_) return cursor_;
  for (const char* k : {"journal_cursor", "syslog_journal_cursor", "crash_journal_cursor", "ssh_journal_cursor"}) {
    auto c = state_->get(k);
    if (c.is_string() && cursor_ok(c.get<std::string>())) return c.get<std::string>();
  }
  return {};
}

void Feed::save_cursor(const std::string& c) {
  if (!cursor_ok(c) || c == cursor_) return;
  cursor_ = c;
  if (state_) state_->set("journal_cursor", c);
}

/* Places j after the cursor, like journalctl's --after-cursor: the entry
   of the cursor itself was handled before, unless it is gone. False when
   the cursor is empty or not found. */
static bool place_after(sd_journal* j, const std::string& cursor) {
  if (cursor.empty() || g_api->seek_cursor(j, cursor.c_str()) < 0) return false;
  if (g_api->next(j) <= 0) return false;
  if (g_api->test_cursor(j, cursor.c_str()) <= 0) (void)g_api->previous(j);
  return true;
}

bool Feed::open_sd(bool follow, const std::string& cursor) {
  sd_journal* j = nullptr;
  ActiveSet set;
  int r = 0;
  if (follow) {
    set = active_files();
    if (set.files.empty()) return false;
    std::vector<const char*> paths;
    for (const auto& f : set.files) paths.push_back(f.c_str());
    paths.push_back(nullptr);
    r = g_api->open_files(&j, paths.data(), 0);
  } else {
    r = g_api->open(&j, kLocalOnly);
  }
  if (r < 0 || !j) {
    log::info("journal: sd_journal_open", follow ? "_files" : "", " failed (", std::strerror(-r), ")");
    return false;
  }
  auto sd = std::make_unique<Sd>(j);
  sd->follow = follow;
  (void)g_api->set_data_threshold(j, std::size_t{64} * 1024);
  bool readable = place_after(j, cursor);
  if (!readable) {
    (void)g_api->seek_tail(j);
    /* No entry at all means the files could not be read (no journal
       group), which journalctl would say as "insufficient
       permissions". */
    readable = g_api->previous(j) > 0;
  }
  if (!readable) return false;
  if (follow) {
    /* sd-journal watches folders, not the files it was given: the Feed
       watches them itself. journald touches a file after writing (an
       IN_MODIFY), and a rotation or a new user journal shows in the
       folder. */
    sd->ino = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (sd->ino < 0) return false;
    for (const auto& f : set.files) {
      const int w = ::inotify_add_watch(sd->ino, f.c_str(), IN_MODIFY | IN_ATTRIB | IN_MOVE_SELF | IN_DELETE_SELF);
      if (w >= 0) sd->file_watches.push_back(w);
    }
    for (const auto& d : set.dirs) {
      (void)::inotify_add_watch(sd->ino, d.c_str(), IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_ONLYDIR);
    }
    sd->fd = sd->ino;
  } else {
    sd->fd = g_api->get_fd(j);
    if (sd->fd < 0) return false;
  }
  (void)g_api->process(j);
  sd_ = std::move(sd);
  ++stats_.reopens;
  log::debug("journal: sd-journal ", follow ? "follows the active files" : "reads every file",
             cursor.empty() ? "" : " from the saved cursor");
  return true;
}

void Feed::open() {
  const auto now = mono_now_ms();
  opened_at_ = now;
  backlog_ = false;
  const std::string cursor = saved_cursor();
  if (!cursor.empty()) cursor_ = cursor;
  if (allow_sd_ && preload()) {
    /* Phase 26a: every file only to catch up from a cursor; then the
       active files alone, so the archived ones are not kept mapped. */
    const bool follow = active_set_supported() && (cursor.empty() || caught_up_) && now >= no_follow_until_;
    if (open_sd(follow, cursor)) return;
    /* Following the active files failed: every file, and no second try
       for a while, so the catch-up does not switch back on every tick. */
    if (follow) no_follow_until_ = now + 600000;
    if (follow && open_sd(false, cursor)) return;
    log::info("journal: sd-journal opened no readable file, using one journalctl follower instead");
  }
  if (::access("/usr/bin/journalctl", X_OK) != 0) {
    restart_at_ = now + backoff_ms_;
    return;
  }
  std::vector<std::string> argv = {"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager", kFields};
  argv.push_back(cursor.empty() ? std::string("--lines=0") : "--after-cursor=" + cursor);
  std::string err;
  child_ = proc::Child::spawn(argv, err);
  buf_.clear();
  if (!child_) {
    log::warn("journal: cannot start journalctl: ", err);
    restart_at_ = now + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
    return;
  }
  ++stats_.reopens;
}

void Feed::close() {
  sd_.reset();
  child_.reset();
  buf_.clear();
  backlog_ = false;
}

void Feed::tick(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  const auto now = mono_now_ms();
  if (!any_subscriber()) {
    if (sd_ || child_) close();
    return;
  }
  if (sd_ && !sd_->follow && !backlog_ && now - opened_at_ >= kReopenMs) close();
  if (!sd_ && !child_) {
    if (now < restart_at_) return;
    open();
  }
  drain(sink);
}

void Feed::on_readable(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (sd_ && sd_->follow) {
    /* Read the watch events; a change of the folder (rotation, a new user
       journal) or of a file's identity means the active set changed. */
    alignas(inotify_event) char buf[4096];
    bool changed = false;
    for (;;) {
      const ssize_t n = ::read(sd_->ino, buf, sizeof buf);
      if (n <= 0) break;
      for (ssize_t off = 0; off < n;) {
        const auto* ev = reinterpret_cast<const inotify_event*>(buf + off);
        const bool file_watch =
            std::find(sd_->file_watches.begin(), sd_->file_watches.end(), ev->wd) != sd_->file_watches.end();
        if (!file_watch || (ev->mask & (IN_MOVE_SELF | IN_DELETE_SELF | IN_IGNORED | IN_Q_OVERFLOW))) changed = true;
        off += static_cast<ssize_t>(sizeof(inotify_event) + ev->len);
      }
    }
    drain(sink);
    if (changed && sd_ && !backlog_) {
      /* Catch up over every file from the cursor, then follow the new
         active set. */
      caught_up_ = false;
      close();
      open();
      drain(sink);
    }
    return;
  }
  drain(sink);
}

void Feed::drain(Sink& sink) {
  if (sd_) drain_sd(sink);
  else if (child_) drain_ctl(sink);
}

void Feed::drain_sd(Sink& sink) {
  sd_journal* j = sd_->j();
  const int ev = g_api->process(j);
  const auto& names = field_names();
  int n = 0;
  bool more = false;
  std::string last;
  while (true) {
    if (n >= kBatch) {
      more = true;
      break;
    }
    const int r = g_api->next(j);
    if (r <= 0) break;
    ++n;
    ++stats_.entries;
    json entry = json::object();
    auto put = [&](const std::string& f) {
      const void* d = nullptr;
      std::size_t l = 0;
      if (g_api->get_data(j, f.c_str(), &d, &l) < 0 || !d || l <= f.size()) return;
      const char* p = static_cast<const char*>(d);
      if (std::memcmp(p, f.data(), f.size()) != 0 || p[f.size()] != '=') return;
      entry[f] = std::string(p + f.size() + 1, l - f.size() - 1);
    };
    for (const char* f : kFirst) put(f);
    bool wanted = false;
    for (const auto& s : subs_) {
      if (s.on && (!s.filter || s.filter(entry))) {
        wanted = true;
        break;
      }
    }
    if (!wanted) continue;
    for (const auto& f : names) {
      if (!is_first(f)) put(f);
    }
    std::uint64_t us = 0;
    if (g_api->get_realtime_usec(j, &us) >= 0) entry["__REALTIME_TIMESTAMP"] = std::to_string(us);
    dispatch(entry, sink);
  }
  if (n > 0) {
    char* c = nullptr;
    if (g_api->get_cursor(j, &c) >= 0 && c) {
      last = c;
      std::free(c);
      save_cursor(last);
    }
  }
  backlog_ = more;
  if (sd_->follow) return;
  if (!more) {
    /* At the end of every file: follow the active files from here. */
    if (active_set_supported() && !cursor_.empty() && mono_now_ms() >= no_follow_until_) {
      caught_up_ = true;
      close();
      open();
    } else if (ev == kInvalidate) {
      /* journald rotated or removed files: start afresh at the cursor,
         which unmaps the windows of the files that went. */
      close();
    }
  }
}

void Feed::drain_ctl(Sink& sink) {
  const bool alive = child_->read_some(buf_, kMaxBuffer);
  std::size_t pos = 0;
  while (true) {
    auto nl = buf_.find('\n', pos);
    if (nl == std::string::npos) break;
    auto j = json::parse(std::string_view(buf_).substr(pos, nl - pos), nullptr, false);
    pos = nl + 1;
    if (j.is_discarded() || !j.is_object()) continue;
    ++stats_.entries;
    dispatch(j, sink);
    if (auto it = j.find("__CURSOR"); it != j.end() && it->is_string()) save_cursor(it->get<std::string>());
  }
  buf_.erase(0, pos);
  if (buf_.size() >= kMaxBuffer) buf_.clear();
  if (!alive) {
    child_.reset();
    log::warn("journal: journalctl exited, restarting in ", backoff_ms_ / 1000, " s");
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  } else {
    backoff_ms_ = 5000;
  }
}

void Feed::dispatch(const json& entry, Sink& sink) {
  for (auto& s : subs_) {
    if (!s.on || !s.handler) continue;
    if (s.filter && !s.filter(entry)) continue;
    ++stats_.delivered;
    s.handler(entry, sink);
  }
}

}
