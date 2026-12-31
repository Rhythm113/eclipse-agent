/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Collector framework implementation: sink, hub threads and helpers.
 */

#include "collectors/collector.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <exception>

#include "core/load.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"
#include "core/process.hpp"

namespace eclipse::collectors {

namespace {
constexpr std::size_t kMaxFieldsBytes = 16384;
constexpr std::size_t kMaxRawBytes = 8192;
/* Phase 26b: a lane sleeps until its next tick, at most this long; stop()
   wakes it through stop_fd_. It was 500 ms. */
constexpr std::int64_t kPollCapMs = 30000;
}

void Sink::set_limits(std::size_t max_events, std::size_t max_samples) {
  std::lock_guard<std::mutex> lock(mu_);
  max_events_ = std::clamp<std::size_t>(max_events, 100, kMaxEvents);
  max_samples_ = std::clamp<std::size_t>(max_samples, 1000, kMaxSamples);
}

std::size_t Sink::max_events() const {
  std::lock_guard<std::mutex> lock(mu_);
  return max_events_;
}

void Sink::sample(std::int64_t ts, std::string name, double value) {
  const int lvl = load::level();
  std::lock_guard<std::mutex> lock(mu_);
  if (lvl > 0) {
    if (gates_.size() > 20000) gates_.clear();
    auto& g = gates_[name];
    bool pass;
    if (lvl >= 3) {
      pass = g.n == 0 || ts - g.last >= 60000;
      g.n = 1;
    } else {
      pass = g.n % (lvl == 1 ? 2u : 4u) == 0;
      ++g.n;
    }
    if (!pass) {
      ++st_.samples_skipped;
      return;
    }
    g.last = ts;
  }
  if (samples_.size() >= max_samples_) {
    ++dropped_;
    return;
  }
  samples_.push_back({ts, std::move(name), value});
}

int Sink::shed_below(int level) {
  switch (level) {
    case 1:
      return 3;
    case 2:
      return 6;
    case 3:
      return 8;
    default:
      return 0;
  }
}

namespace {

std::string field_text(const nlohmann::json& f, const char* key) {
  auto it = f.find(key);
  if (it == f.end()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number()) return it->dump();
  return {};
}

/* The class of a path: "/api/users/7?x=1" is "/api/" plus a star,
   "/img/a.PNG" is a star plus ".png", and "/" stays "/". */
std::string path_class(std::string path) {
  auto q = path.find_first_of("?#");
  if (q != std::string::npos) path.resize(q);
  if (path.empty() || path == "/") return "/";
  auto slash = path.rfind('/');
  auto last = slash == std::string::npos ? path : path.substr(slash + 1);
  auto dot = last.rfind('.');
  if (dot != std::string::npos && dot + 1 < last.size() && last.size() - dot - 1 <= 8) {
    std::string ext = last.substr(dot + 1);
    for (auto& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return "*." + ext;
  }
  std::size_t start = path[0] == '/' ? 1 : 0;
  auto end = path.find('/', start);
  if (end == std::string::npos) return "/" + path.substr(start, 64);
  return "/" + path.substr(start, std::min<std::size_t>(end - start, 64)) + "/*";
}

}

std::string Sink::summary_key(const Event& e) {
  const auto& f = e.fields;
  std::string key;
  if (!f.is_object()) {
    key = e.type;
  } else if (e.category == "web") {
    auto ip = field_text(f, "src_ip");
    if (ip.empty()) ip = field_text(f, "client");
    key = ip + " " + path_class(field_text(f, "path"));
  } else if (e.category == "db") {
    key = field_text(f, "database") + "." + field_text(f, "table") + "." + field_text(f, "op");
  } else if (e.category == "dns" || f.contains("qname")) {
    key = field_text(f, "qname");
  } else if (e.category == "edr") {
    auto remote = field_text(f, "raddr");
    auto port = field_text(f, "rport");
    if (remote.empty()) remote = field_text(f, "addr");
    if (port.empty()) port = field_text(f, "port");
    key = field_text(f, "path");
    if (!remote.empty()) key += " " + remote + (port.empty() ? "" : ":" + port);
  }
  if (key.empty() || key == ".." || key == " /") key = e.type;
  return printable(key, 200);
}

void Sink::summarise_locked(const Event& e) {
  if (sum_total_ == 0) sum_since_ = e.ts;
  ++sum_total_;
  ++st_.summarised;
  if (sum_types_.size() < 512 || sum_types_.count(e.type)) {
    ++sum_types_[e.type];
  } else {
    ++sum_types_["other"];
  }
  const auto key = summary_key(e);
  std::string id = e.type;
  id.push_back('\x1f');
  id += key;
  auto it = sum_keys_.find(id);
  if (it == sum_keys_.end()) {
    if (sum_keys_.size() >= kMaxSummaryKeys) {
      ++sum_other_;
      return;
    }
    it = sum_keys_.emplace(std::move(id), SumEntry{e.type, key, 0, e.ts, e.ts}).first;
  }
  auto& s = it->second;
  ++s.count;
  s.first = std::min(s.first, e.ts);
  s.last = std::max(s.last, e.ts);
}

void Sink::push_locked(Event e, bool keep) {
  /* The last kReserve places are for warnings (D159). Kept events have a
     few places more, which warnings cannot take from them (Phase 27h). */
  const std::size_t room = keep ? max_events_ + max_events_ / 20
                           : e.severity >= 6 ? max_events_
                                             : max_events_ - max_events_ / 5;
  if (events_.size() >= room) {
    ++dropped_;
    ++st_.full;
    if (e.severity >= 6) ++st_.full_warning;
    return;
  }
  events_.push_back(std::move(e));
  st_.peak = std::max(st_.peak, events_.size());
}

void Sink::event(Event e) {
  e.severity = std::clamp(e.severity, 0, 15);
  const int lvl = load::level();
  if (lvl > 0 && e.severity < shed_below(lvl)) {
    std::lock_guard<std::mutex> lock(mu_);
    ++st_.received;
    summarise_locked(e);
    return;
  }
  if (!e.fields.is_object()) e.fields = nlohmann::json::object();
  if (e.fields.dump().size() > kMaxFieldsBytes) e.fields = {{"truncated", true}};
  if (e.raw.size() > kMaxRawBytes) e.raw.resize(kMaxRawBytes);
  std::lock_guard<std::mutex> lock(mu_);
  ++st_.received;
  push_locked(std::move(e), false);
}

void Sink::keep_event(Event e) {
  e.severity = std::clamp(e.severity, 0, 15);
  if (!e.fields.is_object()) e.fields = nlohmann::json::object();
  if (e.fields.dump().size() > kMaxFieldsBytes) e.fields = {{"truncated", true}};
  if (e.raw.size() > kMaxRawBytes) e.raw.resize(kMaxRawBytes);
  std::lock_guard<std::mutex> lock(mu_);
  push_locked(std::move(e), true);
}

nlohmann::json Sink::take_summary(std::int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mu_);
  if (sum_total_ == 0) return nullptr;
  std::vector<const SumEntry*> all;
  all.reserve(sum_keys_.size());
  for (const auto& kv : sum_keys_) all.push_back(&kv.second);
  const std::size_t n = std::min<std::size_t>(20, all.size());
  std::partial_sort(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(n), all.end(),
                    [](const SumEntry* a, const SumEntry* b) {
                      if (a->count != b->count) return a->count > b->count;
                      if (a->type != b->type) return a->type < b->type;
                      return a->key < b->key;
                    });
  nlohmann::json top = nlohmann::json::array();
  for (std::size_t i = 0; i < n; ++i) {
    const auto* s = all[i];
    top.push_back({{"type", s->type}, {"key", s->key}, {"count", s->count}, {"first", s->first}, {"last", s->last}});
  }
  nlohmann::json types = nlohmann::json::object();
  for (const auto& [t, c] : sum_types_) types[t] = c;
  nlohmann::json out = {{"since", sum_since_},          {"until", now_ms},
                        {"total", sum_total_},          {"types", std::move(types)},
                        {"top", std::move(top)},        {"keys", sum_keys_.size()},
                        {"keys_other", sum_other_}};
  sum_types_.clear();
  sum_keys_.clear();
  sum_other_ = 0;
  sum_total_ = 0;
  sum_since_ = 0;
  return out;
}

SinkStats Sink::stats(bool reset_peak) {
  std::lock_guard<std::mutex> lock(mu_);
  SinkStats s = st_;
  s.size = events_.size();
  if (reset_peak) st_.peak = events_.size();
  return s;
}

void Sink::set_section(const std::string& name, nlohmann::json value, bool notify) {
  std::lock_guard<std::mutex> lock(mu_);
  sections_[name] = std::move(value);
  if (notify) changed_ = true;
}

void Sink::drain(std::vector<Sample>& samples, std::vector<Event>& events) {
  std::lock_guard<std::mutex> lock(mu_);
  samples.swap(samples_);
  events.swap(events_);
  samples_.clear();
  events_.clear();
}

bool Sink::take_changed() {
  std::lock_guard<std::mutex> lock(mu_);
  bool c = changed_;
  changed_ = false;
  return c;
}

nlohmann::json Sink::sections() const {
  std::lock_guard<std::mutex> lock(mu_);
  nlohmann::json out = nlohmann::json::object();
  for (const auto& [k, v] : sections_) out[k] = v;
  return out;
}

std::size_t Sink::dropped() const {
  std::lock_guard<std::mutex> lock(mu_);
  return dropped_;
}

Hub::~Hub() {
  stop();
  if (stop_fd_ >= 0) ::close(stop_fd_);
}

void Hub::set_stretch(int percent) { stretch_.store(std::clamp(percent, 100, 1000)); }

std::int64_t Hub::interval_of(const Entry& e) const {
  const std::int64_t iv = e.c->interval_ms();
  if (!e.c->stretchable()) return iv;
  return iv * stretch_.load() / 100;
}

void Hub::add(std::unique_ptr<Collector> c, Lane lane) {
  Entry e;
  e.c = std::move(c);
  (lane == Lane::Fast ? fast_ : lane == Lane::Slow ? slow_ : lane == Lane::Web ? web_ : lane == Lane::Db ? db_ : lane == Lane::Scripts ? scripts_ : lane == Lane::Edr ? edr_ : memf_).push_back(std::move(e));
}

void Hub::start() {
  stop_ = false;
  if (stop_fd_ < 0) stop_fd_ = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  auto lane = [this](std::vector<Entry>& entries, const char* name) {
    return std::thread([this, &entries, name] {
      log::name_thread(name);
      loop(entries);
    });
  };
  if (!fast_.empty()) fast_thread_ = lane(fast_, "ecl-fast");
  if (!slow_.empty()) slow_thread_ = lane(slow_, "ecl-slow");
  if (!web_.empty()) web_thread_ = lane(web_, "ecl-web");
  if (!db_.empty()) db_thread_ = lane(db_, "ecl-db");
  if (!scripts_.empty()) scripts_thread_ = lane(scripts_, "ecl-scripts");
  if (!edr_.empty()) edr_thread_ = lane(edr_, "ecl-edr");
  if (!memf_.empty()) memf_thread_ = lane(memf_, "ecl-memf");
}

void Hub::stop() {
  stop_ = true;
  if (stop_fd_ >= 0) {
    const std::uint64_t one = 1;
    (void)!::write(stop_fd_, &one, sizeof one);
  }
  proc::cancel_all();
  if (fast_thread_.joinable()) fast_thread_.join();
  if (slow_thread_.joinable()) slow_thread_.join();
  if (web_thread_.joinable()) web_thread_.join();
  if (db_thread_.joinable()) db_thread_.join();
  if (scripts_thread_.joinable()) scripts_thread_.join();
  if (edr_thread_.joinable()) edr_thread_.join();
  if (memf_thread_.joinable()) memf_thread_.join();
}

void Hub::loop(std::vector<Entry>& entries) {
  const auto start = mono_now_ms();
  for (auto& e : entries) e.next = start + e.c->first_delay_ms();

  std::vector<pollfd> pfds;
  std::vector<Entry*> owners;
  while (!stop_.load()) {
    auto now = mono_now_ms();
    for (auto& e : entries) {
      if (stop_.load()) break;
      if (now < e.next) continue;
      try {
        e.c->tick(wall_now_ms(), sink_);
        if (e.failures > 0) log::info("collector ", e.c->name(), " recovered");
        e.failures = 0;
        e.next = mono_now_ms() + interval_of(e);
      } catch (const std::exception& ex) {
        if (e.failures++ % 20 == 0) log::warn("collector ", e.c->name(), " failed: ", ex.what());
        e.next = mono_now_ms() + std::max<std::int64_t>(interval_of(e), 30000);
      }
      now = mono_now_ms();
    }

    pfds.clear();
    owners.clear();
    if (stop_fd_ >= 0) {
      pfds.push_back({stop_fd_, POLLIN, 0});
      owners.push_back(nullptr);
    }
    std::int64_t wait = kPollCapMs;
    for (auto& e : entries) {
      wait = std::min(wait, e.next - now);
      int fd = e.c->fd();
      if (fd >= 0) {
        pfds.push_back({fd, POLLIN, 0});
        owners.push_back(&e);
      }
    }
    wait = std::clamp<std::int64_t>(wait, 0, kPollCapMs);
    int r = ::poll(pfds.data(), pfds.size(), static_cast<int>(wait));
    if (r <= 0) continue;
    for (std::size_t i = 0; i < pfds.size(); ++i) {
      if (pfds[i].revents == 0) continue;
      auto* e = owners[i];
      if (!e) continue; /* the stop eventfd */
      try {
        e->c->on_readable(wall_now_ms(), sink_);
      } catch (const std::exception& ex) {
        if (e->failures++ % 20 == 0) log::warn("collector ", e->c->name(), " failed: ", ex.what());
      }
    }
  }
}

std::int64_t wall_now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::int64_t mono_now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string slug(std::string_view s, std::size_t max) {
  if (s == "/") return "root";
  std::string out;
  bool sep = false;
  for (char ch : s) {
    char c = ch;
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
      if (sep && !out.empty()) out.push_back('_');
      sep = false;
      out.push_back(c);
    } else {
      sep = true;
    }
    if (out.size() >= max) break;
  }
  if (out.size() > max) out.resize(max);
  if (out.empty()) out = "x";
  return out;
}

std::string printable(std::string_view s, std::size_t max) {
  std::string out;
  out.reserve(std::min(s.size(), max));
  for (char c : s) {
    if (out.size() >= max) break;
    out.push_back(c >= 0x20 && c < 0x7f ? c : '?');
  }
  return out;
}

std::vector<std::string_view> lines(std::string_view text) {
  std::vector<std::string_view> out;
  std::size_t pos = 0;
  while (pos < text.size()) {
    auto nl = text.find('\n', pos);
    auto end = nl == std::string_view::npos ? text.size() : nl;
    auto line = text.substr(pos, end - pos);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    out.push_back(line);
    if (nl == std::string_view::npos) break;
    pos = nl + 1;
  }
  return out;
}

std::vector<std::string_view> words(std::string_view line) {
  std::vector<std::string_view> out;
  std::size_t i = 0;
  while (i < line.size()) {
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
    std::size_t j = i;
    while (j < line.size() && line[j] != ' ' && line[j] != '\t') ++j;
    if (j > i) out.push_back(line.substr(i, j - i));
    i = j;
  }
  return out;
}

bool parse_u64(std::string_view s, std::uint64_t& out) {
  if (s.empty()) return false;
  auto r = std::from_chars(s.data(), s.data() + s.size(), out);
  return r.ec == std::errc() && r.ptr == s.data() + s.size();
}

bool parse_i64(std::string_view s, std::int64_t& out) {
  if (s.empty()) return false;
  auto r = std::from_chars(s.data(), s.data() + s.size(), out);
  return r.ec == std::errc() && r.ptr == s.data() + s.size();
}

FileSlice read_slice(const std::string& path, std::uint64_t offset, std::size_t max) {
  FileSlice out;
  /* A root-only log comes from the broker in the collect process. */
  int fd = privops::open_read(path, O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return out;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    return out;
  }
  out.ok = true;
  out.inode = static_cast<std::uint64_t>(st.st_ino);
  out.size = static_cast<std::uint64_t>(st.st_size);
  if (offset < out.size) {
    const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(out.size - offset, max));
    out.data.resize(want);
    std::size_t got = 0;
    while (got < want) {
      auto n = ::pread(fd, out.data.data() + got, want - got, static_cast<off_t>(offset + got));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      got += static_cast<std::size_t>(n);
    }
    out.data.resize(got);
  }
  ::close(fd);
  return out;
}

std::int64_t mtime_ms(const std::string& path) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) return 0;
  return static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
}

}
