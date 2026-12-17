/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The load guard (PLAN 14.13, D155 to D160): measures, hysteresis, the
 * schedule windows with their own time zone reader, the manual set, the
 * memforensics shadow rule, and the once-a-minute shed report and summary.
 */

#include "core/load.hpp"

#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "collectors/collector.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::load {

using nlohmann::json;

/* ------------------------------------------------------- published state */

namespace {

std::atomic<int> g_level{0};
std::atomic<bool> g_shadow{false};
std::atomic<std::size_t> g_outbox{0};
std::atomic<int> g_hint{0};
std::atomic<std::int64_t> g_hint_at{0};
std::mutex g_mu;
std::string g_reason = "normal";
std::map<std::string, std::uint64_t> g_shed;
std::map<std::string, std::uint64_t> g_ring;

constexpr std::int64_t kHintMs = 60000;

}

int level() noexcept { return g_level.load(std::memory_order_relaxed); }

bool memf_shadow() noexcept { return g_shadow.load(std::memory_order_relaxed); }

std::string reason() {
  std::lock_guard<std::mutex> lock(g_mu);
  return g_reason;
}

void count_shed(const char* what, std::uint64_t n) noexcept {
  if (!what || n == 0) return;
  try {
    std::lock_guard<std::mutex> lock(g_mu);
    if (g_shed.size() < 64 || g_shed.count(what)) g_shed[what] += n;
  } catch (...) {
    return; /* out of memory: this count is lost */
  }
}

void note_ring_drops(const char* object, std::uint64_t total) noexcept {
  if (!object) return;
  try {
    std::lock_guard<std::mutex> lock(g_mu);
    if (g_ring.size() < 16 || g_ring.count(object)) g_ring[object] = total;
  } catch (...) {
    return; /* out of memory: the next total is kept instead */
  }
}

void publish(int lvl, bool shadow, const std::string& why) {
  {
    std::lock_guard<std::mutex> lock(g_mu);
    g_reason = why;
  }
  g_level.store(std::clamp(lvl, 0, 3), std::memory_order_relaxed);
  g_shadow.store(shadow, std::memory_order_relaxed);
}

void server_hint(int lvl) noexcept { server_hint_at(lvl, collectors::mono_now_ms()); }

void server_hint_at(int lvl, std::int64_t mono_ms) noexcept {
  g_hint.store(std::clamp(lvl, 0, 3), std::memory_order_relaxed);
  g_hint_at.store(mono_ms, std::memory_order_relaxed);
}

int hint_at(std::int64_t mono_ms) noexcept {
  const int h = g_hint.load(std::memory_order_relaxed);
  if (h <= 0) return 0;
  const auto at = g_hint_at.load(std::memory_order_relaxed);
  return mono_ms >= at && mono_ms - at < kHintMs ? h : 0;
}

void note_outbox(std::size_t depth) noexcept { g_outbox.store(depth, std::memory_order_relaxed); }

std::map<std::string, std::uint64_t> take_shed() {
  std::lock_guard<std::mutex> lock(g_mu);
  std::map<std::string, std::uint64_t> out;
  out.swap(g_shed);
  return out;
}

bool shed_pending() {
  std::lock_guard<std::mutex> lock(g_mu);
  return !g_shed.empty();
}

std::map<std::string, std::uint64_t> ring_totals() {
  std::lock_guard<std::mutex> lock(g_mu);
  return g_ring;
}

void reset_for_tests() {
  std::lock_guard<std::mutex> lock(g_mu);
  g_reason = "normal";
  g_shed.clear();
  g_ring.clear();
  g_level = 0;
  g_shadow = false;
  g_outbox = 0;
  g_hint = 0;
  g_hint_at = 0;
}

/* ---------------------------------------------------------------- dates */

namespace {

/* Days since 1970-01-01 of a civil date (H. Hinnant's algorithm). */
std::int64_t days_from_civil(std::int64_t y, int m, int d) {
  y -= m <= 2;
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const std::int64_t yoe = y - era * 400;
  const std::int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const std::int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + doe - 719468;
}

std::int64_t year_of_days(std::int64_t z) {
  z += 719468;
  const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const std::int64_t doe = z - era * 146097;
  const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const std::int64_t mp = (5 * doy + 2) / 153;
  const std::int64_t m = mp + (mp < 10 ? 3 : -9);
  return yoe + era * 400 + (m <= 2);
}

std::int64_t floor_div(std::int64_t a, std::int64_t b) {
  std::int64_t q = a / b;
  if ((a % b != 0) && ((a < 0) != (b < 0))) --q;
  return q;
}

/* 0 is Sunday. */
int weekday(std::int64_t days) { return static_cast<int>(((days % 7) + 11) % 7); }

bool leap(std::int64_t y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }

const char* const kDays[7] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};

std::string lower(std::string_view s) {
  std::string out(s);
  for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

int day_index(std::string_view s) {
  for (int i = 0; i < 7; ++i) {
    if (s == kDays[i]) return i;
  }
  return -1;
}

bool parse_hhmm(std::string_view s, int& out, bool allow_24) {
  if (s.size() != 5 || s[2] != ':') return false;
  for (std::size_t i : {0u, 1u, 3u, 4u}) {
    if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
  }
  const int h = (s[0] - '0') * 10 + (s[1] - '0');
  const int m = (s[3] - '0') * 10 + (s[4] - '0');
  if (m > 59) return false;
  if (h > 23 && !(allow_24 && h == 24 && m == 0)) return false;
  out = h * 60 + m;
  return true;
}

}

/* -------------------------------------------------------------- windows */

bool parse_window(const std::string& text, Window& out, std::string& error) {
  std::vector<std::string> tok;
  for (auto w : collectors::words(text)) tok.emplace_back(w);
  if (tok.size() != 3) {
    error = "expected DAYS HH:MM-HH:MM LEVEL, for example \"mon-fri 09:00-18:00 2\"";
    return false;
  }
  Window w;
  w.text = text.substr(0, 80);
  const std::string days = lower(tok[0]);
  if (days == "*" || days == "daily") {
    w.days = 0x7f;
  } else {
    std::size_t pos = 0;
    while (pos <= days.size()) {
      auto comma = days.find(',', pos);
      std::string item = days.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
      auto dash = item.find('-');
      int a = day_index(item.substr(0, dash));
      int b = dash == std::string::npos ? a : day_index(item.substr(dash + 1));
      if (a < 0 || b < 0) {
        error = "days must be *, a day (mon), a range (mon-fri) or a list (sat,sun)";
        return false;
      }
      for (int d = a;; d = (d + 1) % 7) {
        w.days = static_cast<std::uint8_t>(w.days | (1u << d));
        if (d == b) break;
      }
      if (comma == std::string::npos) break;
      pos = comma + 1;
    }
  }
  const auto& t = tok[1];
  auto dash = t.find('-');
  if (dash == std::string::npos || !parse_hhmm(std::string_view(t).substr(0, dash), w.start_min, false) ||
      !parse_hhmm(std::string_view(t).substr(dash + 1), w.end_min, true)) {
    error = "times must be HH:MM-HH:MM (24:00 allowed as the end)";
    return false;
  }
  if (w.start_min == w.end_min) {
    error = "the window is empty (start equals end)";
    return false;
  }
  if (tok[2].size() != 1 || tok[2][0] < '1' || tok[2][0] > '3') {
    error = "the level must be 1, 2 or 3";
    return false;
  }
  w.level = tok[2][0] - '0';
  out = std::move(w);
  return true;
}

bool valid_tz_name(const std::string& name) {
  if (name.empty() || name.size() > 64 || name.front() == '/' || name.back() == '/') return false;
  if (name.find("..") != std::string::npos || name.find("//") != std::string::npos) return false;
  for (char c : name) {
    if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '+' || c == '/')) return false;
  }
  return true;
}

int window_level(const std::vector<Window>& ws, const Zone& z, std::int64_t wall_ms, std::string* which) {
  const std::int64_t t = floor_div(wall_ms, 1000);
  const std::int64_t local = t + z.offset(t);
  const std::int64_t days = floor_div(local, 86400);
  const int wd = weekday(days);
  const int prev = (wd + 6) % 7;
  const int minute = static_cast<int>((local - days * 86400) / 60);
  int best = 0;
  for (const auto& w : ws) {
    bool hit;
    if (w.start_min < w.end_min) {
      hit = (w.days & (1u << wd)) && minute >= w.start_min && minute < w.end_min;
    } else {
      hit = ((w.days & (1u << wd)) && minute >= w.start_min) || ((w.days & (1u << prev)) && minute < w.end_min);
    }
    if (hit && w.level > best) {
      best = w.level;
      if (which) *which = w.text;
    }
  }
  return best;
}

/* ----------------------------------------------------------------- zone */

namespace {

/* [+-]hh[:mm[:ss]], hours up to 167; returns seconds. */
bool parse_hms(std::string_view s, std::size_t& i, std::int32_t& out) {
  int sign = 1;
  if (i < s.size() && (s[i] == '+' || s[i] == '-')) {
    if (s[i] == '-') sign = -1;
    ++i;
  }
  auto num = [&](int max_digits, int& v) {
    int n = 0;
    v = 0;
    while (i < s.size() && n < max_digits && std::isdigit(static_cast<unsigned char>(s[i]))) {
      v = v * 10 + (s[i] - '0');
      ++i;
      ++n;
    }
    return n > 0;
  };
  int h = 0, m = 0, sec = 0;
  if (!num(3, h) || h > 167) return false;
  if (i < s.size() && s[i] == ':') {
    ++i;
    if (!num(2, m) || m > 59) return false;
    if (i < s.size() && s[i] == ':') {
      ++i;
      if (!num(2, sec) || sec > 59) return false;
    }
  }
  out = sign * (h * 3600 + m * 60 + sec);
  return true;
}

bool parse_tzname(std::string_view s, std::size_t& i) {
  if (i < s.size() && s[i] == '<') {
    auto end = s.find('>', i);
    if (end == std::string_view::npos || end - i < 4) return false;
    i = end + 1;
    return true;
  }
  std::size_t start = i;
  while (i < s.size() && std::isalpha(static_cast<unsigned char>(s[i]))) ++i;
  return i - start >= 3;
}

}

bool Zone::parse_posix(std::string_view s, Posix& out) {
  Posix p;
  std::size_t i = 0;
  std::int32_t west = 0;
  if (!parse_tzname(s, i) || !parse_hms(s, i, west)) return false;
  p.std_off = -west;
  if (i == s.size()) {
    p.valid = true;
    out = p;
    return true;
  }
  if (!parse_tzname(s, i)) return false;
  p.has_dst = true;
  p.dst_off = p.std_off + 3600;
  if (i < s.size() && s[i] != ',') {
    if (!parse_hms(s, i, west)) return false;
    p.dst_off = -west;
  }
  auto rule = [&](Rule& r) {
    if (i >= s.size()) return false;
    auto num = [&](int& v) {
      int n = 0;
      v = 0;
      while (i < s.size() && n < 3 && std::isdigit(static_cast<unsigned char>(s[i]))) {
        v = v * 10 + (s[i] - '0');
        ++i;
        ++n;
      }
      return n > 0;
    };
    if (s[i] == 'M') {
      ++i;
      r.kind = 'M';
      if (!num(r.m) || r.m < 1 || r.m > 12 || i >= s.size() || s[i] != '.') return false;
      ++i;
      if (!num(r.w) || r.w < 1 || r.w > 5 || i >= s.size() || s[i] != '.') return false;
      ++i;
      if (!num(r.d) || r.d > 6) return false;
    } else if (s[i] == 'J') {
      ++i;
      r.kind = 'J';
      if (!num(r.n) || r.n < 1 || r.n > 365) return false;
    } else {
      r.kind = 'N';
      if (!num(r.n) || r.n > 365) return false;
    }
    r.secs = 7200;
    if (i < s.size() && s[i] == '/') {
      ++i;
      if (!parse_hms(s, i, r.secs)) return false;
    }
    return true;
  };
  if (i == s.size()) {
    /* No rules: the POSIX default, as glibc and musl use (US rules). */
    p.start = Rule{'M', 3, 2, 0, 0, 7200};
    p.end = Rule{'M', 11, 1, 0, 0, 7200};
  } else {
    if (s[i] != ',') return false;
    ++i;
    if (!rule(p.start) || i >= s.size() || s[i] != ',') return false;
    ++i;
    if (!rule(p.end) || i != s.size()) return false;
  }
  p.valid = true;
  out = p;
  return true;
}

std::int64_t Zone::rule_time(const Rule& r, int year) {
  std::int64_t day;
  if (r.kind == 'J') {
    day = days_from_civil(year, 1, 1) + r.n - 1;
    if (leap(year) && r.n >= 60) ++day;
  } else if (r.kind == 'N') {
    day = days_from_civil(year, 1, 1) + r.n;
  } else {
    const std::int64_t first = days_from_civil(year, r.m, 1);
    const std::int64_t next = r.m == 12 ? days_from_civil(year + 1, 1, 1) : days_from_civil(year, r.m + 1, 1);
    day = first + (r.d - weekday(first) + 7) % 7 + std::int64_t{r.w - 1} * 7;
    while (day >= next) day -= 7;
  }
  return day * 86400 + r.secs;
}

std::int64_t Zone::posix_offset(std::int64_t t) const {
  const auto& p = posix_;
  if (!p.has_dst) return p.std_off;
  const int year = static_cast<int>(year_of_days(floor_div(t + p.std_off, 86400)));
  const std::int64_t start = rule_time(p.start, year) - p.std_off;
  const std::int64_t end = rule_time(p.end, year) - p.dst_off;
  bool dst;
  if (start < end) {
    dst = t >= start && t < end;
  } else {
    dst = !(t >= end && t < start);
  }
  return dst ? p.dst_off : p.std_off;
}

bool Zone::load_posix(std::string_view rule) {
  Posix p;
  if (!parse_posix(rule, p)) return false;
  trans_.clear();
  idx_.clear();
  offs_.clear();
  before_ = p.std_off;
  posix_ = p;
  loaded_ = true;
  return true;
}

bool Zone::load_tzif(std::string_view d) {
  auto be32 = [&](std::size_t at) {
    return static_cast<std::uint32_t>(static_cast<unsigned char>(d[at])) << 24 |
           static_cast<std::uint32_t>(static_cast<unsigned char>(d[at + 1])) << 16 |
           static_cast<std::uint32_t>(static_cast<unsigned char>(d[at + 2])) << 8 |
           static_cast<std::uint32_t>(static_cast<unsigned char>(d[at + 3]));
  };
  auto be64 = [&](std::size_t at) {
    return static_cast<std::int64_t>(static_cast<std::uint64_t>(be32(at)) << 32 | be32(at + 4));
  };
  struct Hdr {
    std::uint32_t isut, isstd, leap, time, type, chars;
  };
  auto header = [&](std::size_t at, Hdr& h) {
    if (d.size() < at + 44 || d.substr(at, 4) != "TZif") return false;
    h = {be32(at + 20), be32(at + 24), be32(at + 28), be32(at + 32), be32(at + 36), be32(at + 40)};
    return h.type >= 1 && h.type <= 256 && h.time <= 100000 && h.chars <= 100000 && h.leap <= 100000 &&
           h.isut <= 256 && h.isstd <= 256;
  };
  Hdr h{};
  if (!header(0, h)) return false;
  const char version = d[4];
  std::size_t at = 44;
  std::size_t tsize = 4;
  auto block = [&](const Hdr& x, std::size_t ts) {
    return std::size_t{x.time} * ts + x.time + std::size_t{x.type} * 6 + x.chars + std::size_t{x.leap} * (ts + 4) +
           x.isstd + x.isut;
  };
  if (version >= '2') {
    at += block(h, 4);
    if (!header(at, h)) return false;
    at += 44;
    tsize = 8;
  }
  if (d.size() < at + block(h, tsize)) return false;
  std::vector<std::int64_t> trans(h.time);
  std::vector<std::uint8_t> idx(h.time);
  std::vector<std::int32_t> offs(h.type);
  std::size_t p = at;
  for (std::uint32_t k = 0; k < h.time; ++k, p += tsize) {
    trans[k] = tsize == 8 ? be64(p) : static_cast<std::int64_t>(static_cast<std::int32_t>(be32(p)));
    if (k > 0 && trans[k] <= trans[k - 1]) return false;
  }
  for (std::uint32_t k = 0; k < h.time; ++k, ++p) {
    idx[k] = static_cast<std::uint8_t>(d[p]);
    if (idx[k] >= h.type) return false;
  }
  for (std::uint32_t k = 0; k < h.type; ++k, p += 6) {
    offs[k] = static_cast<std::int32_t>(be32(p));
    if (offs[k] < -100000 || offs[k] > 100000) return false;
  }
  Posix footer;
  if (version >= '2') {
    std::size_t f = at + block(h, tsize);
    if (f < d.size() && d[f] == '\n') {
      auto e = d.find('\n', f + 1);
      if (e != std::string_view::npos && e > f + 1) parse_posix(d.substr(f + 1, e - f - 1), footer);
    }
  }
  trans_ = std::move(trans);
  idx_ = std::move(idx);
  offs_ = std::move(offs);
  before_ = offs_[0];
  posix_ = footer;
  loaded_ = true;
  return true;
}

bool Zone::load(const std::string& name) {
  std::string path;
  if (name.empty()) {
    path = "/etc/localtime";
  } else {
    if (!valid_tz_name(name)) return false;
    if (name == "UTC" || name == "Etc/UTC") {
      if (!fs::exists("/usr/share/zoneinfo/" + name)) return load_posix("UTC0");
    }
    path = "/usr/share/zoneinfo/" + name;
  }
  auto data = fs::read_file(path, 1u << 20);
  if (!data) {
    if (name == "UTC" || name == "Etc/UTC") return load_posix("UTC0");
    return false;
  }
  return load_tzif(*data);
}

std::int64_t Zone::offset(std::int64_t t) const {
  if (!loaded_) {
    /* The C library's idea of local time (TZ or /etc/localtime). */
    time_t tt = static_cast<time_t>(t);
    struct tm tmv;
    std::memset(&tmv, 0, sizeof tmv);
    if (::localtime_r(&tt, &tmv) == nullptr) return 0;
    return tmv.tm_gmtoff;
  }
  if (trans_.empty()) return posix_.valid ? posix_offset(t) : before_;
  if (t < trans_.front()) return before_;
  auto it = std::upper_bound(trans_.begin(), trans_.end(), t);
  const auto i = static_cast<std::size_t>(it - trans_.begin()) - 1;
  if (i + 1 == trans_.size() && posix_.valid) return posix_offset(t);
  return offs_[idx_[i]];
}

/* --------------------------------------------------------------- manual */

namespace {

/* "90", "90s", "90m", "2h", "1h30m", "1d". */
bool parse_duration(std::string_view s, std::int64_t& secs) {
  if (s.empty() || s.size() > 32) return false;
  std::int64_t total = 0;
  std::size_t i = 0;
  while (i < s.size()) {
    std::int64_t v = 0;
    std::size_t n = 0;
    while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) {
      v = v * 10 + (s[i] - '0');
      ++i;
      if (++n > 9) return false;
    }
    if (n == 0) return false;
    std::int64_t unit = 1;
    if (i < s.size()) {
      switch (s[i]) {
        case 's': unit = 1; break;
        case 'm': unit = 60; break;
        case 'h': unit = 3600; break;
        case 'd': unit = 86400; break;
        default: return false;
      }
      ++i;
    } else if (total != 0) {
      return false; /* "1h30" is unclear */
    }
    total += v * unit;
  }
  secs = total;
  return true;
}

}

bool parse_set(const json& args, std::int64_t wall_ms, Manual& out, bool& capped, std::string& error) {
  capped = false;
  if (!args.is_object()) {
    error = "args must be an object";
    return false;
  }
  auto lv = args.find("level");
  if (lv == args.end()) {
    error = "level is required (1, 2, 3 or auto)";
    return false;
  }
  int level = -1;
  if (lv->is_string()) {
    const auto s = lv->get<std::string>();
    if (s == "auto") {
      level = 0;
    } else if (s.size() == 1 && s[0] >= '0' && s[0] <= '3') {
      level = s[0] - '0';
    }
  } else if (lv->is_number_integer() && lv->get<long long>() >= 0 && lv->get<long long>() <= 3) {
    level = static_cast<int>(lv->get<long long>());
  }
  if (level < 0) {
    error = "level must be 1, 2, 3 or auto";
    return false;
  }
  auto text = [&](const char* key, std::size_t max, std::string& v) {
    auto it = args.find(key);
    if (it == args.end() || it->is_null()) return true;
    if (!it->is_string()) {
      error = std::string(key) + " must be a string";
      return false;
    }
    v = collectors::printable(it->get<std::string>(), max);
    return true;
  };
  Manual m;
  if (!text("reason", 200, m.reason) || !text("by", 64, m.by)) return false;
  m.set_ms = wall_ms;
  if (level == 0) {
    out = m; /* cleared: back to auto and the schedule */
    return true;
  }
  std::int64_t secs = 3600;
  auto f = args.find("for");
  if (f == args.end()) f = args.find("duration_sec");
  if (f != args.end() && !f->is_null()) {
    if (f->is_number_integer()) {
      secs = f->get<long long>();
    } else if (!f->is_string() || !parse_duration(f->get<std::string>(), secs)) {
      error = "for must be seconds or a duration such as 90m, 2h or 1h30m";
      return false;
    }
  }
  if (secs <= 0) {
    error = "for must be positive";
    return false;
  }
  if (secs > kMaxManualMs / 1000) {
    secs = kMaxManualMs / 1000;
    capped = true;
  }
  m.level = level;
  m.until_ms = wall_ms + secs * 1000;
  out = m;
  return true;
}

/* ---------------------------------------------------------- auto level */

const char* measure_name(int m) {
  switch (m) {
    case kSinkEps: return "sink_eps";
    case kSinkFill: return "sink_fill";
    case kOutbox: return "outbox";
    case kRingDrops: return "ring_drops";
    case kAgentCpu: return "agent_cpu";
    case kHostCpu: return "host_cpu";
    default: return "?";
  }
}

AutoLevel::AutoLevel(const LoadOptions& o) : lower_(o.lower) {
  for (int i = 0; i < 3; ++i) {
    marks_[kSinkEps][i] = o.sink_eps[i];
    marks_[kSinkFill][i] = o.sink_fill[i];
    marks_[kOutbox][i] = o.outbox[i];
    marks_[kRingDrops][i] = o.ring_drops[i];
    marks_[kAgentCpu][i] = o.agent_cpu[i];
    marks_[kHostCpu][i] = o.host_cpu[i];
  }
}

bool AutoLevel::step(const double* m, std::int64_t now) {
  for (int i = 0; i < 3; ++i) {
    int which = -1;
    bool all_below = true;
    for (int k = 0; k < kMeasures; ++k) {
      if (m[k] >= marks_[k][i] && which < 0) which = k;
      if (m[k] >= marks_[k][i] * lower_) all_below = false;
    }
    if (which >= 0) {
      if (above_since_[i] < 0) {
        above_since_[i] = now;
        above_measure_[i] = which;
      }
    } else {
      above_since_[i] = -1;
    }
    if (all_below) {
      if (below_since_[i] < 0) below_since_[i] = now;
    } else {
      below_since_[i] = -1;
    }
  }
  const bool gap_ok = !changed_once_ || now - last_change_ >= kGapMs;
  if (!gap_ok) return false;
  for (int l = 3; l > level_; --l) {
    const auto since = above_since_[l - 1];
    if (since >= 0 && now - since >= kUpMs) {
      const int k = above_measure_[l - 1];
      level_ = l;
      cause_ = measure_name(k);
      cause_value_ = m[k];
      cause_mark_ = marks_[k][l - 1];
      last_change_ = now;
      changed_once_ = true;
      return true;
    }
  }
  if (level_ > 0) {
    const auto since = below_since_[level_ - 1];
    if (since >= 0 && now - since >= kDownMs) {
      --level_;
      cause_ = "calm";
      cause_value_ = 0;
      cause_mark_ = 0;
      last_change_ = now;
      changed_once_ = true;
      return true;
    }
  }
  return false;
}

bool shadow_rule(const MemforensicsOptions& m, int auto_level, int schedule_level, int manual_level) {
  if (m.under_load != "shadow") return false;
  int eligible = std::max(schedule_level, manual_level);
  if (m.shadow_on_auto) eligible = std::max(eligible, auto_level);
  return eligible >= m.shadow_level;
}

/* ---------------------------------------------------------------- guard */

namespace {

/* utime + stime of this process in clock ticks. */
bool self_cpu_ticks(std::uint64_t& out) {
  auto s = fs::read_file("/proc/self/stat", 4096);
  if (!s) return false;
  auto close = s->rfind(')');
  if (close == std::string::npos) return false;
  auto w = collectors::words(std::string_view(*s).substr(close + 1));
  /* After ")": state is field 3, utime field 14, stime field 15. */
  if (w.size() < 13) return false;
  std::uint64_t u = 0, st = 0;
  if (!collectors::parse_u64(w[11], u) || !collectors::parse_u64(w[12], st)) return false;
  out = u + st;
  return true;
}

/* /proc/pressure/cpu "some avg10", or the load average per core * 50. */
double host_cpu_measure() {
  if (auto s = fs::read_file("/proc/pressure/cpu", 4096)) {
    auto p = s->find("some avg10=");
    if (p != std::string::npos) {
      const char* b = s->c_str() + p + 11;
      char* e = nullptr;
      const double v = std::strtod(b, &e);
      if (e != b) return v;
    }
  }
  if (auto s = fs::read_file("/proc/loadavg", 256)) {
    char* e = nullptr;
    const double l1 = std::strtod(s->c_str(), &e);
    if (e != s->c_str()) {
      long n = ::sysconf(_SC_NPROCESSORS_ONLN);
      if (n < 1) n = 1;
      return l1 / static_cast<double>(n) * 50.0;
    }
  }
  return 0;
}

std::string iso_utc(std::int64_t ms) {
  time_t t = static_cast<time_t>(floor_div(ms, 1000));
  struct tm tmv;
  std::memset(&tmv, 0, sizeof tmv);
  if (::gmtime_r(&t, &tmv) == nullptr) return {};
  char buf[32];
  if (std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tmv) == 0) return {};
  return buf;
}

json manual_json(const Manual& m) {
  if (m.level <= 0) return nullptr;
  return {{"level", m.level}, {"until", m.until_ms}, {"set", m.set_ms}, {"reason", m.reason}, {"by", m.by}};
}

}

Guard::Guard(LoadOptions o, MemforensicsOptions m, collectors::Sink& sink, std::string state_dir)
    : opt_(std::move(o)), memf_(std::move(m)), sink_(sink), state_dir_(std::move(state_dir)), auto_(opt_) {
  for (const auto& text : opt_.windows) {
    Window w;
    std::string err;
    if (parse_window(text, w, err)) {
      windows_.push_back(std::move(w));
    } else {
      log::warn("load window \"", collectors::printable(text, 80), "\" ignored: ", err);
    }
  }
  if (!windows_.empty() && !zone_.load(opt_.tz)) {
    log::warn("load: cannot read the time zone ", opt_.tz.empty() ? std::string("/etc/localtime") : opt_.tz,
              "; windows use the C library's local time");
  }
  load_manual();
}

Guard::~Guard() { stop(); }

void Guard::start() {
  if (thread_.joinable()) return;
  {
    std::lock_guard<std::mutex> lock(wait_mu_);
    stop_ = false;
  }
  thread_ = std::thread([this] {
    log::name_thread("ecl-load");
    for (;;) {
      try {
        tick(collectors::mono_now_ms(), collectors::wall_now_ms());
      } catch (const std::exception& e) {
        log::warn("load guard: ", e.what());
      }
      std::unique_lock<std::mutex> lock(wait_mu_);
      if (cv_.wait_for(lock, std::chrono::milliseconds(1000), [this] { return stop_; })) break;
    }
  });
}

void Guard::stop() {
  {
    std::lock_guard<std::mutex> lock(wait_mu_);
    stop_ = true;
  }
  cv_.notify_all();
  if (thread_.joinable()) thread_.join();
}

void Guard::emit(const char* category, const char* type, int severity, json fields, std::string raw,
                 std::int64_t wall_ms) {
  collectors::Event e;
  e.ts = wall_ms;
  e.category = category;
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  e.raw = std::move(raw);
  sink_.keep_event(std::move(e));
}

void Guard::measure(std::int64_t mono_ms, double* m) {
  const auto st = sink_.stats(true);
  double dt = measured_ ? static_cast<double>(mono_ms - last_mono_) / 1000.0 : 1.0;
  if (dt <= 0.05) dt = 0.05;
  m[kSinkEps] = measured_ && st.received >= last_received_ ? static_cast<double>(st.received - last_received_) / dt : 0;
  m[kSinkFill] = static_cast<double>(std::max(st.peak, st.size)) / static_cast<double>(sink_.max_events());
  m[kOutbox] = static_cast<double>(g_outbox.load(std::memory_order_relaxed));
  std::uint64_t ring = 0;
  for (const auto& [obj, n] : ring_totals()) ring += n;
  m[kRingDrops] = measured_ && ring >= last_ring_sum_ ? static_cast<double>(ring - last_ring_sum_) / dt : 0;
  std::uint64_t ticks = 0;
  const bool have_cpu = self_cpu_ticks(ticks);
  static const long hz = std::max(1L, ::sysconf(_SC_CLK_TCK));
  m[kAgentCpu] = measured_ && have_cpu && ticks >= last_cpu_ticks_
                     ? static_cast<double>(ticks - last_cpu_ticks_) / static_cast<double>(hz) / dt
                     : 0;
  m[kHostCpu] = host_cpu_measure();
  last_received_ = st.received;
  last_ring_sum_ = ring;
  if (have_cpu) last_cpu_ticks_ = ticks;
  last_mono_ = mono_ms;
  measured_ = true;
}

void Guard::tick(std::int64_t mono_ms, std::int64_t wall_ms) {
  double m[kMeasures];
  measure(mono_ms, m);
  step(m, mono_ms, wall_ms);
}

void Guard::step(const double* m, std::int64_t mono_ms, std::int64_t wall_ms) {
  std::lock_guard<std::mutex> lock(mu_);
  last_wall_ = wall_ms;
  std::copy(m, m + kMeasures, last_m_);
  if (opt_.automatic) auto_.step(m, mono_ms);
  const int a = opt_.automatic ? auto_.level() : 0;
  const int hint = hint_at(mono_ms);
  const int auto_eff = std::max(a, hint);
  std::string which;
  const int sched = windows_.empty() ? 0 : window_level(windows_, zone_, wall_ms, &which);
  if (manual_.level > 0 && manual_.at(wall_ms) == 0) {
    log::info("load: manual level ", manual_.level, " set by ", manual_.by.empty() ? "?" : manual_.by, " expired");
    emit("agent", "load.set", 4,
         {{"level", "auto"}, {"expired", true}, {"previous", manual_.level}, {"by", manual_.by},
          {"reason", manual_.reason}},
         "manual load level " + std::to_string(manual_.level) + " expired", wall_ms);
    manual_ = Manual{};
    save_manual();
  }
  const int man = manual_.at(wall_ms);
  const int lvl = std::max({auto_eff, sched, man});

  std::string trigger;
  std::string why;
  if (lvl == 0) {
    trigger = "none";
    why = "normal";
  } else if (man == lvl) {
    trigger = "manual";
    why = "manual: " + (manual_.by.empty() ? std::string("unknown") : manual_.by);
    if (!manual_.reason.empty()) why += " (" + manual_.reason + ")";
  } else if (sched == lvl) {
    trigger = "schedule";
    why = "schedule: " + which;
  } else if (hint == lvl && hint >= a) {
    trigger = "server";
    why = "server: backpressure hint";
  } else {
    trigger = "auto";
    why = "auto: " + auto_.cause();
  }
  const bool shadow = shadow_rule(memf_, auto_eff, sched, man);

  bool changed = false;
  if (lvl != level_) {
    json f = {{"level", lvl}, {"previous", level_}, {"trigger", trigger}, {"reason", why}};
    if (trigger == "auto") {
      f["measure"] = auto_.cause();
      f["value"] = auto_.cause_value();
      f["mark"] = auto_.cause_mark();
    }
    json ms = json::object();
    for (int k = 0; k < kMeasures; ++k) ms[measure_name(k)] = m[k];
    f["measures"] = std::move(ms);
    log::info("load level ", level_, " -> ", lvl, " (", why, ")");
    emit("agent", "load.level", 4, std::move(f),
         "load level " + std::to_string(level_) + " -> " + std::to_string(lvl) + " (" + why + ")", wall_ms);
    changed = true;
  }
  if (shadow != shadow_) {
    std::string until;
    if (man > 0 && manual_.until_ms > 0) until = iso_utc(manual_.until_ms);
    if (memf_.mode == "enforce") {
      json f = {{"mode", shadow ? "shadow" : "enforce"}, {"configured", memf_.mode}, {"load_shadow", shadow},
                {"level", lvl},  {"reason", why}};
      if (!until.empty()) f["until"] = until;
      emit("memf", "memf.mode", shadow ? 7 : 4, std::move(f),
           shadow ? "memforensics enforce behaves as shadow under load (" + why + ")"
                  : std::string("memforensics back to enforce"),
           wall_ms);
    }
    log::info("memforensics ", shadow ? "shadow under load (" + why + ")" : std::string("back to its mode"));
    changed = true;
  }
  if (changed || why != reason_) publish(lvl, shadow, why);
  level_ = lvl;
  shadow_ = shadow;
  reason_ = why;
  auto_in_force_ = auto_eff;

  if (next_minute_ == 0) {
    next_minute_ = mono_ms + 60000;
  } else if (mono_ms >= next_minute_) {
    minute(wall_ms);
    next_minute_ = std::max(next_minute_ + 60000, mono_ms + 1000);
  }
  if (changed) sink_.set_section("load", status_locked(wall_ms), true);
}

void Guard::minute(std::int64_t wall_ms) {
  auto summary = sink_.take_summary(wall_ms);
  if (!summary.is_null()) {
    const auto total = summary.value("total", std::uint64_t{0});
    summary["level"] = level_;
    emit("agent", "load.summary", 2, std::move(summary),
         std::to_string(total) + " events summarised under load level " + std::to_string(level_), wall_ms);
  }
  const auto st = sink_.stats(false);
  json f = json::object();
  bool any = false;
  bool warning = false;
  auto put = [&](const char* key, std::uint64_t n) {
    if (n == 0) return;
    f[key] = n;
    any = true;
  };
  put("summarised", st.summarised - base_summarised_);
  put("sink_full", st.full - base_full_);
  put("sink_full_warning", st.full_warning - base_full_warning_);
  put("samples_skipped", st.samples_skipped - base_samples_);
  if (st.full_warning != base_full_warning_) warning = true;
  base_summarised_ = st.summarised;
  base_full_ = st.full;
  base_full_warning_ = st.full_warning;
  base_samples_ = st.samples_skipped;
  for (const auto& [what, n] : take_shed()) {
    if (n == 0) continue;
    f[what] = n;
    any = true;
    if (what.size() > 8 && what.compare(what.size() - 8, 8, "_warning") == 0) warning = true;
  }
  json ring = json::object();
  for (const auto& [obj, total] : ring_totals()) {
    auto& base = ring_minute_[obj];
    if (total > base) ring[obj] = total - base;
    base = total;
  }
  if (!ring.empty()) {
    f["ring_drops"] = std::move(ring);
    any = true;
  }
  if (!any) return;
  f["level"] = level_;
  f["reason"] = reason_;
  last_shed_ = f;
  last_shed_["ts"] = wall_ms;
  emit("agent", "agent.shed", warning ? 6 : 3, std::move(f),
       warning ? "warnings were dropped under load in the last minute" : "events were shed under load in the last minute",
       wall_ms);
  sink_.set_section("load", status_locked(wall_ms), false);
}

json Guard::status_locked(std::int64_t wall_ms) const {
  json ms = json::object();
  for (int k = 0; k < kMeasures; ++k) ms[measure_name(k)] = last_m_[k];
  json out = {{"level", level_},
              {"reason", reason_},
              {"auto", opt_.automatic},
              {"auto_level", auto_in_force_},
              {"manual", manual_json(manual_)},
              {"windows", opt_.windows},
              {"memf_shadow", shadow_},
              {"under_load", memf_.under_load},
              {"measures", std::move(ms)},
              {"ts", wall_ms}};
  if (!last_shed_.is_null()) out["last_shed"] = last_shed_;
  return out;
}

json Guard::status() {
  std::lock_guard<std::mutex> lock(mu_);
  return status_locked(last_wall_);
}

json Guard::apply(const json& args, std::string& error) { return apply_at(args, collectors::wall_now_ms(), error); }

json Guard::apply_at(const json& args, std::int64_t wall_ms, std::string& error) {
  Manual m;
  bool capped = false;
  if (!parse_set(args, wall_ms, m, capped, error)) return nullptr;
  std::lock_guard<std::mutex> lock(mu_);
  const Manual before = manual_;
  manual_ = m;
  save_manual();
  json f = {{"level", m.level > 0 ? json(m.level) : json("auto")}, {"by", m.by}, {"reason", m.reason}};
  if (m.level > 0) {
    f["until"] = iso_utc(m.until_ms);
    f["for_sec"] = (m.until_ms - wall_ms) / 1000;
    if (capped) f["capped"] = true;
  }
  if (before.level > 0) f["previous"] = before.level;
  const std::string raw = m.level > 0 ? "load level " + std::to_string(m.level) + " set until " + iso_utc(m.until_ms) +
                                            " by " + (m.by.empty() ? std::string("unknown") : m.by)
                                      : "manual load level cleared by " + (m.by.empty() ? std::string("unknown") : m.by);
  log::info(raw);
  emit("agent", "load.set", 4, f, raw, wall_ms);
  json data = {{"manual", manual_json(manual_)}, {"capped", capped}};
  return data;
}

void Guard::save_manual() {
  if (state_dir_.empty()) return;
  try {
    const auto path = fs::join(state_dir_, "load.json");
    json j = manual_.level > 0 ? json{{"level", manual_.level},
                                      {"until_wall_ms", manual_.until_ms},
                                      {"set_wall_ms", manual_.set_ms},
                                      {"reason", manual_.reason},
                                      {"by", manual_.by}}
                               : json::object();
    fs::write_file_atomic(path, j.dump(), 0600);
  } catch (const std::exception& e) {
    log::warn("load: cannot save the manual level: ", e.what());
  }
}

void Guard::load_manual() {
  if (state_dir_.empty()) return;
  auto s = fs::read_file(fs::join(state_dir_, "load.json"), 8192);
  if (!s) return;
  json j = json::parse(*s, nullptr, false);
  if (!j.is_object() || !j.contains("level")) return;
  Manual m;
  if (!j["level"].is_number_integer() || !j.value("until_wall_ms", json()).is_number_integer()) return;
  m.level = std::clamp(j["level"].get<int>(), 0, 3);
  m.until_ms = j["until_wall_ms"].get<std::int64_t>();
  const auto now = collectors::wall_now_ms();
  /* A clock set back must not make a set outlive its 24 hours. */
  m.until_ms = std::min(m.until_ms, now + kMaxManualMs);
  if (j.contains("set_wall_ms") && j["set_wall_ms"].is_number_integer()) m.set_ms = j["set_wall_ms"].get<std::int64_t>();
  if (j.contains("reason") && j["reason"].is_string()) m.reason = collectors::printable(j["reason"].get<std::string>(), 200);
  if (j.contains("by") && j["by"].is_string()) m.by = collectors::printable(j["by"].get<std::string>(), 64);
  if (m.at(now) > 0) {
    manual_ = m;
    log::info("load: manual level ", m.level, " in force until ", iso_utc(m.until_ms));
  }
}

}
