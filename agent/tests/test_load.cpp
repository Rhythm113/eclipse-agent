/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for heavy load (PLAN 14.13, D155 to D160): the hysteresis of the
 * automatic level, schedule windows in a time zone, the manual set and its
 * 24 hour cap, the memforensics shadow rule, the Sink reserve, shedding
 * and summary, sample thinning, and the outbox spool.
 */

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/collector.hpp"
#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "transport/spool.hpp"

using namespace eclipse;
using nlohmann::json;

namespace {

std::string load_temp_dir() {
  char tmpl[] = "/tmp/eclipse-load-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

void rm_tree(const std::string& dir) {
  if (DIR* d = ::opendir(dir.c_str())) {
    while (dirent* e = ::readdir(d)) {
      const std::string n = e->d_name;
      if (n == "." || n == "..") continue;
      const auto p = dir + "/" + n;
      struct stat st;
      if (::lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
        rm_tree(p);
      } else {
        ::unlink(p.c_str());
      }
    }
    ::closedir(d);
  }
  ::rmdir(dir.c_str());
}

void zero(double* m) {
  for (int k = 0; k < load::kMeasures; ++k) m[k] = 0;
}

collectors::Event ev(const std::string& category, const std::string& type, int severity, json fields = json::object()) {
  collectors::Event e;
  e.ts = 1000;
  e.category = category;
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  return e;
}

std::vector<collectors::Event> drain_events(collectors::Sink& s) {
  std::vector<collectors::Sample> samples;
  std::vector<collectors::Event> events;
  s.drain(samples, events);
  return events;
}

const collectors::Event* find_type(const std::vector<collectors::Event>& es, const std::string& type) {
  for (const auto& e : es) {
    if (e.type == type) return &e;
  }
  return nullptr;
}

/* A TZif version 2 blob: UTC until unix time 1000000000, then CET (+1 h)
   with the footer "CET-1". */
std::string tzif_blob() {
  std::string out;
  auto be32 = [&](std::uint32_t v) {
    for (int s = 24; s >= 0; s -= 8) out.push_back(static_cast<char>((v >> s) & 0xff));
  };
  auto header = [&](std::uint32_t times, std::uint32_t types, std::uint32_t chars) {
    out += "TZif2";
    out.append(15, '\0');
    be32(0); /* isut */
    be32(0); /* isstd */
    be32(0); /* leap */
    be32(times);
    be32(types);
    be32(chars);
  };
  header(0, 1, 4);
  be32(0);
  out.push_back('\0');
  out.push_back('\0');
  out.append("UTC", 4);
  header(1, 2, 8);
  be32(0);
  be32(1000000000u);
  out.push_back('\1');
  be32(0);
  out.push_back('\0');
  out.push_back('\0');
  be32(3600);
  out.push_back('\0');
  out.push_back('\4');
  out.append("UTC\0CET", 8);
  out += "\nCET-1\n";
  return out;
}

}

TEST_CASE("load: auto level rises after 5 s, falls one step after 60 s calm, 10 s apart") {
  LoadOptions o;
  load::AutoLevel a(o);
  double m[load::kMeasures];
  zero(m);
  m[load::kSinkFill] = 0.7; /* level 2 mark 0.6, level 3 mark 0.85 */
  for (std::int64_t t = 0; t < 5000; t += 1000) {
    CHECK(!a.step(m, t));
  }
  CHECK_EQ(a.level(), 0);
  CHECK(a.step(m, 5000));
  CHECK_EQ(a.level(), 2);
  CHECK_EQ(a.cause(), std::string("sink_fill"));
  CHECK_EQ(a.cause_mark(), 0.6);

  /* Higher at once, but at most one change every 10 s. */
  m[load::kSinkFill] = 0.9;
  for (std::int64_t t = 6000; t < 15000; t += 1000) a.step(m, t);
  CHECK_EQ(a.level(), 2);
  CHECK(a.step(m, 15000));
  CHECK_EQ(a.level(), 3);

  /* Calm: one step down after 60 s below mark * lower, then 10 s apart. */
  zero(m);
  for (std::int64_t t = 16000; t < 76000; t += 1000) a.step(m, t);
  CHECK_EQ(a.level(), 3);
  CHECK(a.step(m, 76000));
  CHECK_EQ(a.level(), 2);
  CHECK_EQ(a.cause(), std::string("calm"));
  for (std::int64_t t = 77000; t < 86000; t += 1000) a.step(m, t);
  CHECK_EQ(a.level(), 2);
  a.step(m, 86000);
  CHECK_EQ(a.level(), 1);
  a.step(m, 96000);
  CHECK_EQ(a.level(), 0);
}

TEST_CASE("load: a short spike or a value between the marks changes nothing") {
  LoadOptions o;
  load::AutoLevel a(o);
  double m[load::kMeasures];
  zero(m);
  m[load::kHostCpu] = 95;
  for (std::int64_t t = 0; t < 4000; t += 1000) a.step(m, t);
  zero(m);
  for (std::int64_t t = 4000; t < 20000; t += 1000) a.step(m, t);
  CHECK_EQ(a.level(), 0);

  /* Up to 1 on the outbox, then between lower and the mark: it stays. */
  m[load::kOutbox] = 150;
  for (std::int64_t t = 20000; t <= 25000; t += 1000) a.step(m, t);
  CHECK_EQ(a.level(), 1);
  m[load::kOutbox] = 80; /* 100 * 0.7 = 70 <= 80 < 100 */
  for (std::int64_t t = 26000; t < 200000; t += 1000) a.step(m, t);
  CHECK_EQ(a.level(), 1);
}

TEST_CASE("load: schedule windows parse and apply in a time zone") {
  load::Window w;
  std::string err;
  CHECK(load::parse_window("mon-fri 09:00-18:00 2", w, err));
  CHECK_EQ(static_cast<int>(w.days), 0x3e);
  CHECK_EQ(w.start_min, 9 * 60);
  CHECK_EQ(w.end_min, 18 * 60);
  CHECK_EQ(w.level, 2);
  CHECK(load::parse_window("sat,sun 00:00-24:00 1", w, err));
  CHECK_EQ(static_cast<int>(w.days), 0x41);
  CHECK(load::parse_window("fri-mon 22:00-06:00 3", w, err));
  CHECK_EQ(static_cast<int>(w.days), 0x63);
  CHECK(load::parse_window("* 01:00-02:00 1", w, err));
  CHECK_EQ(static_cast<int>(w.days), 0x7f);
  CHECK(!load::parse_window("mon 9:00-18:00 2", w, err));
  CHECK(!load::parse_window("xyz 09:00-10:00 1", w, err));
  CHECK(!load::parse_window("mon 09:00-09:00 1", w, err));
  CHECK(!load::parse_window("mon 09:00-10:00 4", w, err));
  CHECK(!load::parse_window("mon 25:00-26:00 1", w, err));
  CHECK(!load::parse_window("mon 09:00-10:00", w, err));
  CHECK(!load::parse_window("mon, 09:00-10:00 1", w, err));

  CHECK(load::valid_tz_name("Asia/Dhaka"));
  CHECK(load::valid_tz_name("Etc/GMT+6"));
  CHECK(!load::valid_tz_name("../etc/passwd"));
  CHECK(!load::valid_tz_name("/etc/localtime"));
  CHECK(!load::valid_tz_name("Asia/Dhaka;x"));

  load::Zone dhaka;
  CHECK(dhaka.load_posix("<+06>-6"));
  CHECK_EQ(dhaka.offset(1796009400), std::int64_t{21600});

  std::vector<load::Window> ws(3);
  CHECK(load::parse_window("mon-fri 09:00-18:00 2", ws[0], err));
  CHECK(load::parse_window("sat 22:00-06:00 3", ws[1], err));
  CHECK(load::parse_window("fri 22:00-06:00 1", ws[2], err));
  std::string which;
  /* Mon 2026-11-30 03:30 UTC is 09:30 in Dhaka. */
  CHECK_EQ(load::window_level(ws, dhaka, 1796009400000, &which), 2);
  CHECK_EQ(which, std::string("mon-fri 09:00-18:00 2"));
  /* 12:30 UTC is 18:30 there: over. */
  CHECK_EQ(load::window_level(ws, dhaka, 1796041800000, nullptr), 0);
  /* Sat 2026-11-28 21:00 UTC is Sun 03:00 there: the Saturday night
     window, not Friday's. */
  CHECK_EQ(load::window_level(ws, dhaka, 1795899600000, nullptr), 3);
  load::Zone utc;
  CHECK(utc.load_posix("UTC0"));
  /* In UTC it is Saturday 21:00: no window. */
  CHECK_EQ(load::window_level(ws, utc, 1795899600000, nullptr), 0);
}

TEST_CASE("load: zones follow DST rules and TZif files") {
  load::Zone ny;
  CHECK(ny.load_posix("EST5EDT,M3.2.0,M11.1.0"));
  CHECK_EQ(ny.offset(1782907200), std::int64_t{-14400}); /* July */
  CHECK_EQ(ny.offset(1768478400), std::int64_t{-18000}); /* January */
  CHECK_EQ(ny.offset(1772953199), std::int64_t{-18000});
  CHECK_EQ(ny.offset(1772953200), std::int64_t{-14400});
  CHECK_EQ(ny.offset(1793512799), std::int64_t{-14400});
  CHECK_EQ(ny.offset(1793512800), std::int64_t{-18000});

  load::Zone south; /* Sydney: DST across the new year */
  CHECK(south.load_posix("AEST-10AEDT,M10.1.0,M4.1.0/3"));
  CHECK_EQ(south.offset(1768478400), std::int64_t{39600});
  CHECK_EQ(south.offset(1782907200), std::int64_t{36000});

  load::Zone z;
  const auto blob = tzif_blob();
  CHECK(z.load_tzif(blob));
  CHECK_EQ(z.offset(999999999), std::int64_t{0});
  CHECK_EQ(z.offset(1000000000), std::int64_t{3600});
  CHECK_EQ(z.offset(1796009400), std::int64_t{3600}); /* past the last transition: the footer */
  load::Zone bad;
  CHECK(!bad.load_tzif(blob.substr(0, 60)));
  CHECK(!bad.load_tzif("TZif"));
  CHECK(!bad.load_posix("X"));
  CHECK(!bad.load_posix("EST5EDT,M13.1.0,M11.1.0"));
}

TEST_CASE("load: manual set parses durations, caps at 24 h and expires") {
  const std::int64_t now = 1796009400000;
  load::Manual m;
  bool capped = false;
  std::string err;
  CHECK(load::parse_set({{"level", 2}, {"for", "2h"}, {"reason", "sale"}, {"by", "alice"}}, now, m, capped, err));
  CHECK_EQ(m.level, 2);
  CHECK_EQ(m.until_ms, now + 7200000);
  CHECK(!capped);
  CHECK_EQ(m.at(now + 7199999), 2);
  CHECK_EQ(m.at(now + 7200000), 0);
  CHECK(load::parse_set({{"level", "3"}, {"for", "1h30m"}}, now, m, capped, err));
  CHECK_EQ(m.until_ms, now + 5400000);
  CHECK(load::parse_set({{"level", 1}}, now, m, capped, err));
  CHECK_EQ(m.until_ms, now + 3600000);
  CHECK(load::parse_set({{"level", 3}, {"for", "48h"}}, now, m, capped, err));
  CHECK(capped);
  CHECK_EQ(m.until_ms, now + load::kMaxManualMs);
  CHECK(load::parse_set({{"level", 3}, {"for", 9000000000000LL}}, now, m, capped, err));
  CHECK(capped);
  CHECK_EQ(m.until_ms, now + load::kMaxManualMs);
  CHECK(load::parse_set({{"level", "auto"}}, now, m, capped, err));
  CHECK_EQ(m.level, 0);
  CHECK(!load::parse_set({{"level", 4}}, now, m, capped, err));
  CHECK(!load::parse_set({{"level", 2}, {"for", "1h30"}}, now, m, capped, err));
  CHECK(!load::parse_set({{"level", 2}, {"for", -5}}, now, m, capped, err));
  CHECK(!load::parse_set({{"for", "1h"}}, now, m, capped, err));
  CHECK(!load::parse_set(json::array(), now, m, capped, err));
}

TEST_CASE("load: the guard applies a manual set, audits it and lets it expire") {
  load::reset_for_tests();
  const auto dir = load_temp_dir();
  collectors::Sink sink;
  LoadOptions o;
  o.automatic = false;
  MemforensicsOptions mf;
  /* The real wall clock: a restart reads load.json against it. */
  const std::int64_t wall = collectors::wall_now_ms();
  {
    load::Guard g(o, mf, sink, dir);
    std::string err;
    auto data = g.apply_at({{"level", 2}, {"for", 60}, {"by", "alice"}, {"reason", "sale"}}, wall, err);
    CHECK(err.empty());
    CHECK(data.is_object());
    auto es = drain_events(sink);
    const auto* set = find_type(es, "load.set");
    CHECK(set != nullptr);
    if (set) {
      CHECK_EQ(set->severity, 4);
      CHECK_EQ(set->fields.value("by", std::string()), std::string("alice"));
    }
    CHECK(fs::exists(dir + "/load.json"));

    double m[load::kMeasures];
    zero(m);
    g.step(m, 1000, wall + 1000);
    CHECK_EQ(load::level(), 2);
    CHECK_EQ(load::reason().rfind("manual: alice", 0), std::size_t{0});
    es = drain_events(sink);
    const auto* lv = find_type(es, "load.level");
    CHECK(lv != nullptr);
    if (lv) {
      CHECK_EQ(lv->severity, 4);
      CHECK_EQ(lv->fields.value("trigger", std::string()), std::string("manual"));
      CHECK_EQ(lv->fields.value("level", -1), 2);
    }
  }
  {
    /* A restart keeps the set until it ends. */
    load::Guard g(o, mf, sink, dir);
    double m[load::kMeasures];
    zero(m);
    g.step(m, 2000, wall + 2000);
    CHECK_EQ(load::level(), 2);
    CHECK_EQ(g.status()["manual"].value("level", 0), 2);
    drain_events(sink);
    g.step(m, 3000, wall + 61000);
    CHECK_EQ(load::level(), 0);
    auto es = drain_events(sink);
    bool expired = false;
    for (const auto& e : es) {
      if (e.type == "load.set" && e.fields.value("expired", false)) expired = true;
    }
    CHECK(expired);
    const auto saved = fs::read_file(dir + "/load.json", 4096);
    CHECK(saved.has_value() && *saved == "{}");
  }
  rm_tree(dir);
  load::reset_for_tests();
}

TEST_CASE("load: memforensics shadow follows the rule of D158") {
  MemforensicsOptions m;
  m.mode = "enforce";
  CHECK(!load::shadow_rule(m, 3, 3, 3)); /* under_load keep */
  m.under_load = "shadow";
  m.shadow_level = 2;
  CHECK(!load::shadow_rule(m, 3, 0, 0)); /* auto alone may not */
  CHECK(load::shadow_rule(m, 0, 2, 0));
  CHECK(load::shadow_rule(m, 0, 0, 3));
  CHECK(!load::shadow_rule(m, 0, 1, 1));
  m.shadow_on_auto = true;
  CHECK(load::shadow_rule(m, 2, 0, 0));
  m.shadow_level = 3;
  CHECK(!load::shadow_rule(m, 2, 2, 2));

  load::reset_for_tests();
  collectors::Sink sink;
  LoadOptions o;
  o.automatic = false;
  m.shadow_level = 2;
  m.shadow_on_auto = false;
  const std::int64_t wall = 1796009400000;
  load::Guard g(o, m, sink, "");
  std::string err;
  g.apply_at({{"level", 2}, {"for", "1h"}, {"by", "bob"}}, wall, err);
  double z[load::kMeasures];
  zero(z);
  g.step(z, 1000, wall + 1000);
  CHECK(load::memf_shadow());
  auto es = drain_events(sink);
  const auto* mode = find_type(es, "memf.mode");
  CHECK(mode != nullptr);
  if (mode) {
    CHECK_EQ(mode->severity, 7);
    CHECK_EQ(mode->fields.value("mode", std::string()), std::string("shadow"));
  }
  g.apply_at({{"level", "auto"}, {"by", "bob"}}, wall + 2000, err);
  g.step(z, 2000, wall + 3000);
  CHECK(!load::memf_shadow());
  CHECK_EQ(load::level(), 0);
  es = drain_events(sink);
  mode = find_type(es, "memf.mode");
  CHECK(mode != nullptr);
  if (mode) CHECK_EQ(mode->severity, 4);

  /* The server hint counts as auto: it raises the level for 60 s but may
     not shadow memforensics unless shadow_on_auto. */
  load::server_hint_at(2, 10000);
  CHECK_EQ(load::hint_at(69999), 2);
  CHECK_EQ(load::hint_at(70000), 0);
  g.step(z, 11000, wall + 11000);
  CHECK_EQ(load::level(), 2);
  CHECK(!load::memf_shadow());
  CHECK_EQ(load::reason(), std::string("server: backpressure hint"));
  load::reset_for_tests();
}

TEST_CASE("load: the Sink keeps room for warnings and sheds by level") {
  load::reset_for_tests();
  collectors::Sink s;
  for (std::size_t i = 0; i < collectors::Sink::kMaxEvents; ++i) s.event(ev("web", "web.request", 3));
  auto st = s.stats();
  CHECK_EQ(st.size, collectors::Sink::kMaxEvents - collectors::Sink::kReserve);
  CHECK_EQ(st.full, std::uint64_t{collectors::Sink::kReserve});
  CHECK_EQ(st.full_warning, std::uint64_t{0});
  for (std::size_t i = 0; i < collectors::Sink::kReserve; ++i) s.event(ev("edr", "edr.exec", 6));
  st = s.stats();
  CHECK_EQ(st.size, collectors::Sink::kMaxEvents);
  s.event(ev("edr", "edr.exec", 8));
  st = s.stats();
  CHECK_EQ(st.full_warning, std::uint64_t{1});
  /* Kept events have places that warnings cannot take. */
  s.keep_event(ev("edr", "edr.deviation.persist", 7));
  CHECK_EQ(s.stats().size, collectors::Sink::kMaxEvents + 1);
  drain_events(s);

  CHECK_EQ(collectors::Sink::shed_below(0), 0);
  CHECK_EQ(collectors::Sink::shed_below(1), 3);
  CHECK_EQ(collectors::Sink::shed_below(2), 6);
  CHECK_EQ(collectors::Sink::shed_below(3), 8);
  load::publish(1, false, "test");
  s.event(ev("web", "web.request", 2));
  s.event(ev("web", "web.request", 3));
  load::publish(2, false, "test");
  s.event(ev("web", "web.request", 5));
  s.event(ev("web", "web.attack", 6));
  load::publish(3, false, "test");
  s.event(ev("edr", "edr.exec", 7));
  s.event(ev("edr", "edr.exec", 8));
  s.keep_event(ev("agent", "agent.shed", 3));
  auto es = drain_events(s);
  CHECK_EQ(es.size(), std::size_t{4});
  for (const auto& e : es) CHECK(e.severity >= 3);
  st = s.stats();
  CHECK_EQ(st.summarised, std::uint64_t{3});

  /* Sample thinning: every 2nd at 1, every 4th at 2, one a minute at 3. */
  std::vector<collectors::Sample> samples;
  std::vector<collectors::Event> events;
  load::publish(1, false, "test");
  for (int i = 0; i < 10; ++i) s.sample(i * 1000, "cpu.load", 1);
  s.drain(samples, events);
  CHECK_EQ(samples.size(), std::size_t{5});
  samples.clear();
  load::publish(2, false, "test");
  for (int i = 0; i < 8; ++i) s.sample(i * 1000, "mem.used", 1);
  s.drain(samples, events);
  CHECK_EQ(samples.size(), std::size_t{2});
  samples.clear();
  load::publish(3, false, "test");
  for (int i = 0; i < 61; ++i) s.sample(i * 1000, "disk.used", 1);
  s.drain(samples, events);
  CHECK_EQ(samples.size(), std::size_t{2});
  load::reset_for_tests();
}

TEST_CASE("load: the summary counts by type and keeps the top 20 keys") {
  load::reset_for_tests();
  collectors::Sink s;
  CHECK(s.take_summary(5000).is_null());
  load::publish(1, false, "test");
  std::uint64_t total = 0;
  for (int i = 0; i < 30; ++i) {
    for (int k = 0; k <= i; ++k) {
      s.event(ev("web", "web.request", 1, {{"src_ip", "10.0.0." + std::to_string(i)}, {"path", "/a"}}));
      ++total;
    }
  }
  s.event(ev("db", "db.change", 1, {{"database", "shop"}, {"table", "orders"}, {"op", "insert"}}));
  ++total;
  auto sum = s.take_summary(5000);
  CHECK(sum.is_object());
  CHECK_EQ(sum.value("total", std::uint64_t{0}), total);
  CHECK_EQ(sum["types"].value("web.request", std::uint64_t{0}), total - 1);
  CHECK_EQ(sum["types"].value("db.change", std::uint64_t{0}), std::uint64_t{1});
  CHECK_EQ(sum.value("keys", std::size_t{0}), std::size_t{31});
  CHECK_EQ(sum["top"].size(), std::size_t{20});
  CHECK_EQ(sum["top"][0].value("count", 0), 30);
  CHECK_EQ(sum["top"][19].value("count", 0), 11);
  CHECK_EQ(sum["top"][0].value("key", std::string()).rfind("10.0.0.29 ", 0), std::size_t{0});
  CHECK(s.take_summary(6000).is_null());
  CHECK_EQ(collectors::Sink::summary_key(
               ev("db", "db.change", 1, {{"database", "shop"}, {"table", "orders"}, {"op", "insert"}})),
           std::string("shop.orders.insert"));
  CHECK_EQ(collectors::Sink::summary_key(ev("dns", "dns.query", 1, {{"qname", "example.com"}})),
           std::string("example.com"));
  load::reset_for_tests();
}

TEST_CASE("load: the guard reports shed counts once a minute") {
  load::reset_for_tests();
  collectors::Sink sink;
  LoadOptions o;
  o.automatic = false;
  MemforensicsOptions mf;
  load::Guard g(o, mf, sink, "");
  double z[load::kMeasures];
  zero(z);
  g.step(z, 1000, 1000); /* starts the minute */
  load::count_shed("weblog_bytes", 4096);
  load::publish(1, false, "test");
  sink.event(ev("web", "web.request", 1, {{"src_ip", "10.0.0.1"}, {"path", "/"}}));
  g.step(z, 30000, 30000);
  auto es = drain_events(sink);
  CHECK(find_type(es, "agent.shed") == nullptr);
  g.step(z, 61000, 61000);
  es = drain_events(sink);
  const auto* shed = find_type(es, "agent.shed");
  CHECK(shed != nullptr);
  if (shed) {
    CHECK_EQ(shed->severity, 3);
    CHECK_EQ(shed->fields.value("weblog_bytes", 0), 4096);
    CHECK_EQ(shed->fields.value("summarised", 0), 1);
  }
  const auto* sum = find_type(es, "load.summary");
  CHECK(sum != nullptr);
  if (sum) CHECK_EQ(sum->severity, 2);
  load::count_shed("outbox_dropped_warning", 2);
  g.step(z, 122000, 122000);
  es = drain_events(sink);
  shed = find_type(es, "agent.shed");
  CHECK(shed != nullptr);
  if (shed) CHECK_EQ(shed->severity, 6);
  /* Nothing shed: no report. */
  g.step(z, 183000, 183000);
  es = drain_events(sink);
  CHECK(find_type(es, "agent.shed") == nullptr);
  load::reset_for_tests();
}

TEST_CASE("load: the spool keeps its cap, drops the lowest oldest first, sends warnings first") {
  CHECK_EQ(Spool::file_name(42, 8, 3), std::string("0000000000000042-08-3.json"));
  Spool::Item it;
  CHECK(Spool::parse_name("0000000000000042-08-3.json", it));
  CHECK_EQ(it.seq, std::uint64_t{42});
  CHECK_EQ(it.top, 8);
  CHECK_EQ(it.count, std::uint64_t{3});
  CHECK(!Spool::parse_name("0000000000000042-08-3.json.tmp.1", it));
  CHECK(!Spool::parse_name("42-08-3.json", it));

  const auto dir = load_temp_dir();
  const auto sp = dir + "/spool";
  const std::string body(300, 'a');
  {
    Spool s(sp, 1000);
    CHECK(s.put(6, 1, body) == Spool::Put::Stored);
    CHECK(s.put(6, 2, body) == Spool::Put::Stored);
    CHECK(s.put(7, 3, body) == Spool::Put::Stored);
    CHECK_EQ(s.bytes(), std::uint64_t{900});
    CHECK(s.put(8, 4, body) == Spool::Put::Stored);
    /* Over 1000 bytes: the oldest of the lowest (6, one event) went. */
    CHECK_EQ(s.size(), std::size_t{3});
    CHECK_EQ(s.take_dropped(), std::uint64_t{1});
    CHECK_EQ(s.take_dropped(), std::uint64_t{0});
  }
  {
    /* A restart finds the files; take() goes by severity, then age. */
    Spool s(sp, 1000);
    CHECK_EQ(s.size(), std::size_t{3});
    CHECK_EQ(s.bytes(), std::uint64_t{900});
    auto items = s.take(2);
    CHECK_EQ(items.size(), std::size_t{2});
    if (items.size() == 2) {
      CHECK_EQ(items[0].top, 8);
      CHECK_EQ(items[1].top, 7);
      CHECK_EQ(items[0].data, body);
    }
    /* Taken but not acked: the files stay, take() does not return them
       again, eviction leaves them alone. */
    CHECK_EQ(s.size(), std::size_t{3});
    CHECK_EQ(s.waiting(), std::size_t{1});
    CHECK(s.take(10).size() == 1);
    CHECK(s.empty());
    CHECK(s.take(10).empty());
  }
  {
    /* A crash before the acks: the restart finds all three again. */
    Spool s(sp, 1000);
    CHECK_EQ(s.waiting(), std::size_t{3});
    auto items = s.take(10);
    CHECK_EQ(items.size(), std::size_t{3});
    if (items.size() != 3) return;
    /* One was not sent after all: release() makes it takeable again. */
    s.release(items[2].name);
    CHECK_EQ(s.waiting(), std::size_t{1});
    CHECK(s.put(6, 1, body) == Spool::Put::Stored);
    /* Over the cap with three in flight: only the free ones may go. */
    CHECK(s.put(6, 9, body) == Spool::Put::Stored);
    CHECK_EQ(s.take_dropped(), std::uint64_t{2 + 1});
    for (const auto& x : items) s.done(x.name);
    s.done(items[0].name); /* twice is harmless */
    items = s.take(10);
    CHECK_EQ(items.size(), std::size_t{1});
    if (items.size() == 1) CHECK_EQ(items[0].count, std::uint64_t{9});
    for (const auto& x : items) s.done(x.name);
    CHECK(s.empty());
    CHECK_EQ(s.size(), std::size_t{0});
    CHECK_EQ(s.bytes(), std::uint64_t{0});
  }
  {
    Spool s(sp, 500);
    CHECK(s.put(8, 1, body) == Spool::Put::Stored);
    CHECK(s.put(6, 5, body) == Spool::Put::Evicted);
    CHECK_EQ(s.take_dropped(), std::uint64_t{5});
    CHECK(s.put(6, 1, std::string(600, 'b')) == Spool::Put::Failed);
  }
  Spool off("");
  CHECK(off.put(8, 1, body) == Spool::Put::Failed);
  rm_tree(dir);
}
