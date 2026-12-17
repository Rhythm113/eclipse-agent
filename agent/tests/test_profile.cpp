/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host profiles (Phase 26d, D349): names, the choice by RAM, the sizes of
 * each profile, profile.json, the config key, the Sink's limits from the
 * profile and the hub's stretch of periodic collectors (Phase 26c).
 */

#include <stdlib.h>
#include <unistd.h>

#include <atomic>
#include <memory>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "core/process.hpp"
#include "core/profile.hpp"
#include "edr/bpf_env.hpp"

using namespace eclipse;

namespace {

constexpr std::uint64_t kMiB = 1ull << 20;

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-profile-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

collectors::Event ev(int severity) {
  collectors::Event e;
  e.ts = 1;
  e.category = "test";
  e.type = "test.event";
  e.severity = severity;
  return e;
}

}

TEST_CASE("profile: names") {
  for (const char* n : {"auto", "minimal", "standard", "full"}) CHECK(profile::valid_name(n));
  CHECK(!profile::valid_name(""));
  CHECK(!profile::valid_name("tiny"));
  CHECK(!profile::valid_name("Minimal"));
}

TEST_CASE("profile: auto picks minimal under 1 GiB of RAM (D349)") {
  CHECK_EQ(profile::resolve("auto", 512 * kMiB).name, std::string("minimal"));
  CHECK_EQ(profile::resolve("auto", 1023 * kMiB).name, std::string("minimal"));
  CHECK_EQ(profile::resolve("auto", 1024 * kMiB).name, std::string("standard"));
  CHECK_EQ(profile::resolve("auto", 16384 * kMiB).name, std::string("standard"));
  /* RAM unknown: standard. */
  CHECK_EQ(profile::resolve("auto", 0).name, std::string("standard"));
  /* A named profile wins over the RAM. */
  CHECK_EQ(profile::resolve("full", 512 * kMiB).name, std::string("full"));
  CHECK_EQ(profile::resolve("minimal", 64 * 1024 * kMiB).name, std::string("minimal"));
  CHECK_EQ(profile::resolve("minimal", 0).chosen, std::string("minimal"));
  /* Nonsense counts as auto. */
  CHECK_EQ(profile::resolve("huge", 512 * kMiB).chosen, std::string("auto"));
}

TEST_CASE("profile: sizes shrink from full to minimal and never turn anything off") {
  const auto m = profile::resolve("minimal", 0), s = profile::resolve("standard", 0), f = profile::resolve("full", 0);
  CHECK(m.stretch_pct > s.stretch_pct);
  CHECK_EQ(f.stretch_pct, 100);
  CHECK(m.sink_events < s.sink_events && s.sink_events < f.sink_events);
  CHECK(m.edr_ring_bytes < s.edr_ring_bytes && s.edr_ring_bytes < f.edr_ring_bytes);
  CHECK(m.edr_procs < f.edr_procs);
  /* Full keeps the sizes before Phase 26. */
  CHECK_EQ(f.sink_events, collectors::Sink::kMaxEvents);
  CHECK_EQ(f.sink_samples, collectors::Sink::kMaxSamples);
  CHECK_EQ(f.edr_ring_bytes, static_cast<std::uint32_t>(4u << 20));
  for (const auto& p : {m, s, f}) {
    CHECK(bpfenv::ring_bytes_ok(p.edr_ring_bytes));
    CHECK(bpfenv::ring_bytes_ok(p.mf_ring_bytes));
    CHECK(p.trim_every_ms > 0);
  }
  const auto j = profile::to_json(m);
  CHECK_EQ(j["name"].get<std::string>(), std::string("minimal"));
  CHECK_EQ(j["edr_ring_kb"].get<std::uint32_t>(), 1024u);
}

TEST_CASE("profile: ring sizes the kernel takes") {
  CHECK(bpfenv::ring_bytes_ok(64u << 10));
  CHECK(bpfenv::ring_bytes_ok(16u << 20));
  CHECK(!bpfenv::ring_bytes_ok(32u << 10));
  CHECK(!bpfenv::ring_bytes_ok(32u << 20));
  CHECK(!bpfenv::ring_bytes_ok(3u << 20));
  CHECK(!bpfenv::ring_bytes_ok(0));
}

TEST_CASE("profile: profile.set's choice in profile.json") {
  const auto dir = temp_dir();
  CHECK_EQ(profile::load_choice(dir), std::string());
  std::string err;
  CHECK(profile::save_choice(dir, "minimal", err));
  CHECK_EQ(profile::load_choice(dir), std::string("minimal"));
  CHECK(!profile::save_choice(dir, "tiny", err));
  CHECK(!err.empty());
  CHECK_EQ(profile::load_choice(dir), std::string("minimal"));
  CHECK(profile::save_choice(dir, "", err));
  CHECK_EQ(profile::load_choice(dir), std::string());
}

TEST_CASE("profile: the config key") {
  CHECK_EQ(parse_config(R"({})").profile, std::string("auto"));
  CHECK_EQ(parse_config(R"({"profile": "minimal"})").profile, std::string("minimal"));
  CHECK_THROWS(parse_config(R"({"profile": "tiny"})"));
}

TEST_CASE("profile: the Sink's limits follow the profile, warnings keep their fifth") {
  collectors::Sink s;
  CHECK_EQ(s.max_events(), collectors::Sink::kMaxEvents);
  s.set_limits(2000, 10000);
  CHECK_EQ(s.max_events(), 2000u);
  CHECK_EQ(s.reserve(), 400u);
  for (int i = 0; i < 3000; ++i) s.event(ev(3));
  auto st = s.stats(false);
  CHECK_EQ(st.size, 1600u);
  for (int i = 0; i < 1000; ++i) s.event(ev(7));
  st = s.stats(false);
  CHECK_EQ(st.size, 2000u);
  /* Clamped: never above the old maximum, never silly small. */
  s.set_limits(1u << 30, 1u << 30);
  CHECK_EQ(s.max_events(), collectors::Sink::kMaxEvents);
  s.set_limits(1, 1);
  CHECK_EQ(s.max_events(), 100u);
}

namespace {

struct Counter : collectors::Collector {
  explicit Counter(bool stretch) : stretch_(stretch) {}
  const char* name() const override { return "counter"; }
  std::int64_t interval_ms() const override { return 50; }
  bool stretchable() const override { return stretch_; }
  void tick(std::int64_t, collectors::Sink&) override { ++ticks; }
  bool stretch_;
  std::atomic<int> ticks{0};
};

}

TEST_CASE("profile: the hub stretches only stretchable collectors and stops at once") {
  collectors::Sink sink;
  auto hub = std::make_unique<collectors::Hub>(sink);
  auto a = std::make_unique<Counter>(true);
  auto b = std::make_unique<Counter>(false);
  Counter* pa = a.get();
  Counter* pb = b.get();
  hub->add(std::move(a), collectors::Hub::Lane::Slow);
  hub->add(std::move(b), collectors::Hub::Lane::Slow);
  hub->set_stretch(400);
  CHECK_EQ(hub->stretch(), 400);
  hub->start();
  ::usleep(620 * 1000);
  const auto t0 = collectors::mono_now_ms();
  hub->stop();
  /* The stop eventfd wakes the lane: no wait for its 30 s poll cap. */
  CHECK(collectors::mono_now_ms() - t0 < 1000);
  /* 50 ms against 200 ms: about four times as many ticks. */
  CHECK(pb->ticks.load() >= 8);
  CHECK(pa->ticks.load() >= 2);
  CHECK(pa->ticks.load() * 2 < pb->ticks.load());
  hub->set_stretch(50);
  CHECK_EQ(hub->stretch(), 100);
  hub.reset();
  /* Hub::stop (also in its destructor) cancels program runs, which later
     tests need. */
  proc::reset_cancel();
}
