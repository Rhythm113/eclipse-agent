/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * System collector parser tests with fixed /proc samples.
 */

#include <cmath>

#include "check.hpp"
#include "collectors/system.hpp"

using namespace eclipse::collectors;

namespace {

const char* kStat =
    "cpu  100 5 50 800 20 3 2 0 0 0\n"
    "cpu0 50 2 25 400 10 1 1 0 0 0\n"
    "intr 12345\n"
    "btime 1700000000\n";

bool near(double a, double b) { return std::fabs(a - b) < 1e-6; }

}

TEST_CASE("system: proc stat totals") {
  auto t = parse_proc_stat(kStat);
  CHECK(t.has_value());
  if (!t) return;
  CHECK_EQ(t->user, 100u);
  CHECK_EQ(t->iowait, 20u);
  CHECK_EQ(t->total(), 980u);
  CHECK_EQ(parse_boot_time(kStat).value_or(0), 1700000000u);
  CHECK(!parse_proc_stat("cpu0 1 2 3 4\n").has_value());
  CHECK(!parse_proc_stat("cpu  1 x 3 4\n").has_value());
}

TEST_CASE("system: cpu percent") {
  CpuTimes a{100, 0, 50, 800, 20, 0, 0, 0};
  CpuTimes b{160, 0, 70, 860, 30, 0, 0, 0};
  auto p = cpu_percent(a, b);
  CHECK(p.has_value());
  if (p) {
    CHECK(near(p->first, 80.0 / 150.0 * 100.0));
    CHECK(near(p->second, 10.0 / 150.0 * 100.0));
  }
  CHECK(!cpu_percent(b, b).has_value());
  CHECK(!cpu_percent(b, a).has_value());
}

TEST_CASE("system: meminfo") {
  auto m = parse_meminfo(
      "MemTotal:       16000000 kB\nMemFree:  1000 kB\nMemAvailable:    4000000 kB\n"
      "SwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n");
  CHECK(m.has_value());
  if (m) {
    CHECK_EQ(m->total, 16000000ull * 1024);
    CHECK_EQ(m->available, 4000000ull * 1024);
    CHECK_EQ(m->swap_total - m->swap_free, 500000ull * 1024);
  }
  CHECK(!parse_meminfo("MemFree: 10 kB\n").has_value());
}

TEST_CASE("system: loadavg and uptime") {
  auto l = parse_loadavg("0.52 1.25 2.00 3/456 7890\n");
  CHECK(l.has_value());
  if (l) {
    CHECK(near((*l)[0], 0.52));
    CHECK(near((*l)[2], 2.0));
  }
  CHECK(!parse_loadavg("0.5 x 1\n").has_value());
  CHECK(near(parse_uptime("12345.67 9999.00\n").value_or(-1), 12345.67));
  CHECK(!parse_uptime("").has_value());
}

TEST_CASE("system: os-release and cpuinfo") {
  auto os = parse_os_release(
      "# comment\nNAME=\"Ubuntu\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\nPRETTY='Say \\\"hi\\\"'\n");
  CHECK_EQ(os["NAME"], std::string("Ubuntu"));
  CHECK_EQ(os["VERSION"], std::string("24.04.1 LTS (Noble Numbat)"));
  CHECK_EQ(os["ID"], std::string("ubuntu"));
  CHECK_EQ(os["PRETTY"], std::string("Say \"hi\""));
  CHECK_EQ(parse_cpu_model("processor\t: 0\nmodel name\t: AMD EPYC 7B13\nflags : x\n"), std::string("AMD EPYC 7B13"));
  CHECK_EQ(parse_cpu_model("processor: 0\n"), std::string(""));
}

TEST_CASE("system: hostname is clean ascii") {
  std::string h = local_hostname();
  CHECK(!h.empty());
  for (char c : h) CHECK(c > 0x20 && c < 0x7f);
}
