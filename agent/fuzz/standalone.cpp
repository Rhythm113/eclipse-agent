/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Driver for fuzz targets built without libFuzzer (gcc, or a plain
 * sanitizer build in CI). It links in place of -fsanitize=fuzzer and
 * offers two modes:
 *
 *   target FILE|DIR...              replay every file once (regression)
 *   target -seconds=N [-seed=S] DIR...
 *                                   mutate the files of DIR for N seconds
 *
 * -timeout=N (default 10) aborts with exit code 70 when one input runs
 * longer than N seconds, so a hang fails the run instead of stalling it.
 *
 * The mutation mode is a blind random mutator (bit flips, byte edits,
 * inserts, deletes, splices, interesting values). It finds far less than
 * coverage guided libFuzzer and exists so the harnesses still run under
 * ASan and UBSan where clang is not available. Each input is written to
 * crash-last in the current directory before the target runs it, so the
 * file left behind after a sanitizer abort is the failing input.
 */

#include <signal.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kMaxLen = 64 * 1024;

bool read_file(const fs::path& p, std::string& out) {
  std::ifstream f(p, std::ios::binary);
  if (!f) return false;
  out.assign(std::istreambuf_iterator<char>(f), {});
  if (out.size() > kMaxLen) out.resize(kMaxLen);
  return true;
}

void collect(const fs::path& p, std::vector<std::string>& seeds, std::vector<std::string>& names) {
  std::error_code ec;
  if (fs::is_directory(p, ec)) {
    for (const auto& e : fs::recursive_directory_iterator(p, ec)) {
      if (!e.is_regular_file(ec)) continue;
      std::string s;
      if (read_file(e.path(), s)) {
        seeds.push_back(std::move(s));
        names.push_back(e.path().string());
      }
    }
    return;
  }
  std::string s;
  if (read_file(p, s)) {
    seeds.push_back(std::move(s));
    names.push_back(p.string());
  }
}

unsigned g_timeout = 10;

extern "C" void on_alarm(int) {
  static const char kMsg[] = "==standalone== ERROR: input timed out, see crash-last\n";
  (void)!::write(2, kMsg, sizeof kMsg - 1);
  ::_exit(70);
}

void run(const std::string& s) {
  ::alarm(g_timeout);
  LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
  ::alarm(0);
}

/* Saved before each run so the crashing input survives an abort. */
void save(const std::string& s) {
  std::FILE* f = std::fopen("crash-last", "wb");
  if (!f) return;
  std::fwrite(s.data(), 1, s.size(), f);
  std::fclose(f);
}

const std::uint64_t kInteresting[] = {0,          1,          0x7f,       0x80,       0xff,      0x100,
                                      0x7fff,     0x8000,     0xffff,     0x10000,    0x7fffffff, 0x80000000,
                                      0xffffffff, 0x100000000, 0x7fffffffffffffff, 0xffffffffffffffff};

void mutate(std::string& s, const std::vector<std::string>& seeds, std::mt19937_64& rng) {
  auto pick = [&](std::size_t n) { return n == 0 ? 0 : static_cast<std::size_t>(rng() % n); };
  int rounds = 1 + static_cast<int>(rng() % 8);
  for (int i = 0; i < rounds; ++i) {
    switch (rng() % 8) {
      case 0:
        if (!s.empty()) s[pick(s.size())] ^= static_cast<char>(1u << (rng() % 8));
        break;
      case 1:
        if (!s.empty()) s[pick(s.size())] = static_cast<char>(rng());
        break;
      case 2:
        if (s.size() < kMaxLen) s.insert(pick(s.size() + 1), 1 + pick(16), static_cast<char>(rng()));
        break;
      case 3:
        if (!s.empty()) {
          auto at = pick(s.size());
          s.erase(at, 1 + pick(std::min<std::size_t>(64, s.size() - at)));
        }
        break;
      case 4: {
        const auto& o = seeds[pick(seeds.size())];
        if (o.empty()) break;
        auto from = pick(o.size());
        auto n = 1 + pick(std::min<std::size_t>(256, o.size() - from));
        if (s.size() + n <= kMaxLen) s.insert(pick(s.size() + 1), o, from, n);
        break;
      }
      case 5: {
        if (s.empty()) break;
        auto v = kInteresting[pick(std::size(kInteresting))];
        std::size_t width = std::size_t{1} << pick(4);
        auto at = pick(s.size());
        for (std::size_t b = 0; b < width && at + b < s.size(); ++b) s[at + b] = static_cast<char>(v >> (8 * b));
        break;
      }
      case 6:
        if (!s.empty()) {
          auto a = pick(s.size());
          auto b = pick(s.size());
          if (a > b) std::swap(a, b);
          std::string dup = s.substr(a, std::min<std::size_t>(b - a, 128));
          if (s.size() + dup.size() <= kMaxLen) s.insert(pick(s.size() + 1), dup);
        }
        break;
      default:
        if (!s.empty()) s.resize(pick(s.size()));
        break;
    }
  }
}

}

int main(int argc, char** argv) {
  long seconds = -1;
  std::uint64_t seed = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
  std::vector<std::string> seeds, names;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a.rfind("-seconds=", 0) == 0) {
      seconds = std::strtol(a.c_str() + 9, nullptr, 10);
    } else if (a.rfind("-timeout=", 0) == 0) {
      g_timeout = static_cast<unsigned>(std::strtoul(a.c_str() + 9, nullptr, 10));
    } else if (a.rfind("-seed=", 0) == 0) {
      seed = std::strtoull(a.c_str() + 6, nullptr, 10);
    } else if (!a.empty() && a[0] == '-') {
      std::fprintf(stderr, "ignoring option %s (libFuzzer only)\n", a.c_str());
    } else {
      collect(a, seeds, names);
    }
  }

  struct sigaction sa {};
  sa.sa_handler = on_alarm;
  ::sigaction(SIGALRM, &sa, nullptr);

  for (std::size_t i = 0; i < seeds.size(); ++i) {
    save(seeds[i]);
    run(seeds[i]);
  }
  std::fprintf(stderr, "replayed %zu inputs\n", seeds.size());
  if (seconds <= 0) {
    std::remove("crash-last");
    return 0;
  }

  if (seeds.empty()) seeds.emplace_back();
  std::mt19937_64 rng(seed);
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
  std::uint64_t execs = 0;
  std::string cur;
  while (std::chrono::steady_clock::now() < end) {
    for (int k = 0; k < 256; ++k) {
      cur = seeds[static_cast<std::size_t>(rng() % seeds.size())];
      mutate(cur, seeds, rng);
      save(cur);
      run(cur);
      ++execs;
    }
  }
  std::remove("crash-last");
  std::fprintf(stderr, "done: %llu runs in %ld s, seed %llu\n", static_cast<unsigned long long>(execs), seconds,
               static_cast<unsigned long long>(seed));
  return 0;
}
