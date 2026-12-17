/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Logger implementation.
 */

#include "core/log.hpp"

#include <sys/prctl.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <mutex>

namespace eclipse::log {

namespace {

std::atomic<int> g_level{static_cast<int>(Level::Info)};
std::mutex g_mu;

const char* level_name(Level l) {
  switch (l) {
    case Level::Debug: return "DEBUG";
    case Level::Info: return "INFO";
    case Level::Warn: return "WARN";
    case Level::Error: return "ERROR";
  }
  return "INFO";
}

}

void name_thread(const char* name) { (void)::prctl(PR_SET_NAME, name, 0, 0, 0); }

void set_level(Level level) { g_level.store(static_cast<int>(level)); }

bool set_level(std::string_view name) {
  if (name == "debug") set_level(Level::Debug);
  else if (name == "info") set_level(Level::Info);
  else if (name == "warn") set_level(Level::Warn);
  else if (name == "error") set_level(Level::Error);
  else return false;
  return true;
}

bool enabled(Level level) { return static_cast<int>(level) >= g_level.load(); }

void write(Level level, std::string_view message) {
  std::string line;
  line.reserve(message.size() + 40);

  /* The journal adds its own timestamp; a terminal does not. */
  if (!isatty(STDERR_FILENO) && std::getenv("JOURNAL_STREAM") != nullptr) {
    line += level_name(level);
  } else {
    char ts[32];
    std::time_t now = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&now, &tm);
    /* On failure strftime returns 0 and the buffer is undefined. */
    line.append(ts, std::strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tm));
    line += ' ';
    line += level_name(level);
  }
  line += ' ';
  for (char c : message) {
    unsigned char u = static_cast<unsigned char>(c);
    line += (u < 0x20 || u == 0x7f) ? '?' : c;
  }
  line += '\n';

  std::lock_guard<std::mutex> lock(g_mu);
  (void)std::fwrite(line.data(), 1, line.size(), stderr);
  (void)std::fflush(stderr);
}

}
