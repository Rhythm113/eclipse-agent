/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Minimal leveled logger writing one line per message to stderr, which
 * systemd forwards to the journal. Control characters are replaced so
 * strings from the network cannot forge extra log lines.
 */

#pragma once

#include <sstream>
#include <string>
#include <string_view>

namespace eclipse::log {

enum class Level { Debug = 0, Info = 1, Warn = 2, Error = 3 };

void set_level(Level level);
/* Names the calling thread (at most 15 bytes are kept), so per-thread
   CPU and wakeups can be told apart (Phase 26e). */
void name_thread(const char* name);
bool set_level(std::string_view name);
bool enabled(Level level);
void write(Level level, std::string_view message);

template <typename... Args>
void emit(Level level, const Args&... args) {
  if (!enabled(level)) return;
  std::ostringstream out;
  (out << ... << args);
  write(level, out.str());
}

template <typename... Args> void debug(const Args&... a) { emit(Level::Debug, a...); }
template <typename... Args> void info(const Args&... a) { emit(Level::Info, a...); }
template <typename... Args> void warn(const Args&... a) { emit(Level::Warn, a...); }
template <typename... Args> void error(const Args&... a) { emit(Level::Error, a...); }

}
