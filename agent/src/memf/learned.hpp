/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Learned behaviour of memory forensics (PLAN 16.2.4, step 27c.2; D394,
 * D396 to D398). Per program (its executable path), the outbound
 * destinations it uses; per web service (its systemd unit), the programs
 * its workers run. Each program and service learns for learn_ms from when
 * the agent first sees it; after that only something new completes a
 * combination of signals: a weak signal and then a new destination, or a
 * web worker running a program its service never ran. A destination is the
 * remote port and network (the /24 of IPv4, the /48 of IPv6, D397).
 *
 * The store is bounded; once a bound is reached nothing more is learned and
 * everything unknown counts as new (full() says so). It is kept as JSON in
 * the memory forensics state directory; parse() takes only well formed
 * input and leaves the store as it was otherwise (fuzz_learned).
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::memf {

struct LearnLimits {
  std::size_t programs = 2048; /* programs with destinations */
  std::size_t dests = 256;     /* destinations a program */
  std::size_t services = 64;   /* web services with child programs */
  std::size_t children = 512;  /* child programs a service */
};

/* What the store says about something seen now. */
enum class Seen {
  Learning, /* the program or service is still learning; it was added */
  Known,    /* learned before */
  New,      /* learning is over and this was never seen */
  Full,     /* the store is full; counts as new */
};
const char* seen_name(Seen s);
inline bool is_new(Seen s) { return s == Seen::New || s == Seen::Full; }

/* "203.0.113.0/24:443" or "2001:db8:1::/48:443" for a 16-byte address
   (IPv4 mapped) and a port. */
std::string dest_key(const std::uint8_t addr16[16], std::uint16_t port);

/* The programs a shell command line runs: for "sh -c CMD" (also bash, dash,
   with "--"), the base name of the first word of each command in CMD, split
   at ; | & && || newlines, $( and backquotes; at most 16, in order, without
   repeats. Empty for anything that is not a shell started with -c. */
std::vector<std::string> command_programs(std::string_view cmdline);

class Learned {
 public:
  explicit Learned(const LearnLimits& lim = LearnLimits{});

  /* How long a program or service learns, from when it is first seen. */
  void set_learn_ms(std::int64_t ms);
  std::int64_t learn_ms() const { return learn_ms_; }

  /* A destination of a program (dest_key). */
  Seen destination(const std::string& program, const std::string& dest, std::int64_t now_ms);
  /* Programs a web service's workers ran; unknown gets those never seen
     (after learning). */
  Seen children(const std::string& service, const std::vector<std::string>& programs, std::int64_t now_ms,
                std::vector<std::string>& unknown);

  bool dirty() const { return dirty_; }
  void clean() { dirty_ = false; }
  bool full() const { return full_; }

  std::string serialize() const;
  /* Replaces the store with the text's content when it is well formed;
     otherwise sets err and changes nothing. */
  bool parse(std::string_view text, std::string& err);

  /* Counts and, bounded, the lists, for the sensor state (D396). */
  nlohmann::json summary(std::int64_t now_ms, std::size_t max_entries, std::size_t max_items) const;

 private:
  struct Entry {
    std::int64_t first = 0;
    std::set<std::string> items;
  };
  Seen judge(std::map<std::string, Entry>& m, std::size_t max_entries, std::size_t max_items, const std::string& key,
             const std::vector<std::string>& items, std::int64_t now_ms, std::vector<std::string>* unknown);
  bool learning(const Entry& e, std::int64_t now_ms) const;

  LearnLimits lim_;
  std::int64_t learn_ms_ = 14LL * 86400 * 1000;
  std::map<std::string, Entry> programs_, services_;
  bool dirty_ = false;
  bool full_ = false;
};

}
