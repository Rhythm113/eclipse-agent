/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory safety posture (Phase 7, part A). Every interval_sec:
 *
 *  - kernel settings that make memory corruption harder to exploit: ASLR,
 *    kptr_restrict, dmesg_restrict, unprivileged BPF, Yama ptrace scope,
 *    mmap_min_addr and friends; CPU NX, SMEP and SMAP; boot options that
 *    turn protections off; the kernel's CPU vulnerability report.
 *  - checksec style checks (elfcheck.hpp) of the executable of every
 *    running process, with the ports each one listens on. Results are
 *    cached by device, inode, size and mtime, so an unchanged binary is
 *    parsed once.
 *
 * The result is the "memsec" inventory section. Events are raised only
 * for changes: a kernel setting that became weak (or was weak at the
 * first scan), and a weak binary that is listening on the network or has
 * an executable stack, reported once per binary version.
 */

#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "collectors/elfcheck.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

struct KernelCheck {
  std::string id;      /* sysctl style name, e.g. kernel.randomize_va_space */
  std::string value;
  std::string want;
  bool ok = true;
  int severity = 0;    /* severity of the event when not ok */
  std::string note;
};

/* All checks that can be read under root ("" for the real system). */
std::vector<KernelCheck> kernel_checks(const std::string& root);

/* Flags of the first "flags" line of /proc/cpuinfo. */
std::set<std::string> parse_cpu_flags(std::string_view cpuinfo);

/* One listening socket from /proc/net/{tcp,tcp6,udp,udp6}. */
struct ListenSocket {
  std::string proto; /* tcp, tcp6, udp, udp6 */
  int port = 0;
  bool loopback = false;
};

/* Adds the listening (TCP state 0A) or bound (UDP state 07) sockets of a
   /proc/net table to out, keyed by socket inode. */
void parse_listen_table(std::string_view text, const std::string& proto, std::map<std::uint64_t, ListenSocket>& out);

/* Severity of a weak binary event; 0 means no event. */
int binary_event_severity(const ElfReport& r, bool listening, bool root);

class MemsecCollector : public Collector {
 public:
  MemsecCollector(MemsecOptions opt, StateStore* state, std::string root = "");
  const char* name() const override { return "memsec"; }
  std::int64_t interval_ms() const override { return static_cast<std::int64_t>(opt_.interval_sec) * 1000; }
  bool stretchable() const override { return true; }
  std::int64_t first_delay_ms() const override { return 15000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  /* How many fd folders the scans walked (tests). */
  std::uint64_t fd_walks() const { return fd_walks_; }
  /* Every process's fds are walked at least this often: a socket handed
     to a process that was not walked, or closed by one of several holders,
     is seen within this time at the latest. */
  static constexpr std::int64_t kFullLookMs = std::int64_t{6} * 3600 * 1000;

 private:
  struct Key {
    std::uint64_t dev = 0, ino = 0, size = 0;
    std::int64_t mtime = 0;
    bool operator<(const Key& o) const {
      if (dev != o.dev) return dev < o.dev;
      if (ino != o.ino) return ino < o.ino;
      if (size != o.size) return size < o.size;
      return mtime < o.mtime;
    }
  };
  struct Cached {
    ElfReport report;
    std::uint64_t seen_scan = 0;
  };
  struct Binary {
    Key key;
    std::string path;
    bool deleted = false;
    std::set<std::string> comms;
    int pids = 0;
    long uid = -1;
    std::set<std::string> listen;
    bool exposed = false; /* listening on a non loopback address */
  };

  std::string p(const std::string& path) const { return root_ + path; }
  void scan_kernel(std::int64_t wall_ms, Sink& sink, nlohmann::json& section, std::string& sig);
  void scan_binaries(std::int64_t wall_ms, Sink& sink, nlohmann::json& section, std::string& sig);
  const ElfReport& inspect(int fd, const Key& key);

  MemsecOptions opt_;
  StateStore* state_;
  std::string root_;
  std::map<Key, Cached> cache_;
  std::uint64_t scan_ = 0;
  /* Phase 26b: what a scan learned of each process, kept while its start
     time and name stay the same, so the next scan asks the broker only
     about new processes (exe and fd links of other users go through it).
     Phase 26 criterion 3: the listening sockets a process holds are
     reused while each of them is still listening (a DHCP client's
     recreated socket walks only that process again, not every process as
     with the host-wide set before); a listening socket that no known
     process holds and that was not unowned after the last full look walks
     every reused process again. */
  struct PidSeen {
    std::uint64_t start = 0;
    std::string comm;
    Key key{};
    std::string path;
    bool socks_known = false;
    std::vector<std::uint64_t> listen_inodes;
  };
  std::map<int, PidSeen> pid_seen_;
  /* Listening sockets no visible process held after the last full look
     (another pid namespace, the kernel). */
  std::set<std::uint64_t> unowned_;
  /* The listening sockets of the last scan, and when every process was
     last walked (docs/research/phase26-proofs.md, P3). */
  std::set<std::uint64_t> prev_listen_;
  std::int64_t full_at_ = 0;
  bool full_done_ = false;
  std::uint64_t fd_walks_ = 0;
  std::string last_sig_;
};

}
