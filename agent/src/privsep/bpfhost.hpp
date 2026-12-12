/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker's side of the bpf process (PLAN 14.23.2). BpfHost starts the
 * child (user eclipse-bpf, D301 capabilities, empty network namespace),
 * prepares its folder and pins and reads the tracepoint ids for it, sends
 * it one request at a time, and restarts it after 1, 2, 4 ... 60 s when
 * it dies or stops answering (D303).
 *
 * install_bpf_host() makes edr::Probe::open and memf::Probe::open return
 * remote probes: the collectors keep their interfaces (D295). A remote
 * probe reads its ring buffer with privsep::RingReader (D296), reopens
 * itself after a restart of the child and sends its last settings again.
 * The memory forensics one also runs the watchdog of D168 here, with the
 * broker's own CAP_KILL (D302): it renews the lease while the collector
 * is alive and resumes every process stopped longer than freeze_max_ms.
 */

#pragma once

#include <sys/types.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "memf/probe.hpp"
#include "privsep/sandbox.hpp"

namespace eclipse::privsep {

class BpfHost {
 public:
  /* pins false: never touch the pin folder (privsep-test, beside a
     running agent). */
  BpfHost(std::string state_dir, std::string log_level, bool pins = true);
  ~BpfHost();
  BpfHost(const BpfHost&) = delete;
  BpfHost& operator=(const BpfHost&) = delete;

  /* One request (bpfproc.hpp). Starts the child first when it is down and
     its backoff has passed. false with err when there is no child or it
     did not answer; resp is its answer otherwise (check resp["ok"]). fds:
     where received fds go (closed when null). */
  bool call(const std::string& op, const nlohmann::json& args, nlohmann::json& resp, std::vector<int>* fds,
            std::string& err, int timeout_ms = 5000);

  /* Notices a child that died; restarts it when its backoff has passed. */
  void poll();

  /* Counts the starts of the child; a remote probe opened before a
     different generation must open again. */
  std::uint64_t generation() const { return gen_.load(); }

  /* For the privsep inventory section and the status file (D306). */
  nlohmann::json facts();

  /* What prepare_pins resumed from other builds' pins, once. */
  std::vector<memf::ResumedEntry> take_startup_resumed();

  /* The prepared pin folder ("" when nothing is pinned). */
  std::string pin_dir();

  /* Asks the child to stop, then kills it. */
  void stop();

  /* Called (on the caller's thread) when the child died or was killed. */
  std::function<void(const std::string& why)> on_restart;

 private:
  bool start_locked(std::string& err);
  void gone_locked(const std::string& why, bool kill_it);
  bool reap_locked();

  std::string state_dir_;
  std::string log_level_;
  std::mutex mu_;
  pid_t pid_ = -1;
  int fd_ = -1;
  std::atomic<std::uint64_t> gen_{0};
  int failures_ = 0;
  std::int64_t next_start_ = 0;
  std::int64_t started_ = 0;
  std::uint64_t restarts_ = 0;
  std::string error_;
  std::uint64_t caps_ = 0;
  std::string caps_why_;
  int landlock_abi_ = 0;
  bool use_pins_ = true;
  bool pins_prepared_ = false;
  std::string pin_dir_;
  std::vector<memf::ResumedEntry> startup_resumed_;
  bool tp_read_ = false;
  std::map<std::string, int> tp_ids_;
};

/* Points edr::Probe::open and memf::Probe::open at host (nullptr: back to
   loading in this process). The host must outlive every probe it opens. */
void install_bpf_host(BpfHost* host);

}
