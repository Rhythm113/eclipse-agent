/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker's side of the bpf process (PLAN 14.23.2, 14.23.3). BpfHost
 * starts the child (user eclipse-bpf, D301 capabilities, empty network
 * namespace), prepares its folder and pins and reads the tracepoint ids
 * for it, and restarts it after 1, 2, 4 ... 60 s when it dies or stops
 * answering (D303).
 *
 * The broker's channel carries only hello, peer, mf_fds, mf_shutdown and
 * stop (D313). The map requests come from the collect process on its own
 * channel, which new_peer() makes: bpf gets one end, collect the other.
 *
 * BpfHost also runs the watchdog of D168 with the broker's own CAP_KILL
 * (D302): with the mf_frozen and mf_lease fds it takes from bpf, it
 * renews the lease while collect's heartbeat arrives and resumes every
 * process stopped longer than freeze_max_ms.
 */

#pragma once

#include <sys/types.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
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

  /* One request on the broker's channel. Starts the child first when it
     is down and its backoff has passed. send_fds go with the request. */
  bool call(const std::string& op, const nlohmann::json& args, nlohmann::json& resp, std::vector<int>* fds,
            std::string& err, int timeout_ms = 5000, const std::vector<int>& send_fds = {});
  /* Starts the child when it is down and its backoff has passed (D303). */
  void poll();
  /* When poll() starts the child again (mono ms), or INT64_MAX while it
     runs; the broker sleeps no longer than this (Phase 26). */
  std::int64_t restart_due();
  /* Counts the starts of the child. */
  std::uint64_t generation() const { return gen_.load(); }
  /* D313: a new channel for collect; bpf takes the other end. -1 with err
     when bpf is not running. */
  int new_peer(std::string& err);
  /* For the privsep inventory section and the status file (D306). */
  nlohmann::json facts();
  /* The prepared pin folder ("" when nothing is pinned). */
  std::string pin_dir();
  pid_t pid();
  /* Asks the child to stop, then kills it. */
  void stop();
  /* Called (on the caller's thread) when the child died or was killed. */
  std::function<void(const std::string& why)> on_restart;

  /* The watchdog (D168, D302), for collect's requests. */
  void mf_heartbeat();
  void mf_freeze_max(int ms);
  std::vector<memf::FrozenEntry> mf_frozen();
  void mf_unfreeze(std::uint32_t pid);
  std::vector<memf::ResumedEntry> mf_take_resumed();
  /* A clean stop of memory forensics: bpf removes the pins, the broker
     resumes what is frozen and removes the emptied folder. */
  void mf_shutdown();

 private:
  bool start_locked(std::string& err);
  void gone_locked(const std::string& why, bool kill_it);
  bool reap_locked();
  void watch();
  void fetch_maps();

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

  /* The watchdog's maps and state. */
  std::mutex wd_mu_;
  int frozen_fd_ = -1;
  std::uint32_t frozen_id_ = 0;
  std::vector<int> old_frozen_;
  int lease_fd_ = -1;
  std::uint64_t maps_gen_ = 0;
  std::int64_t next_fetch_ = 0;
  bool startup_done_ = false;
  std::atomic<std::int64_t> last_hb_ms_{0};
  std::atomic<int> freeze_max_ms_{250};
  std::mutex res_mu_;
  std::vector<memf::ResumedEntry> resumed_;
  std::thread watchdog_;
  std::mutex cv_mu_;
  std::condition_variable cv_;
  bool wd_stop_ = false;
};

}
