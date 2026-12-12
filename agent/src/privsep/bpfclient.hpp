/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The collect process's side of the bpf process (PLAN 14.23.3, D313).
 *
 * The broker makes a SOCK_SEQPACKET pair for each pairing of collect and
 * bpf and hands collect its end; the remote EDR and memory forensics
 * probes (edr::Probe, memf::Probe) speak the bpf requests of bpfproc.hpp
 * over it and read the ring buffers themselves (ringbuf.hpp). The
 * watchdog's part (the lease, what stays frozen, what it resumed) goes to
 * the broker instead (D302), through the broker callback. A new peer
 * (bpf or collect restarted) bumps the generation; the probes open again
 * and send their last settings.
 */

#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

class BpfClient {
 public:
  BpfClient() = default;
  ~BpfClient();
  BpfClient(const BpfClient&) = delete;
  BpfClient& operator=(const BpfClient&) = delete;

  /* Takes fd (collect's end of the bpf channel); -1: bpf is gone. */
  void set_peer(int fd);
  std::uint64_t generation() const { return gen_.load(); }
  bool connected();

  /* One request (bpfproc.hpp). false with err when there is no channel or
     no answer; resp is bpf's answer otherwise. fds: received fds (closed
     when null). */
  bool call(const std::string& op, const nlohmann::json& args, nlohmann::json& resp, std::vector<int>* fds,
            std::string& err, int timeout_ms = 5000);

  /* The broker's memforensics watchdog requests (D302): op and args as
     the collect request list has them; returns the broker's answer. */
  std::function<nlohmann::json(const std::string& op, const nlohmann::json& args)> broker;
  /* Asks the broker for a new channel when there is none (first use, or
     bpf or collect restarted): collect's end, or -1 with err. Tried at
     most once a second. */
  std::function<int(std::string& err)> reconnect;

 private:
  std::mutex mu_;
  int fd_ = -1;
  std::atomic<std::uint64_t> gen_{0};
  std::int64_t next_reconnect_ = 0;
};

/* Points edr::Probe::open and memf::Probe::open at client (nullptr: back
   to loading in this process). The client must outlive every probe. */
void install_bpf_client(BpfClient* client);

}
