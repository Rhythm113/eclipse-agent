/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Emergency SSH server (Phase 6, docs/PLAN.md section 4.6).
 *
 * The agent never listens on a port. For each CHAN_OPEN of kind "ssh"
 * the session creates a socketpair: one end is bridged to the multiplexed
 * channel on the agent link, the other is handed to a ShellServer, which
 * runs a libssh server session on it in its own thread. The Eclipse
 * server is the SSH client on the far side of the channel.
 *
 * Only password authentication against the master hash is offered. Only
 * one session channel with "pty-req", "shell" and "window-change" is
 * served; exec, subsystems (sftp), port forwarding and agent forwarding
 * are refused. The shell is started through systemd-run when systemd is
 * PID 1 so it runs as a normal root login, outside the agent's sandbox.
 */

#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "ssh/master.hpp"

namespace eclipse::ssh {

struct ShellContext {
  EmergencySshOptions opts;
  std::string host_key_path;
  MasterStore* master = nullptr;
  Lockout* lockout = nullptr;
  collectors::Sink* sink = nullptr;
};

/* The host key file name under state_dir and its SSH algorithm name.
   libssh before 0.8 (Ubuntu 18.04) cannot serve an Ed25519 host key, so
   builds against it use ECDSA P-256: "ssh_host_ecdsa" and
   "ecdsa-sha2-nistp256". Otherwise "ssh_host_ed25519" and "ssh-ed25519". */
const char* host_key_name();
const char* host_key_algorithm();

/* Loads the host key at path, creating it (mode 0600) when it is missing.
   Returns the public key as "ALGORITHM BASE64", or empty with err set. */
std::string ensure_host_key(const std::string& path, std::string& err);

/* The command line that starts the shell: systemd-run or the shell. */
std::vector<std::string> shell_argv(const EmergencySshOptions& o, bool use_systemd, const std::string& term);

/* True when systemd_run says so, or for "auto" when systemd is PID 1 and
   systemd-run exists. Sets path to the systemd-run binary. */
bool want_systemd_run(const EmergencySshOptions& o, std::string& path);

/* Keeps printable terminal names only ([A-Za-z0-9.+_-], 64 bytes);
   anything else becomes xterm-256color. */
std::string sanitize_term(const std::string& t);

class ShellServer {
 public:
  /* Takes ownership of fd and starts the session thread. */
  ShellServer(const ShellContext& ctx, int fd, std::uint16_t channel);
  ~ShellServer();
  ShellServer(const ShellServer&) = delete;
  ShellServer& operator=(const ShellServer&) = delete;

  bool done() const { return done_.load(); }

  /* Asks the session to end without waiting for it. */
  void request_stop();

 private:
  void run();

  const ShellContext& ctx_;
  std::uint16_t channel_;
  std::mutex fd_mu_;
  int fd_;
  bool fd_valid_ = true;
  std::atomic<bool> stop_{false};
  std::atomic<bool> done_{false};
  std::thread thread_;
};

}
