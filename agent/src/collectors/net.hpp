/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Network collector: per interface throughput, packet rate and drops from
 * /proc/net/dev, TCP socket state counts from NETLINK_SOCK_DIAG (with a
 * /proc/net/tcp fallback), and traffic spike detection. A spike is a run
 * of samples far above an exponentially weighted baseline (z-score) and
 * above an absolute floor, or above a hard ceiling. Start and end events
 * carry the top remote addresses at the time.
 */

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"

namespace eclipse::collectors {

struct NetDevCounters {
  std::uint64_t rx_bytes = 0, rx_packets = 0, rx_drop = 0;
  std::uint64_t tx_bytes = 0, tx_packets = 0, tx_drop = 0;
};

std::map<std::string, NetDevCounters> parse_net_dev(std::string_view text);

/* fnmatch style globs, "veth*" and so on. */
bool iface_ignored(std::string_view name, const std::vector<std::string>& globs);

struct TcpStats {
  std::uint64_t established = 0, syn_recv = 0, time_wait = 0, listen = 0;
  /* Remote address tallies for SYN_RECV and ESTABLISHED sockets. */
  std::map<std::string, std::uint64_t> syn_sources;
  std::map<std::string, std::uint64_t> est_sources;
};

/* Adds one /proc/net/tcp or tcp6 table to stats. */
void parse_proc_net_tcp(std::string_view text, bool v6, TcpStats& stats);

/* Top n addresses by count, ties by address. */
nlohmann::json top_sources(const std::map<std::string, std::uint64_t>& tally, std::size_t n);

class SpikeDetector {
 public:
  struct Params {
    double z = 4.0;
    int consecutive = 3;
    int warmup = 60;
    double floor = 0;
    double ceiling = 0; /* 0 disables */
  };
  enum class Change { None, Start, End };

  explicit SpikeDetector(Params p);
  Change update(double v);

  bool active() const { return active_; }
  double mean() const { return mean_; }
  double stddev() const;
  double last_z() const { return last_z_; }
  double peak() const { return peak_; }
  bool by_ceiling() const { return by_ceiling_; }
  bool warmed_up() const { return n_ >= params_.warmup; }

 private:
  Params params_;
  double alpha_;
  double mean_ = 0, var_ = 0;
  int n_ = 0;
  int above_ = 0, below_ = 0;
  bool active_ = false;
  bool by_ceiling_ = false;
  double peak_ = 0;
  double last_z_ = 0;
};

class NetCollector : public Collector {
 public:
  NetCollector(NetOptions opt, std::string proc_root = "/proc", std::string sys_root = "/sys");
  ~NetCollector() override;
  const char* name() const override { return "network"; }
  std::int64_t interval_ms() const override { return opt_.interval_sec * 1000LL; }
  bool stretchable() const override { return true; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

 private:
  struct Series {
    std::string iface; /* "" for host wide series */
    std::string metric;
    SpikeDetector det;
    std::int64_t started = 0;
  };

  bool read_tcp(TcpStats& out);
  bool read_tcp_netlink(TcpStats& out);
  Series& series(const std::string& iface, const std::string& metric, double floor, double ceiling);
  void feed(Series& s, double v, std::int64_t wall_ms, const TcpStats& tcp, Sink& sink);

  NetOptions opt_;
  std::string proc_;
  std::string sys_;
  int diag_fd_ = -1;
  bool netlink_failed_ = false;

  std::map<std::string, NetDevCounters> prev_;
  std::int64_t prev_ms_ = 0;
  std::map<std::string, Series> series_;
  std::string last_signature_;
};

}
