/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Network collector implementation.
 */

#include "collectors/net.hpp"

#include "collectors/disk.hpp"

#include <arpa/inet.h>
#include <fnmatch.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstring>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kMaxTally = 4096;
constexpr std::size_t kTopSources = 5;

enum TcpState { kEstablished = 1, kSynRecv = 3, kTimeWait = 6, kListen = 10 };

void tally(std::map<std::string, std::uint64_t>& m, const std::string& ip) {
  auto it = m.find(ip);
  if (it != m.end()) {
    ++it->second;
  } else if (m.size() < kMaxTally) {
    m.emplace(ip, 1);
  }
}

void count_state(TcpStats& st, int state, const std::string& remote) {
  switch (state) {
    case kEstablished:
      ++st.established;
      tally(st.est_sources, remote);
      break;
    case kSynRecv:
      ++st.syn_recv;
      tally(st.syn_sources, remote);
      break;
    case kTimeWait:
      ++st.time_wait;
      break;
    case kListen:
      ++st.listen;
      break;
    default:
      break;
  }
}

/* addr points at 4 (v4) or 16 (v6) bytes in network order. */
std::string ip_text(const void* addr, bool v6) {
  char buf[INET6_ADDRSTRLEN] = {0};
  if (!v6) {
    ::inet_ntop(AF_INET, addr, buf, sizeof buf);
    return buf;
  }
  const auto* b = static_cast<const unsigned char*>(addr);
  static const unsigned char kMapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (std::memcmp(b, kMapped, 12) == 0) {
    ::inet_ntop(AF_INET, b + 12, buf, sizeof buf);
    return buf;
  }
  ::inet_ntop(AF_INET6, addr, buf, sizeof buf);
  return buf;
}

bool hex_u32(std::string_view s, std::uint32_t& out) {
  if (s.empty() || s.size() > 8) return false;
  std::uint32_t v = 0;
  for (char c : s) {
    int d;
    if (c >= '0' && c <= '9') d = c - '0';
    else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
    else return false;
    v = (v << 4) | static_cast<std::uint32_t>(d);
  }
  out = v;
  return true;
}

std::string read_trim(const std::string& path) {
  auto s = fs::read_file(path, 4096);
  return s ? fs::trim(*s) : std::string();
}

double rate(std::uint64_t cur, std::uint64_t prev, double secs) {
  return cur >= prev ? static_cast<double>(cur - prev) / secs : -1.0;
}

}

std::map<std::string, NetDevCounters> parse_net_dev(std::string_view text) {
  std::map<std::string, NetDevCounters> out;
  for (auto line : lines(text)) {
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    auto name = line.substr(0, colon);
    while (!name.empty() && name.front() == ' ') name.remove_prefix(1);
    if (name.empty() || name.find('|') != std::string_view::npos) continue;
    auto w = words(line.substr(colon + 1));
    if (w.size() < 16) continue;
    NetDevCounters c;
    bool ok = parse_u64(w[0], c.rx_bytes) && parse_u64(w[1], c.rx_packets) && parse_u64(w[3], c.rx_drop) &&
              parse_u64(w[8], c.tx_bytes) && parse_u64(w[9], c.tx_packets) && parse_u64(w[11], c.tx_drop);
    if (ok) out[std::string(name)] = c;
  }
  return out;
}

bool iface_ignored(std::string_view name, const std::vector<std::string>& globs) {
  const std::string n(name);
  for (const auto& g : globs) {
    if (::fnmatch(g.c_str(), n.c_str(), 0) == 0) return true;
  }
  return false;
}

void parse_proc_net_tcp(std::string_view text, bool v6, TcpStats& stats) {
  bool header = true;
  for (auto line : lines(text)) {
    if (header) {
      header = false;
      continue;
    }
    auto w = words(line);
    if (w.size() < 4) continue;
    std::uint32_t state = 0;
    if (!hex_u32(w[3], state)) continue;
    auto rem = w[2];
    auto colon = rem.find(':');
    if (colon == std::string_view::npos) continue;
    auto addr = rem.substr(0, colon);
    /* The kernel prints each 32 bit word of the address as a native
       integer, so copying the parsed words back restores network order. */
    std::uint32_t words_[4] = {0, 0, 0, 0};
    const std::size_t nwords = v6 ? 4 : 1;
    if (addr.size() != nwords * 8) continue;
    bool ok = true;
    for (std::size_t i = 0; i < nwords && ok; ++i) ok = hex_u32(addr.substr(i * 8, 8), words_[i]);
    if (!ok) continue;
    count_state(stats, static_cast<int>(state), ip_text(words_, v6));
  }
}

json top_sources(const std::map<std::string, std::uint64_t>& tally_map, std::size_t n) {
  std::vector<std::pair<std::string, std::uint64_t>> v(tally_map.begin(), tally_map.end());
  std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
    return a.second != b.second ? a.second > b.second : a.first < b.first;
  });
  json out = json::array();
  for (std::size_t i = 0; i < v.size() && i < n; ++i) out.push_back({{"ip", v[i].first}, {"count", v[i].second}});
  return out;
}

SpikeDetector::SpikeDetector(Params p) : params_(p), alpha_(2.0 / (std::max(p.warmup, 1) + 1.0)) {
  if (params_.consecutive < 1) params_.consecutive = 1;
}

double SpikeDetector::stddev() const { return std::max({std::sqrt(var_), mean_ * 0.05, 1e-9}); }

SpikeDetector::Change SpikeDetector::update(double v) {
  if (!std::isfinite(v) || v < 0) return Change::None;
  if (n_ == 0) {
    mean_ = v;
    var_ = 0;
    n_ = 1;
    return Change::None;
  }
  const double z = (v - mean_) / stddev();
  last_z_ = z;
  const bool ceil = params_.ceiling > 0 && v >= params_.ceiling;
  const bool anomalous = ceil || (warmed_up() && z >= params_.z && v >= params_.floor);

  const double a = (anomalous || active_) ? alpha_ / 10.0 : alpha_;
  const double diff = v - mean_;
  mean_ += a * diff;
  var_ = (1.0 - a) * (var_ + a * diff * diff);
  if (n_ < params_.warmup) ++n_;

  if (anomalous) {
    ++above_;
    below_ = 0;
  } else {
    ++below_;
    above_ = 0;
  }
  if (active_) {
    peak_ = std::max(peak_, v);
    if (below_ >= params_.consecutive) {
      active_ = false;
      return Change::End;
    }
  } else if (above_ >= params_.consecutive) {
    active_ = true;
    by_ceiling_ = ceil;
    peak_ = v;
    return Change::Start;
  }
  return Change::None;
}

NetCollector::NetCollector(NetOptions opt, std::string proc_root, std::string sys_root)
    : opt_(std::move(opt)), proc_(std::move(proc_root)), sys_(std::move(sys_root)) {}

NetCollector::~NetCollector() {
  if (diag_fd_ >= 0) ::close(diag_fd_);
}

bool NetCollector::read_tcp_netlink(TcpStats& out) {
  if (diag_fd_ < 0) {
    diag_fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (diag_fd_ < 0) return false;
    timeval tv{1, 0};
    ::setsockopt(diag_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  }
  static std::uint32_t seq = 0;
  std::vector<char> buf(std::size_t{64} * 1024);
  for (int family : {AF_INET, AF_INET6}) {
    struct {
      nlmsghdr nlh;
      inet_diag_req_v2 req;
    } msg{};
    msg.nlh.nlmsg_len = sizeof msg;
    msg.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    msg.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.nlh.nlmsg_seq = ++seq;
    msg.req.sdiag_family = static_cast<std::uint8_t>(family);
    msg.req.sdiag_protocol = IPPROTO_TCP;
    msg.req.idiag_states = (1u << kEstablished) | (1u << kSynRecv) | (1u << kTimeWait) | (1u << kListen);
    sockaddr_nl sa{};
    sa.nl_family = AF_NETLINK;
    if (::sendto(diag_fd_, &msg, sizeof msg, 0, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0) return false;

    bool done = false;
    while (!done) {
      const ssize_t n = ::recv(diag_fd_, buf.data(), buf.size(), 0);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return false;
      int len = static_cast<int>(n);
      for (auto* h = reinterpret_cast<nlmsghdr*>(buf.data()); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
        if (h->nlmsg_seq != msg.nlh.nlmsg_seq) continue;
        if (h->nlmsg_type == NLMSG_DONE) {
          done = true;
          break;
        }
        if (h->nlmsg_type == NLMSG_ERROR) return false;
        if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY) continue;
        if (h->nlmsg_len < NLMSG_LENGTH(sizeof(inet_diag_msg))) continue;
        const auto* m = static_cast<const inet_diag_msg*>(NLMSG_DATA(h));
        const bool v6 = m->idiag_family == AF_INET6;
        count_state(out, m->idiag_state, ip_text(m->id.idiag_dst, v6));
      }
    }
  }
  return true;
}

bool NetCollector::read_tcp(TcpStats& out) {
  if (!netlink_failed_) {
    TcpStats st;
    if (read_tcp_netlink(st)) {
      out = std::move(st);
      return true;
    }
    if (diag_fd_ >= 0) {
      ::close(diag_fd_);
      diag_fd_ = -1;
    }
    netlink_failed_ = true;
    log::info("network collector: sock_diag unavailable, using /proc/net/tcp");
  }
  bool any = false;
  for (auto [file, v6] : {std::pair<const char*, bool>{"/net/tcp", false}, {"/net/tcp6", true}}) {
    if (auto text = fs::read_file(proc_ + file, 64u << 20)) {
      parse_proc_net_tcp(*text, v6, out);
      any = true;
    }
  }
  return any;
}

NetCollector::Series& NetCollector::series(const std::string& iface, const std::string& metric, double floor,
                                           double ceiling) {
  const std::string key = iface + "|" + metric;
  auto it = series_.find(key);
  if (it == series_.end()) {
    SpikeDetector::Params p;
    p.z = opt_.z;
    p.consecutive = opt_.consecutive;
    p.warmup = opt_.warmup;
    p.floor = floor;
    p.ceiling = ceiling;
    it = series_.emplace(key, Series{iface, metric, SpikeDetector(p), 0}).first;
  }
  return it->second;
}

void NetCollector::feed(Series& s, double v, std::int64_t wall_ms, const TcpStats& tcp, Sink& sink) {
  const double mean = s.det.mean();
  const double sd = s.det.stddev();
  const auto change = s.det.update(v);
  if (change == SpikeDetector::Change::Start) {
    s.started = wall_ms;
    Event e;
    e.ts = wall_ms;
    e.category = "network";
    e.type = "net.spike.start";
    e.severity = s.det.by_ceiling() ? 10 : 8;
    const auto& tally_map = s.metric == "syn_recv" || tcp.est_sources.empty() ? tcp.syn_sources : tcp.est_sources;
    e.fields = {{"iface", s.iface.empty() ? "all" : s.iface},
                {"metric", s.metric},
                {"value", v},
                {"mean", mean},
                {"stddev", sd},
                {"z", std::round(s.det.last_z() * 100.0) / 100.0},
                {"reason", s.det.by_ceiling() ? "ceiling" : "zscore"},
                {"top_sources", top_sources(tally_map, kTopSources)}};
    sink.event(std::move(e));
  } else if (change == SpikeDetector::Change::End) {
    Event e;
    e.ts = wall_ms;
    e.category = "network";
    e.type = "net.spike.end";
    e.severity = 3;
    e.fields = {{"iface", s.iface.empty() ? "all" : s.iface},
                {"metric", s.metric},
                {"peak", s.det.peak()},
                {"duration_sec", s.started ? (wall_ms - s.started) / 1000 : 0}};
    sink.event(std::move(e));
    s.started = 0;
  }
}

void NetCollector::tick(std::int64_t wall_ms, Sink& sink) {
  if (!opt_.enabled) return;
  const auto now = mono_now_ms();
  auto text = fs::read_file(proc_ + "/net/dev", 1u << 20);
  std::map<std::string, NetDevCounters> cur;
  if (text) {
    for (auto& [name, c] : parse_net_dev(*text)) {
      if (!iface_ignored(name, opt_.ignore_interfaces)) cur.emplace(name, c);
    }
  }

  TcpStats tcp;
  const bool have_tcp = read_tcp(tcp);
  if (have_tcp) {
    sink.sample(wall_ms, "tcp.established", static_cast<double>(tcp.established));
    sink.sample(wall_ms, "tcp.syn_recv", static_cast<double>(tcp.syn_recv));
    sink.sample(wall_ms, "tcp.time_wait", static_cast<double>(tcp.time_wait));
    sink.sample(wall_ms, "tcp.listen", static_cast<double>(tcp.listen));
    feed(series("", "syn_recv", opt_.min_syn_recv, opt_.max_syn_recv), static_cast<double>(tcp.syn_recv), wall_ms,
         tcp, sink);
  }

  std::vector<std::string> names;
  for (const auto& [name, c] : cur) names.push_back(name);
  const auto slugs = unique_slugs(names);

  if (prev_ms_ > 0 && now > prev_ms_) {
    const double secs = static_cast<double>(now - prev_ms_) / 1000.0;
    double total_rx = 0, total_tx = 0;
    bool any = false;
    std::size_t i = 0;
    for (const auto& [name, c] : cur) {
      const std::string& sl = slugs[i++];
      auto p = prev_.find(name);
      if (p == prev_.end()) continue;
      const auto& o = p->second;
      const double rx_bps = rate(c.rx_bytes, o.rx_bytes, secs);
      const double tx_bps = rate(c.tx_bytes, o.tx_bytes, secs);
      const double rx_pps = rate(c.rx_packets, o.rx_packets, secs);
      const double tx_pps = rate(c.tx_packets, o.tx_packets, secs);
      const double drops = rate(c.rx_drop + c.tx_drop, o.rx_drop + o.tx_drop, secs);
      if (rx_bps < 0 || tx_bps < 0 || rx_pps < 0 || tx_pps < 0) continue; /* counter reset */
      const std::string base = "net." + sl + ".";
      sink.sample(wall_ms, base + "rx_bps", rx_bps);
      sink.sample(wall_ms, base + "tx_bps", tx_bps);
      sink.sample(wall_ms, base + "rx_pps", rx_pps);
      sink.sample(wall_ms, base + "tx_pps", tx_pps);
      if (drops >= 0) sink.sample(wall_ms, base + "drops_ps", drops);
      total_rx += rx_bps;
      total_tx += tx_bps;
      any = true;
      feed(series(name, "rx_bps", opt_.min_bps, opt_.max_bps), rx_bps, wall_ms, tcp, sink);
      feed(series(name, "tx_bps", opt_.min_bps, opt_.max_bps), tx_bps, wall_ms, tcp, sink);
      feed(series(name, "rx_pps", opt_.min_pps, opt_.max_pps), rx_pps, wall_ms, tcp, sink);
      feed(series(name, "tx_pps", opt_.min_pps, opt_.max_pps), tx_pps, wall_ms, tcp, sink);
    }
    if (any) {
      sink.sample(wall_ms, "net.rx_bps", total_rx);
      sink.sample(wall_ms, "net.tx_bps", total_tx);
    }
  }
  prev_ = cur;
  prev_ms_ = now;

  /* Drop detectors of interfaces that went away. */
  for (auto it = series_.begin(); it != series_.end();) {
    if (!it->second.iface.empty() && !cur.count(it->second.iface)) it = series_.erase(it);
    else ++it;
  }

  json ifaces = json::array();
  std::string signature;
  std::size_t i = 0;
  for (const auto& [name, c] : cur) {
    const std::string dir = sys_ + "/class/net/" + name;
    json j = {{"name", printable(name, 32)},
              {"slug", slugs[i++]},
              {"mac", printable(read_trim(dir + "/address"), 64)},
              {"state", printable(read_trim(dir + "/operstate"), 16)}};
    std::uint64_t mtu = 0;
    if (parse_u64(read_trim(dir + "/mtu"), mtu)) j["mtu"] = mtu;
    signature += j.dump();
    ifaces.push_back(std::move(j));
  }
  json active = json::array();
  for (const auto& [key, s] : series_) {
    if (s.det.active()) active.push_back({{"iface", s.iface.empty() ? "all" : s.iface}, {"metric", s.metric}});
  }
  signature += active.dump();
  const bool notify = signature != last_signature_;
  last_signature_ = signature;
  sink.set_section("network",
                   {{"interfaces", std::move(ifaces)},
                    {"spike", {{"z", opt_.z}, {"consecutive", opt_.consecutive}, {"warmup", opt_.warmup}}},
                    {"active_spikes", std::move(active)},
                    {"tcp_source", netlink_failed_ ? "proc" : "sock_diag"}},
                   notify);
}

}
