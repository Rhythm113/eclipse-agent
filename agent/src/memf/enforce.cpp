/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memforensics enforce: destroy, kill, block. See enforce.hpp.
 */

#include "memf/enforce.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <sched.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>

#include "collectors/collector.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/process.hpp"
#include "core/privops.hpp"
#include "memf/collect.hpp"
#include "memf/procfs.hpp"
#include "memf_events.h"

namespace eclipse::memf {

namespace {

using nlohmann::json;

constexpr int kToolTimeoutMs = 30000;

bool is_mapped_v4(const std::uint8_t a[16]) {
  static const std::uint8_t pre[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  return std::memcmp(a, pre, 12) == 0;
}

std::string addr_text(const std::uint8_t a[16], int& family) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (is_mapped_v4(a)) {
    family = AF_INET;
    if (!inet_ntop(AF_INET, a + 12, buf, sizeof buf)) return {};
  } else {
    family = AF_INET6;
    if (!inet_ntop(AF_INET6, a, buf, sizeof buf)) return {};
  }
  return buf;
}

void hit_addr16(const Hit& h, std::uint8_t out[16]) {
  std::memset(out, 0, 16);
  if (h.family == AF_INET) {
    out[10] = out[11] = 0xff;
    std::memcpy(out + 12, h.raddr, 4);
  } else {
    std::memcpy(out, h.raddr, 16);
  }
}

std::string lower(std::string_view s) {
  std::string o(s);
  for (auto& c : o) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return o;
}

bool icase_at(const std::string& s, std::size_t i, std::string_view w) {
  if (i + w.size() > s.size()) return false;
  for (std::size_t k = 0; k < w.size(); ++k)
    if (std::tolower(static_cast<unsigned char>(s[i + k])) != w[k]) return false;
  return true;
}

/* Runs f in the network namespace of pid (a thread of its own, since
   setns changes only the calling thread). In the agent's own namespace,
   or with a fake proc root, f runs here. */
template <class F>
bool in_netns(const std::string& root, int pid, F&& f, std::string& err) {
  const std::string p = root + "/" + std::to_string(pid) + "/ns/net";
  struct stat a {}, b {};
  if (root != "/proc" ||
      (::stat(p.c_str(), &a) == 0 && ::stat("/proc/self/ns/net", &b) == 0 && a.st_ino == b.st_ino &&
       a.st_dev == b.st_dev)) {
    f();
    return true;
  }
  int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    err = "cannot open the network namespace: " + std::string(std::strerror(errno));
    return false;
  }
  bool ok = false;
  std::thread t([&] {
    if (::setns(fd, CLONE_NEWNET) == 0) {
      ok = true;
      f();
    } else {
      err = "cannot enter the network namespace: " + std::string(std::strerror(errno));
    }
  });
  t.join();
  ::close(fd);
  return ok;
}

}

std::uint64_t trigger_ticks_at(std::uint64_t hit_ts_ns, std::uint64_t mono_now_ns, std::uint64_t boot_now_ns,
                               long hz, std::uint64_t slack_ns) {
  const std::uint64_t ago = mono_now_ns > hit_ts_ns ? mono_now_ns - hit_ts_ns : 0;
  const std::uint64_t back = ago + slack_ns;
  const std::uint64_t at = boot_now_ns > back ? boot_now_ns - back : 0;
  return ns_to_ticks(at, hz);
}

std::vector<int> later_descendants(const actions::ProcTable& t, int pid, std::uint64_t since_ticks) {
  std::vector<int> out;
  for (int p : actions::process_tree(t, pid)) {
    if (p == pid) continue;
    auto it = t.find(p);
    if (it != t.end() && it->second.st.start >= since_ticks) out.push_back(p);
  }
  return out;
}

std::set<int> listen_ports(std::string_view text) {
  std::set<int> out;
  for (auto line : collectors::lines(text)) {
    /* "  0: 0100007F:1F90 00000000:0000 0A ..." */
    std::vector<std::string_view> tok;
    std::size_t i = 0;
    while (i < line.size() && tok.size() < 4) {
      while (i < line.size() && line[i] == ' ') ++i;
      std::size_t j = i;
      while (j < line.size() && line[j] != ' ') ++j;
      if (j > i) tok.push_back(line.substr(i, j - i));
      i = j;
    }
    if (tok.size() < 4 || tok[3] != "0A") continue;
    auto colon = tok[1].rfind(':');
    if (colon == std::string_view::npos) continue;
    auto hex = tok[1].substr(colon + 1);
    if (hex.empty() || hex.size() > 4) continue;
    int port = 0;
    bool ok = true;
    for (char c : hex) {
      int d = std::isdigit(static_cast<unsigned char>(c)) ? c - '0'
              : (c >= 'A' && c <= 'F')                    ? c - 'A' + 10
              : (c >= 'a' && c <= 'f')                    ? c - 'a' + 10
                                                          : -1;
      if (d < 0) {
        ok = false;
        break;
      }
      port = port * 16 + d;
    }
    if (ok && port > 0) out.insert(port);
  }
  return out;
}

bool parse_addr16(std::string_view text, std::uint8_t out[16]) {
  std::string s(text);
  std::memset(out, 0, 16);
  in_addr v4{};
  if (inet_pton(AF_INET, s.c_str(), &v4) == 1) {
    out[10] = out[11] = 0xff;
    std::memcpy(out + 12, &v4, 4);
    return true;
  }
  in6_addr v6{};
  if (inet_pton(AF_INET6, s.c_str(), &v6) == 1) {
    std::memcpy(out, &v6, 16);
    return true;
  }
  return false;
}

bool parse_cidr(std::string_view text, Cidr& out) {
  out = Cidr{};
  std::string t = fs::trim(text);
  auto slash = t.find('/');
  std::string a = t.substr(0, slash);
  if (!parse_addr16(a, out.addr)) return false;
  const bool v4 = a.find(':') == std::string::npos;
  int max = v4 ? 32 : 128;
  int prefix = max;
  if (slash != std::string::npos) {
    std::uint64_t v = 0;
    if (!collectors::parse_u64(t.substr(slash + 1), v) || v > static_cast<std::uint64_t>(max)) return false;
    prefix = static_cast<int>(v);
  }
  out.prefix = v4 ? prefix + 96 : prefix;
  return true;
}

bool cidr_contains(const Cidr& c, const std::uint8_t addr[16]) {
  int bits = c.prefix;
  for (int i = 0; i < 16 && bits > 0; ++i, bits -= 8) {
    const std::uint8_t mask = bits >= 8 ? 0xff : static_cast<std::uint8_t>(0xff << (8 - bits));
    if ((c.addr[i] & mask) != (addr[i] & mask)) return false;
  }
  return true;
}

bool never_block(const std::uint8_t a[16]) {
  if (is_mapped_v4(a)) {
    const std::uint8_t* v = a + 12;
    return v[0] == 127 || v[0] == 0 || (v[0] == 169 && v[1] == 254) || v[0] >= 224;
  }
  static const std::uint8_t zero[16] = {};
  if (std::memcmp(a, zero, 15) == 0 && (a[15] == 0 || a[15] == 1)) return true; /* :: and ::1 */
  if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) return true;                      /* fe80::/10 */
  return a[0] == 0xff;                                                          /* multicast */
}

bool metadata_addr(const std::uint8_t a[16]) {
  static const std::uint8_t v4[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254};
  static const std::uint8_t v6[16] = {0xfd, 0, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54};
  return std::memcmp(a, v4, 16) == 0 || std::memcmp(a, v6, 16) == 0;
}

bool cidr_covers_metadata(const Cidr& c) {
  std::uint8_t a[16];
  return (parse_addr16("169.254.169.254", a) && cidr_contains(c, a)) ||
         (parse_addr16("fd00:ec2::254", a) && cidr_contains(c, a));
}

std::string memf_nft_script(const std::vector<MemfBlock>& blocks, std::int64_t now_ms) {
  std::string v4, v6;
  for (const auto& b : blocks) {
    if (b.until_ms <= now_ms) continue;
    const auto sec = std::max<std::int64_t>(1, (b.until_ms - now_ms + 999) / 1000);
    std::string& set = b.family == AF_INET6 ? v6 : v4;
    if (!set.empty()) set += ", ";
    set += b.address + " timeout " + std::to_string(sec) + "s";
  }
  std::string s = "table inet eclipse_memf {}\ndelete table inet eclipse_memf\n";
  if (v4.empty() && v6.empty()) return s;
  s += "table inet eclipse_memf {\n";
  s += "  set b4 { type ipv4_addr; flags timeout;";
  if (!v4.empty()) s += " elements = { " + v4 + " };";
  s += " }\n";
  s += "  set b6 { type ipv6_addr; flags timeout;";
  if (!v6.empty()) s += " elements = { " + v6 + " };";
  s += " }\n";
  s += "  chain input { type filter hook input priority -10; policy accept; ip saddr @b4 drop; ip6 saddr @b6 drop; }\n";
  s += "  chain output { type filter hook output priority -10; policy accept; ip daddr @b4 drop; ip6 daddr @b6 drop; }\n";
  s += "  chain forward { type filter hook forward priority -10; policy accept; ip saddr @b4 drop; ip6 saddr @b6 drop; "
       "ip daddr @b4 drop; ip6 daddr @b6 drop; }\n";
  s += "}\n";
  return s;
}

/* ---- stack redaction (D177) ---- */

namespace {

bool token_char(unsigned char c) {
  return std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || c == '+' || c == '/' || c == '=';
}
bool b64url_char(unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; }
bool key_char(unsigned char c) { return std::isalnum(c) || c == '_' || c == '-' || c == '.'; }
bool value_end(unsigned char c) {
  return c < 0x21 || c >= 0x7f || c == '&' || c == ';' || c == ',' || c == '"' || c == '\'' || c == '}' ||
         c == ']';
}

constexpr std::string_view kSecretWords[] = {"pass",    "pwd",     "secret",  "token",         "session",
                                             "sessid",  "apikey",  "api_key", "api-key",       "cookie",
                                             "credential", "private_key", "authorization", "jsessionid"};

bool secret_key(const std::string& key, const std::vector<std::string>& names) {
  const std::string k = lower(key);
  for (auto w : kSecretWords)
    if (k.find(w) != std::string::npos) return true;
  for (const auto& g : names)
    if (!g.empty() && ::fnmatch(g.c_str(), key.c_str(), FNM_CASEFOLD) == 0) return true;
  return false;
}

}

Redaction redact_stack(std::string& bytes, const std::vector<std::string>& names, std::uint64_t base) {
  Redaction r;
  const std::size_t n = bytes.size();
  if (!n) return r;
  std::vector<bool> zero_word((n + 8 + 7) / 8 + 1, false);
  const std::uint64_t first = base & ~std::uint64_t{7};
  std::set<std::string> kinds;
  auto mark = [&](std::size_t a, std::size_t b, const char* kind) {
    if (b <= a) return;
    for (std::uint64_t w = (base + a) & ~std::uint64_t{7}; w < base + b; w += 8) {
      const std::size_t idx = static_cast<std::size_t>((w - first) / 8);
      if (idx < zero_word.size()) zero_word[idx] = true;
    }
    kinds.insert(kind);
  };
  const auto u = [&](std::size_t i) { return static_cast<unsigned char>(bytes[i]); };

  for (std::size_t i = 0; i < n; ++i) {
    /* Authorization schemes: "Bearer TOKEN", "Basic BASE64". */
    for (std::string_view scheme : {std::string_view("bearer "), std::string_view("basic ")}) {
      if (!icase_at(bytes, i, scheme)) continue;
      std::size_t a = i + scheme.size(), b = a;
      while (b < n && token_char(u(b))) ++b;
      if (b - a >= 8) mark(a, b, "bearer");
    }
    /* A JWT: eyJ..., two dots, at least 20 characters. */
    if (icase_at(bytes, i, "eyj") && bytes[i] == 'e' && bytes[i + 2] == 'J' && (i == 0 || !b64url_char(u(i - 1)))) {
      std::size_t b = i;
      int dots = 0;
      while (b < n && (b64url_char(u(b)) || bytes[b] == '.')) {
        if (bytes[b] == '.') ++dots;
        ++b;
      }
      if (dots == 2 && b - i >= 20) mark(i, b, "jwt");
    }
    /* key=value, key: value and "key":"value". */
    const char c = bytes[i];
    if ((c == '=' || c == ':') && i > 0) {
      std::size_t j = i;
      if (bytes[j - 1] == '"') --j;
      std::size_t k = j;
      while (k > 0 && key_char(u(k - 1)) && j - k < 64) --k;
      if (j - k < 2) continue;
      if (!secret_key(bytes.substr(k, j - k), names)) continue;
      std::size_t v = i + 1;
      while (v < n && (bytes[v] == ' ' || bytes[v] == '\t')) ++v;
      if (v < n && (bytes[v] == '"' || bytes[v] == '\'')) ++v;
      std::size_t e = v;
      while (e < n && !value_end(u(e))) ++e;
      if (e > v) mark(v, e, "secret");
    }
  }
  for (std::size_t idx = 0; idx < zero_word.size(); ++idx) {
    if (!zero_word[idx]) continue;
    const std::uint64_t w = first + idx * 8;
    const std::size_t a = w > base ? static_cast<std::size_t>(w - base) : 0;
    const std::size_t b = std::min<std::size_t>(n, static_cast<std::size_t>(w + 8 - base));
    if (a >= b) continue;
    std::memset(bytes.data() + a, 0, b - a);
    ++r.words;
  }
  r.kinds.assign(kinds.begin(), kinds.end());
  return r;
}

bool soft_target(const Hit& h, bool is_protected, bool threaded_not_allowed) {
  return (h.flags & (MF_F_PROTECTED | MF_F_THREADED)) != 0 || is_protected || threaded_not_allowed;
}

/* ---- Enforcer ---- */

Enforcer::Enforcer(std::string proc_root, const std::string& state_dir, std::string nft)
    : proc_root_(std::move(proc_root)),
      path_(fs::join(fs::join(state_dir, "memforensics"), "blocks.json")),
      nft_(std::move(nft)) {}

void Enforcer::configure(const MemforensicsOptions& opt) {
  ttl_sec_ = std::max(60, opt.block_ttl_sec);
  allow_.clear();
  for (const auto& s : opt.allow_cidrs) {
    Cidr c;
    if (parse_cidr(s, c)) allow_.push_back(c);
  }
}

bool Enforcer::allowed(const std::uint8_t a[16]) const {
  for (const auto& c : allow_)
    if (cidr_contains(c, a)) return true;
  return false;
}

std::vector<std::string> Enforcer::own_peers() {
  if (own_set_) return own_for_tests_;
  return agent_peers(proc_root_);
}

bool PeerCache::fresh(const std::string& root, const std::vector<int>& pids, const std::set<std::uint64_t>& cand,
                      std::int64_t now_ms) const {
  if (!valid_ || root != root_ || pids != pids_ || now_ms < at_ || now_ms - at_ >= kMaxAgeMs) return false;
  /* A socket that closed only leaves the set; a new one may be the
     agent's (a reconnect), so it needs a walk. */
  return std::includes(seen_.begin(), seen_.end(), cand.begin(), cand.end());
}

void PeerCache::store(std::string root, std::vector<int> pids, std::set<std::uint64_t> cand,
                      std::set<std::uint64_t> own, std::int64_t now_ms) {
  root_ = std::move(root);
  pids_ = std::move(pids);
  seen_ = std::move(cand);
  own_ = std::move(own);
  at_ = now_ms;
  valid_ = true;
}

std::vector<std::string> PeerCache::peers(const std::string& root, const std::vector<int>& pids,
                                          const std::vector<actions::TcpConn>& conns,
                                          const std::set<std::uint32_t>& uids, std::int64_t now_ms,
                                          const std::function<std::set<std::uint64_t>()>& walk) {
  std::vector<std::string> out;
  if (uids.empty()) {
    valid_ = false;
    const std::set<std::uint64_t> own = walk();
    for (const auto& c : conns)
      if (c.inode != 0 && own.count(c.inode)) out.push_back(c.remote);
    return out;
  }
  std::set<std::uint64_t> cand;
  for (const auto& c : conns)
    if (c.inode != 0 && uids.count(c.uid)) cand.insert(c.inode);
  if (!fresh(root, pids, cand, now_ms)) {
    std::set<std::uint64_t> own = walk();
    store(root, pids, std::move(cand), std::move(own), now_ms);
  }
  for (const auto& c : conns)
    if (c.inode != 0 && uids.count(c.uid) && own_.count(c.inode)) out.push_back(c.remote);
  return out;
}

std::set<std::uint32_t> status_uids(const std::string& status_text) {
  std::set<std::uint32_t> out;
  for (const auto line : collectors::lines(status_text)) {
    if (line.rfind("Uid:", 0) != 0) continue;
    for (const auto w : collectors::words(line.substr(4))) {
      std::uint64_t u = 0;
      if (collectors::parse_u64(w, u) && u <= 0xffffffffu) out.insert(static_cast<std::uint32_t>(u));
    }
    break;
  }
  return out;
}

namespace {

std::mutex g_peer_mu;
PeerCache g_peer_cache;

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

}

std::vector<std::string> agent_peers(const std::string& proc_root) {
  std::vector<actions::TcpConn> conns;
  std::string err;
  if (!actions::tcp_dump(conns, err)) return {};
  /* Every agent process: the link lives in net since the split (D314). */
  std::vector<int> pids = privops::agent_pids();
  std::sort(pids.begin(), pids.end());
  /* Phase 26 (criterion 3): the walk below asks the broker for the fd
     list of every other agent process, and refresh_egress runs it every
     30 s. It is walked again only when the pids changed, when a TCP socket
     owned by one of the agent's uids appeared that the last walk did not
     see (a reconnect), or after PeerCache::kMaxAgeMs. The uids come from
     status: the children are not dumpable, so /proc/PID belongs to root. */
  std::set<std::uint32_t> uids;
  for (int pid : pids) {
    if (auto st = fs::read_file(proc_root + "/" + std::to_string(pid) + "/status", 16384)) {
      for (auto u : status_uids(*st)) uids.insert(u);
    }
  }
  auto walk = [&] {
    std::set<std::uint64_t> own;
    for (int pid : pids) {
      std::vector<std::pair<int, std::string>> links;
      if (!privops::proc_fd_links(proc_root, pid, links)) continue;
      for (const auto& l : links) {
        const std::string& v = l.second;
        std::uint64_t ino = 0;
        if (v.size() > 9 && v.rfind("socket:[", 0) == 0 && v.back() == ']' &&
            collectors::parse_u64(std::string_view(v).substr(8, v.size() - 9), ino))
          own.insert(ino);
      }
    }
    return own;
  };
  const std::int64_t now = steady_ms();
  std::lock_guard<std::mutex> lk(g_peer_mu);
  return g_peer_cache.peers(proc_root, pids, conns, uids, now, walk);
}

bool Enforcer::apply(std::int64_t now_ms, std::string& err) {
  if (!fs::exists(nft_)) {
    err = "nft is not installed";
    return false;
  }
  auto r = proc::run_input({nft_, "-f", "-"}, memf_nft_script(blocks_, now_ms), kToolTimeoutMs);
  if (!r.started || r.exit_code != 0) {
    err = "nft failed: " + printable(fs::trim(r.out.empty() ? r.error : r.out), 300);
    return false;
  }
  return true;
}

void Enforcer::save() {
  json arr = json::array();
  for (const auto& b : blocks_)
    arr.push_back({{"address", b.address},
                   {"family", b.family == AF_INET6 ? 6 : 4},
                   {"created", b.created_ms},
                   {"until", b.until_ms},
                   {"reason", b.reason}});
  try {
    fs::ensure_dir(path_.substr(0, path_.rfind('/')), 0700);
    fs::write_file_atomic(path_, json{{"blocks", arr}}.dump(), 0600);
  } catch (const std::exception& e) {
    log::warn("memforensics: cannot save ", path_, ": ", e.what());
  }
}

void Enforcer::load(std::int64_t now_ms) {
  blocks_.clear();
  auto text = fs::read_file(path_, 1u << 20);
  if (!text) return;
  json j = json::parse(*text, nullptr, false);
  if (!j.is_object() || !j.contains("blocks") || !j["blocks"].is_array()) return;
  for (const auto& e : j["blocks"]) {
    if (!e.is_object() || blocks_.size() >= enforce_limits::kMaxBlocks) continue;
    MemfBlock b;
    std::uint8_t a[16];
    auto it = e.find("address");
    if (it == e.end() || !it->is_string() || !parse_addr16(it->get<std::string>(), a) || never_block(a)) continue;
    b.address = addr_text(a, b.family);
    try {
      b.created_ms = e.value("created", std::int64_t{0});
      b.until_ms = e.value("until", std::int64_t{0});
      b.reason = printable(e.value("reason", std::string{}), 200);
    } catch (...) {
      continue;
    }
    if (b.until_ms > now_ms && !b.address.empty()) blocks_.push_back(std::move(b));
  }
  if (!blocks_.empty()) {
    std::string err;
    if (!apply(now_ms, err)) log::warn("memforensics: cannot restore the blocks: ", err);
  }
}

void Enforcer::expire(std::int64_t now_ms) {
  const auto before = blocks_.size();
  blocks_.erase(std::remove_if(blocks_.begin(), blocks_.end(), [&](const MemfBlock& b) { return b.until_ms <= now_ms; }),
                blocks_.end());
  if (blocks_.size() != before) save();
}

void Enforcer::withdraw() {
  const bool had = !blocks_.empty();
  blocks_.clear();
  /* The collect process runs no program: the broker withdraws the table
     at its start (D315). */
  if (!privops::broker() && fs::exists(nft_)) {
    /* Deleting a table that is not there fails; that is the usual case. */
    (void)proc::run_input({nft_, "-f", "-"}, "delete table inet eclipse_memf\n", kToolTimeoutMs);
  }
  save();
  if (had) log::info("memforensics: enforce is withdrawn: the saved blocks are cleared");
}

json Enforcer::status(std::int64_t now_ms) const {
  std::size_t live = 0;
  for (const auto& b : blocks_)
    if (b.until_ms > now_ms) ++live;
  return {{"blocks", live}, {"table", "inet eclipse_memf"}, {"block_ttl_sec", ttl_sec_}};
}

json Enforcer::act(const EnforceRequest& req, std::int64_t now_ms) {
  const Hit& h = req.hit;
  const int pid = static_cast<int>(h.pid);
  json killed = json::array(), blocked = json::array(), errors = json::array();
  int destroyed = 0;
  if (pid <= 1) return {{"killed", killed}, {"destroyed", 0}, {"blocked", blocked}, {"errors", errors}};

  /* A process already gone (or its pid reused): only its addresses are
     blocked; nothing under that pid is touched. */
  const bool same = req.start_ticks && same_process(proc_root_, pid, req.start_ticks);

  /* What to act on, read before anything ends. */
  auto procs = same ? actions::read_procs(proc_root_) : actions::ProcTable{};
  std::vector<int> kids = same ? later_descendants(procs, pid, req.trigger_ticks) : std::vector<int>{};
  if (kids.size() > static_cast<std::size_t>(enforce_limits::kMaxKills)) kids.resize(enforce_limits::kMaxKills);
  std::set<std::uint64_t> own_socks, kid_socks;
  for (auto i : actions::socket_inodes(proc_root_, pid)) own_socks.insert(i);
  for (int k : kids)
    for (auto i : actions::socket_inodes(proc_root_, k)) kid_socks.insert(i);
  std::set<int> listening;
  for (const char* leaf : {"tcp", "tcp6"}) {
    if (auto t = fs::read_file(proc_root_ + "/" + std::to_string(pid) + "/net/" + leaf, 8u << 20)) {
      auto p = listen_ports(*t);
      listening.insert(p.begin(), p.end());
    }
  }
  std::uint8_t hit_a[16];
  hit_addr16(h, hit_a);
  const bool hit_out = outbound(h);

  /* 1. The connections, in the process's own network namespace. */
  /* in_remotes: clients of the process itself (they may be a proxy or a
     CDN in front of it, so they are never blocked). kid_in: peers that
     connected to a later child, a bind shell the exploit opened; the
     namespace's listen table holds its port too, but whoever dials a
     shell born after the hit is the attacker and is blocked. */
  std::vector<std::array<std::uint8_t, 16>> out_remotes, in_remotes, kid_in;
  std::string ns_err;
  const bool entered = !same || in_netns(
      proc_root_, pid,
      [&] {
        std::vector<actions::TcpConn> conns;
        std::string err;
        if (!actions::tcp_dump(conns, err)) {
          errors.push_back("tcp: " + err);
          return;
        }
        for (const auto& c : conns) {
          const bool kid = kid_socks.count(c.inode) != 0;
          const bool own = own_socks.count(c.inode) != 0;
          if (!kid && !own) continue;
          std::array<std::uint8_t, 16> ra{};
          if (!parse_addr16(c.remote, ra.data())) continue;
          const bool inbound = listening.count(c.lport) != 0;
          const bool to_hit = hit_out && std::memcmp(ra.data(), hit_a, 16) == 0 && c.rport == h.rport;
          /* A soft target keeps its other clients: only the attacker's
             sockets (a later child's, or the flagged connect) end. */
          if (req.soft && !kid && !to_hit) continue;
          (!inbound ? out_remotes : kid ? kid_in : in_remotes).push_back(ra);
          std::string derr;
          if (actions::tcp_destroy(c, derr)) {
            ++destroyed;
          } else if (errors.size() < 8) {
            errors.push_back("destroy " + c.remote + ":" + std::to_string(c.rport) + ": " + derr);
          }
        }
      },
      ns_err);
  if (!entered) errors.push_back(ns_err);

  /* 2. The processes: later descendants, then (not soft) the process. */
  auto kill_one = [&](int p, std::uint64_t start) {
    if (p <= 1 || privops::is_agent_pid(p)) return;
    if (signal_checked(proc_root_, p, start, SIGKILL)) killed.push_back(p);
  };
  for (int pass = 0; pass < 2; ++pass) {
    for (int k : kids) {
      auto it = procs.find(k);
      if (it != procs.end() && std::find(killed.begin(), killed.end(), json(k)) == killed.end())
        kill_one(k, it->second.st.start);
    }
    if (pass == 0) {
      /* Children forked while the first pass ran. */
      if (!same) break;
      procs = actions::read_procs(proc_root_);
      kids = later_descendants(procs, pid, req.trigger_ticks);
      if (kids.size() > static_cast<std::size_t>(enforce_limits::kMaxKills)) kids.resize(enforce_limits::kMaxKills);
    }
  }
  if (same && !req.soft) kill_one(pid, req.start_ticks);

  /* 3. The addresses. */
  std::vector<std::array<std::uint8_t, 16>> cand = out_remotes;
  cand.insert(cand.end(), kid_in.begin(), kid_in.end());
  if (hit_out) {
    std::array<std::uint8_t, 16> ha{};
    std::memcpy(ha.data(), hit_a, 16);
    cand.push_back(ha);
  }
  std::vector<std::array<std::uint8_t, 16>> own;
  for (const auto& s : own_peers()) {
    std::array<std::uint8_t, 16> a{};
    if (parse_addr16(s, a.data())) own.push_back(a);
  }
  auto listed = [](const std::vector<std::array<std::uint8_t, 16>>& v, const std::array<std::uint8_t, 16>& a) {
    return std::find(v.begin(), v.end(), a) != v.end();
  };
  bool changed = false;
  /* nft -f is one transaction: when it fails the kernel keeps the old set,
     so the list goes back to exactly what it was (refreshed ends and an
     entry evicted for room included). */
  const std::vector<MemfBlock> before = blocks_;
  const std::int64_t until = now_ms + static_cast<std::int64_t>(ttl_sec_) * 1000;
  std::vector<std::array<std::uint8_t, 16>> done;
  for (const auto& a : cand) {
    if (listed(done, a) || never_block(a.data()) || allowed(a.data()) || listed(own, a) ||
        (listed(in_remotes, a) && !listed(kid_in, a)))
      continue;
    done.push_back(a);
    MemfBlock b;
    b.address = addr_text(a.data(), b.family);
    if (b.address.empty()) continue;
    b.created_ms = now_ms;
    b.until_ms = until;
    b.reason = std::string("memforensics ") + hook_name(h.hook) + " pid " + std::to_string(pid);
    auto it = std::find_if(blocks_.begin(), blocks_.end(), [&](const MemfBlock& x) { return x.address == b.address; });
    if (it != blocks_.end()) {
      it->until_ms = until;
    } else {
      if (blocks_.size() >= enforce_limits::kMaxBlocks) {
        /* The one closest to its end makes room. */
        auto first = std::min_element(blocks_.begin(), blocks_.end(),
                                      [](const MemfBlock& x, const MemfBlock& y) { return x.until_ms < y.until_ms; });
        blocks_.erase(first);
      }
      blocks_.push_back(b);
    }
    blocked.push_back(b.address);
    changed = true;
  }
  if (changed) {
    std::string err;
    if (!apply(now_ms, err)) {
      errors.push_back(err);
      /* Not in force: nothing is kept, and nothing is reported blocked. */
      blocks_ = before;
      blocked = json::array();
    }
    save();
  }
  return {{"killed", killed}, {"destroyed", destroyed}, {"blocked", blocked}, {"errors", errors}};
}

}
