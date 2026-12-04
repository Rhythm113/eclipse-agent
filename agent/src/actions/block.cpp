/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host actions: timed address blocks (Phase 21, D91). With ufw installed
 * and enabled a block is a "deny from ADDRESS" rule put first, removed by
 * the agent when its time is up. Otherwise the agent keeps its own
 * nftables table, inet eclipse_block, whose sets drop the blocked sources
 * and expire the entries themselves. firewalld is not used.
 *
 * The agent's unit cannot write /etc (ProtectSystem=strict), so ufw runs
 * in a transient unit through systemd-run; on a host without systemd
 * (OpenRC, no such sandbox) it runs directly (Phase 22d). nftables also
 * works next to firewalld, whose own tables it does not touch. nft talks
 * netlink only and
 * runs directly. The blocks are kept in state_dir/blocks.json; after a
 * reboot the nftables ones are put back with the time they have left.
 */

#include <sys/socket.h>

#include <algorithm>

#include "actions/actions.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/process.hpp"

namespace eclipse::actions {

namespace {

using nlohmann::json;

constexpr int kToolTimeoutMs = 30000;

std::string str(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

}

bool ufw_enabled(std::string_view conf) {
  for (auto line : collectors::lines(conf)) {
    std::string l = fs::trim(line);
    if (l.rfind("ENABLED=", 0) != 0) continue;
    std::string v = l.substr(8);
    v.erase(std::remove(v.begin(), v.end(), '"'), v.end());
    v.erase(std::remove(v.begin(), v.end(), '\''), v.end());
    return v == "yes";
  }
  return false;
}

std::string nft_script(const std::vector<Block>& blocks, std::int64_t now_ms) {
  std::string v4, v6;
  for (const auto& b : blocks) {
    if (b.via != "nftables" || b.until_ms <= now_ms) continue;
    const auto sec = std::max<std::int64_t>(1, (b.until_ms - now_ms + 999) / 1000);
    std::string& set = b.family == AF_INET6 ? v6 : v4;
    if (!set.empty()) set += ", ";
    set += b.address + " timeout " + std::to_string(sec) + "s";
  }
  /* Declaring the table first makes the delete safe when it is missing;
     nft applies the whole file as one transaction. */
  std::string s = "table inet eclipse_block {}\ndelete table inet eclipse_block\n";
  if (v4.empty() && v6.empty()) return s;
  s += "table inet eclipse_block {\n";
  s += "  set v4 { type ipv4_addr; flags timeout;";
  if (!v4.empty()) s += " elements = { " + v4 + " };";
  s += " }\n";
  s += "  set v6 { type ipv6_addr; flags timeout;";
  if (!v6.empty()) s += " elements = { " + v6 + " };";
  s += " }\n";
  s += "  chain input { type filter hook input priority -10; policy accept; ip saddr @v4 drop; ip6 saddr @v6 drop; }\n";
  /* Containers and VMs behind this host: their traffic is forwarded, not
     delivered (23b). */
  s += "  chain forward { type filter hook forward priority -10; policy accept; ip saddr @v4 drop; ip6 saddr @v6 drop; }\n";
  s += "}\n";
  return s;
}

std::string Blocks::backend() const {
  if (fs::exists(tools_.ufw)) {
    if (auto conf = fs::read_file(tools_.ufw_conf, 1u << 16); conf && ufw_enabled(*conf)) return "ufw";
  }
  if (fs::exists(tools_.nft)) return "nftables";
  return "";
}

std::string Blocks::backend_reason() const {
  if (!backend().empty()) return "";
  if (fs::exists(tools_.ufw)) return "ufw is installed but not enabled, and nft (nftables) is not installed";
  return "neither ufw nor nft (nftables) is installed";
}

bool Blocks::apply_nft(std::int64_t now_ms, std::string& err) {
  if (!fs::exists(tools_.nft)) {
    err = "nft is not installed";
    return false;
  }
  auto r = proc::run_input({tools_.nft, "-f", "-"}, nft_script(blocks_, now_ms), kToolTimeoutMs);
  if (!r.started || r.exit_code != 0) {
    err = "nft failed: " + collectors::printable(fs::trim(r.out.empty() ? r.error : r.out), 300);
    return false;
  }
  return true;
}

bool Blocks::ufw(const std::vector<std::string>& args, std::string& err) {
  std::vector<std::string> argv;
  if (fs::exists(tools_.systemd_dir)) {
    if (!fs::exists(tools_.systemd_run)) {
      err = "systemd-run is not installed, so ufw cannot be changed";
      return false;
    }
    argv = {tools_.systemd_run, "--quiet", "--wait", "--pipe", "--collect", "--description=Eclipse address block"};
  }
  argv.push_back(tools_.ufw);
  argv.insert(argv.end(), args.begin(), args.end());
  auto r = proc::run(argv, kToolTimeoutMs, 1u << 16);
  if (!r.started || r.exit_code != 0) {
    err = "ufw failed: " + collectors::printable(fs::trim(r.out.empty() ? r.error : r.out), 300);
    return false;
  }
  return true;
}

void Blocks::save() {
  json arr = json::array();
  for (const auto& b : blocks_) {
    arr.push_back({{"address", b.address},
                   {"family", b.family == AF_INET6 ? 6 : 4},
                   {"created", b.created_ms},
                   {"until", b.until_ms},
                   {"via", b.via},
                   {"by", b.by},
                   {"reason", b.reason}});
  }
  try {
    fs::write_file_atomic(path_, json{{"blocks", arr}}.dump(), 0600);
  } catch (const std::exception& e) {
    log::warn("blocks: cannot save ", path_, ": ", e.what());
  }
}

void Blocks::load(std::int64_t now_ms) {
  blocks_.clear();
  auto text = fs::read_file(path_, 1u << 20);
  if (!text) return;
  json j = json::parse(*text, nullptr, false);
  if (!j.is_object() || !j.contains("blocks") || !j["blocks"].is_array()) return;
  for (const auto& e : j["blocks"]) {
    if (!e.is_object()) continue;
    Block b;
    std::string err;
    if (!normalize_address(str(e, "address"), b.address, b.family, err)) continue;
    b.created_ms = e.value("created", std::int64_t{0});
    b.until_ms = e.value("until", std::int64_t{0});
    b.via = str(e, "via");
    b.by = collectors::printable(str(e, "by"), 64);
    b.reason = collectors::printable(str(e, "reason"), 200);
    if (b.via != "ufw" && b.via != "nftables") continue;
    if (blocks_.size() < kMaxBlocks) blocks_.push_back(std::move(b));
  }
  expire(now_ms);
  const bool any_nft =
      std::any_of(blocks_.begin(), blocks_.end(), [](const Block& b) { return b.via == "nftables"; });
  if (any_nft) {
    std::string err;
    if (!apply_nft(now_ms, err)) log::warn("blocks: cannot restore the nftables blocks: ", err);
  }
}

json Blocks::add(const json& args, const std::vector<std::string>& protect, std::int64_t now_ms, std::string& err) {
  Block b;
  if (!normalize_address(str(args, "address"), b.address, b.family, err)) return {};
  if (std::find(protect.begin(), protect.end(), b.address) != protect.end()) {
    err = "this is the Eclipse server's address; blocking it would cut the agent off";
    return {};
  }
  auto m = args.find("minutes");
  if (m == args.end() || !m->is_number_integer() || m->get<std::int64_t>() < 1 ||
      m->get<std::int64_t>() > kMaxBlockMinutes) {
    err = "minutes must be between 1 and " + std::to_string(kMaxBlockMinutes);
    return {};
  }
  b.created_ms = now_ms;
  b.until_ms = now_ms + m->get<std::int64_t>() * 60000;
  b.by = collectors::printable(str(args, "by"), 64);
  b.reason = collectors::printable(str(args, "reason"), 200);
  auto existing = std::find_if(blocks_.begin(), blocks_.end(), [&](const Block& x) { return x.address == b.address; });
  if (existing == blocks_.end() && blocks_.size() >= kMaxBlocks) {
    err = "too many blocks (" + std::to_string(kMaxBlocks) + "); remove some first";
    return {};
  }
  if (existing != blocks_.end()) {
    /* A new time for an address already blocked, through the same tool. */
    b.via = existing->via;
    const Block old = *existing;
    *existing = b;
    if (b.via == "nftables" && !apply_nft(now_ms, err)) {
      *existing = old;
      return {};
    }
  } else {
    b.via = backend();
    if (b.via.empty()) {
      err = backend_reason();
      return {};
    }
    if (b.via == "ufw") {
      if (!ufw({"prepend", "deny", "from", b.address, "comment", "eclipse block"}, err)) return {};
      blocks_.push_back(b);
    } else {
      blocks_.push_back(b);
      if (!apply_nft(now_ms, err)) {
        blocks_.pop_back();
        return {};
      }
    }
  }
  save();
  return {{"address", b.address}, {"until", b.until_ms}, {"via", b.via}};
}

json Blocks::remove(const json& args, std::int64_t now_ms, std::string& err) {
  std::string addr;
  int family = 0;
  if (!normalize_address(str(args, "address"), addr, family, err)) return {};
  auto it = std::find_if(blocks_.begin(), blocks_.end(), [&](const Block& x) { return x.address == addr; });
  if (it == blocks_.end()) {
    err = "this address is not blocked by Eclipse";
    return {};
  }
  const Block b = *it;
  blocks_.erase(it);
  const bool ok = b.via == "ufw" ? ufw({"delete", "deny", "from", b.address}, err) : apply_nft(now_ms, err);
  if (!ok) {
    blocks_.push_back(b);
    return {};
  }
  save();
  return {{"address", b.address}, {"via", b.via}};
}

std::vector<Block> Blocks::expire(std::int64_t now_ms) {
  std::vector<Block> gone;
  for (auto it = blocks_.begin(); it != blocks_.end();) {
    if (it->until_ms > now_ms) {
      ++it;
      continue;
    }
    if (it->via == "ufw") {
      std::string err;
      if (!ufw({"delete", "deny", "from", it->address}, err)) {
        /* Tried again on the next tick. */
        log::warn("blocks: cannot remove the ufw rule for ", it->address, ": ", err);
        ++it;
        continue;
      }
    }
    gone.push_back(*it);
    it = blocks_.erase(it);
  }
  if (!gone.empty()) save();
  return gone;
}

json Blocks::list(std::int64_t now_ms) const {
  json arr = json::array();
  for (const auto& b : blocks_) {
    if (b.until_ms <= now_ms && b.via == "nftables") continue;
    arr.push_back({{"address", b.address},
                   {"created", b.created_ms},
                   {"until", b.until_ms},
                   {"via", b.via},
                   {"by", b.by},
                   {"reason", b.reason}});
  }
  return arr;
}

}
