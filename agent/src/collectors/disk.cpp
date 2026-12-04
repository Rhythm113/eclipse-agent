/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Disk collector implementation.
 */

#include "collectors/disk.hpp"

#include <dirent.h>
#include <sys/statvfs.h>

#include <algorithm>
#include <cmath>
#include <set>

#include "core/fsutil.hpp"

namespace eclipse::collectors {

namespace {

std::string unescape_mount(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 3 < s.size()) {
      auto o = s.substr(i + 1, 3);
      if (o.size() == 3 && o[0] >= '0' && o[0] <= '3' && o[1] >= '0' && o[1] <= '7' && o[2] >= '0' && o[2] <= '7') {
        out.push_back(static_cast<char>((o[0] - '0') * 64 + (o[1] - '0') * 8 + (o[2] - '0')));
        i += 3;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

bool has_prefix(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

double pct(double part, double whole) { return whole > 0 ? part / whole * 100.0 : 0.0; }

double round1(double v) { return std::round(v * 10.0) / 10.0; }

std::vector<std::string> list_dir(const std::string& path) {
  std::vector<std::string> out;
  DIR* d = ::opendir(path.c_str());
  if (!d) return out;
  while (auto* e = ::readdir(d)) {
    std::string n = e->d_name;
    if (n != "." && n != "..") out.push_back(n);
  }
  ::closedir(d);
  std::sort(out.begin(), out.end());
  return out;
}

std::uint64_t read_u64_file(const std::string& path) {
  auto t = fs::read_file(path, 4096);
  std::uint64_t v = 0;
  if (t) parse_u64(fs::trim(*t), v);
  return v;
}

}

std::vector<MountEntry> parse_mounts(std::string_view text) {
  std::vector<MountEntry> out;
  for (auto line : lines(text)) {
    auto w = words(line);
    if (w.size() < 4) continue;
    MountEntry m;
    m.device = unescape_mount(w[0]);
    m.mount = unescape_mount(w[1]);
    m.fstype = std::string(w[2]);
    std::string_view opts = w[3];
    m.readonly = opts == "ro" || has_prefix(opts, "ro,");
    out.push_back(std::move(m));
  }
  return out;
}

bool is_disk_fs(std::string_view t) {
  static const std::set<std::string_view> kTypes = {"ext2", "ext3", "ext4", "xfs",  "btrfs", "zfs",
                                                     "f2fs", "jfs",  "reiserfs", "vfat", "exfat", "ntfs",
                                                     "ntfs3", "nilfs2", "bcachefs"};
  return kTypes.count(t) > 0;
}

std::vector<MountEntry> select_mounts(const std::vector<MountEntry>& all, const std::vector<std::string>& ignore) {
  std::map<std::string, MountEntry> by_dev;
  for (const auto& m : all) {
    if (!is_disk_fs(m.fstype) || m.mount.empty() || m.mount.front() != '/') continue;
    bool skip = false;
    for (const auto& p : ignore) {
      std::string_view pv = p;
      std::string_view bare = pv.size() > 1 && pv.back() == '/' ? pv.substr(0, pv.size() - 1) : pv;
      if (has_prefix(m.mount, pv) || m.mount == bare) {
        skip = true;
        break;
      }
    }
    if (skip) continue;
    const std::string key = m.fstype == "zfs" || m.fstype == "btrfs" ? m.device + "\n" + m.mount : m.device;
    auto it = by_dev.find(key);
    if (it == by_dev.end() || m.mount.size() < it->second.mount.size()) by_dev[key] = m;
  }
  std::vector<MountEntry> out;
  for (auto& [k, m] : by_dev) out.push_back(std::move(m));
  std::sort(out.begin(), out.end(), [](const MountEntry& a, const MountEntry& b) { return a.mount < b.mount; });
  return out;
}

std::map<std::string, DiskIo> parse_diskstats(std::string_view text) {
  std::map<std::string, DiskIo> out;
  for (auto line : lines(text)) {
    auto w = words(line);
    if (w.size() < 14) continue;
    DiskIo io;
    if (!parse_u64(w[5], io.sectors_read) || !parse_u64(w[9], io.sectors_written) || !parse_u64(w[12], io.io_ms)) {
      continue;
    }
    out[std::string(w[2])] = io;
  }
  return out;
}

bool is_ignored_block_device(std::string_view n) {
  for (std::string_view p : {"loop", "ram", "zram", "sr", "fd", "nbd", "md-"}) {
    if (has_prefix(n, p)) return true;
  }
  return false;
}

bool is_stacked_block_device(std::string_view n) { return has_prefix(n, "dm-") || has_prefix(n, "md"); }

std::vector<std::string> unique_slugs(const std::vector<std::string>& names) {
  std::vector<std::string> out;
  std::set<std::string> used;
  for (const auto& n : names) {
    std::string s = slug(n);
    std::string candidate = s;
    for (int i = 2; used.count(candidate); ++i) candidate = s.substr(0, 36) + "_" + std::to_string(i);
    used.insert(candidate);
    out.push_back(candidate);
  }
  return out;
}

DiskCollector::DiskCollector(DiskOptions opt, std::string proc_root, std::string sys_root)
    : opt_(std::move(opt)), proc_(std::move(proc_root)), sys_(std::move(sys_root)) {}

void DiskCollector::tick(std::int64_t wall_ms, Sink& sink) {
  using nlohmann::json;
  const auto now = mono_now_ms();

  /* Filesystems. */
  json filesystems = json::array();
  std::string signature;
  double max_used = -1;
  if (auto text = fs::read_file(fs::join(proc_, "self/mounts"), 1u << 20)) {
    auto mounts = select_mounts(parse_mounts(*text), opt_.ignore_mounts);
    std::vector<std::string> names;
    for (const auto& m : mounts) names.push_back(m.mount);
    auto slugs = unique_slugs(names);
    for (std::size_t i = 0; i < mounts.size(); ++i) {
      const auto& m = mounts[i];
      struct statvfs st {};
      if (::statvfs(m.mount.c_str(), &st) != 0 || st.f_blocks == 0) continue;
      const double frsize = st.f_frsize ? static_cast<double>(st.f_frsize) : static_cast<double>(st.f_bsize);
      const double size = static_cast<double>(st.f_blocks) * frsize;
      const double used = static_cast<double>(st.f_blocks - st.f_bfree) * frsize;
      const double avail = static_cast<double>(st.f_bavail) * frsize;
      const double used_pct = pct(used, used + avail);
      json fsj = {{"mount", printable(m.mount, 256)},
                  {"device", printable(m.device, 256)},
                  {"fstype", m.fstype},
                  {"slug", slugs[i]},
                  {"size_bytes", size},
                  {"used_bytes", used},
                  {"avail_bytes", avail},
                  {"used_pct", round1(used_pct)},
                  {"readonly", m.readonly}};
      sink.sample(wall_ms, "fs." + slugs[i] + ".used_pct", used_pct);
      if (st.f_files > 0) {
        const double ipct = pct(static_cast<double>(st.f_files - st.f_ffree), static_cast<double>(st.f_files));
        fsj["inodes_used_pct"] = round1(ipct);
        sink.sample(wall_ms, "fs." + slugs[i] + ".inodes_used_pct", ipct);
      }
      max_used = std::max(max_used, used_pct);
      signature += m.mount + "=" + std::to_string(static_cast<int>(used_pct)) + (m.readonly ? "ro" : "rw") + ";";
      filesystems.push_back(std::move(fsj));
    }
  }
  if (max_used >= 0) sink.sample(wall_ms, "fs.max_used_pct", max_used);

  /* Block devices. */
  json devices = json::array();
  std::vector<std::string> devnames;
  for (const auto& n : list_dir(fs::join(sys_, "block"))) {
    if (!is_ignored_block_device(n)) devnames.push_back(n);
  }
  for (const auto& n : devnames) {
    const std::string base = fs::join(sys_, "block/" + n);
    std::string model;
    if (auto t = fs::read_file(base + "/device/model", 4096)) model = printable(fs::trim(*t), 128);
    devices.push_back({{"name", n},
                       {"slug", slug(n)},
                       {"size_bytes", static_cast<double>(read_u64_file(base + "/size")) * 512.0},
                       {"rotational", read_u64_file(base + "/queue/rotational") == 1},
                       {"model", model}});
    signature += n + ";";
  }

  if (auto text = fs::read_file(fs::join(proc_, "diskstats"), 1u << 20)) {
    auto io = parse_diskstats(*text);
    const double dt = prev_io_ms_ > 0 ? static_cast<double>(now - prev_io_ms_) / 1000.0 : 0;
    if (dt > 0.5) {
      double total_r = 0, total_w = 0;
      for (const auto& n : devnames) {
        auto cur = io.find(n);
        auto prev = prev_io_.find(n);
        if (cur == io.end() || prev == prev_io_.end()) continue;
        const auto& c = cur->second;
        const auto& p = prev->second;
        if (c.sectors_read < p.sectors_read || c.sectors_written < p.sectors_written || c.io_ms < p.io_ms) continue;
        const double r = static_cast<double>(c.sectors_read - p.sectors_read) * 512.0 / dt;
        const double w = static_cast<double>(c.sectors_written - p.sectors_written) * 512.0 / dt;
        const double util = std::min(100.0, static_cast<double>(c.io_ms - p.io_ms) / (dt * 1000.0) * 100.0);
        if (!has_prefix(n, "dm-")) {
          const std::string s = slug(n);
          sink.sample(wall_ms, "disk." + s + ".read_bps", r);
          sink.sample(wall_ms, "disk." + s + ".write_bps", w);
          sink.sample(wall_ms, "disk." + s + ".util_pct", util);
        }
        if (!is_stacked_block_device(n)) {
          total_r += r;
          total_w += w;
        }
      }
      sink.sample(wall_ms, "disk.read_bps", total_r);
      sink.sample(wall_ms, "disk.write_bps", total_w);
    }
    prev_io_ = std::move(io);
    prev_io_ms_ = now;
  }

  const bool notify = signature != last_signature_;
  last_signature_ = signature;
  sink.set_section("storage", {{"filesystems", std::move(filesystems)}, {"devices", std::move(devices)}}, notify);
}

}
