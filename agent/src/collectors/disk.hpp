/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Disk collector: usage of every real filesystem (statvfs), inode usage,
 * and per-disk throughput and busy time from /proc/diskstats. Network,
 * pseudo and container filesystems are skipped so statvfs never blocks
 * on a dead NFS server.
 */

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "collectors/collector.hpp"
#include "core/config.hpp"

namespace eclipse::collectors {

struct MountEntry {
  std::string device;
  std::string mount;
  std::string fstype;
  bool readonly = false;
};

struct DiskIo {
  std::uint64_t sectors_read = 0;
  std::uint64_t sectors_written = 0;
  std::uint64_t io_ms = 0;
};

/* /proc/self/mounts, octal escapes (\040 and friends) decoded. */
std::vector<MountEntry> parse_mounts(std::string_view text);

/* Local, disk backed filesystem types worth watching. */
bool is_disk_fs(std::string_view fstype);

/* Keeps one entry per device (the shortest mount path), drops pseudo
   filesystems and mounts under any ignore prefix. */
std::vector<MountEntry> select_mounts(const std::vector<MountEntry>& all, const std::vector<std::string>& ignore);

std::map<std::string, DiskIo> parse_diskstats(std::string_view text);

/* loop, ram, zram, sr, fd and similar devices are not real disks. */
bool is_ignored_block_device(std::string_view name);

/* Physical disks count towards the host totals; dm-* and md* stack on top. */
bool is_stacked_block_device(std::string_view name);

/* Assigns each name a unique slug, appending _2, _3 on collision. */
std::vector<std::string> unique_slugs(const std::vector<std::string>& names);

class DiskCollector : public Collector {
 public:
  DiskCollector(DiskOptions opt, std::string proc_root = "/proc", std::string sys_root = "/sys");
  const char* name() const override { return "disk"; }
  std::int64_t interval_ms() const override { return opt_.interval_sec * 1000LL; }
  bool stretchable() const override { return true; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

 private:
  DiskOptions opt_;
  std::string proc_;
  std::string sys_;
  std::map<std::string, DiskIo> prev_io_;
  std::int64_t prev_io_ms_ = 0;
  std::string last_signature_;
};

}
