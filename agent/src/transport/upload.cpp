/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Forensic bundle upload, see upload.hpp.
 */

#include "transport/upload.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <set>
#include <vector>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::transport {

using nlohmann::json;

std::string encode_bundle(const json& header, std::string_view data) {
  const std::string h = header.dump();
  std::string out;
  out.reserve(2 + h.size() + data.size());
  out.push_back(static_cast<char>((h.size() >> 8) & 0xff));
  out.push_back(static_cast<char>(h.size() & 0xff));
  out += h;
  out.append(data.data(), data.size());
  return out;
}

bool decode_bundle(std::string_view payload, json& header, std::string_view& data) {
  if (payload.size() < 2) return false;
  const std::size_t n = (static_cast<unsigned char>(payload[0]) << 8) | static_cast<unsigned char>(payload[1]);
  if (n == 0 || payload.size() < 2 + n) return false;
  header = json::parse(payload.substr(2, n), nullptr, false);
  if (!header.is_object()) return false;
  data = payload.substr(2 + n);
  return true;
}

bool upload_name(const std::string& name, std::string& id, std::string& ext) {
  const auto dot = name.find('.');
  if (dot == std::string::npos || name.find('.', dot + 1) != std::string::npos) return false;
  const std::string e = name.substr(dot + 1);
  if (e != "emfb" && e != "exe") return false;
  const std::string i = name.substr(0, dot);
  /* 13 digits, '-', 1 to 10 digits, '-', 1 to 7 digits */
  if (i.size() < 17 || i[13] != '-') return false;
  for (int k = 0; k < 13; ++k)
    if (i[k] < '0' || i[k] > '9') return false;
  const auto dash = i.find('-', 14);
  if (dash == std::string::npos || dash == 14 || dash - 14 > 10) return false;
  const std::size_t tail = i.size() - dash - 1;
  if (tail == 0 || tail > 7) return false;
  for (std::size_t k = 14; k < i.size(); ++k)
    if (k != dash && (i[k] < '0' || i[k] > '9')) return false;
  id = i;
  ext = e;
  return true;
}

namespace {

std::uint64_t file_size(const std::string& path, bool& ok) {
  struct stat st {};
  ok = ::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
  return ok ? static_cast<std::uint64_t>(st.st_size) : 0;
}

bool read_at(const std::string& path, std::uint64_t off, std::size_t len, std::string& out) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  out.resize(len);
  std::size_t got = 0;
  while (got < len) {
    const ssize_t n = ::pread(fd, out.data() + got, len - got, static_cast<off_t>(off + got));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    got += static_cast<std::size_t>(n);
  }
  ::close(fd);
  return got == len;
}

}

void BundleUploader::reset() {
  if (cur_.name.empty()) return;
  cur_.offset = 0;
  cur_.waiting = false;
  cur_.offered = false;
}

void BundleUploader::finish(const std::string& tag) {
  if (!tag.empty()) {
    const std::string from = fs::join(dir_, cur_.name);
    const std::string to = fs::join(dir_, cur_.id + "." + tag + "." + cur_.ext);
    if (::rename(from.c_str(), to.c_str()) != 0 && errno != ENOENT) ::unlink(from.c_str());
  }
  later_.erase(cur_.name);
  cur_ = Cur{};
  next_scan_ = 0;
}

bool BundleUploader::pick(std::int64_t now) {
  if (now < next_scan_) return false;
  next_scan_ = now + upload_limits::kScanMs;
  std::vector<std::string> names;
  std::set<std::string> present;
  if (DIR* d = ::opendir(dir_.c_str())) {
    while (auto* ent = ::readdir(d)) {
      std::string n = ent->d_name, id, ext;
      if (!upload_name(n, id, ext)) continue;
      present.insert(n);
      auto l = later_.find(n);
      if (l != later_.end() && l->second.retry_at > now) continue;
      names.push_back(std::move(n));
    }
    ::closedir(d);
  }
  for (auto it = later_.begin(); it != later_.end();)
    it = present.count(it->first) ? std::next(it) : later_.erase(it);
  std::sort(names.begin(), names.end());
  for (const auto& n : names) {
    Cur c;
    c.name = n;
    (void)upload_name(n, c.id, c.ext);
    bool ok = false;
    c.size = file_size(fs::join(dir_, n), ok);
    if (!ok) continue;
    cur_ = c;
    const std::uint64_t cap = c.ext == "exe" ? upload_limits::kMaxExe : upload_limits::kMaxEmfb;
    if (c.size == 0 || c.size > cap) {
      ++stats_.given_up;
      finish("skip");
      continue;
    }
    return true;
  }
  return false;
}

std::optional<std::string> BundleUploader::next(std::int64_t now, int load_level) {
  if (cur_.waiting) {
    if (now - cur_.sent_at <= upload_limits::kAckTimeoutMs) return std::nullopt;
    log::warn("bundle upload: no answer for ", cur_.name, " in 60 s; starting it over");
    reset();
  }
  if (load_level >= 2) return std::nullopt;
  if (cur_.name.empty() && !pick(now)) return std::nullopt;

  const std::string path = fs::join(dir_, cur_.name);
  bool ok = false;
  const std::uint64_t size = file_size(path, ok);
  if (!ok || size != cur_.size) {
    /* Pruned or replaced under us. */
    cur_ = Cur{};
    next_scan_ = 0;
    return std::nullopt;
  }
  json h = {{"id", cur_.id}, {"ext", cur_.ext}, {"size", cur_.size}, {"offset", cur_.offset}};
  std::string data;
  if (cur_.offered) {
    const std::size_t len = static_cast<std::size_t>(std::min<std::uint64_t>(upload_limits::kChunk, size - cur_.offset));
    if (len == 0 || !read_at(path, cur_.offset, len, data)) {
      cur_ = Cur{};
      next_scan_ = now + upload_limits::kScanMs;
      return std::nullopt;
    }
    stats_.bytes += len;
  }
  cur_.waiting = true;
  cur_.sent_at = now;
  return encode_bundle(h, data);
}

void BundleUploader::on_ack(const json& ack, std::int64_t now) {
  if (!cur_.waiting || !ack.is_object()) return;
  if (ack.value("id", std::string{}) != cur_.id || ack.value("ext", std::string{}) != cur_.ext) return;
  cur_.waiting = false;
  const std::string err = ack.value("error", std::string{});
  if (!err.empty()) {
    if (err == "unknown") {
      /* The event that announces it has not been stored yet. */
      auto& l = later_[cur_.name];
      if (l.first == 0) l.first = now;
      if (now - l.first >= upload_limits::kGiveUpMs) {
        log::warn("bundle upload: the server does not expect ", cur_.name, "; giving up");
        ++stats_.given_up;
        finish("skip");
        return;
      }
      l.retry_at = now + upload_limits::kRetryMs;
      cur_ = Cur{};
      return;
    }
    log::warn("bundle upload: server refused ", cur_.name, ": ", err);
    ++stats_.given_up;
    finish("skip");
    return;
  }
  if (ack.value("have", false)) {
    ++stats_.had;
    finish("up");
    return;
  }
  if (ack.value("done", false)) {
    ++stats_.uploaded;
    finish("up");
    return;
  }
  const auto next = ack.value("next_offset", std::uint64_t{0});
  cur_.offset = next <= cur_.size ? next : 0;
  if (!cur_.offered) {
    cur_.offered = true;
    cur_.offset = 0;
  }
}

}
