/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Frame codec implementation.
 */

#include "transport/frame.hpp"

namespace eclipse::proto {

namespace {

std::uint32_t be32(const char* p) {
  const auto* u = reinterpret_cast<const unsigned char*>(p);
  return (std::uint32_t{u[0]} << 24) | (std::uint32_t{u[1]} << 16) | (std::uint32_t{u[2]} << 8) | std::uint32_t{u[3]};
}

std::uint16_t be16(const char* p) {
  const auto* u = reinterpret_cast<const unsigned char*>(p);
  return static_cast<std::uint16_t>((u[0] << 8) | u[1]);
}

}

std::string encode(std::uint16_t channel, Type type, std::string_view payload) {
  if (payload.size() > kMaxPayload) {
    throw FrameError("frame payload too large: " + std::to_string(payload.size()) + " bytes");
  }
  const auto len = static_cast<std::uint32_t>(payload.size()) + kHeaderRest;
  std::string out;
  out.reserve(kHeaderSize + payload.size());
  out.push_back(static_cast<char>((len >> 24) & 0xFF));
  out.push_back(static_cast<char>((len >> 16) & 0xFF));
  out.push_back(static_cast<char>((len >> 8) & 0xFF));
  out.push_back(static_cast<char>(len & 0xFF));
  out.push_back(static_cast<char>((channel >> 8) & 0xFF));
  out.push_back(static_cast<char>(channel & 0xFF));
  out.push_back(static_cast<char>(type));
  out.append(payload);
  return out;
}

void FrameReader::feed(const char* data, std::size_t len) {
  if (failed_ || len == 0) return;
  if (off_ > 0 && off_ >= buf_.size() / 2) {
    buf_.erase(0, off_);
    off_ = 0;
  }
  buf_.append(data, len);
}

FrameReader::Status FrameReader::next(Frame& out) {
  if (failed_) return Status::Error;
  const std::size_t avail = buf_.size() - off_;
  if (avail < 4) return Status::NeedMore;
  const std::uint32_t len = be32(buf_.data() + off_);
  if (len < kHeaderRest || len > kMaxLength) {
    failed_ = true;
    buf_.clear();
    off_ = 0;
    return Status::Error;
  }
  if (avail < 4 + static_cast<std::size_t>(len)) return Status::NeedMore;
  out.channel = be16(buf_.data() + off_ + 4);
  out.type = static_cast<std::uint8_t>(buf_[off_ + 6]);
  out.payload.assign(buf_, off_ + kHeaderSize, len - kHeaderRest);
  off_ += 4 + static_cast<std::size_t>(len);
  if (off_ == buf_.size()) {
    buf_.clear();
    off_ = 0;
  }
  return Status::Ok;
}

void FrameReader::reset() {
  buf_.clear();
  off_ = 0;
  failed_ = false;
}

}
