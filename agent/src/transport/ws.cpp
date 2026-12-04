/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * WebSocket helpers, see ws.hpp.
 */

#include "transport/ws.hpp"

#include <openssl/evp.h>
#include <openssl/sha.h>

#include <cctype>
#include <utility>

namespace eclipse::ws {

namespace {

constexpr std::string_view kGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

char lower(char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); }

bool iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (lower(a[i]) != lower(b[i])) return false;
  }
  return true;
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
  return s;
}

/* True when the comma separated list holds token (case-insensitive). */
bool has_token(std::string_view list, std::string_view token) {
  while (!list.empty()) {
    auto comma = list.find(',');
    auto item = trim(list.substr(0, comma));
    if (iequals(item, token)) return true;
    if (comma == std::string_view::npos) break;
    list.remove_prefix(comma + 1);
  }
  return false;
}

bool printable(std::string_view s) {
  for (char c : s) {
    auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u >= 0x7f) return false;
  }
  return true;
}

}

std::optional<Url> parse_url(std::string_view text) {
  constexpr std::string_view scheme = "wss://";
  if (text.size() <= scheme.size() || text.size() > 2048 || !iequals(text.substr(0, scheme.size()), scheme))
    return std::nullopt;
  text.remove_prefix(scheme.size());
  if (!printable(text)) return std::nullopt;
  auto slash = text.find('/');
  std::string_view auth = text.substr(0, slash);
  std::string_view path = slash == std::string_view::npos ? std::string_view{} : text.substr(slash);
  if (auth.empty() || auth.find('@') != std::string_view::npos || path.find('#') != std::string_view::npos)
    return std::nullopt;
  if (auth.find('?') != std::string_view::npos) return std::nullopt;

  bool has_port = false;
  if (auth.front() == '[') {
    auto close = auth.find(']');
    has_port = close != std::string_view::npos && close + 1 < auth.size() && auth[close + 1] == ':';
  } else {
    has_port = auth.find(':') != std::string_view::npos;
  }
  auto ep = parse_endpoint(auth);
  if (!ep) return std::nullopt;
  if (!has_port) ep->port = "443";

  Url u;
  u.authority = std::string(auth);
  u.endpoint = std::move(*ep);
  u.path = path.empty() ? std::string("/agent") : std::string(path);
  return u;
}

std::string upgrade_request(const Url& url, std::string_view key_b64) {
  std::string r;
  r.reserve(320);
  r += "GET ";
  r += url.path;
  r += " HTTP/1.1\r\nHost: ";
  r += url.authority;
  r += "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ";
  r += key_b64;
  r += "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ";
  r += kSubprotocol;
  r += "\r\nUser-Agent: eclipse-agent/";
  r += ECLIPSE_AGENT_VERSION;
  r += "\r\n\r\n";
  return r;
}

std::string accept_value(std::string_view key_b64) {
  std::string in(key_b64);
  in += kGuid;
  unsigned char digest[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const unsigned char*>(in.data()), in.size(), digest);
  unsigned char out[4 * ((SHA_DIGEST_LENGTH + 2) / 3) + 1];
  int n = EVP_EncodeBlock(out, digest, SHA_DIGEST_LENGTH);
  return std::string(reinterpret_cast<const char*>(out), n > 0 ? static_cast<std::size_t>(n) : 0);
}

std::size_t head_end(std::string_view buf) {
  auto p = buf.find("\r\n\r\n");
  return p == std::string_view::npos ? std::string_view::npos : p + 4;
}

bool check_upgrade_response(std::string_view head, std::string_view key_b64, std::string& err) {
  auto eol = head.find("\r\n");
  if (eol == std::string_view::npos) {
    err = "server sent no HTTP answer";
    return false;
  }
  std::string_view status = head.substr(0, eol);
  head.remove_prefix(eol + 2);
  if (status.size() < 12 || status.substr(0, 5) != "HTTP/" || status.find(' ') == std::string_view::npos) {
    err = "server sent no HTTP answer";
    return false;
  }
  std::string_view code = status.substr(status.find(' ') + 1, 3);
  if (code != "101") {
    std::string_view rest = status.substr(status.find(' ') + 1, 64);
    err = "server refused the WebSocket upgrade: HTTP ";
    for (char c : rest) err += (c >= 0x20 && c < 0x7f) ? c : '?';
    return false;
  }

  bool upgrade = false, connection = false, accept = false, proto = false;
  while (!head.empty()) {
    eol = head.find("\r\n");
    std::string_view line = head.substr(0, eol);
    head.remove_prefix(eol == std::string_view::npos ? head.size() : eol + 2);
    if (line.empty()) break;
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    std::string_view name = trim(line.substr(0, colon));
    std::string_view value = trim(line.substr(colon + 1));
    if (iequals(name, "upgrade")) {
      upgrade = iequals(value, "websocket");
    } else if (iequals(name, "connection")) {
      connection = has_token(value, "upgrade");
    } else if (iequals(name, "sec-websocket-accept")) {
      accept = value == accept_value(key_b64);
    } else if (iequals(name, "sec-websocket-protocol")) {
      proto = value == kSubprotocol;
    } else if (iequals(name, "sec-websocket-extensions")) {
      err = "server enabled a WebSocket extension the agent did not offer";
      return false;
    }
  }
  if (!upgrade || !connection) err = "server answer is not a WebSocket upgrade";
  else if (!accept) err = "server sent a wrong Sec-WebSocket-Accept";
  else if (!proto) err = "server did not select the eclipse-esc.1 subprotocol";
  else return true;
  return false;
}

std::string encode_frame(std::uint8_t opcode, std::string_view payload, const unsigned char mask[4]) {
  std::string f;
  f.reserve(payload.size() + 14);
  f += static_cast<char>(0x80 | (opcode & 0x0f));
  const std::size_t n = payload.size();
  if (n < 126) {
    f += static_cast<char>(0x80 | n);
  } else if (n <= 0xffff) {
    f += static_cast<char>(0x80 | 126);
    f += static_cast<char>((n >> 8) & 0xff);
    f += static_cast<char>(n & 0xff);
  } else {
    f += static_cast<char>(0x80 | 127);
    for (int i = 7; i >= 0; --i) f += static_cast<char>((static_cast<std::uint64_t>(n) >> (8 * i)) & 0xff);
  }
  for (int i = 0; i < 4; ++i) f += static_cast<char>(mask[i]);
  const std::size_t start = f.size();
  f += payload;
  for (std::size_t i = 0; i < n; ++i) f[start + i] = static_cast<char>(f[start + i] ^ static_cast<char>(mask[i & 3]));
  return f;
}

std::string close_payload(std::uint16_t code, std::string_view reason) {
  std::string p;
  p += static_cast<char>(code >> 8);
  p += static_cast<char>(code & 0xff);
  p += reason.substr(0, 123);
  return p;
}

std::uint16_t close_code(std::string_view payload) {
  if (payload.size() < 2) return kCloseNoStatus;
  return static_cast<std::uint16_t>((static_cast<unsigned char>(payload[0]) << 8) |
                                    static_cast<unsigned char>(payload[1]));
}

void Reader::feed(const char* data, std::size_t len) {
  if (failed_ || len == 0) return;
  if (off_ > 0 && off_ >= buf_.size() / 2) {
    buf_.erase(0, off_);
    off_ = 0;
  }
  buf_.append(data, len);
}

Reader::Status Reader::fail(std::uint16_t code, std::string why) {
  failed_ = true;
  code_ = code;
  err_ = std::move(why);
  buf_.clear();
  frag_.clear();
  off_ = 0;
  return Status::Error;
}

Reader::Status Reader::next(Message& out) {
  for (;;) {
    if (failed_) return Status::Error;
    const std::string_view b = std::string_view(buf_).substr(off_);
    if (b.size() < 2) return Status::NeedMore;
    const auto b0 = static_cast<unsigned char>(b[0]);
    const auto b1 = static_cast<unsigned char>(b[1]);
    const bool fin = (b0 & 0x80) != 0;
    const std::uint8_t op = b0 & 0x0f;
    if ((b0 & 0x70) != 0) return fail(kCloseProtocol, "WebSocket frame with RSV bits set");
    if ((b1 & 0x80) != 0) return fail(kCloseProtocol, "masked WebSocket frame from the server");
    const bool control = (op & 0x08) != 0;
    if (op == kOpText) return fail(kCloseProtocol, "text WebSocket message");
    if (op != kOpCont && op != kOpBinary && op != kOpClose && op != kOpPing && op != kOpPong)
      return fail(kCloseProtocol, "unknown WebSocket opcode");

    std::size_t hdr = 2;
    std::uint64_t len = b1 & 0x7f;
    if (control && (!fin || len > 125)) return fail(kCloseProtocol, "bad WebSocket control frame");
    if (len == 126) {
      if (b.size() < 4) return Status::NeedMore;
      len = (static_cast<std::uint64_t>(static_cast<unsigned char>(b[2])) << 8) | static_cast<unsigned char>(b[3]);
      hdr = 4;
    } else if (len == 127) {
      if (b.size() < 10) return Status::NeedMore;
      len = 0;
      for (int i = 0; i < 8; ++i) len = (len << 8) | static_cast<unsigned char>(b[2 + static_cast<std::size_t>(i)]);
      if ((len >> 63) != 0) return fail(kCloseProtocol, "bad WebSocket frame length");
      hdr = 10;
    }
    if (!control) {
      if (op == kOpCont && !in_message_) return fail(kCloseProtocol, "WebSocket continuation without a message");
      if (op == kOpBinary && in_message_) return fail(kCloseProtocol, "WebSocket message inside a fragmented one");
      if (len > kMaxMessage || frag_.size() + len > kMaxMessage)
        return fail(kCloseTooBig, "WebSocket message too large");
    }
    const auto n = static_cast<std::size_t>(len);
    if (b.size() - hdr < n) return Status::NeedMore;
    std::string_view payload = b.substr(hdr, n);
    off_ += hdr + n;

    if (control) {
      out.opcode = op;
      out.payload.assign(payload);
      return Status::Message;
    }
    if (op == kOpBinary) {
      in_message_ = true;
      frag_.assign(payload);
    } else {
      frag_.append(payload);
    }
    if (fin) {
      in_message_ = false;
      out.opcode = kOpBinary;
      out.payload = std::move(frag_);
      frag_.clear();
      return Status::Message;
    }
  }
}

}
