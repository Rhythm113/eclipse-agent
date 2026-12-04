/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the WebSocket transport: everything a proxy between the
 * agent and the server can send. The first byte picks the parser:
 *   0  WebSocket frame reader, fed in variable sized chunks
 *   1  secure channel record open (fixed key, sequence from the input)
 *   2  answer to the upgrade request, wss:// URL, close payload
 *   3  handshake message M2 and server link key text
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "fuzz.hpp"
#include "transport/esc.hpp"
#include "transport/ws.hpp"

namespace {

void reader(eclipse::fuzz::Input& in) {
  using namespace eclipse::ws;
  Reader r;
  Message m;
  while (!in.empty()) {
    const std::size_t chunk = 1 + in.u8() % 64;
    const std::string part = eclipse::fuzz::own(in.take(chunk));
    r.feed(part.data(), part.size());
    for (;;) {
      auto st = r.next(m);
      if (st == Reader::Status::Message) {
        if (m.payload.size() > kMaxMessage) __builtin_trap();
        if (m.opcode != kOpBinary && m.opcode != kOpClose && m.opcode != kOpPing && m.opcode != kOpPong)
          __builtin_trap();
        if (m.opcode != kOpBinary && m.payload.size() > 125) __builtin_trap();
        if (m.opcode == kOpClose) (void)close_code(m.payload);
        continue;
      }
      if (st == Reader::Status::Error) {
        if (r.error_code() < 1000 || r.error_code() > 1011) __builtin_trap();
        return;
      }
      break;
    }
  }
}

void record(eclipse::fuzz::Input& in) {
  using namespace eclipse::esc;
  Key key{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<unsigned char>(i * 7 + 1);
  const std::uint64_t seq = in.u8();
  const std::string rec = eclipse::fuzz::own(in.rest());
  std::string plain;
  if (open(key, seq, rec, plain)) {
    if (plain.empty() || plain.size() + kTag != rec.size()) __builtin_trap();
    if (seal(key, seq, plain) != rec) __builtin_trap();
  }
  Channel ch(key, key);
  if (ch.open_next(rec, plain) && ch.read_seq() != 1) __builtin_trap();
}

void upgrade(eclipse::fuzz::Input& in) {
  using namespace eclipse::ws;
  const std::string key = eclipse::fuzz::own(in.part(64));
  const std::string text = eclipse::fuzz::own(in.rest());
  const std::size_t end = head_end(text);
  if (end != std::string::npos && end > text.size()) __builtin_trap();
  std::string err;
  if (check_upgrade_response(text.substr(0, end == std::string::npos ? text.size() : end), key, err) &&
      !err.empty())
    __builtin_trap();
  if (auto u = parse_url(text)) {
    if (u->path.empty() || u->path.front() != '/' || u->endpoint.port.empty()) __builtin_trap();
    (void)upgrade_request(*u, key);
  }
  (void)close_code(text);
}

void handshake(eclipse::fuzz::Input& in) {
  using namespace eclipse::esc;
  std::string random(kRandomLen, '\0');
  for (std::size_t i = 0; i < random.size(); ++i) random[i] = static_cast<char>(0x10 + i);
  ClientHandshake hs(random);
  const std::string pk = eclipse::fuzz::own(in.take(32));
  const std::string m2 = eclipse::fuzz::own(in.part(512));
  std::string err;
  (void)hs.on_m2(m2, pk, err);
  if (auto k = parse_key(eclipse::fuzz::own(in.rest()))) {
    if (k->size() != 32 || parse_key(format_key(*k)) != k) __builtin_trap();
  }
}

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  eclipse::fuzz::Input in(data, size);
  switch (in.u8() % 4) {
    case 0:
      reader(in);
      break;
    case 1:
      record(in);
      break;
    case 2:
      upgrade(in);
      break;
    default:
      handshake(in);
      break;
  }
  return 0;
}
