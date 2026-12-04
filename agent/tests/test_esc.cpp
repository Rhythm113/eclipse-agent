/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests of the WebSocket transport: the secure channel against the
 * vectors the server wrote (esc_vectors.hpp), the WebSocket framing and
 * upgrade check, the agent link key file, the link_key fields and the
 * transport keys of the config.
 */

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <string>
#include <vector>

#include "check.hpp"
#include "core/config.hpp"
#include "core/fsutil.hpp"
#include "enroll/enroll.hpp"
#include "esc_vectors.hpp"
#include "transport/esc.hpp"
#include "transport/ws.hpp"

using namespace eclipse;
namespace vec = eclipse::esc_vectors;

namespace {

int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string unhex(std::string_view h) {
  std::string out;
  out.reserve(h.size() / 2);
  for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
    out += static_cast<char>((nibble(h[i]) << 4) | nibble(h[i + 1]));
  }
  return out;
}

std::string hex(std::string_view b) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  for (char c : b) {
    auto u = static_cast<unsigned char>(c);
    out += digits[u >> 4];
    out += digits[u & 15];
  }
  return out;
}

std::string hex(const esc::Key& k) {
  return hex(std::string_view(reinterpret_cast<const char*>(k.data()), k.size()));
}

esc::Key key_of(std::string_view h) {
  esc::Key k{};
  std::string raw = unhex(h);
  for (std::size_t i = 0; i < k.size() && i < raw.size(); ++i) k[i] = static_cast<unsigned char>(raw[i]);
  return k;
}

/* An unmasked frame as the server sends it. */
std::string server_frame(bool fin, std::uint8_t op, std::string_view payload) {
  std::string f;
  f += static_cast<char>((fin ? 0x80 : 0x00) | op);
  const std::size_t n = payload.size();
  if (n < 126) {
    f += static_cast<char>(n);
  } else if (n <= 0xffff) {
    f += static_cast<char>(126);
    f += static_cast<char>((n >> 8) & 0xff);
    f += static_cast<char>(n & 0xff);
  } else {
    f += static_cast<char>(127);
    for (int s = 56; s >= 0; s -= 8) f += static_cast<char>((static_cast<std::uint64_t>(n) >> s) & 0xff);
  }
  f += payload;
  return f;
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-esc-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

void remove_tree(const std::string& dir) {
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

esc::LinkKey agent_key() {
  auto k = esc::LinkKey::from_seed(unhex(vec::kAgentSeed));
  return k ? *k : esc::LinkKey{};
}

}

/* ---- secure channel vectors ---- */

TEST_CASE("esc: link keys match the vectors") {
  CHECK_EQ(agent_key().text(), std::string(vec::kAgentLinkKey));
  auto server = esc::LinkKey::from_seed(unhex(vec::kServerSeed));
  CHECK(server.has_value());
  auto pinned = esc::parse_key(vec::kServerLinkKey);
  CHECK(pinned.has_value());
  if (server && pinned) CHECK_EQ(hex(server->pk), hex(*pinned));
  CHECK_EQ(esc::format_key(pinned.value_or("")), std::string(vec::kServerLinkKey));
  CHECK_EQ(agent_key().sk.size(), std::size_t{64});
}

TEST_CASE("esc: full handshake reproduces the vectors") {
  esc::ClientHandshake hs(unhex(vec::kClientRandom));
  CHECK(hs.ok());
  CHECK_EQ(hex(hs.m1()), std::string(vec::kM1));
  const std::string spk = esc::parse_key(vec::kServerLinkKey).value_or("");
  std::string err;
  CHECK(hs.on_m2(unhex(vec::kM2), spk, err));
  CHECK_EQ(err, std::string(""));
  CHECK_EQ(hex(hs.kc()), std::string(vec::kKeyC));
  CHECK_EQ(hex(hs.ks()), std::string(vec::kKeyS));

  auto id16 = esc::agent_id_bytes(vec::kAgentId);
  CHECK(id16.has_value());
  const std::string m3 = hs.m3_plain(esc::kModeSession, id16.value_or(""), agent_key());
  CHECK_EQ(m3.size(), esc::kM3Len);

  esc::Channel ch = hs.channel();
  std::string rec;
  CHECK(ch.seal_next(m3, rec));
  CHECK_EQ(hex(rec), std::string(vec::kM3Record));
  CHECK_EQ(ch.write_seq(), std::uint64_t{1});

  std::string plain;
  CHECK(ch.open_next(unhex(vec::kS2CRecord0), plain));
  CHECK_EQ(hex(plain), std::string(vec::kS2CPlain));
  CHECK_EQ(ch.read_seq(), std::uint64_t{1});

  CHECK(ch.seal_next(unhex(vec::kC2SPlain), rec));
  CHECK_EQ(hex(rec), std::string(vec::kC2SRecord1));
}

TEST_CASE("esc: single records and keys") {
  const esc::Key kc = key_of(vec::kKeyC);
  const esc::Key ks = key_of(vec::kKeyS);
  CHECK_EQ(hex(esc::seal(kc, 1, unhex(vec::kC2SPlain))), std::string(vec::kC2SRecord1));
  std::string plain;
  CHECK(esc::open(ks, 0, unhex(vec::kS2CRecord0), plain));
  CHECK_EQ(hex(plain), std::string(vec::kS2CPlain));
  /* wrong sequence number, wrong key, flipped bit, short record */
  CHECK(!esc::open(ks, 1, unhex(vec::kS2CRecord0), plain));
  CHECK(!esc::open(kc, 0, unhex(vec::kS2CRecord0), plain));
  std::string bad = unhex(vec::kS2CRecord0);
  bad[3] = static_cast<char>(bad[3] ^ 0x01);
  CHECK(!esc::open(ks, 0, bad, plain));
  CHECK(!esc::open(ks, 0, std::string(esc::kTag, 'x'), plain));
  CHECK(!esc::open(ks, 0, "", plain));
  /* an empty plaintext is never sent */
  CHECK(!esc::open(ks, 0, esc::seal(ks, 0, ""), plain));
}

TEST_CASE("esc: replayed and reordered records are refused") {
  esc::Channel agent(key_of(vec::kKeyC), key_of(vec::kKeyS));
  esc::Channel server(key_of(vec::kKeyS), key_of(vec::kKeyC));
  std::string r0, r1, r2, plain;
  CHECK(agent.seal_next("zero", r0));
  CHECK(agent.seal_next("one", r1));
  CHECK(agent.seal_next("two", r2));
  CHECK(server.open_next(r0, plain));
  CHECK_EQ(plain, std::string("zero"));
  CHECK(!server.open_next(r0, plain)); /* replay */
  CHECK(!server.open_next(r2, plain)); /* r1 dropped */
  CHECK(server.open_next(r1, plain));
  CHECK_EQ(plain, std::string("one"));
  CHECK(server.open_next(r2, plain));
  CHECK_EQ(plain, std::string("two"));
  CHECK(!agent.seal_next("", r0));
  CHECK(!agent.seal_next(std::string(esc::kMaxPlain + 1, 'a'), r0));
  CHECK(agent.seal_next(std::string(esc::kMaxPlain, 'a'), r0));
  CHECK_EQ(r0.size(), esc::kMaxRecord);
}

TEST_CASE("esc: M2 checks") {
  const std::string spk = esc::parse_key(vec::kServerLinkKey).value_or("");
  const std::string m2 = unhex(vec::kM2);
  std::string err;
  {
    /* a different pinned key */
    esc::ClientHandshake hs(unhex(vec::kClientRandom));
    CHECK(!hs.on_m2(m2, esc::parse_key(vec::kAgentLinkKey).value_or(""), err));
    CHECK(!err.empty());
  }
  {
    /* a changed byte in the ephemeral key, the nonce and the signature */
    for (std::size_t pos : {std::size_t{6}, std::size_t{40}, std::size_t{120}}) {
      esc::ClientHandshake hs(unhex(vec::kClientRandom));
      std::string bad = m2;
      bad[pos] = static_cast<char>(bad[pos] ^ 0x40);
      err.clear();
      CHECK(!hs.on_m2(bad, spk, err));
      CHECK(!err.empty());
    }
  }
  {
    esc::ClientHandshake hs(unhex(vec::kClientRandom));
    CHECK(!hs.on_m2(m2.substr(0, esc::kM2Len - 1), spk, err));
    CHECK(!hs.on_m2(m2 + "x", spk, err));
    std::string version = m2;
    version[4] = 2;
    CHECK(!hs.on_m2(version, spk, err));
  }
  {
    /* M2 of another session: the transcript hash differs */
    std::string other = unhex(vec::kClientRandom);
    other[50] = static_cast<char>(other[50] ^ 1);
    esc::ClientHandshake hs(other);
    CHECK(!hs.on_m2(m2, spk, err));
  }
  esc::ClientHandshake short_random(std::string(10, 'r'));
  CHECK(!short_random.ok());
}

TEST_CASE("esc: key text") {
  CHECK(!esc::parse_key("").has_value());
  CHECK(!esc::parse_key("ed25519:").has_value());
  CHECK(!esc::parse_key("rsa:0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc").has_value());
  CHECK(!esc::parse_key("ed25519:0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3h").has_value());
  CHECK(!esc::parse_key("ed25519:0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc0EqyMnQ").has_value());
  CHECK(esc::parse_key(" ed25519:0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=\n").has_value());
  CHECK_EQ(hex(esc::agent_id_bytes(vec::kAgentId).value_or("")), std::string(vec::kAgentId));
  CHECK(!esc::agent_id_bytes("0011").has_value());
  CHECK(!esc::agent_id_bytes("zz112233445566778899aabbccddeeff").has_value());
}

TEST_CASE("esc: link key file") {
  const std::string dir = temp_dir();
  const std::string path = fs::join(dir, "link.key");
  std::string err;
  auto a = esc::LinkKey::load_or_create(path, err);
  CHECK(a.has_value());
  struct stat st {};
  CHECK(::stat(path.c_str(), &st) == 0);
  CHECK_EQ(st.st_mode & 0777, static_cast<mode_t>(0600));
  CHECK_EQ(st.st_size, static_cast<off_t>(32));
  auto b = esc::LinkKey::load_or_create(path, err);
  CHECK(b.has_value());
  if (a && b) CHECK_EQ(a->text(), b->text());

  fs::write_file_atomic(path, "short", 0600);
  auto c = esc::LinkKey::load_or_create(path, err);
  CHECK(c.has_value());
  CHECK(fs::exists(path + ".bad"));
  if (a && c) CHECK(a->text() != c->text());
  auto d = esc::LinkKey::load_or_create(path, err);
  if (c && d) CHECK_EQ(c->text(), d->text());

  CHECK(!esc::LinkKey::load_or_create("/nonexistent-eclipse-dir/x/link.key", err).has_value());
  CHECK(!err.empty());
  remove_tree(dir);
}

/* ---- WebSocket ---- */

TEST_CASE("ws: url") {
  auto u = ws::parse_url("wss://soc.example.net/agent");
  CHECK(u.has_value());
  if (u) {
    CHECK_EQ(u->endpoint.host, std::string("soc.example.net"));
    CHECK_EQ(u->endpoint.port, std::string("443"));
    CHECK_EQ(u->path, std::string("/agent"));
    CHECK_EQ(u->str(), std::string("wss://soc.example.net/agent"));
  }
  u = ws::parse_url("wss://soc.example.net:8444");
  CHECK(u.has_value());
  if (u) {
    CHECK_EQ(u->endpoint.port, std::string("8444"));
    CHECK_EQ(u->path, std::string("/agent"));
    CHECK_EQ(u->authority, std::string("soc.example.net:8444"));
  }
  u = ws::parse_url("WSS://[2001:db8::1]/soc/agent?x=1");
  CHECK(u.has_value());
  if (u) {
    CHECK_EQ(u->endpoint.port, std::string("443"));
    CHECK_EQ(u->path, std::string("/soc/agent?x=1"));
  }
  CHECK(!ws::parse_url("ws://soc.example.net/agent").has_value());
  CHECK(!ws::parse_url("https://soc.example.net/agent").has_value());
  CHECK(!ws::parse_url("wss://").has_value());
  CHECK(!ws::parse_url("wss:///agent").has_value());
  CHECK(!ws::parse_url("wss://user@soc.example.net/agent").has_value());
  CHECK(!ws::parse_url("wss://soc.example.net/agent#frag").has_value());
  CHECK(!ws::parse_url("wss://soc example.net/agent").has_value());
  CHECK(!ws::parse_url("wss://soc.example.net:99999/agent").has_value());
}

TEST_CASE("ws: upgrade") {
  /* RFC 6455 section 1.3 */
  CHECK_EQ(ws::accept_value("dGhlIHNhbXBsZSBub25jZQ=="), std::string("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
  auto u = ws::parse_url("wss://soc.example.net/agent");
  CHECK(u.has_value());
  if (u) {
    const std::string req = ws::upgrade_request(*u, "dGhlIHNhbXBsZSBub25jZQ==");
    CHECK(req.rfind("GET /agent HTTP/1.1\r\n", 0) == 0);
    CHECK(req.find("Host: soc.example.net\r\n") != std::string::npos);
    CHECK(req.find("Sec-WebSocket-Protocol: eclipse-esc.1\r\n") != std::string::npos);
    CHECK(req.find("Sec-WebSocket-Version: 13\r\n") != std::string::npos);
    CHECK(req.size() >= 4 && req.substr(req.size() - 4) == "\r\n\r\n");
  }

  const std::string key = "dGhlIHNhbXBsZSBub25jZQ==";
  const std::string good =
      "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n"
      "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: eclipse-esc.1\r\n\r\n";
  std::string err;
  CHECK_EQ(ws::head_end(good + "\x82"), good.size());
  CHECK_EQ(ws::head_end("HTTP/1.1 101 x\r\n"), std::string::npos);
  CHECK(ws::check_upgrade_response(good, key, err));

  auto refused = [&](const std::string& head) {
    std::string e;
    bool ok = ws::check_upgrade_response(head, key, e);
    return !ok && !e.empty();
  };
  CHECK(refused("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"));
  CHECK(refused("garbage"));
  CHECK(refused("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\nSec-WebSocket-Protocol: eclipse-esc.1\r\n\r\n"));
  CHECK(refused("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"));
  CHECK(refused("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: eclipse-esc.1\r\n"
                "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"));
  CHECK(refused("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: eclipse-esc.1\r\n\r\n"));
}

TEST_CASE("ws: client frames are masked") {
  const unsigned char mask[4] = {0x37, 0xfa, 0x21, 0x3d};
  /* RFC 6455 section 5.7: a masked "Hello" */
  const std::string f = ws::encode_frame(ws::kOpText, "Hello", mask);
  CHECK_EQ(hex(f), std::string("818537fa213d7f9f4d5158"));
  const std::string big = ws::encode_frame(ws::kOpBinary, std::string(300, 'a'), mask);
  CHECK_EQ(big.size(), std::size_t{2 + 2 + 4 + 300});
  CHECK_EQ(hex(big.substr(0, 4)), std::string("82fe012c"));
  const std::string huge = ws::encode_frame(ws::kOpBinary, std::string(70000, 'a'), mask);
  CHECK_EQ(huge.size(), std::size_t{2 + 8 + 4 + 70000});
  CHECK_EQ(ws::close_code(ws::close_payload(ws::kCloseTooBig, "big")), ws::kCloseTooBig);
  CHECK_EQ(ws::close_code(""), ws::kCloseNoStatus);
  CHECK_EQ(ws::close_payload(1000).size(), std::size_t{2});
}

TEST_CASE("ws: reader joins fragments and passes control frames") {
  ws::Reader r;
  const std::string in = server_frame(false, ws::kOpBinary, "abc") + server_frame(true, ws::kOpPing, "p") +
                         server_frame(false, ws::kOpCont, "def") + server_frame(true, ws::kOpCont, "gh") +
                         server_frame(true, ws::kOpBinary, std::string(200, 'z')) +
                         server_frame(true, ws::kOpClose, ws::close_payload(1000));
  /* byte by byte, so every partial header is seen */
  std::vector<ws::Message> got;
  for (char c : in) {
    r.feed(&c, 1);
    ws::Message m;
    while (r.next(m) == ws::Reader::Status::Message) got.push_back(m);
  }
  CHECK_EQ(got.size(), std::size_t{4});
  if (got.size() == 4) {
    CHECK_EQ(static_cast<int>(got[0].opcode), static_cast<int>(ws::kOpPing));
    CHECK_EQ(got[0].payload, std::string("p"));
    CHECK_EQ(static_cast<int>(got[1].opcode), static_cast<int>(ws::kOpBinary));
    CHECK_EQ(got[1].payload, std::string("abcdefgh"));
    CHECK_EQ(got[2].payload.size(), std::size_t{200});
    CHECK_EQ(static_cast<int>(got[3].opcode), static_cast<int>(ws::kOpClose));
    CHECK_EQ(ws::close_code(got[3].payload), ws::kCloseNormal);
  }
  CHECK_EQ(r.buffered(), std::size_t{0});

  ws::Reader whole;
  whole.feed(in.data(), in.size());
  ws::Message m;
  int n = 0;
  while (whole.next(m) == ws::Reader::Status::Message) ++n;
  CHECK_EQ(n, 4);
}

namespace {

std::uint16_t reader_error(const std::string& in) {
  ws::Reader r;
  r.feed(in.data(), in.size());
  ws::Message m;
  ws::Reader::Status st;
  while ((st = r.next(m)) == ws::Reader::Status::Message) {
  }
  if (st != ws::Reader::Status::Error) return 0;
  /* sticky */
  if (r.next(m) != ws::Reader::Status::Error) return 1;
  return r.error_code();
}

}

TEST_CASE("ws: reader errors") {
  CHECK_EQ(reader_error(server_frame(true, ws::kOpBinary, "ok")), std::uint16_t{0});
  CHECK_EQ(reader_error(server_frame(true, ws::kOpText, "hi")), ws::kCloseProtocol);
  /* masked server frame */
  std::string masked = server_frame(true, ws::kOpBinary, "abcd");
  masked[1] = static_cast<char>(masked[1] | 0x80);
  CHECK_EQ(reader_error(masked + "MASK"), ws::kCloseProtocol);
  /* RSV bit */
  std::string rsv = server_frame(true, ws::kOpBinary, "a");
  rsv[0] = static_cast<char>(rsv[0] | 0x40);
  CHECK_EQ(reader_error(rsv), ws::kCloseProtocol);
  /* unknown opcode, fragmented ping, long ping, stray continuation, new message in a message */
  CHECK_EQ(reader_error(server_frame(true, 0x3, "a")), ws::kCloseProtocol);
  CHECK_EQ(reader_error(server_frame(false, ws::kOpPing, "a")), ws::kCloseProtocol);
  CHECK_EQ(reader_error(server_frame(true, ws::kOpPing, std::string(126, 'a'))), ws::kCloseProtocol);
  CHECK_EQ(reader_error(server_frame(true, ws::kOpCont, "a")), ws::kCloseProtocol);
  CHECK_EQ(reader_error(server_frame(false, ws::kOpBinary, "a") + server_frame(true, ws::kOpBinary, "b")),
           ws::kCloseProtocol);
  /* too big in one frame (refused from the header alone) and joined */
  std::string big_header = server_frame(true, ws::kOpBinary, std::string(ws::kMaxMessage + 1, 'a'));
  CHECK_EQ(reader_error(big_header.substr(0, 10)), ws::kCloseTooBig);
  CHECK_EQ(reader_error(server_frame(true, ws::kOpBinary, std::string(ws::kMaxMessage, 'a'))), std::uint16_t{0});
  CHECK_EQ(reader_error(server_frame(false, ws::kOpBinary, std::string(ws::kMaxMessage - 10, 'a')) +
                        server_frame(true, ws::kOpCont, std::string(11, 'a'))),
           ws::kCloseTooBig);
  /* a 64 bit length with the top bit set is a protocol error (RFC 6455 5.2) */
  std::string top = "\x82\x7f";
  top += std::string("\x80\x00\x00\x00\x00\x00\x00\x01", 8);
  CHECK_EQ(reader_error(top), ws::kCloseProtocol);
}

/* ---- link_key fields and config ---- */

TEST_CASE("enroll: link_key in responses") {
  const std::string pk = esc::parse_key(vec::kServerLinkKey).value_or("");
  auto k = enroll::response_link_key(std::string(R"({"status":"active","link_key":")") + vec::kServerLinkKey +
                                     "\"}");
  CHECK(k.has_value());
  CHECK_EQ(hex(k.value_or("")), hex(pk));
  CHECK_EQ(enroll::response_link_key(R"({"status":"active"})").value_or("x"), std::string(""));
  CHECK_EQ(enroll::response_link_key(R"({"link_key":null})").value_or("x"), std::string(""));
  CHECK_EQ(enroll::response_link_key(R"({"link_key":""})").value_or("x"), std::string(""));
  CHECK(!enroll::response_link_key(R"({"link_key":42})").has_value());
  CHECK(!enroll::response_link_key(R"({"link_key":"ed25519:short"})").has_value());
}

TEST_CASE("enroll: transport usable") {
  enroll::Identity id;
  CHECK(!enroll::transport_usable(id, enroll::Transport::Tls));
  CHECK(!enroll::transport_usable(id, enroll::Transport::Wss));
  id.has_server = true;
  CHECK(enroll::transport_usable(id, enroll::Transport::Tls));
  id.ws_url = "wss://soc.example.net/agent";
  id.server_link_key = esc::parse_key(vec::kServerLinkKey).value_or("");
  CHECK(!enroll::transport_usable(id, enroll::Transport::Wss));
  id.link_key = agent_key();
  CHECK(enroll::transport_usable(id, enroll::Transport::Wss));
  CHECK_EQ(std::string(enroll::transport_name(enroll::Transport::Wss)), std::string("wss"));
}

TEST_CASE("enroll: server key pinned in enrollment.json") {
  const std::string dir = temp_dir();
  enroll::Identity id;
  id.state_file = fs::join(dir, "enrollment.json");
  fs::write_file_atomic(id.state_file, R"({"server":"soc.example.net:8443","agent_id":")" +
                                           std::string(vec::kAgentId) + "\"}\n",
                        0600);
  std::string err;
  const std::string pk = esc::parse_key(vec::kServerLinkKey).value_or("");
  CHECK(!enroll::pin_server_key(id, "short", err));
  CHECK(enroll::pin_server_key(id, pk, err));
  CHECK_EQ(hex(id.server_link_key), hex(pk));
  auto text = fs::read_file(id.state_file);
  CHECK(text && text->find(vec::kServerLinkKey) != std::string::npos);
  CHECK(text && text->find(vec::kAgentId) != std::string::npos);
  remove_tree(dir);
}

TEST_CASE("enroll: wss transport written to the config") {
  const std::string dir = temp_dir();
  const std::string path = fs::join(dir, "agent.conf");
  fs::write_file_atomic(path, "/* old */ {\"log_level\": \"debug\", \"transport\": \"tls\"}\n", 0640);
  std::string err;
  CHECK(enroll::set_config_transport(path, "wss", "wss://soc.example.net/agent", err));
  auto text = fs::read_file(path);
  CHECK(text.has_value());
  if (text) {
    Config c = parse_config(*text);
    CHECK_EQ(c.transport, std::string("wss"));
    CHECK_EQ(c.ws_url, std::string("wss://soc.example.net/agent"));
    CHECK_EQ(c.log_level, std::string("debug"));
  }
  CHECK(fs::exists(path + ".bak"));
  CHECK(!enroll::set_config_transport(path, "wss", "ws://plain.example.net/agent", err));
  CHECK(!err.empty());
  fs::write_file_atomic(path, "[1]", 0640);
  CHECK(!enroll::set_config_transport(path, "wss", "wss://soc.example.net/agent", err));
  /* no config yet */
  const std::string fresh = fs::join(dir, "fresh.conf");
  CHECK(enroll::set_config_transport(fresh, "auto", "wss://soc.example.net:8444/x", err));
  CHECK(!fs::exists(fresh + ".bak"));
  auto fresh_text = fs::read_file(fresh);
  CHECK(fresh_text && parse_config(*fresh_text).transport == "auto");
  CHECK(!enroll::set_config_transport(fresh, "tls", "wss://soc.example.net/agent", err));
  remove_tree(dir);
}

TEST_CASE("enroll: --transport flag combinations") {
  using enroll::Transport;
  auto order = [](const char* transport, const char* server, const char* ws_url, const char* key) {
    enroll::Options o;
    o.transport = transport;
    o.server = server;
    o.ws_url = ws_url;
    o.server_key = key;
    std::string err;
    auto r = enroll::enroll_order(o, err);
    CHECK(r.empty() != err.empty());
    return r;
  };
  const char* s = "soc.example.net:8443";
  const char* w = "wss://soc.example.net/agent";
  const char* k = vec::kServerLinkKey;
  using V = std::vector<Transport>;
  CHECK(order("", s, "", "") == V{Transport::Tls});
  CHECK(order("", s, "", k) == V{Transport::Tls});
  CHECK(order("", "", w, k) == V{Transport::Wss});
  CHECK(order("", "", w, "").empty());
  CHECK(order("", s, w, k).empty());
  CHECK(order("", "", "", "").empty());
  CHECK(order("tls", s, "", "") == V{Transport::Tls});
  CHECK(order("tls", s, w, k) == V{Transport::Tls});
  CHECK(order("tls", s, w, "") == V{Transport::Tls});
  CHECK(order("tls", "", w, k).empty());
  CHECK(order("wss", "", w, k) == V{Transport::Wss});
  CHECK(order("wss", s, w, k).empty());
  CHECK(order("wss", "", w, "").empty());
  CHECK((order("auto", s, w, k) == V{Transport::Tls, Transport::Wss}));
  CHECK(order("auto", s, w, "").empty());
  CHECK(order("auto", s, "", k).empty());
  CHECK(order("auto", "", w, k).empty());
  CHECK(order("quic", s, w, k).empty());
}

TEST_CASE("config: transport keys") {
  Config c = parse_config("{}");
  CHECK_EQ(c.transport, std::string("tls"));
  CHECK_EQ(c.ws_url, std::string(""));
  c = parse_config(R"({"transport":"auto","ws_url":"wss://soc.example.net/agent","ws_ca_file":"/etc/ssl/ca.pem"})");
  CHECK_EQ(c.transport, std::string("auto"));
  CHECK_EQ(c.ws_url, std::string("wss://soc.example.net/agent"));
  CHECK_EQ(c.ws_ca_file, std::string("/etc/ssl/ca.pem"));
  CHECK_EQ(parse_config(R"({"transport":"wss"})").transport, std::string("wss"));
  CHECK_THROWS(parse_config(R"({"transport":"quic"})"));
  CHECK_THROWS(parse_config(R"({"ws_url":"ws://soc.example.net/agent"})"));
  CHECK_THROWS(parse_config(R"({"ws_url":"https://soc.example.net/agent"})"));
  CHECK_THROWS(parse_config(R"({"ws_ca_file":"ca.pem"})"));
}
