/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Frame codec tests, mirroring server/internal/proto/frame_test.go.
 */

#include "check.hpp"
#include "transport/frame.hpp"

using namespace eclipse::proto;

TEST_CASE("frame: encode layout") {
  std::string f = encode(kChanTelemetry, Type::Metrics, "{}");
  CHECK_EQ(f.size(), kHeaderSize + 2);
  CHECK_EQ(static_cast<int>(static_cast<unsigned char>(f[3])), 5);
  CHECK_EQ(static_cast<int>(f[0]), 0);
  CHECK_EQ(static_cast<int>(f[5]), 1);
  CHECK_EQ(static_cast<int>(static_cast<unsigned char>(f[6])), 0x21);
  CHECK_EQ(f.substr(7), std::string("{}"));
}

TEST_CASE("frame: round trip byte by byte") {
  std::string a = encode(kChanControl, Type::Hello, "{\"protocol\":1}");
  std::string b = encode(kChanTelemetry, Type::Ack, "{\"seq\":7}");
  std::string all = a + b;
  FrameReader r;
  Frame f;
  std::vector<Frame> got;
  for (char c : all) {
    r.feed(&c, 1);
    while (r.next(f) == FrameReader::Status::Ok) got.push_back(f);
  }
  CHECK_EQ(got.size(), 2u);
  if (got.size() == 2) {
    CHECK_EQ(got[0].type, static_cast<std::uint8_t>(Type::Hello));
    CHECK_EQ(got[0].payload, std::string("{\"protocol\":1}"));
    CHECK_EQ(got[1].channel, kChanTelemetry);
    CHECK_EQ(got[1].payload, std::string("{\"seq\":7}"));
  }
  CHECK_EQ(r.buffered(), 0u);
}

TEST_CASE("frame: empty payload allowed") {
  FrameReader r;
  std::string e = encode(kChanControl, Type::Heartbeat, "");
  r.feed(e.data(), e.size());
  Frame f;
  CHECK(r.next(f) == FrameReader::Status::Ok);
  CHECK(f.payload.empty());
}

TEST_CASE("frame: rejects short and oversize lengths, sticky") {
  for (std::uint32_t len : {0u, 2u, kMaxLength + 1, 0xFFFFFFFFu}) {
    FrameReader r;
    char hdr[4] = {static_cast<char>(len >> 24), static_cast<char>(len >> 16), static_cast<char>(len >> 8),
                   static_cast<char>(len)};
    r.feed(hdr, 4);
    Frame f;
    CHECK(r.next(f) == FrameReader::Status::Error);
    std::string ok = encode(kChanControl, Type::Heartbeat, "{}");
    r.feed(ok.data(), ok.size());
    CHECK(r.next(f) == FrameReader::Status::Error);
  }
}

TEST_CASE("frame: max payload accepted, larger refused") {
  std::string big(kMaxPayload, 'x');
  std::string f = encode(kChanTelemetry, Type::Events, big);
  FrameReader r;
  r.feed(f.data(), f.size());
  Frame out;
  CHECK(r.next(out) == FrameReader::Status::Ok);
  CHECK_EQ(out.payload.size(), static_cast<std::size_t>(kMaxPayload));
  big.push_back('y');
  CHECK_THROWS(encode(kChanTelemetry, Type::Events, big));
}
