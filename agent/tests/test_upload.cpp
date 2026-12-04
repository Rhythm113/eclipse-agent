/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for the forensic bundle upload (D213) and the memf.set control
 * (D214): file names, the BUNDLE payload, the offer and chunk exchange,
 * the rename after upload, the retry of a bundle the server does not
 * expect, the ack timeout, and the stored mode and egress choice.
 */

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <string>

#include "check.hpp"
#include "core/fsutil.hpp"
#include "memf/control.hpp"
#include "transport/upload.hpp"

using namespace eclipse;
using nlohmann::json;

namespace {

std::string up_temp_dir() {
  char tmpl[] = "/tmp/eclipse-upload-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

void up_rm_tree(const std::string& dir) {
  if (DIR* d = ::opendir(dir.c_str())) {
    while (dirent* e = ::readdir(d)) {
      const std::string n = e->d_name;
      if (n == "." || n == "..") continue;
      ::unlink((dir + "/" + n).c_str());
    }
    ::closedir(d);
  }
  ::rmdir(dir.c_str());
}

json header_of(const std::string& payload, std::string& data) {
  json h;
  std::string_view d;
  CHECK(transport::decode_bundle(payload, h, d));
  data.assign(d.data(), d.size());
  return h;
}

}

TEST_CASE("upload: file names") {
  std::string id, ext;
  CHECK(transport::upload_name("1764400000000-1234-7.emfb", id, ext));
  CHECK_EQ(id, std::string("1764400000000-1234-7"));
  CHECK_EQ(ext, std::string("emfb"));
  CHECK(transport::upload_name("1764400000000-1-0.exe", id, ext));
  CHECK(!transport::upload_name("1764400000000-1234-7.up.emfb", id, ext));
  CHECK(!transport::upload_name("1764400000000-1234-7.skip.exe", id, ext));
  CHECK(!transport::upload_name("1764400000000-1234-7.emfb.tmp", id, ext));
  CHECK(!transport::upload_name("176440000000-1234-7.emfb", id, ext));
  CHECK(!transport::upload_name("1764400000000-1234-12345678.emfb", id, ext));
  CHECK(!transport::upload_name("1764400000000--7.emfb", id, ext));
  CHECK(!transport::upload_name("1764400000000-12a4-7.emfb", id, ext));
}

TEST_CASE("upload: payload round trip") {
  const std::string p = transport::encode_bundle(json{{"id", "x"}, {"offset", 5}}, std::string("\x00\x01zz", 4));
  json h;
  std::string_view d;
  CHECK(transport::decode_bundle(p, h, d));
  CHECK_EQ(h["id"].get<std::string>(), std::string("x"));
  CHECK_EQ(d.size(), std::size_t{4});
  CHECK(!transport::decode_bundle(std::string("\x00", 1), h, d));
  CHECK(!transport::decode_bundle(std::string("\x00\x09{}", 4), h, d));
}

TEST_CASE("upload: offer, chunks, rename") {
  const std::string dir = up_temp_dir();
  const std::string body(300u << 10, 'A');
  fs::write_file_atomic(dir + "/1764400000000-10-1.emfb", body, 0600);
  fs::write_file_atomic(dir + "/1764400000000-10-1.up.emfb", "old", 0600);
  transport::BundleUploader u(dir);

  /* Paused under load. */
  CHECK(!u.next(1000, 2));

  auto p = u.next(1000, 0);
  CHECK(p.has_value());
  std::string data;
  json h = header_of(*p, data);
  CHECK_EQ(h["id"].get<std::string>(), std::string("1764400000000-10-1"));
  CHECK_EQ(h["size"].get<std::uint64_t>(), std::uint64_t{300u << 10});
  CHECK(data.empty()); /* the offer */
  CHECK(!u.next(1001, 0)); /* waits for the answer */

  u.on_ack({{"id", "1764400000000-10-1"}, {"ext", "emfb"}, {"next_offset", 0}}, 1002);
  p = u.next(1003, 0);
  h = header_of(*p, data);
  CHECK_EQ(h["offset"].get<std::uint64_t>(), std::uint64_t{0});
  CHECK_EQ(data.size(), std::size_t{256u << 10});

  /* An ack for some other file is ignored. */
  u.on_ack({{"id", "1764400000000-99-1"}, {"ext", "emfb"}, {"next_offset", 1}}, 1004);
  CHECK(!u.next(1004, 0));

  u.on_ack({{"id", "1764400000000-10-1"}, {"ext", "emfb"}, {"next_offset", 256u << 10}}, 1005);
  p = u.next(1006, 0);
  h = header_of(*p, data);
  CHECK_EQ(h["offset"].get<std::uint64_t>(), std::uint64_t{256u << 10});
  CHECK_EQ(data.size(), std::size_t{44u << 10});
  u.on_ack({{"id", "1764400000000-10-1"}, {"ext", "emfb"}, {"next_offset", 300u << 10}, {"done", true}}, 1007);
  CHECK_EQ(u.stats().uploaded, std::uint64_t{1});
  CHECK(fs::exists(dir + "/1764400000000-10-1.up.emfb"));
  CHECK(!fs::exists(dir + "/1764400000000-10-1.emfb"));
  CHECK(!u.next(1008, 0)); /* nothing left */
  up_rm_tree(dir);
}

TEST_CASE("upload: have, unknown, timeout") {
  const std::string dir = up_temp_dir();
  fs::write_file_atomic(dir + "/1764400000000-10-1.exe", "ELF", 0600);
  fs::write_file_atomic(dir + "/1764400000001-10-2.emfb", "EMFB", 0600);
  transport::BundleUploader u(dir);

  auto p = u.next(0, 0);
  std::string data;
  json h = header_of(*p, data);
  CHECK_EQ(h["ext"].get<std::string>(), std::string("exe"));
  u.on_ack({{"id", "1764400000000-10-1"}, {"ext", "exe"}, {"have", true}}, 1);
  CHECK_EQ(u.stats().had, std::uint64_t{1});
  CHECK(fs::exists(dir + "/1764400000000-10-1.up.exe"));

  p = u.next(2, 0);
  h = header_of(*p, data);
  CHECK_EQ(h["id"].get<std::string>(), std::string("1764400000001-10-2"));
  u.on_ack({{"id", "1764400000001-10-2"}, {"ext", "emfb"}, {"error", "unknown"}}, 3);
  /* Not offered again before the retry time. */
  CHECK(!u.next(20000, 0));
  p = u.next(3 + transport::upload_limits::kRetryMs + 1, 0);
  CHECK(p.has_value());

  /* No answer: after 60 s the file starts over with a new offer. */
  const std::int64_t t = 3 + transport::upload_limits::kRetryMs + 1;
  CHECK(!u.next(t + 1000, 0));
  p = u.next(t + transport::upload_limits::kAckTimeoutMs + 1, 0);
  h = header_of(*p, data);
  CHECK(data.empty());

  /* Given up 30 minutes after the first refusal. */
  u.on_ack({{"id", "1764400000001-10-2"}, {"ext", "emfb"}, {"error", "unknown"}},
           3 + transport::upload_limits::kGiveUpMs);
  CHECK_EQ(u.stats().given_up, std::uint64_t{1});
  CHECK(fs::exists(dir + "/1764400000001-10-2.skip.emfb"));
  up_rm_tree(dir);
}

TEST_CASE("memf control: apply, store, load") {
  const std::string dir = up_temp_dir();
  const std::string path = dir + "/memf-control.json";
  memf::Control c(path);
  c.load();
  CHECK(!c.get().mode.has_value());
  std::string err;
  auto st = c.apply({{"mode", "enforce"}, {"egress", {"nginx 10.0.0.0/8 443,5432", "php-fpm api.example.com"}}}, err);
  CHECK(err.empty());
  CHECK_EQ(st["mode"].get<std::string>(), std::string("enforce"));
  CHECK_EQ(c.generation(), std::uint64_t{1});

  memf::Control d(path);
  d.load();
  const memf::Control::Settings got = d.get();
  CHECK_EQ(*got.mode, std::string("enforce"));
  CHECK_EQ(got.egress->size(), std::size_t{2});

  CHECK(c.apply({{"mode", "loud"}}, err).is_null());
  CHECK(!err.empty());
  err.clear();
  CHECK(c.apply({{"egress", {"nginx"}}}, err).is_null());
  err.clear();
  CHECK(c.apply({{"egress", {"nginx 1.2.3.4 99999"}}}, err).is_null());
  err.clear();
  CHECK(c.apply({{"egress", {"nginx 1.2.3.4 1,2,3,4,5,6,7,8,9"}}}, err).is_null());
  err.clear();
  st = c.apply({{"mode", "config"}, {"egress", "config"}}, err);
  CHECK(err.empty());
  CHECK(!c.get().mode.has_value());
  CHECK(!c.get().egress.has_value());
  up_rm_tree(dir);
}
