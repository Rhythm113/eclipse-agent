/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Privilege separation stage 1 (PLAN 14.23): command envelopes, the
 * command key, the ledger, the broker channel and its allowlists.
 */

#include <sodium.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <string>

#include <nlohmann/json.hpp>

#include "check.hpp"
#include "core/fsutil.hpp"
#include "privsep/channel.hpp"
#include "privsep/envelope.hpp"
#include "privsep/netproc.hpp"
#include "privsep/sandbox.hpp"
#include "transport/esc.hpp"
#include "transport/frame.hpp"

using namespace eclipse;
using namespace eclipse::privsep;
using nlohmann::json;

namespace {

const std::string kAgent = "0123456789abcdef0123456789abcdef";
constexpr std::int64_t kNow = 1800000000;

struct Keys {
  std::string pk, sk;
  Keys() {
    CHECK(sodium_init() >= 0);
    unsigned char p[crypto_sign_PUBLICKEYBYTES], s[crypto_sign_SECRETKEYBYTES];
    crypto_sign_keypair(p, s);
    pk.assign(reinterpret_cast<char*>(p), sizeof p);
    sk.assign(reinterpret_cast<char*>(s), sizeof s);
  }
  std::string sign(const std::string& msg) const {
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                         reinterpret_cast<const unsigned char*>(sk.data()));
    return std::string(reinterpret_cast<char*>(sig), sizeof sig);
  }
};

json command(const Keys& k, const std::string& agent, const std::string& id, const std::string& name,
             const std::string& args, std::int64_t iat, std::int64_t exp) {
  const std::string blob = envelope_bytes(agent, id, name, args, iat, exp);
  return {{"id", id},
          {"name", name},
          {"args", json::parse(args)},
          {"env", b64_encode(blob)},
          {"sig", b64_encode(k.sign(blob))}};
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-privsep-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  CHECK(d != nullptr);
  return d ? d : "/tmp";
}

}

TEST_CASE("privsep: a signed command checks and keeps its args") {
  Keys k;
  auto c = check_command(command(k, kAgent, "cmd-7", "edr.set", "{\"learning\":true}", kNow, kNow + 60), k.pk, kAgent,
                         kNow + 5);
  CHECK(c.verdict == Verdict::Ok);
  CHECK_EQ(c.env.id, std::string("cmd-7"));
  CHECK_EQ(c.env.name, std::string("edr.set"));
  CHECK(c.env.args.value("learning", false));
}

TEST_CASE("privsep: the args come from the envelope, not the outer fields") {
  Keys k;
  json cmd = command(k, kAgent, "cmd-1", "net.block", "{\"address\":\"10.0.0.1\"}", kNow, kNow + 60);
  cmd["args"] = {{"address", "0.0.0.0/0"}};
  auto c = check_command(cmd, k.pk, kAgent, kNow);
  CHECK(c.verdict == Verdict::Ok);
  CHECK_EQ(c.env.args.value("address", std::string()), std::string("10.0.0.1"));
}

TEST_CASE("privsep: refusals") {
  Keys k, other;
  const std::string args = "{}";
  json ok = command(k, kAgent, "a", "edr.set", args, kNow, kNow + 60);

  json unsigned_cmd = {{"id", "a"}, {"name", "edr.set"}, {"args", json::object()}};
  CHECK(check_command(unsigned_cmd, k.pk, kAgent, kNow).verdict == Verdict::Unsigned);
  CHECK(check_command(unsigned_cmd, "", kAgent, kNow).verdict == Verdict::NoKey);
  CHECK(check_command(ok, "", kAgent, kNow).verdict == Verdict::NoKey);
  CHECK(check_command(ok, other.pk, kAgent, kNow).verdict == Verdict::BadSignature);

  json tampered = ok;
  tampered["env"] = b64_encode(envelope_bytes(kAgent, "a", "edr.set", "{\"learning\":false}", kNow, kNow + 60));
  CHECK(check_command(tampered, k.pk, kAgent, kNow).verdict == Verdict::BadSignature);

  CHECK(check_command(command(k, "ffffffffffffffffffffffffffffffff", "a", "edr.set", args, kNow, kNow + 60), k.pk,
                      kAgent, kNow)
            .verdict == Verdict::OtherAgent);
  json renamed = ok;
  renamed["name"] = "host.list";
  CHECK(check_command(renamed, k.pk, kAgent, kNow).verdict == Verdict::NameMismatch);
  CHECK(check_command(command(k, kAgent, "a", "edr.set", args, kNow, kNow + 301), k.pk, kAgent, kNow).verdict ==
        Verdict::TooLong);
  CHECK(check_command(command(k, kAgent, "a", "edr.set", args, kNow, kNow - 1), k.pk, kAgent, kNow).verdict ==
        Verdict::TooLong);
  CHECK(check_command(ok, k.pk, kAgent, kNow + 60 + kSkewSec + 1).verdict == Verdict::Expired);
  CHECK(check_command(ok, k.pk, kAgent, kNow + 60 + kSkewSec).verdict == Verdict::Ok);
  CHECK(check_command(ok, k.pk, kAgent, kNow - kSkewSec - 1).verdict == Verdict::Future);

  json bad_b64 = ok;
  bad_b64["sig"] = "***";
  CHECK(check_command(bad_b64, k.pk, kAgent, kNow).verdict == Verdict::Malformed);
}

TEST_CASE("privsep: envelope layout") {
  CHECK(parse_envelope(envelope_bytes(kAgent, "id", "n", "{}", 1, 2)).has_value());
  CHECK(!parse_envelope(envelope_bytes(kAgent, "id", "n", "[]", 1, 2)).has_value());
  CHECK(!parse_envelope(envelope_bytes(kAgent, "", "n", "{}", 1, 2)).has_value());
  CHECK(!parse_envelope(envelope_bytes(kAgent, "id", "n", "{}", 1, 2) + std::string(1, '\0')).has_value());
  std::string wrong = envelope_bytes(kAgent, "id", "n", "{}", 1, 2);
  wrong[0] = 'X';
  CHECK(!parse_envelope(wrong).has_value());
  CHECK(!parse_envelope(std::string("eclipse/cmd/v1\0a\0b\0c\0{}\0-1\0", 27) + "5").has_value());
  CHECK(!parse_envelope("").has_value());
}

TEST_CASE("privsep: only host.list goes unsigned") {
  CHECK(!needs_signature("host.list"));
  for (const char* n : {"ssh.kill", "tcp.kill", "net.block", "net.unblock", "php.kill", "webshell.delete",
                        "pkg.update", "master.set", "edr.set", "dns.set", "cmd.set", "syslog.set", "memf.set",
                        "load.set", "db.set", "db.discover", "unknown.thing"}) {
    CHECK(needs_signature(n));
  }
}

TEST_CASE("privsep: command key pinned only when the link key signed it") {
  Keys link, cmdkey, rogue;
  const std::string text = esc::format_key(cmdkey.pk);
  const std::string sig = b64_encode(link.sign(command_key_message(cmdkey.pk)));
  CHECK(check_command_key(link.pk, cmdkey.pk, sig));
  CHECK(!check_command_key(rogue.pk, cmdkey.pk, sig));
  CHECK(!check_command_key(link.pk, rogue.pk, sig));

  const std::string dir = temp_dir();
  KeyStore ks(dir + "/broker/keys.json");
  std::string why;
  CHECK(!ks.offer(link.pk, text, b64_encode(rogue.sign(command_key_message(cmdkey.pk))), why));
  CHECK(ks.key().empty());
  CHECK(!ks.offer("", text, sig, why));
  CHECK(ks.offer(link.pk, text, sig, why));
  CHECK(ks.key() == cmdkey.pk);
  KeyStore again(dir + "/broker/keys.json");
  again.load(link.pk);
  CHECK(again.key() == cmdkey.pk);
  /* A key signed by another link key is not kept on load. */
  KeyStore other(dir + "/broker/keys.json");
  other.load(rogue.pk);
  CHECK(other.key().empty());
  /* Rotation: a new key signed by the same link key replaces it. */
  Keys next;
  CHECK(ks.offer(link.pk, esc::format_key(next.pk), b64_encode(link.sign(command_key_message(next.pk))), why));
  CHECK(ks.key() == next.pk);
  /* From enroll the key is taken as written. */
  KeyStore en(dir + "/broker/enroll.json");
  std::string err;
  CHECK(en.store_from_enroll(text, "", err));
  KeyStore en2(dir + "/broker/enroll.json");
  en2.load(link.pk);
  CHECK(en2.key() == cmdkey.pk);
  std::system(("rm -rf " + dir).c_str());
}

TEST_CASE("privsep: ledger keeps results and forgets old ids") {
  const std::string dir = temp_dir();
  Ledger l(dir + "/ledger.json");
  l.load(kNow);
  CHECK(!l.find("cmd-1").has_value());
  l.record("cmd-1", "", kNow + 400, kNow);
  CHECK(l.find("cmd-1").has_value());
  CHECK(l.find("cmd-1")->empty());
  l.record("cmd-1", "{\"id\":\"cmd-1\",\"ok\":true}", 0, kNow);
  l.flush();
  Ledger back(dir + "/ledger.json");
  back.load(kNow + 10);
  CHECK_EQ(back.find("cmd-1").value_or("missing"), std::string("{\"id\":\"cmd-1\",\"ok\":true}"));
  Ledger late(dir + "/ledger.json");
  late.load(kNow + kLedgerKeepSec + 1);
  CHECK(!late.find("cmd-1").has_value());
  for (std::size_t i = 0; i < kLedgerMax + 10; ++i) l.record("x" + std::to_string(i), "r", 0, kNow);
  CHECK(l.size() <= kLedgerMax);
  std::system(("rm -rf " + dir).c_str());
}

TEST_CASE("privsep: batch payloads") {
  bool ev = false;
  int top = 0;
  std::uint64_t count = 0;
  std::string arr;
  CHECK(parse_batch(batch_payload(true, 7, 2, "[{},{}]"), ev, top, count, arr));
  CHECK(ev);
  CHECK_EQ(top, 7);
  CHECK_EQ(count, 2u);
  CHECK_EQ(arr, std::string("[{},{}]"));
  CHECK(parse_batch(batch_payload(false, -1, 1, "[1]"), ev, top, count, arr));
  CHECK(!ev);
  CHECK(!parse_batch("x 1 1\n[]", ev, top, count, arr));
  CHECK(!parse_batch("e 99 1\n[]", ev, top, count, arr));
  CHECK(!parse_batch("e 1 0\n[]", ev, top, count, arr));
  CHECK(!parse_batch("e 1 1\n{}", ev, top, count, arr));
  CHECK(!parse_batch("e 1 1", ev, top, count, arr));
  CHECK(!parse_batch("e 1x 1\n[]", ev, top, count, arr));
}

TEST_CASE("privsep: each side forwards only its own frame types") {
  using proto::Type;
  auto t = [](Type x) { return static_cast<std::uint8_t>(x); };
  CHECK(forward_to_server_ok(proto::kChanTelemetry, t(Type::Inventory)));
  CHECK(forward_to_server_ok(proto::kChanControl, t(Type::CommandResult)));
  CHECK(forward_to_server_ok(5, t(Type::ChanData)));
  CHECK(!forward_to_server_ok(proto::kChanTelemetry, t(Type::ChanData)));
  CHECK(!forward_to_server_ok(proto::kChanControl, t(Type::Hello)));
  CHECK(!forward_to_server_ok(proto::kChanControl, t(Type::Forget)));
  CHECK(!forward_to_server_ok(proto::kChanTelemetry, t(Type::Events)));
  CHECK(forward_to_broker_ok(proto::kChanControl, t(Type::Command)));
  CHECK(forward_to_broker_ok(proto::kChanTelemetry, t(Type::BundleAck)));
  CHECK(!forward_to_broker_ok(proto::kChanTelemetry, t(Type::Command)));
  CHECK(!forward_to_broker_ok(proto::kChanControl, t(Type::HelloAck)));
  CHECK(!forward_to_broker_ok(proto::kChanControl, 0x80));
}

TEST_CASE("privsep: channel round trip over a socketpair") {
  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
  Channel a(sv[0]), b(sv[1]);
  CHECK(a.send(Msg::Config, "{\"x\":1}"));
  CHECK(a.send(proto::kChanControl, static_cast<std::uint8_t>(proto::Type::CommandResult), "{}"));
  CHECK(a.flush_blocking(1000));
  proto::Frame f;
  CHECK(b.recv_blocking(f, 1000));
  CHECK_EQ(static_cast<int>(f.type), 0x80);
  CHECK_EQ(f.payload, std::string("{\"x\":1}"));
  CHECK(b.recv_blocking(f, 1000));
  CHECK_EQ(static_cast<int>(f.type), static_cast<int>(proto::Type::CommandResult));
  CHECK(!a.send(Msg::Batch, std::string(proto::kMaxPayload + 1, 'x')));
}

TEST_CASE("privsep: accounts come from /etc/passwd") {
  auto root = find_account("root");
  CHECK(root.has_value());
  if (root) CHECK_EQ(root->uid, 0u);
  CHECK(!find_account("no-such-user-eclipse-test").has_value());
  CHECK(!find_account("").has_value());
}
