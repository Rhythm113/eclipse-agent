/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Privilege separation stage 1 (PLAN 14.23): command envelopes, the
 * command key, the ledger, the broker channel and its allowlists. Stage 2
 * (14.23.2): the ring buffer walk, the bpf request checker, the bpf
 * channel's fd passing and the JSON of the probe types.
 */

#include <sodium.h>
#include <linux/audit.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <system_error>
#include <cstring>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "check.hpp"
#include "core/fsutil.hpp"
#include "privsep/bpfproc.hpp"
#include "privsep/bpfwire.hpp"
#include "privsep/channel.hpp"
#include "privsep/collecthost.hpp"
#include "privsep/collectproc.hpp"
#include "privsep/collectwire.hpp"
#include "privsep/runtable.hpp"
#include "collectors/audit.hpp"
#include "collectors/crash.hpp"
#include "collectors/packages.hpp"
#include "collectors/ssh.hpp"
#include "collectors/syslog.hpp"
#include "privsep/envelope.hpp"
#include "privsep/netproc.hpp"
#include "privsep/ringbuf.hpp"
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
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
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
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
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
  /* PLAN 14.23.3 (D318): the inventory and bundles come from collect,
     bundle acks go to it; the broker has neither. */
  CHECK(!forward_to_server_ok(proto::kChanTelemetry, t(Type::Inventory)));
  CHECK(!forward_to_server_ok(proto::kChanTelemetry, t(Type::Bundle)));
  CHECK(from_collect_ok(proto::kChanTelemetry, t(Type::Inventory)));
  CHECK(from_collect_ok(proto::kChanTelemetry, t(Type::Bundle)));
  CHECK(!from_collect_ok(proto::kChanControl, t(Type::CommandResult)));
  CHECK(!from_collect_ok(proto::kChanTelemetry, t(Type::Events)));
  CHECK(to_collect_ok(proto::kChanTelemetry, t(Type::BundleAck)));
  CHECK(!to_collect_ok(proto::kChanControl, t(Type::Command)));
  CHECK(forward_to_server_ok(proto::kChanControl, t(Type::CommandResult)));
  CHECK(forward_to_server_ok(5, t(Type::ChanData)));
  CHECK(!forward_to_server_ok(proto::kChanTelemetry, t(Type::ChanData)));
  CHECK(!forward_to_server_ok(proto::kChanControl, t(Type::Hello)));
  CHECK(!forward_to_server_ok(proto::kChanControl, t(Type::Forget)));
  CHECK(!forward_to_server_ok(proto::kChanTelemetry, t(Type::Events)));
  CHECK(forward_to_broker_ok(proto::kChanControl, t(Type::Command)));
  CHECK(!forward_to_broker_ok(proto::kChanTelemetry, t(Type::BundleAck)));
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

/* ---- stage 2 (PLAN 14.23.2) ---- */

namespace {

/* A ring of size bytes laid out twice, as the kernel maps it. */
struct FakeRing {
  std::uint64_t size;
  std::vector<std::uint64_t> words;
  std::uint64_t prod = 0;
  explicit FakeRing(std::uint64_t sz) : size(sz), words(static_cast<std::size_t>(2 * sz / 8), 0) {}
  std::uint8_t* mem() { return reinterpret_cast<std::uint8_t*>(words.data()); }
  /* Writes a record at prod (both copies), flags in the length word. */
  void put(const std::string& body, std::uint32_t flags = 0) {
    const std::uint64_t at = prod & (size - 1);
    const std::uint32_t len = static_cast<std::uint32_t>(body.size()) | flags;
    std::vector<std::uint8_t> rec(8 + body.size(), 0);
    std::memcpy(rec.data(), &len, 4);
    std::memcpy(rec.data() + 8, body.data(), body.size());
    for (std::size_t i = 0; i < rec.size(); ++i) {
      mem()[(at + i) % size] = rec[i];
      mem()[size + (at + i) % size] = rec[i];
    }
    prod += (8 + body.size() + 7) & ~std::uint64_t{7};
  }
};

std::vector<std::string> drain(FakeRing& r, std::uint64_t cons, WalkResult* out = nullptr) {
  std::vector<std::string> got;
  const auto res = walk(r.mem(), r.size, cons, r.prod, 1000,
                        [&](const void* p, std::size_t n) { got.emplace_back(static_cast<const char*>(p), n); });
  if (out) *out = res;
  return got;
}

}

TEST_CASE("privsep: the ring buffer walk hands on records and skips discarded ones") {
  FakeRing r(4096);
  r.put("alpha");
  r.put("dropped", kRingDiscardBit);
  r.put("beta-beta");
  WalkResult res;
  const auto got = drain(r, 0, &res);
  CHECK_EQ(got.size(), 2u);
  if (got.size() == 2) {
    CHECK_EQ(got[0], std::string("alpha"));
    CHECK_EQ(got[1], std::string("beta-beta"));
  }
  CHECK_EQ(res.cons, r.prod);
  CHECK(!res.bad);
}

TEST_CASE("privsep: the ring buffer walk stops at a record still being written") {
  FakeRing r(4096);
  r.put("done");
  const std::uint64_t busy_at = r.prod;
  r.put("writing", kRingBusyBit);
  WalkResult res;
  const auto got = drain(r, 0, &res);
  CHECK_EQ(got.size(), 1u);
  CHECK_EQ(res.cons, busy_at);
}

TEST_CASE("privsep: a record across the end of the ring reads as one") {
  FakeRing r(4096);
  r.prod = 4096 - 16;
  const std::string body(40, 'w');
  r.put(body);
  const auto got = drain(r, 4096 - 16);
  CHECK_EQ(got.size(), 1u);
  if (!got.empty()) CHECK_EQ(got[0], body);
}

TEST_CASE("privsep: lengths that do not fit stop the walk") {
  FakeRing r(4096);
  r.put("fine");
  /* A length past the ring. */
  const std::uint32_t huge = 5000;
  std::memcpy(r.mem() + (r.prod & 4095), &huge, 4);
  std::memcpy(r.mem() + 4096 + (r.prod & 4095), &huge, 4);
  r.prod += 64;
  WalkResult res;
  const auto got = drain(r, 0, &res);
  CHECK_EQ(got.size(), 1u);
  CHECK(res.bad);
  CHECK_EQ(res.cons, r.prod);
  /* Positions that cannot be: producer behind, too far ahead, unaligned. */
  CHECK(walk(r.mem(), 4096, 100, 50, 10, [](const void*, std::size_t) {}).bad);
  CHECK(walk(r.mem(), 4096, 0, 8192, 10, [](const void*, std::size_t) {}).bad);
  CHECK(walk(r.mem(), 4096, 3, 64, 10, [](const void*, std::size_t) {}).bad);
  CHECK(!ring_size_ok(3000, 4096));
  CHECK(!ring_size_ok(2048, 4096));
  CHECK(ring_size_ok(1u << 20, 4096));
  CHECK(!ring_size_ok(128u << 20, 4096));
}

TEST_CASE("privsep: the bpf request checker takes only the list") {
  BpfRequest r;
  std::string err;
  CHECK(parse_bpf_request(R"({"op":"edr_open"})", r, err));
  CHECK(r.op == BpfOp::EdrOpen);
  CHECK(parse_bpf_request(R"({"op":"mf_config","args":{"mode":1,"combo":5,"web_uids":[33]}})", r, err));
  CHECK(!parse_bpf_request(R"({"op":"mf_config","args":{"mode":9,"combo":5,"web_uids":[]}})", r, err));
  CHECK(!parse_bpf_request(R"({"op":"mf_raw_map_update","args":{"map":"mf_frozen"}})", r, err));
  CHECK(!parse_bpf_request(R"({"op":"mf_mark","args":{"pid":1,"bits":128}})", r, err));
  CHECK(!parse_bpf_request(R"({"op":"mf_protected","args":{"pids":[-4]}})", r, err));
  CHECK(!parse_bpf_request(R"({"op":"hello","args":{"self_tgid":0}})", r, err));
  CHECK(!parse_bpf_request(R"({"op":"hello","args":{"self_tgid":9,"tracepoints":{"../x":3}}})", r, err));
  CHECK(parse_bpf_request(R"({"op":"hello","args":{"self_tgid":9,"tracepoints":{"syscalls/sys_enter_dup2":711}}})", r, err));
  CHECK(!parse_bpf_request("not json", r, err));
  auto egress = [&](const std::string& path) {
    const std::string m = R"({"op":"mf_egress","args":{"services":[{"cgid":7,"id":1,"accepted":true,"path":")" + path +
                          R"("}],"allow":[],"nets":[]}})";
    return parse_bpf_request(m, r, err);
  };
  CHECK(egress("/sys/fs/cgroup/system.slice/nginx.service"));
  CHECK(egress(""));
  CHECK(!egress("/etc"));
  CHECK(!egress("/sys/fs/cgroup/../../etc"));
  CHECK(!egress("/sys/fs/cgroup/./x"));
  CHECK(!egress("/sys/fs/cgroupx"));
  std::string many = R"({"op":"mf_protected","args":{"pids":[)";
  for (int i = 0; i < 1025; ++i) many += (i ? "," : "") + std::to_string(i + 2);
  many += "]}}";
  CHECK(!parse_bpf_request(many, r, err));
}

TEST_CASE("privsep: probe types survive the bpf channel") {
  memf::EgressConfig c;
  memf::EgressService sv;
  sv.cgid = 99;
  sv.id = 3;
  sv.accepted = true;
  sv.path = "/sys/fs/cgroup/system.slice/php-fpm.service";
  c.services.push_back(sv);
  memf::EgressAllow al;
  al.cgid = 99;
  al.addr[15] = 1;
  al.addr[10] = al.addr[11] = 0xff;
  al.prefix = 128;
  al.ports = {443, 5432};
  c.allow.push_back(al);
  const auto back = egress_from_json(egress_to_json(c));
  CHECK_EQ(back.services.size(), 1u);
  CHECK_EQ(back.allow.size(), 1u);
  if (!back.allow.empty()) {
    CHECK(std::memcmp(back.allow[0].addr, al.addr, 16) == 0);
    CHECK_EQ(back.allow[0].ports.size(), 2u);
  }
  memf::ProbeInfo i;
  i.tier = 'B';
  i.flavour = "fentry";
  i.hooks.push_back({"connect", true, "", "kprobe __x64_sys_connect"});
  const auto ib = info_from_json(info_to_json(i));
  CHECK_EQ(ib.tier, 'B');
  CHECK_EQ(ib.hooks.size(), 1u);
  if (!ib.hooks.empty()) CHECK_EQ(ib.hooks[0].via, std::string("kprobe __x64_sys_connect"));
  const auto jb = inodes_from_json(inodes_to_json({{12345678901ULL, 0x800001}}));
  CHECK_EQ(jb.size(), 1u);
  if (!jb.empty()) CHECK_EQ(jb[0].ino, 12345678901ULL);
}

TEST_CASE("privsep: the bpf channel carries a request and fds") {
  int sv[2];
  CHECK_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv), 0);
  int p[2];
  CHECK_EQ(::pipe(p), 0);
  CHECK(send_packet(sv[0], R"({"op":"stop"})", {p[0], p[1]}));
  std::string msg, err;
  std::vector<int> fds;
  CHECK_EQ(recv_packet(sv[1], msg, fds, 1000, err), 1);
  CHECK_EQ(msg, std::string(R"({"op":"stop"})"));
  CHECK_EQ(fds.size(), 2u);
  if (fds.size() == 2) {
    CHECK_EQ(::write(fds[1], "x", 1), 1);
    char c = 0;
    CHECK_EQ(::read(p[0], &c, 1), 1);
    CHECK_EQ(c, 'x');
  }
  for (int f : fds) ::close(f);
  CHECK_EQ(recv_packet(sv[1], msg, fds, 50, err), -1);
  CHECK_EQ(err, std::string("timeout"));
  ::close(sv[0]);
  CHECK_EQ(recv_packet(sv[1], msg, fds, 1000, err), 0);
  ::close(sv[1]);
  ::close(p[0]);
  ::close(p[1]);
}

TEST_CASE("privsep: capability names") {
  CHECK_EQ(cap_names(0), std::string("none"));
  CHECK_EQ(cap_names(cap_bit(kCapBpf) | cap_bit(kCapPerfmon) | cap_bit(kCapNetAdmin)),
           std::string("cap_bpf,cap_perfmon,cap_net_admin"));
  CHECK_EQ(cap_names(cap_bit(kCapSysAdmin) | cap_bit(3)), std::string("cap_sys_admin,cap_3"));
}

/* ---- PLAN 14.23.3: the collect process ---- */

TEST_CASE("privsep: the collect request checker takes only the list (D314)") {
  CollectRequest r;
  std::string err;
  CHECK(parse_collect_request(R"({"id":1,"op":"file_open","args":{"path":"/var/log/auth.log"}})", r, err));
  CHECK(r.op == CollectOp::FileOpen);
  CHECK(parse_collect_request(R"({"id":2,"op":"signal","args":{"pid":4321,"start":99,"sig":19}})", r, err));
  CHECK(parse_collect_request(R"({"id":3,"op":"proc_open","args":{"pid":4321,"start":99,"what":"maps"}})", r, err));
  CHECK(parse_collect_request(R"({"id":4,"op":"command_result","args":{"cid":"c","result":{"ok":true}}})", r, err));
  /* Refused: no id, unknown op, a path with "..", a relative path, pid 0,
     a signal to pid 1, SIGKILL, a long argv, a script name with a slash, a bad host. */
  CHECK(!parse_collect_request(R"({"op":"file_open","args":{"path":"/var/log/auth.log"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":5,"op":"mf_raw_map_update","args":{}})", r, err));
  CHECK(!parse_collect_request(R"({"id":6,"op":"file_open","args":{"path":"/var/log/../../etc/shadow"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":7,"op":"file_open","args":{"path":"var/log/x"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":8,"op":"file_open","args":{"path":"/var/log//x"}})", r, err));
  CHECK(parse_collect_request(R"({"id":9,"op":"proc_link","args":{"pid":1,"start":9,"what":"exe"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":9,"op":"signal","args":{"pid":1,"start":9,"sig":19}})", r, err));
  CHECK(!parse_collect_request(R"({"id":9,"op":"proc_open","args":{"pid":0,"start":9,"what":"mem"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":10,"op":"proc_open","args":{"pid":9,"start":9,"what":"root"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":11,"op":"signal","args":{"pid":4321,"start":99,"sig":9}})", r, err));
  CHECK(!parse_collect_request(R"({"id":12,"op":"run_start","args":{"argv":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}})", r, err));
  CHECK(!parse_collect_request(R"({"id":13,"op":"script_run","args":{"name":"../x"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":14,"op":"resolve","args":{"host":"a;b"}})", r, err));
  CHECK(!parse_collect_request(R"({"id":15,"op":"status_connect","args":{"kind":"tcp","host":"127.0.0.1","port":80}})", r, err));
  CHECK(!parse_collect_request(R"({"id":16,"op":"db_connect","args":{"engine":"oracle","database":"x","replication":false}})", r, err));
  CHECK(plain_path("/"));
  CHECK(plain_path("/run/php/php8.3-fpm.sock"));
  CHECK(!plain_path("/a/./b"));
  CHECK(!plain_path("/a/"));
  CHECK(host_name("api.example.com"));
  CHECK(!host_name("-x"));
  CHECK(!host_name("a..b"));
}

TEST_CASE("privsep: the run table takes the collectors' programs only (D314)") {
  std::string why;
  using V = std::vector<std::string>;
  CHECK(run_allowed(V{"/usr/bin/journalctl", "--version"}, why));
  /* Phase 26a: one follower, the union of the fields, then the cursor. */
  CHECK(run_allowed(
      V{"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager", collectors::journal::kFields, "--lines=0"}, why));
  CHECK(run_allowed(V{"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager", collectors::journal::kFields,
                      "--after-cursor=s=ab12;i=3f"},
                    why));
  /* The three followers of stage 3 are gone. */
  CHECK(!run_allowed(V{"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager",
                       "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID", "--lines=0", "SYSLOG_IDENTIFIER=sshd",
                       "SYSLOG_IDENTIFIER=sshd-session"},
                     why));
  CHECK(!run_allowed(V{"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager", collectors::journal::kFields,
                       "--lines=0", "SYSLOG_IDENTIFIER=sshd"},
                     why));
  CHECK(run_allowed(V{"/usr/bin/apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=", "-o",
                      "Dir::Cache::srcpkgcache=", "dist-upgrade"},
                    why));
  CHECK(run_allowed(V{"/usr/bin/rpm", "-qa", "--qf", collectors::kRpmQueryFormat}, why));
  CHECK(run_allowed(V{"/usr/sbin/smartctl", "-j", "-a", "-n", "standby", "-d", "sat", "/dev/sda"}, why));
  CHECK(run_allowed(V{"/usr/sbin/smartctl", "--scan", "-j"}, why));
  /* Refused: another program, a shell, a changed argument, a cursor with
     a metacharacter, a device outside /dev, a journal without -f. */
  CHECK(!run_allowed(V{"/bin/sh", "-c", "id"}, why));
  CHECK(!run_allowed(V{"/usr/bin/apt-get", "install", "nmap"}, why));
  CHECK(!run_allowed(V{"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager", collectors::journal::kFields,
                       "--after-cursor=x$(id)"},
                     why));
  CHECK(!run_allowed(V{"/usr/bin/journalctl", "--rotate"}, why));
  CHECK(!run_allowed(V{"/usr/sbin/smartctl", "-j", "-a", "-n", "standby", "-d", "sat", "/etc/shadow"}, why));
  CHECK(!run_allowed(V{"/usr/sbin/smartctl", "-j", "-a", "-n", "standby", "-d", "sat", "/dev/../etc/shadow"}, why));
  CHECK(!run_allowed(V{"/usr/sbin/smartctl", "-s", "off", "/dev/sda"}, why));
  CHECK(!run_allowed(V{"/usr/bin/rpm", "-e", "openssh"}, why));
  CHECK(!run_allowed(V{}, why));
}

TEST_CASE("privsep: the broker's file allowlist (D314)") {
  Config cfg;
  cfg.web.webroot = "/srv/www";
  cfg.collectors.ssh.auth_log = "/var/log/custom-auth.log";
  FileAllow a = build_allowlist(cfg, {"/var/lib/php/sessions"});
  CHECK(a.file_ok("/var/log/auth.log"));
  CHECK(a.file_ok("/var/log/custom-auth.log"));
  CHECK(a.file_ok("/var/log/apache2/access.log.1"));
  CHECK(a.file_ok("/srv/www/site/index.php"));
  CHECK(a.file_ok("/var/lib/php/sessions/sess_abc"));
  CHECK(a.file_ok("/dev/kmsg"));
  CHECK(a.dir_ok("/srv/www"));
  CHECK(a.dir_ok("/srv/www/site"));
  CHECK(!a.file_ok("/etc/shadow"));
  CHECK(!a.file_ok("/var/log/auth.log.1"));
  CHECK(!a.file_ok("/srv/wwwx/index.php"));
  CHECK(!a.dir_ok("/var/log"));
  CHECK(!a.file_ok("/root/.ssh/id_rsa"));
}

TEST_CASE("privsep: a stat survives the collect channel") {
  struct stat st {};
  CHECK(::stat("/", &st) == 0);
  const json j = json::array({st.st_mode, st.st_uid, st.st_gid, static_cast<std::uint64_t>(st.st_size),
                              static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(st.st_dev),
                              static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec,
                              static_cast<std::int64_t>(st.st_ctim.tv_sec) * 1000000000 + st.st_ctim.tv_nsec,
                              static_cast<std::uint64_t>(st.st_nlink)});
  struct stat back {};
  CHECK(stat_from_json(j, back));
  CHECK(back.st_mode == st.st_mode);
  CHECK(back.st_ino == st.st_ino);
  CHECK(back.st_mtim.tv_sec == st.st_mtim.tv_sec);
  CHECK(back.st_mtim.tv_nsec == st.st_mtim.tv_nsec);
  CHECK(!stat_from_json(json::array({1, 2}), back));
  CHECK(!stat_from_json(json::array({"a", 2, 3, 4, 5, 6, 7, 8, 9}), back));
}

TEST_CASE("privsep: the broker sets only the collectors' audit rules (D314)") {
  using collectors::audit::rule_allowed;
  using collectors::audit::kArchX86_64;
  CHECK(rule_allowed(kArchX86_64, {175, 176, 313}, {}, "eclipse_mod"));
  CHECK(rule_allowed(kArchX86_64, {59, 322, 231}, {{AUDIT_LOGINUID, AUDIT_NOT_EQUAL, 4294967295U}}, "eclipse_cmd"));
  CHECK(rule_allowed(kArchX86_64, {59, 322, 42}, {{AUDIT_UID, AUDIT_EQUAL, 33}}, "eclipse_memf"));
  CHECK(rule_allowed(kArchX86_64, {33, 292}, {{AUDIT_ARG1, AUDIT_LESS_THAN_OR_EQUAL, 2}, {AUDIT_SUCCESS, AUDIT_EQUAL, 1}},
                     "eclipse_memf"));
  CHECK(!rule_allowed(kArchX86_64, {59}, {}, "other"));
  CHECK(!rule_allowed(kArchX86_64, {2}, {}, "eclipse_mod"));
  CHECK(!rule_allowed(kArchX86_64, {59, 322, 231}, {}, "eclipse_cmd"));
  CHECK(!rule_allowed(kArchX86_64, {59}, {{AUDIT_UID, AUDIT_NOT_EQUAL, 0}}, "eclipse_memf"));
  CHECK(!rule_allowed(0x1234, {59}, {}, "eclipse_mod"));
}

TEST_CASE("privsep: a PEER frame carries an fd over the stream channel (D313)") {
  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  int pipe_fds[2];
  CHECK(::pipe(pipe_fds) == 0);
  Channel a(sv[0]), b(sv[1]);
  CHECK(a.send(Msg::Batch, "e 1 1\n[]"));
  CHECK(a.send_with_fd(Msg::Peer, "", pipe_fds[0], 2000));
  ::close(pipe_fds[0]);
  proto::Frame f;
  CHECK(b.recv_blocking(f, 2000));
  CHECK_EQ(f.type, static_cast<std::uint8_t>(Msg::Batch));
  CHECK(b.recv_blocking(f, 2000));
  CHECK_EQ(f.type, static_cast<std::uint8_t>(Msg::Peer));
  const int got = b.take_fd();
  CHECK(got >= 0);
  CHECK_EQ(b.take_fd(), -1);
  if (got >= 0) {
    CHECK(::write(pipe_fds[1], "x", 1) == 1);
    char c = 0;
    CHECK(::read(got, &c, 1) == 1);
    CHECK_EQ(c, 'x');
    ::close(got);
  }
  ::close(pipe_fds[1]);
}

TEST_CASE("privsep: bpf keeps the broker's requests and collect's apart (D313)") {
  CHECK(bpf_control_op(BpfOp::Hello));
  CHECK(bpf_control_op(BpfOp::Peer));
  CHECK(bpf_control_op(BpfOp::MfFds));
  CHECK(bpf_control_op(BpfOp::MfShutdown));
  CHECK(bpf_control_op(BpfOp::Stop));
  CHECK(!bpf_control_op(BpfOp::EdrOpen));
  CHECK(!bpf_control_op(BpfOp::MfOpen));
  CHECK(!bpf_control_op(BpfOp::MfEgress));
  BpfRequest r;
  std::string err;
  CHECK(parse_bpf_request(R"({"op":"peer","args":{}})", r, err));
  CHECK(r.op == BpfOp::Peer);
  CHECK(parse_bpf_request(R"({"op":"mf_fds","args":{}})", r, err));
}
