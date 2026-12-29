/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Maintenance lineage (Phase 27a): which files count as a package
 * manager, the lineage read from a made up /proc, the bpf channel's
 * request, the tag on EDR events, and, with ECLIPSE_MEMF_KERNEL=1 as root,
 * what the kernel says about real processes.
 */

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>

#include "check.hpp"
#include "collectors/edr.hpp"
#include "core/fsutil.hpp"
#include "core/maint.hpp"
#include "edr/edr.hpp"
#include "edr/probe.hpp"
#include "edr_events.h"
#include "memf/engine.hpp"
#include "memf/procfs.hpp"
#include "memf_events.h"
#include "privsep/bpfproc.hpp"
#include "privsep/bpfwire.hpp"

using namespace eclipse;
using nlohmann::json;

namespace {

/* A root folder of its own, removed at the end. */
struct Root {
  std::string dir;
  Root() {
    char t[] = "/tmp/eclipse-maint-XXXXXX";
    const char* d = ::mkdtemp(t);
    dir = d ? d : "/tmp";
  }
  Root(const Root&) = delete;
  Root& operator=(const Root&) = delete;
  ~Root() {
    if (dir.size() > 5) (void)!std::system(("rm -rf '" + dir + "'").c_str());
  }
  void mkdirs(const std::string& rel) const {
    for (std::size_t at = rel.find('/', 1); at != std::string::npos; at = rel.find('/', at + 1)) {
      const std::string d = dir + rel.substr(0, at);
      if (::mkdir(d.c_str(), 0755) == 0) (void)::chmod(d.c_str(), 0755);
    }
  }
  std::string put(const std::string& rel, const std::string& text, mode_t mode) const {
    mkdirs(rel);
    fs::write_file_atomic(dir + rel, text, mode);
    return dir + rel;
  }
  /* One process of a made up /proc. */
  void proc(int pid, const std::string& comm, int ppid, std::uint64_t start, uid_t euid, const std::string& exe,
            const std::string& cmdline, const std::string& unit = "/system.slice/ssh.service") const {
    const std::string p = "/proc/" + std::to_string(pid);
    put(p + "/cgroup", unit.empty() ? "" : "0::" + unit + "\n", 0644);
    put(p + "/stat", std::to_string(pid) + " (" + comm + ") S " + std::to_string(ppid) +
                         " 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + std::to_string(start) + " 0 0\n", 0644);
    const std::string u = std::to_string(euid);
    put(p + "/status", "Name:\t" + comm + "\nPid:\t" + std::to_string(pid) + "\nPPid:\t" + std::to_string(ppid) +
                           "\nUid:\t" + u + "\t" + u + "\t" + u + "\t" + u + "\n", 0644);
    put(p + "/cmdline", cmdline, 0644);
    (void)::unlink((dir + p + "/exe").c_str());
    CHECK(::symlink(exe.c_str(), (dir + p + "/exe").c_str()) == 0);
  }
};

std::uint32_t id_of(const std::string& path) {
  for (std::uint32_t i = 1; i <= maint::known().size(); ++i) {
    if (maint::known()[i - 1].path == path) return i;
  }
  return 0;
}

const maint::Tool* find(const std::vector<maint::Tool>& v, std::uint32_t id) {
  for (const auto& t : v) {
    if (t.id == id) return &t;
  }
  return nullptr;
}

}

TEST_CASE("maint trusted file") {
  Root r;
  const uid_t me = ::getuid();
  const auto f = r.put("/usr/bin/apt", "x", 0755);
  std::string real;
  struct stat st {};
  CHECK(maint::trusted_file(f, me, real, st, r.dir));
  CHECK_EQ(real, f);
  /* Somebody else's file. */
  CHECK(!maint::trusted_file(f, me + 1, real, st, r.dir));
  /* Writable by others or the group. */
  CHECK(::chmod(f.c_str(), 0757) == 0);
  CHECK(!maint::trusted_file(f, me, real, st, r.dir));
  CHECK(::chmod(f.c_str(), 0775) == 0);
  CHECK(!maint::trusted_file(f, me, real, st, r.dir));
  CHECK(::chmod(f.c_str(), 0755) == 0);
  /* A folder on the way that others may write: the file can be swapped. */
  CHECK(::chmod((r.dir + "/usr").c_str(), 0777) == 0);
  CHECK(!maint::trusted_file(f, me, real, st, r.dir));
  CHECK(::chmod((r.dir + "/usr").c_str(), 0755) == 0);
  /* A link is followed, and the way to its target counts too. */
  CHECK(::symlink("apt", (r.dir + "/usr/bin/yum").c_str()) == 0);
  CHECK(maint::trusted_file(r.dir + "/usr/bin/yum", me, real, st, r.dir));
  CHECK_EQ(real, f);
  const auto open = r.put("/open/dpkg", "x", 0755);
  CHECK(::chmod((r.dir + "/open").c_str(), 0777) == 0);
  CHECK(::symlink("../../open/dpkg", (r.dir + "/usr/bin/dpkg").c_str()) == 0);
  CHECK(!maint::trusted_file(r.dir + "/usr/bin/dpkg", me, real, st, r.dir));
  /* Not a file, not there, not absolute. */
  CHECK(!maint::trusted_file(r.dir + "/usr/bin", me, real, st, r.dir));
  CHECK(!maint::trusted_file(r.dir + "/usr/bin/none", me, real, st, r.dir));
  CHECK(!maint::trusted_file("usr/bin/apt", me, real, st, r.dir));
  /* /tmp itself is open to everyone, so with no base nothing there passes. */
  if (r.dir.size() > 5) CHECK(!maint::trusted_file(f, me, real, st));
}

TEST_CASE("maint mount device") {
  const std::string m =
      "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
      "23 22 0:50 /@home /home rw - btrfs /dev/sdb rw\n"
      "24 22 259:3 / /usr rw - ext4 /dev/nvme0n1p3 rw\n"
      "25 22 7:4 / /snap/snapd/2 ro - squashfs /dev/loop4 ro\n"
      "26 22 0:60 / /mnt/a\\040b rw - tmpfs tmpfs rw\n"
      "27 24 0:61 / /usr rw - overlay overlay rw\n";
  CHECK_EQ(maint::mount_dev(m, "/etc/passwd"), (8u << 20) | 1u);
  CHECK_EQ(maint::mount_dev(m, "/home/x"), 50u);
  CHECK_EQ(maint::mount_dev(m, "/homework"), (8u << 20) | 1u);
  CHECK_EQ(maint::mount_dev(m, "/usr/bin/apt"), 61u); /* the later mount is on top */
  CHECK_EQ(maint::mount_dev(m, "/snap/snapd/2/usr/lib/snapd/snapd"), (7u << 20) | 4u);
  CHECK_EQ(maint::mount_dev(m, "/mnt/a b/c"), 60u);
  CHECK_EQ(maint::mount_dev("", "/x"), 0u);
  CHECK_EQ(maint::mount_dev("22 1 x:y / / rw\n22 1 8: / / rw\nshort\n\n", "/x"), 0u);
}

TEST_CASE("maint tools found on the disk") {
  Root r;
  const auto apt = r.put("/usr/bin/apt", "x", 0755);
  const auto dnf = r.put("/usr/bin/dnf-3", "x", 0755);
  CHECK(::symlink("dnf-3", (r.dir + "/usr/bin/dnf").c_str()) == 0);
  CHECK(::symlink("dnf-3", (r.dir + "/usr/bin/yum").c_str()) == 0);
  r.put("/usr/bin/zypper", "x", 0777); /* anybody could change it */
  maint::Registry g(r.dir, r.dir + "/proc", ::getuid());
  CHECK_EQ(g.generation(), 0u);
  g.refresh(1000);
  CHECK_EQ(g.generation(), 1u);
  auto t = g.tools();
  CHECK_EQ(t.size(), 2u);
  const auto* a = find(t, id_of("/usr/bin/apt"));
  CHECK(a != nullptr);
  struct stat st {};
  CHECK(::stat(apt.c_str(), &st) == 0);
  if (a) {
    CHECK_EQ(a->ino, static_cast<std::uint64_t>(st.st_ino));
    CHECK(a->dev != 0);
    CHECK_EQ(a->file, apt);
  }
  const auto* d = find(t, id_of("/usr/bin/dnf")); /* one file, one tool */
  CHECK(d != nullptr && d->file == dnf);
  /* An upgrade puts a new inode in place; seen after kRefreshMs. */
  r.put("/usr/bin/apt.new", "y", 0755);
  CHECK(::rename((r.dir + "/usr/bin/apt.new").c_str(), apt.c_str()) == 0);
  g.refresh(1000 + maint::kRefreshMs - 1);
  CHECK_EQ(g.generation(), 1u);
  g.refresh(1000 + maint::kRefreshMs);
  CHECK_EQ(g.generation(), 2u);
  g.refresh(1000 + 3 * maint::kRefreshMs); /* nothing new */
  CHECK_EQ(g.generation(), 2u);
}

TEST_CASE("maint lineage from proc") {
  Root r;
  const uid_t me = ::getuid();
  const auto apt = r.put("/usr/bin/apt-get", "x", 0755);
  const auto dpkg = r.put("/usr/bin/dpkg", "x", 0755);
  const auto py = r.put("/usr/bin/python3", "x", 0755);
  const auto uu = r.put("/usr/bin/unattended-upgrade", "#!" + py + "\nimport apt\n", 0755);
  const auto sh = r.put("/usr/bin/dash", "x", 0755);
  const auto fake = r.put("/tmp/dpkg", "x", 0755);
  maint::Registry g(r.dir, r.dir + "/proc", me);
  g.refresh(1000);
  const auto s = [](std::initializer_list<const char*> l) {
    std::string o;
    for (const char* x : l) o += std::string(x) + '\0';
    return o;
  };
  r.proc(100, "bash", 1, 10, me, sh, s({"bash"}));
  r.proc(200, "apt-get", 100, 20, me, apt, s({"apt-get", "install", "x"}));
  r.proc(201, "dpkg", 200, 21, me, dpkg, s({"dpkg", "-i"}));
  r.proc(202, "x.postinst", 201, 22, me, sh, s({"/bin/sh", "x.postinst"}));
  r.proc(300, "dpkg", 100, 30, me, fake, s({"/tmp/dpkg"}));
  r.proc(301, "sh", 300, 31, me, sh, s({"sh"}));
  r.proc(400, "dpkg", 1, 40, me + 1, dpkg, s({"dpkg", "-l"}));
  r.proc(500, "unattended-upgr", 1, 50, me, py, s({"/usr/bin/python3", uu.c_str()}));
  r.proc(501, "sh", 500, 51, me, sh, s({"sh"}));
  r.proc(600, "unattended-upgr", 1, 60, me, py, s({"/usr/bin/python3", "-c", uu.c_str(), uu.c_str()}));
  r.proc(700, "unattended-upgr", 1, 70, me, fake, s({"x", uu.c_str()}));

  /* The outermost package manager names the lineage. */
  auto l = g.lineage(202);
  CHECK_EQ(l.pid, 200u);
  CHECK_EQ(l.id, id_of("/usr/bin/apt-get"));
  CHECK_EQ(g.lineage(200).pid, 200u);
  CHECK_EQ(g.lineage(100).id, 0u);
  /* A payload named dpkg, and an ordinary user's dpkg. */
  CHECK_EQ(g.lineage(301).id, 0u);
  CHECK_EQ(g.lineage(300).id, 0u);
  CHECK_EQ(g.lineage(400).id, 0u);
  /* A script tool is known by the script its interpreter runs. */
  CHECK_EQ(g.lineage(501).id, id_of("/usr/bin/unattended-upgrade"));
  CHECK_EQ(g.lineage(501).pid, 500u);
  CHECK_EQ(g.lineage(9999).id, 0u);

  std::map<std::uint32_t, maint::Seed> seeds;
  for (const auto& x : g.running()) seeds[x.pid] = x;
  CHECK(seeds.count(200) == 1 && seeds.count(500) == 1);
  CHECK(seeds.count(201) == 0); /* below 200 */
  CHECK(seeds.count(300) == 0 && seeds.count(400) == 0);
  CHECK_EQ(seeds[200].start, 20u);

  /* The event field. */
  auto j = g.describe(g.lineage(202), "proc");
  CHECK_EQ(j["tool"].get<std::string>(), std::string("apt"));
  CHECK_EQ(j["path"].get<std::string>(), std::string("/usr/bin/apt-get"));
  CHECK_EQ(j["pid"].get<int>(), 200);
  CHECK_EQ(j["via"].get<std::string>(), std::string("proc"));
  CHECK_EQ(j["started_by"].size(), 1u);
  CHECK_EQ(j["started_by"][0].get<std::string>(), sh);
  CHECK(j["started_by_complete"].get<bool>());
  /* It has ended: what was read stays; another one at that pid is new. */
  (void)!std::system(("rm -rf '" + r.dir + "/proc/200'").c_str());
  CHECK(g.describe({id_of("/usr/bin/apt-get"), 200}, "proc") == j);
  r.proc(200, "apt-get", 1, 99, me, apt, s({"apt-get"}), "/system.slice/apt-daily.service");
  CHECK_EQ(g.describe({id_of("/usr/bin/apt-get"), 200}, "proc")["started_by"].size(), 0u);
  /* Never looked at while it ran: no claim about what started it. */
  CHECK(!g.describe({id_of("/usr/bin/apt-get"), 9999}, "kernel").contains("started_by"));
  CHECK(g.describe({0, 200}, "kernel").is_null());
  CHECK(g.describe({9999, 200}, "kernel").is_null());
}

TEST_CASE("maint lineage from proc: only the file itself counts") {
  Root r;
  const uid_t me = ::getuid();
  const auto dpkg = r.put("/usr/bin/dpkg", "x", 0755);
  const auto py = r.put("/usr/bin/python3", "x", 0755);
  const auto uu = r.put("/usr/bin/unattended-upgrade", "#!" + py + "\n", 0755);
  const auto nr = r.put("/usr/sbin/needrestart", "#! " + py + " -w \n", 0755);
  const auto other = r.put("/root/dpkg", "payload", 0755);
  maint::Registry g(r.dir, r.dir + "/proc", me);
  g.refresh(1000);
  const auto s = [](std::initializer_list<std::string> l) {
    std::string o;
    for (const auto& x : l) o += x + '\0';
    return o;
  };
  /* Root's own program of that name, given the real one's path. */
  r.proc(10, "dpkg", 1, 1, me, other, s({"dpkg", dpkg}));
  /* An interpreter that runs something else and only mentions the script. */
  r.proc(11, "unattended-upgr", 1, 1, me, py, s({py, "evil.py", uu}));
  r.proc(12, "needrestart", 1, 1, me, py, s({py, "-w", nr, "-r", "l"}));
  r.proc(13, "needrestart", 1, 1, me, py, s({py, "-c", nr}));
  r.proc(14, "unattended-upgr", 1, 1, me, other, s({"x", uu}));
  CHECK_EQ(g.lineage(10).id, 0u);
  CHECK_EQ(g.lineage(11).id, 0u);
  CHECK_EQ(g.lineage(12).id, id_of("/usr/sbin/needrestart"));
  CHECK_EQ(g.lineage(13).id, 0u);
  CHECK_EQ(g.lineage(14).id, 0u);
  CHECK_EQ(g.running().size(), 1u);
}

TEST_CASE("maint started by: what pid 1 adopted is told by its unit") {
  Root r;
  const uid_t me = ::getuid();
  const auto apt = r.put("/usr/bin/apt-get", "x", 0755);
  const auto sudo = r.put("/usr/bin/sudo", "x", 0755);
  const auto fpm = r.put("/usr/sbin/php-fpm8.3", "x", 0755);
  maint::Registry g(r.dir, r.dir + "/proc", me);
  g.refresh(1000);
  const std::uint32_t id = id_of("/usr/bin/apt-get");
  const std::string web = "/system.slice/php8.3-fpm.service";
  r.proc(50, "php-fpm8.3", 1, 5, me, fpm, "", web);
  r.proc(60, "php-fpm8.3", 50, 6, me, fpm, "", web);
  /* sudo apt-get & in a web shell that has ended. */
  r.proc(200, "sudo", 1, 20, me, sudo, "", web);
  r.proc(201, "apt-get", 200, 21, me, apt, "", web);
  auto j = g.describe({id, 201}, "kernel");
  CHECK_EQ(j["started_by"].size(), 2u);
  CHECK_EQ(j["started_by"][1].get<std::string>(), fpm);
  CHECK(j["started_by_complete"].get<bool>());
  /* A timer: the unit is apt's own. */
  r.proc(300, "apt-get", 1, 30, me, apt, "", "/system.slice/apt-daily.service");
  r.proc(301, "apt-get", 300, 31, me, apt, "", "/system.slice/apt-daily.service");
  j = g.describe({id, 300}, "kernel");
  CHECK_EQ(j["started_by"].size(), 0u);
  CHECK(j["started_by_complete"].get<bool>());
  /* No systemd: it cannot be told. */
  r.proc(400, "apt-get", 1, 40, me, apt, "", "/");
  j = g.describe({id, 400}, "kernel");
  CHECK_EQ(j["started_by"][0].get<std::string>(), std::string("?"));
  CHECK(!j["started_by_complete"].get<bool>());
}

TEST_CASE("maint bpf request") {
  privsep::BpfRequest q;
  std::string err;
  for (const char* op : {"edr_maint", "mf_maint"}) {
    const std::string head = std::string("{\"op\":\"") + op + "\",\"args\":";
    CHECK(privsep::parse_bpf_request(head + "{\"tools\":[[123,2049,1]],\"seeds\":[[42,99,1]]}}", q, err));
    CHECK(!privsep::bpf_control_op(q.op));
    CHECK(privsep::parse_bpf_request(head + "{\"tools\":[],\"seeds\":[]}}", q, err));
    for (const char* bad :
         {"{}", "{\"tools\":[]}", "{\"tools\":[[1,2]],\"seeds\":[]}", "{\"tools\":[[1,2,0]],\"seeds\":[]}",
          "{\"tools\":[[1,2,9999]],\"seeds\":[]}", "{\"tools\":[[-1,2,1]],\"seeds\":[]}",
          "{\"tools\":[[1,4294967296,1]],\"seeds\":[]}", "{\"tools\":[],\"seeds\":[[1,5,1]]}",
          "{\"tools\":[],\"seeds\":[[42,\"x\",1]]}", "{\"tools\":{},\"seeds\":[]}"}) {
      CHECK(!privsep::parse_bpf_request(head + bad + "}", q, err));
    }
    json many = json::array();
    for (int i = 0; i < 257; ++i) many.push_back({i, 1, 1});
    CHECK(!privsep::parse_bpf_request(json{{"op", op}, {"args", {{"tools", many}, {"seeds", json::array()}}}}.dump(), q, err));
  }
  maint::Tool t;
  t.ino = 1234567890123ull;
  t.dev = 0x801;
  t.id = 3;
  const auto [tools, seeds] = privsep::maint_from_json(json::parse(privsep::maint_to_json({t}, {{77, 88, 4}}).dump()));
  CHECK_EQ(tools.size(), 1u);
  CHECK_EQ(seeds.size(), 1u);
  if (!tools.empty()) CHECK(tools[0] == t);
  if (!seeds.empty()) CHECK(seeds[0].pid == 77 && seeds[0].start == 88 && seeds[0].id == 4);
  CHECK(privsep::maint_from_json(json::parse("[1]")).first.empty());
}

TEST_CASE("maint fields of the kernel records") {
  edr_exec e{};
  e.h.type = EDR_EV_EXEC;
  e.h.pid = 42;
  e.h.maint_tool = 3;
  e.h.maint_pid = 40;
  edr::Record r;
  CHECK(edr::decode(&e, sizeof e, r));
  CHECK_EQ(r.maint_tool, 3u);
  CHECK_EQ(r.maint_pid, 40u);
  auto m = std::make_unique<mf_hit>();
  m->type = MF_EV_HIT;
  m->maint_tool = 5;
  m->maint_pid = 50;
  memf::Hit h;
  CHECK(memf::decode_hit(m.get(), sizeof *m, h));
  CHECK_EQ(h.maint_tool, 5u);
  CHECK_EQ(h.maint_pid, 50u);
  mf_tamper t{};
  t.type = MF_EV_TAMPER;
  t.maint_tool = 6;
  t.maint_pid = 60;
  memf::Tamper x;
  CHECK(memf::decode_tamper(&t, sizeof t, x));
  CHECK_EQ(x.maint_tool, 6u);
  CHECK_EQ(x.maint_pid, 60u);
}

namespace {

class MaintProbe : public edr::Probe {
 public:
  struct Seen {
    int calls = 0;
    std::size_t tools = 0;
    bool answer = true;
  };
  explicit MaintProbe(Seen* s) : seen_(s) {}
  int fd() const override { return -1; }
  int consume(const std::function<void(const void*, std::size_t)>&) override { return 0; }
  bool set_kinds(std::uint32_t) override { return true; }
  bool set_maint(const std::vector<maint::Tool>& t, const std::vector<maint::Seed>&) override {
    ++seen_->calls;
    seen_->tools = t.size();
    return seen_->answer;
  }
  std::uint64_t drops() const override { return 0; }
  std::vector<edr::ProbeState> probes() const override { return {{"exec", true, ""}}; }

 private:
  Seen* seen_;
};

}

TEST_CASE("maint tag on deviations") {
  Root r;
  auto control = std::make_shared<edr::Control>(r.dir + "/edr.json");
  control->load();
  std::string err;
  control->apply({{"learning", false}, {"profile", {{"version", 2}, {"exec", json::array({{{"path", "/bin/sh"}}})}}}}, err);
  CHECK(err.empty());
  EdrOptions opt;
  collectors::EdrCollector col(opt, control);
  MaintProbe::Seen seen;
  col.set_probe(std::make_unique<MaintProbe>(&seen));
  collectors::Sink sink;
  const std::int64_t t0 = 1700000000000;
  col.tick(t0, sink);
  col.tick(t0 + 5000, sink);
  CHECK_EQ(seen.calls, 1); /* once, until the tools change */
  CHECK_EQ(seen.tools, maint::registry().tools().size());
  auto sec = sink.sections()["edr"];
  CHECK(sec["maintenance"]["kernel"].get<bool>());
  CHECK_EQ(sec["maintenance"]["tools"].get<std::size_t>(), seen.tools);

  edr::Record e;
  e.kind = edr::Kind::Exec;
  e.pid = static_cast<std::uint32_t>(::getpid());
  e.ppid = static_cast<std::uint32_t>(::getppid());
  e.uid = ::getuid();
  e.path = "/usr/bin/id";
  e.argv = {"id"};
  e.maint_tool = id_of("/usr/bin/apt-get");
  e.maint_pid = e.pid;
  const auto deviations = [&] {
    std::vector<collectors::Sample> samples;
    std::vector<collectors::Event> all, out;
    sink.drain(samples, all);
    for (auto& ev : all) {
      if (ev.type == "edr.deviation.exec") out.push_back(std::move(ev));
    }
    return out;
  };
  (void)deviations();
  col.handle(e, t0 + 6000, sink);
  col.handle(e, t0 + 6001, sink); /* the same again */
  auto ev = deviations();
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& m = ev[0].fields["maint"];
    CHECK_EQ(m["tool"].get<std::string>(), std::string("apt"));
    CHECK_EQ(m["via"].get<std::string>(), std::string("kernel"));
    CHECK(m["started_by"].is_array());
  }
  /* The same program outside maintenance is not hidden by the upgrade. */
  e.maint_tool = e.maint_pid = 0;
  col.handle(e, t0 + 6002, sink);
  ev = deviations();
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK(!ev[0].fields.contains("maint"));

  /* A kernel that refuses: said in the state, and nothing else changes. */
  MaintProbe::Seen no;
  no.answer = false;
  col.set_probe(std::make_unique<MaintProbe>(&no));
  col.tick(t0 + 10000, sink);
  col.tick(t0 + 15000, sink);
  CHECK_EQ(no.calls, 1);
  CHECK(!sink.sections()["edr"]["maintenance"]["kernel"].get<bool>());
}

/*
 * The kernel's own answer, with ECLIPSE_MEMF_KERNEL=1 as root (as in
 * test_memf.cpp). The "package managers" are a copy of sh and a script.
 */
namespace {

struct Run {
  std::vector<std::string> argv;
  bool nobody = false;
};

pid_t start(const Run& r) {
  const pid_t p = ::fork();
  if (p != 0) return p;
  if (r.nobody && (::setresgid(65534, 65534, 65534) != 0 || ::setresuid(65534, 65534, 65534) != 0)) ::_exit(3);
  std::vector<char*> a;
  for (const auto& s : r.argv) a.push_back(const_cast<char*>(s.c_str()));
  a.push_back(nullptr);
  ::execv(a[0], a.data());
  ::_exit(4);
}

}

TEST_CASE("maint kernel lineage") {
  const char* on = std::getenv("ECLIPSE_MEMF_KERNEL");
  if (!on || std::string(on) != "1") return;
  CHECK_EQ(::geteuid(), 0u);
  std::string reason;
  auto p = edr::Probe::open_local(reason);
  CHECK(p != nullptr);
  if (!p) {
    std::fprintf(stderr, "maint kernel: %s\n", reason.c_str());
    return;
  }
  for (const auto& s : p->probes()) {
    if (s.name.rfind("maint", 0) == 0) CHECK(s.attached);
  }
  Root r;
  CHECK(::chmod(r.dir.c_str(), 0755) == 0);
  const std::string sh = fs::read_file("/bin/sh", 16u << 20).value_or("");
  CHECK(!sh.empty());
  const auto tool = r.put("/usr/bin/dpkg", sh, 0755);
  const auto script = r.put("/usr/bin/apt.systemd.daily", "#!/bin/sh\n/bin/true script; :\n", 0755);
  const auto fake = r.put("/tmp/dpkg", sh, 0755);
  const auto open = r.put("/usr/bin/rpm", sh, 0755);
  const std::string mounts = fs::read_file("/proc/self/mountinfo").value_or("");
  std::vector<maint::Tool> tools;
  std::uint32_t id = 0;
  for (const auto& f : {tool, script, open}) {
    maint::Tool t;
    struct stat st {};
    CHECK(maint::trusted_file(f, 0, t.file, st, r.dir));
    t.ino = st.st_ino;
    t.dev = maint::mount_dev(mounts, t.file);
    t.id = ++id;
    tools.push_back(t);
  }
  /* One that was running before the probes knew of it. */
  const pid_t early = start({{tool, "-c", "/bin/sleep 1; /bin/true early; :"}});
  ::usleep(200000);
  const auto early_start = [&] {
    memf::Stat st;
    const auto t = fs::read_file("/proc/" + std::to_string(early) + "/stat", 4096);
    return t && memf::parse_stat(*t, st) ? st.start_time : 0;
  }();
  CHECK(p->set_maint(tools, {{static_cast<std::uint32_t>(early), early_start, 1}}));
  CHECK(::chmod(open.c_str(), 0775) == 0); /* opened to the group after it was listed */
  CHECK(p->set_kinds(EDR_KIND_EXEC));

  std::map<std::string, edr::Record> seen; /* by the word after /bin/true */
  const auto collect = [&](int ms) {
    for (int waited = 0; waited < ms; waited += 50) {
      pollfd pf{p->fd(), POLLIN, 0};
      ::poll(&pf, 1, 50);
      p->consume([&](const void* data, std::size_t size) {
        edr::Record rec;
        if (edr::decode(data, size, rec) && rec.kind == edr::Kind::Exec && rec.path == "/bin/true" && rec.argv.size() == 2)
          seen[rec.argv[1]] = rec;
      });
    }
  };
  const auto run = [&](const Run& x) {
    const pid_t c = start(x);
    int st = 0;
    ::waitpid(c, &st, 0);
    return static_cast<std::uint32_t>(c);
  };
  const auto direct = run({{tool, "-c", "/bin/true direct; :"}});
  const auto deep = run({{tool, "-c", "/bin/sh -c '/bin/sh -c \"/bin/true deep; :\"; :'; :"}});
  const auto nested = run({{tool, "-c", script + "; :"}});
  /* exec keeps the process, so it keeps the lineage. */
  const auto same = run({{tool, "-c", "exec /bin/true same"}});
  run({{fake, "-c", "/bin/true fake; :"}});
  run({{tool, "-c", "/bin/true nobody; :"}, true});
  run({{open, "-c", "/bin/true open; :"}});
  run({{"/bin/sh", "-c", "/bin/true plain; :"}});
  /* Left behind: its parent ends first. */
  run({{tool, "-c", "(/bin/sleep 0.4; /bin/true orphan; :) & :"}});
  collect(1500);
  int st = 0;
  ::waitpid(early, &st, 0);
  collect(200);

  const auto tagged = [&](const char* name, std::uint32_t want_id, std::uint32_t want_pid) {
    CHECK(seen.count(name) == 1);
    if (seen[name].maint_tool != want_id || seen[name].maint_pid != want_pid)
      std::fprintf(stderr, "maint kernel: %s: tool %u pid %u, expected %u %u\n", name, seen[name].maint_tool,
                   seen[name].maint_pid, want_id, want_pid);
    CHECK_EQ(seen[name].maint_tool, want_id);
    CHECK_EQ(seen[name].maint_pid, want_pid);
  };
  tagged("direct", 1, direct);
  tagged("deep", 1, deep);
  tagged("same", 1, same);
  tagged("early", 1, static_cast<std::uint32_t>(early));
  /* script and nested both run the script, the last one seen is nested:
     the outer package manager names the lineage. */
  tagged("script", 1, nested);
  tagged("fake", 0, 0);
  tagged("nobody", 0, 0);
  tagged("open", 0, 0);
  tagged("plain", 0, 0);
  tagged("orphan", 0, 0);
  seen.clear();
  const auto again = run({{script}});
  collect(300);
  tagged("script", 2, again);
}
