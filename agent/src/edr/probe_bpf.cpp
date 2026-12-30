/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Probe on libbpf: opens the CO-RE object embedded at build time, loads it
 * (libbpf relocates it against the running kernel's BTF), sets the config
 * map and attaches each program on its own.
 *
 * Works with libbpf 0.5 (Ubuntu 22.04) and 1.x (Ubuntu 24.04). The two
 * report errors differently (an error pointer or NULL plus errno), which
 * failed() covers. A kernel that refuses a program (fentry needs BTF
 * trampolines, bpf_d_path needs 5.10) gets another load attempt with that
 * program left out, so exec and network still work there.
 *
 * libbpf 0.5 cannot read the BTF of kernels from 5.16 on (new BTF kinds,
 * see btf_fix.hpp), such as the 22.04 HWE and cloud kernels. There the
 * agent hands it a downgraded copy of /sys/kernel/btf/vmlinux for the CO-RE
 * relocations (btf_custom_path, an unlinked file in /tmp). The raw
 * tracepoints and the kretprobe load with that alone; fentry still needs
 * libbpf to read the kernel BTF itself, so the file probe is left out and
 * reports why.
 *
 * The DNS kprobes (udp_sendmsg, udpv6_sendmsg, tcp_sendmsg) are loaded with
 * the rest but attached only while the kinds include EDR_KIND_DNS, so a
 * host with DNS logging off pays nothing for them on its sends.
 *
 * The rename, link, symlink and mode probes (bpf/change.bpf.h, Phase 27g) are two
 * programs each: the first notes the change, the second sends it once the
 * kernel has allowed or made it. They attach together or not at all. As kprobes
 * they also work where the file probe cannot.
 *
 * In the bpf child (bpf_env.hpp, PLAN 14.23.2) the probe does not read its
 * ring buffer: ring_fd() goes to the broker's reader. The agent pid in
 * the config map is the broker's, and the downgraded BTF is written to
 * the child's own folder.
 */

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "edr/bpf_compat.hpp"
#if __has_include(<bpf/libbpf_version.h>)
#include <bpf/libbpf_version.h>
#endif
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <mutex>

#include "core/log.hpp"
#include "edr/bpf_env.hpp"
#include "edr/btf_fix.hpp"
#include "edr/maint_maps.hpp"
#include "edr/probe.hpp"
#include "edr_bpf_object.hpp"
#include "edr_events.h"

namespace eclipse::edr {

namespace {

/* libbpf before 1.0 (Ubuntu 22.04 ships 0.5) reads BTF kinds up to FLOAT only. */
#if defined(LIBBPF_MAJOR_VERSION) && LIBBPF_MAJOR_VERSION >= 1
constexpr bool kOldLibbpf = false;
#else
constexpr bool kOldLibbpf = true;
#endif

constexpr const char* kVmlinuxBtf = "/sys/kernel/btf/vmlinux";

bool failed(const void* p) {
  return p == nullptr || reinterpret_cast<std::uintptr_t>(p) >= static_cast<std::uintptr_t>(-4095);
}

std::mutex g_print_mu;
std::string g_last_warning;

int print_fn(enum libbpf_print_level level, const char* fmt, va_list ap) {
  if (level == LIBBPF_DEBUG) return 0;
  char buf[512];
  int n = std::vsnprintf(buf, sizeof(buf), fmt, ap);
  if (n <= 0) return 0;
  std::string line(buf);
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
  /* Verifier logs come in many lines; the last warning names the problem. */
  {
    std::lock_guard<std::mutex> lk(g_print_mu);
    if (!line.empty()) g_last_warning = line;
  }
  log::debug("libbpf: ", line);
  return 0;
}

std::string take_warning() {
  std::lock_guard<std::mutex> lk(g_print_mu);
  std::string s = g_last_warning;
  g_last_warning.clear();
  if (s.size() > 200) s.resize(200);
  return s;
}

struct ProgName {
  const char* prog;
  const char* probe;
};
constexpr ProgName kProgs[] = {
    {"edr_exec", "exec"},     {"edr_sock_state", "connect_listen"}, {"edr_accept", "accept"},
    {"edr_file_open", "file"}, {"edr_exit", "exit"}};
struct PairName {
  const char* confirm; /* sends the record */
  const char* note;    /* sees the change first */
  const char* probe;
};
constexpr PairName kChangeProgs[] = {{"chg_inode_rename", "chg_path_rename", "rename"},
                                     {"chg_inode_link", "chg_path_link", "link"},
                                     {"chg_inode_symlink", "chg_path_symlink", "symlink"},
                                     {"chg_mode_done", "chg_path_chmod", "mode"}};
constexpr ProgName kMaintProgs[] = {{"mt_check", "maint"}, {"mt_exit", "maint_exit"}};
constexpr ProgName kDnsProgs[] = {{"edr_dns_udp", "dns_udp"}, {"edr_dns_udp6", "dns_udp6"}, {"edr_dns_tcp", "dns_tcp"}};

class BpfProbe final : public Probe {
 public:
  ~BpfProbe() override {
    if (rb_) ring_buffer__free(rb_);
    for (auto* l : links_) bpf_link__destroy(l);
    detach_dns();
    if (obj_) bpf_object__close(obj_);
    if (btf_fd_ >= 0) ::close(btf_fd_);
  }

  bool init(std::string& reason) {
    libbpf_set_print(print_fn);
    rlimit rl{RLIM_INFINITY, RLIM_INFINITY};
    ::setrlimit(RLIMIT_MEMLOCK, &rl); /* kernels before 5.11 charge maps to memlock */

    std::vector<std::string> base;
    if (kOldLibbpf && !old_libbpf_btf(base, reason)) return false;

    /* Load attempts: everything, then without the programs older kernels
       refuse most often, each with and without the DNS programs. A program
       that loaded before 27g must never be lost to the change programs. */
    std::vector<std::vector<std::string>> attempts;
    const std::vector<std::string> dns{"edr_dns_udp", "edr_dns_udp6", "edr_dns_tcp"};
    std::vector<std::vector<std::string>> plan;
    std::vector<std::string> change;
    for (const auto& c : kChangeProgs) {
      change.emplace_back(c.confirm);
      change.emplace_back(c.note);
    }
    auto and_change = [&](std::vector<std::string> v) {
      v.insert(v.end(), change.begin(), change.end());
      return v;
    };
    for (const auto& more : std::vector<std::vector<std::string>>{{},
                                                                  change,
                                                                  {"edr_file_open"},
                                                                  and_change({"edr_file_open"}),
                                                                  and_change({"edr_file_open", "edr_accept"})}) {
      plan.push_back(more);
      auto with = more;
      with.insert(with.end(), dns.begin(), dns.end());
      plan.push_back(with);
    }
    for (const auto& more : plan) {
      auto skip = base;
      for (const auto& m : more) {
        if (!skipped_in(skip, m)) skip.push_back(m);
      }
      if (std::find(attempts.begin(), attempts.end(), skip) == attempts.end()) attempts.push_back(skip);
    }
    std::string first_error;
    for (const auto& skip : attempts) {
      if (load(skip, first_error)) break;
      if (obj_) {
        bpf_object__close(obj_);
        obj_ = nullptr;
      }
    }
    if (btf_fd_ >= 0) {
      ::close(btf_fd_); /* libbpf has read it during the load */
      btf_fd_ = -1;
    }
    if (!obj_) {
      reason = "eBPF load failed: " + first_error;
      return false;
    }

    auto* cfg = bpf_object__find_map_by_name(obj_, "edr_config");
    auto* events = bpf_object__find_map_by_name(obj_, "edr_events");
    drops_map_ = bpf_object__find_map_by_name(obj_, "edr_drops");
    if (!cfg || !events || !drops_map_) {
      reason = "eBPF object is missing its maps";
      return false;
    }
    cfg_fd_ = bpf_map__fd(cfg);
    if (!set_kinds(0)) {
      reason = std::string("cannot write the eBPF config map: ") + std::strerror(errno);
      return false;
    }

    std::size_t attached = 0;
    for (const auto& pn : kProgs) attached += attach_one(pn) ? 1 : 0;
    if (attached == 0) {
      reason = "no eBPF probe could be attached";
      return false;
    }
    for (const auto& c : kChangeProgs) attach_change(c);
    /* Without these the records are the same, with no tag (Phase 27a). */
    for (const auto& pn : kMaintProgs) (void)attach_one(pn);

    for (const auto& pn : kDnsProgs) {
      ProbeState st;
      st.name = pn.probe;
      if (!bpf_object__find_program_by_name(obj_, pn.prog)) {
        st.error = "missing from the object";
      } else if (skipped_in(skip_, pn.prog)) {
        st.error = "not loaded by this kernel" + (skip_error_.empty() ? std::string() : ": " + skip_error_);
      } else {
        st.error = kDnsProbeOff;
      }
      dns_probes_.push_back(std::move(st));
    }

    ring_fd_ = bpf_map__fd(events);
    ring_size_ = bpf_map__max_entries(events);
    if (bpfenv::env().child) return true;
    errno = 0;
    rb_ = ring_buffer__new(ring_fd_, &BpfProbe::on_sample, this, nullptr);
    if (failed(rb_)) {
      rb_ = nullptr;
      reason = "cannot open the eBPF ring buffer";
      return false;
    }
    return true;
  }

  int fd() const override { return rb_ ? ring_buffer__epoll_fd(rb_) : -1; }
  int ring_fd() const override { return bpfenv::env().child ? ring_fd_ : -1; }
  std::uint32_t ring_size() const override { return bpfenv::env().child ? ring_size_ : 0; }

  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    if (!rb_) return 0;
    fn_ = &fn;
    int n = ring_buffer__consume(rb_);
    fn_ = nullptr;
    return n < 0 ? 0 : n;
  }

  bool set_kinds(std::uint32_t kinds) override {
    std::uint32_t key = 0;
    edr_cfg c{};
    c.self_tgid = bpfenv::agent_tgid();
    c.kinds = kinds;
    /* Attach the DNS probes before reporting starts, detach after it stops. */
    if (kinds & EDR_KIND_DNS) attach_dns();
    const bool ok = bpf_map_update_elem(cfg_fd_, &key, &c, BPF_ANY) == 0;
    if (!(kinds & EDR_KIND_DNS)) detach_dns();
    return ok;
  }

  bool set_maint(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds) override {
    auto* t = bpf_object__find_map_by_name(obj_, "mt_tools");
    auto* r = bpf_object__find_map_by_name(obj_, "mt_roots");
    return t && r && write_maint(bpf_map__fd(t), bpf_map__fd(r), tools, seeds);
  }

  std::vector<ProbeState> dns_probes() const override { return dns_probes_; }

  std::uint64_t drops() const override {
    const int ncpu = libbpf_num_possible_cpus();
    if (ncpu <= 0 || !drops_map_) return 0;
    std::vector<std::uint64_t> v(static_cast<std::size_t>(ncpu), 0);
    std::uint32_t key = 0;
    if (bpf_map_lookup_elem(bpf_map__fd(drops_map_), &key, v.data()) != 0) return 0;
    std::uint64_t sum = 0;
    for (auto x : v) sum += x;
    return sum;
  }

  std::vector<ProbeState> probes() const override { return probes_; }

 private:
  /*
   * libbpf 0.5 only: when the kernel BTF holds kinds 0.5 cannot read, write
   * a downgraded copy to an unlinked temporary file for btf_custom_path and
   * leave out the fentry program, which needs libbpf to read the kernel
   * BTF itself. false (with reason) when the BTF cannot be downgraded.
   */
  bool old_libbpf_btf(std::vector<std::string>& base, std::string& reason) {
    std::ifstream in(kVmlinuxBtf, std::ios::binary);
    if (!in) {
      reason = std::string("cannot read ") + kVmlinuxBtf;
      return false;
    }
    const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!btf_needs_downgrade(raw)) return true;
    const BtfDowngrade d = downgrade_btf(raw);
    if (!d.ok) {
      reason = "libbpf " + libbpf_name() + " cannot read this kernel's BTF and it cannot be downgraded: " + d.error;
      return false;
    }
    std::string tmpl = bpfenv::env().scratch_dir + "/eclipse-agent-btf-XXXXXX";
    char* name = tmpl.data();
    const int fd = ::mkstemp(name);
    if (fd < 0) {
      reason = std::string("cannot write the downgraded kernel BTF: ") + std::strerror(errno);
      return false;
    }
    ::unlink(name);
    std::size_t off = 0;
    while (off < d.data.size()) {
      const ssize_t n = ::write(fd, d.data.data() + off, d.data.size() - off);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        reason = std::string("cannot write the downgraded kernel BTF: ") + std::strerror(n < 0 ? errno : EIO);
        ::close(fd);
        return false;
      }
      off += static_cast<std::size_t>(n);
    }
    btf_fd_ = fd;
    btf_path_ = "/proc/self/fd/" + std::to_string(fd);
    base_skip_ = {"edr_file_open"};
    base_skip_error_ = "needs libbpf 1.0 or newer on this kernel (libbpf " + libbpf_name() +
                       " cannot read its BTF, which fentry needs; exec and network use a downgraded copy)";
    base = base_skip_;
    log::info("edr: libbpf ", libbpf_name(), " cannot read this kernel's BTF; using a downgraded copy (",
              d.type_tags, " type tags, ", d.decl_tags, " decl tags, ", d.enum64s, " 64-bit enums), file probe off");
    return true;
  }

  /* A pair of change programs, listed as one probe. */
  void attach_change(const PairName& c) {
    const std::size_t before = links_.size();
    if (!attach_one({c.confirm, c.probe})) return;
    if (attach_one({c.note, c.probe})) {
      probes_.pop_back();
      return;
    }
    /* Without the note nothing would be sent: keep the error, drop both. */
    probes_.erase(probes_.end() - 2);
    while (links_.size() > before) {
      bpf_link__destroy(links_.back());
      links_.pop_back();
    }
  }

  /* Attaches one program and lists its state in probes_. */
  bool attach_one(const ProgName& pn) {
    ProbeState st;
    st.name = pn.probe;
    auto* prog = bpf_object__find_program_by_name(obj_, pn.prog);
    if (!prog) {
      st.error = "missing from the object";
    } else if (skipped_in(base_skip_, pn.prog)) {
      st.error = base_skip_error_;
    } else if (skipped_in(skip_, pn.prog)) {
      st.error = "not loaded by this kernel" + (skip_error_.empty() ? std::string() : ": " + skip_error_);
    } else {
      errno = 0;
      bpf_link* link = bpf_program__attach(prog);
      if (failed(link)) {
        const long code = link ? -reinterpret_cast<long>(link) : errno;
        st.error = std::string("attach failed: ") + std::strerror(static_cast<int>(code ? code : EINVAL));
        const auto w = take_warning();
        if (!w.empty()) st.error += " (" + w + ")";
      } else {
        links_.push_back(link);
        st.attached = true;
      }
    }
    if (!st.attached) log::warn("edr: probe ", st.name, " unavailable: ", st.error);
    const bool ok = st.attached;
    probes_.push_back(std::move(st));
    return ok;
  }

  void attach_dns() {
    if (dns_attached_ || !obj_) return;
    dns_attached_ = true;
    for (std::size_t i = 0; i < std::size(kDnsProgs) && i < dns_probes_.size(); ++i) {
      auto& st = dns_probes_[i];
      auto* prog = bpf_object__find_program_by_name(obj_, kDnsProgs[i].prog);
      if (!prog || skipped_in(skip_, kDnsProgs[i].prog)) continue;
      errno = 0;
      bpf_link* link = bpf_program__attach(prog);
      if (failed(link)) {
        const long code = link ? -reinterpret_cast<long>(link) : errno;
        st.error = std::string("attach failed: ") + std::strerror(static_cast<int>(code ? code : EINVAL));
        const auto w = take_warning();
        if (!w.empty()) st.error += " (" + w + ")";
        st.attached = false;
        log::warn("edr: probe ", st.name, " unavailable: ", st.error);
      } else {
        dns_links_.push_back(link);
        st.attached = true;
        st.error.clear();
      }
    }
  }

  void detach_dns() {
    for (auto* l : dns_links_) bpf_link__destroy(l);
    dns_links_.clear();
    if (!dns_attached_) return;
    dns_attached_ = false;
    for (std::size_t i = 0; i < std::size(kDnsProgs) && i < dns_probes_.size(); ++i) {
      auto& st = dns_probes_[i];
      if (st.attached) {
        st.attached = false;
        st.error = kDnsProbeOff;
      }
    }
  }

  static std::string libbpf_name() {
#if defined(LIBBPF_MAJOR_VERSION)
    return std::to_string(LIBBPF_MAJOR_VERSION) + "." + std::to_string(LIBBPF_MINOR_VERSION);
#else
    return "0.5";
#endif
  }

  static bool skipped_in(const std::vector<std::string>& list, const std::string& prog) {
    for (const auto& s : list) {
      if (s == prog) return true;
    }
    return false;
  }

  bool load(const std::vector<std::string>& skip, std::string& first_error) {
    errno = 0;
    obj_ = bpfc::open_mem(kEdrBpfObject, sizeof(kEdrBpfObject), btf_path_);
    if (failed(obj_)) {
      obj_ = nullptr;
      if (first_error.empty()) first_error = "cannot open the embedded object: " + take_warning();
      return false;
    }
    for (const auto& name : skip) {
      if (auto* p = bpf_object__find_program_by_name(obj_, name.c_str())) bpf_program__set_autoload(p, false);
    }
    take_warning();
    if (const auto rb = bpfenv::env().edr_ring_bytes; rb != 0) {
      if (auto* m = bpf_object__find_map_by_name(obj_, "edr_events")) (void)bpf_map__set_max_entries(m, rb);
    }
    const int err = bpfc::load(obj_, btf_path_);
    if (err != 0) {
      const auto w = take_warning();
      const std::string msg = std::strerror(err < 0 ? -err : err) + (w.empty() ? std::string() : " (" + w + ")");
      if (first_error.empty()) first_error = msg;
      log::debug("edr: load without ", skip.size(), " programs failed: ", msg);
      return false;
    }
    skip_ = skip;
    if (skip.size() > base_skip_.size()) skip_error_ = first_error;
    return true;
  }

  static int on_sample(void* ctx, void* data, std::size_t size) {
    auto* self = static_cast<BpfProbe*>(ctx);
    if (self->fn_) (*self->fn_)(data, size);
    return 0;
  }

  bpf_object* obj_ = nullptr;
  ring_buffer* rb_ = nullptr;
  int ring_fd_ = -1;
  std::uint32_t ring_size_ = 0;
  bpf_map* drops_map_ = nullptr;
  int cfg_fd_ = -1;
  std::vector<bpf_link*> links_;
  std::vector<ProbeState> probes_;
  std::vector<bpf_link*> dns_links_;
  std::vector<ProbeState> dns_probes_;
  bool dns_attached_ = false;
  std::vector<std::string> skip_;
  std::string skip_error_;
  std::vector<std::string> base_skip_;
  std::string base_skip_error_;
  int btf_fd_ = -1;
  std::string btf_path_;
  const std::function<void(const void*, std::size_t)>* fn_ = nullptr;
};

}

std::unique_ptr<Probe> Probe::open_local(std::string& reason) {
  if (!kernel_btf()) {
    reason = "the kernel has no BTF type information (/sys/kernel/btf/vmlinux)";
    return nullptr;
  }
  auto p = std::make_unique<BpfProbe>();
  if (!p->init(reason)) return nullptr;
  return p;
}

std::string kernel_release() {
  utsname u{};
  if (::uname(&u) != 0) return {};
  return u.release;
}

bool kernel_btf() { return ::access("/sys/kernel/btf/vmlinux", R_OK) == 0; }

}
