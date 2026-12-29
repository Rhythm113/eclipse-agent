/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * See plan.hpp.
 */

#include "memf/plan.hpp"

namespace eclipse::memf {

namespace {

constexpr const char* kMain[] = {"mprotect", "mmap", "connect", "exec"};

std::string prefix(const std::string& flavour) {
  if (flavour == "lsm") return "mf_lsm_";
  if (flavour == "fmodret") return "mf_fm_";
  if (flavour == "fentry") return "mf_fe_";
  return "mf_kp_";
}

}

const AlwaysProgram kAlwaysPrograms[12] = {{"mf_dup", "dup", "mf_dup_k", "dup", true},
                                          {"mf_dup2", "dup2", "mf_dup2_k", "dup2", true},
                                          {"mf_dup3", "dup3", "mf_dup3_k", "dup3", true},
                                          {"mf_memfd", "memfd", "mf_memfd_k", "memfd_create", false},
                                          {"mf_ptrace", "ptrace", "mf_ptrace_k", "ptrace", false},
                                          {"mf_vmwrite", "vmwrite", "mf_vmwrite_k", "process_vm_writev", false},
                                          {"mf_uring", "uring", "mf_uring_k", "io_uring_setup", false},
                                          {"mf_signal", "signal"},
                                          {"mf_fork", "fork"},
                                          {"mf_execd", "execd"},
                                          {"mt_check", "maint"},
                                          {"mt_exit", "maint_exit"}};

std::vector<std::string> LoadAttempt::programs() const {
  const std::string fv_s = fv ? "1" : "0";
  std::vector<std::string> out;
  for (const char* h : kMain) out.push_back(prefix(flavour) + h + "_" + fv_s);
  out.push_back(prefix(creds) + "creds_" + fv_s);
  return out;
}

std::vector<LoadAttempt> load_plan(bool lsm_active, bool fentry_ok) {
  std::vector<LoadAttempt> plan;
  if (lsm_active && fentry_ok) {
    plan.push_back({"lsm", "fentry", true});
    plan.push_back({"lsm", "fentry", false});
    plan.push_back({"lsm", "kprobe", true});
    plan.push_back({"lsm", "kprobe", false});
  }
  if (fentry_ok) {
    plan.push_back({"fmodret", "fentry", true});
    plan.push_back({"fmodret", "fentry", false});
    plan.push_back({"fentry", "fentry", true});
    plan.push_back({"fentry", "fentry", false});
  }
  plan.push_back({"kprobe", "kprobe", true});
  plan.push_back({"kprobe", "kprobe", false});
  return plan;
}

std::vector<std::string> all_programs() {
  std::vector<std::string> out;
  for (const char* fl : {"lsm", "fmodret", "fentry", "kprobe"}) {
    for (const char* fv : {"1", "0"}) {
      for (const char* h : kMain) out.push_back(prefix(fl) + h + "_" + fv);
      const std::string f(fl);
      if (f == "fentry" || f == "kprobe") out.push_back(prefix(fl) + "creds_" + fv);
    }
  }
  for (const auto& a : kAlwaysPrograms) {
    out.push_back(a.prog);
    if (a.kprog) out.push_back(a.kprog);
  }
  for (const auto& n : lsm_self_programs()) out.push_back(n);
  for (const auto& n : egress_programs()) out.push_back(n);
  return out;
}

std::vector<std::string> lsm_self_programs() { return {"mf_lsm_bpf", "mf_lsm_bpf_map"}; }

std::vector<std::string> egress_programs() {
  return {"eg_connect4_p", "eg_connect6_p", "eg_connect4", "eg_connect6", "eg_payload"};
}

bool lsm_list_has_bpf(std::string_view list) {
  std::size_t i = 0;
  while (i <= list.size()) {
    std::size_t j = list.find(',', i);
    if (j == std::string_view::npos) j = list.size();
    std::string_view item = list.substr(i, j - i);
    while (!item.empty() && (item.back() == '\n' || item.back() == ' ' || item.back() == '\r')) item.remove_suffix(1);
    while (!item.empty() && item.front() == ' ') item.remove_prefix(1);
    if (item == "bpf") return true;
    i = j + 1;
  }
  return false;
}

LinkCheck link_check(bool link_ok, unsigned long long attached, unsigned long long now) {
  if (now == 0) return LinkCheck::Gone;
  if (attached != 0 && now != attached) return LinkCheck::Replaced;
  return link_ok ? LinkCheck::Ok : LinkCheck::Tamper;
}

}
