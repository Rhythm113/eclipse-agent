/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Opening and loading the embedded eBPF objects with a custom kernel BTF
 * file across libbpf versions. Upstream libbpf 0.5 and later take the file
 * at open time (bpf_object_open_opts.btf_custom_path); the libbpf 0.5
 * snapshot RHEL 8 and its rebuilds ship has no such field and takes the
 * same file at load time instead (bpf_object_load_attr.target_btf_path).
 * CMake tests for the field and defines ECLIPSE_LIBBPF_BTF_CUSTOM_PATH
 * when it is there. Both routes feed the file to CO-RE relocation only.
 */
#pragma once

#include <bpf/libbpf.h>

#include <cstddef>
#include <string>

namespace eclipse::bpfc {

#if defined(ECLIPSE_LIBBPF_BTF_CUSTOM_PATH)
inline bpf_object* open_mem(const void* mem, std::size_t size, const std::string& btf) {
  DECLARE_LIBBPF_OPTS(bpf_object_open_opts, opts);
  if (!btf.empty()) opts.btf_custom_path = btf.c_str();
  return bpf_object__open_mem(mem, size, &opts);
}

inline int load(bpf_object* obj, const std::string& /*btf*/) { return bpf_object__load(obj); }
#else
inline bpf_object* open_mem(const void* mem, std::size_t size, const std::string& /*btf*/) {
  return bpf_object__open_mem(mem, size, nullptr);
}

inline int load(bpf_object* obj, const std::string& btf) {
  bpf_object_load_attr attr{};
  attr.obj = obj;
  attr.target_btf_path = btf.empty() ? nullptr : btf.c_str();
  return bpf_object__load_xattr(&attr);
}
#endif

}
