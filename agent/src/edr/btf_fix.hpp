/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Kernel BTF for old libbpf. libbpf 0.5 (Ubuntu 22.04) reads BTF kinds up
 * to FLOAT only; kernels from 5.16 on also write DECL_TAG, TYPE_TAG and
 * ENUM64 (the 22.04 HWE and cloud kernels do), and libbpf 0.5 then cannot
 * read /sys/kernel/btf/vmlinux at all. downgrade_btf() rewrites raw BTF
 * into the kinds 0.5 knows, the way libbpf 1.x itself downgrades BTF for
 * old kernels:
 *   DECL_TAG -> INT (no name, 1 byte)   same size, nothing refers to it
 *   TYPE_TAG -> CONST                   keeps the type it points at
 *   ENUM64   -> ENUM                    same size, values cut to 32 bits
 * Type ids stay the same (one type in, one type out) and the string
 * section is copied as is, so CO-RE relocations against the result match
 * the running kernel. No libbpf here: the unit tests run in every build.
 */

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace eclipse::edr {

struct BtfDowngrade {
  bool ok = false;      /* false: not raw BTF or a kind this code does not know */
  std::string error;    /* why, when !ok */
  std::string data;     /* the rewritten BTF, when ok */
  std::size_t types = 0;
  std::size_t decl_tags = 0;
  std::size_t type_tags = 0;
  std::size_t enum64s = 0;
  bool changed() const { return decl_tags + type_tags + enum64s > 0; }
};

/* True when raw BTF holds a kind newer than FLOAT (or cannot be read). */
bool btf_needs_downgrade(std::string_view raw);

BtfDowngrade downgrade_btf(std::string_view raw);

}
