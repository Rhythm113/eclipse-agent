/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * checksec style inspection of an ELF executable (Phase 7). The file is
 * read with pread through a bounds checked view: every offset and size
 * taken from the file is validated against the file size and fixed
 * limits before it is used, so a hostile or truncated binary yields an
 * error, never an out of bounds read. Nothing is mapped or executed.
 *
 * Reported properties:
 *   pie        ET_DYN with an interpreter, or DF_1_PIE
 *   relro      full (PT_GNU_RELRO and BIND_NOW), partial, none
 *   canary     imports or defines __stack_chk_fail / __stack_chk_guard
 *   nx         PT_GNU_STACK present and not executable
 *   execstack  PT_GNU_STACK with PF_X
 *   rwx        a PT_LOAD segment that is writable and executable
 *   fortify    yes (some __*_chk), no (fortifiable calls, no _chk), n/a
 *   rpath, runpath   DT_RPATH and DT_RUNPATH strings
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace eclipse::collectors {

struct ElfReport {
  bool ok = false;
  std::string error;
  int bits = 0;
  std::uint16_t machine = 0;
  bool is_static = false;
  bool pie = false;
  std::string relro = "none";
  bool canary = false;
  bool nx = false;
  bool execstack = false;
  bool rwx = false;
  std::string fortify = "n/a";
  int fortified = 0;
  int fortifiable = 0;
  std::string rpath;
  std::string runpath;
  bool symbols_read = false; /* false: no symbol table, canary and fortify unknown */

  /* Short names of the missing protections, worst first. */
  std::vector<std::string> weaknesses() const;
};

/*
 * True when a DT_RPATH or DT_RUNPATH value lets the loader search a place
 * an attacker might control: an empty or relative entry (the current
 * directory) or a directory outside the system trees (/usr, /lib*, /opt,
 * /snap). $ORIGIN entries follow the binary and are accepted. Distribution
 * binaries such as systemd's carry a /usr/lib RUNPATH, which is safe.
 */
bool unsafe_search_path(const std::string& value);

/* Inspects an open file. size is the file size from fstat. */
ElfReport check_elf_fd(int fd, std::uint64_t size);

/* Opens path read only (O_NOFOLLOW is not used: /proc/PID/exe is a link). */
ElfReport check_elf(const std::string& path);

/* Same checks over an in-memory image (tests and fuzzing). */
ElfReport check_elf_bytes(const std::string& image);

}
