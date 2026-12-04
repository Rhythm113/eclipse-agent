/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * ELF hardening checks. Fields are decoded byte by byte from little
 * endian buffers (no struct casts), for both ELFCLASS32 and ELFCLASS64.
 * Every count and size read from the file is capped before any buffer is
 * allocated, and every range is checked with overflow safe arithmetic.
 */

#include "collectors/elfcheck.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <set>
#include <string_view>

namespace eclipse::collectors {

namespace {

constexpr std::uint64_t kMaxFile = 4ull << 30;          /* larger files are skipped */
constexpr std::uint32_t kMaxPhnum = 4096;
constexpr std::uint32_t kMaxShnum = 65535;
constexpr std::size_t kMaxDynamic = 1u << 20;            /* bytes of PT_DYNAMIC */
constexpr std::size_t kMaxSymtab = 64u << 20;            /* bytes of one symbol table */
constexpr std::size_t kMaxStrtab = 32u << 20;            /* bytes of one string table */
constexpr std::size_t kMaxPath = 4096;                   /* RPATH and RUNPATH */

constexpr std::uint32_t PT_LOAD = 1, PT_DYNAMIC = 2, PT_INTERP = 3;
constexpr std::uint32_t PT_GNU_STACK = 0x6474e551, PT_GNU_RELRO = 0x6474e552;
constexpr std::uint32_t PF_X = 1, PF_W = 2;
constexpr std::int64_t DT_NULL = 0, DT_NEEDED = 1, DT_STRTAB = 5, DT_STRSZ = 10, DT_RPATH = 15, DT_BIND_NOW = 24;
constexpr std::int64_t DT_RUNPATH = 29, DT_FLAGS = 30, DT_FLAGS_1 = 0x6ffffffb;
constexpr std::uint64_t DF_BIND_NOW = 0x8, DF_1_NOW = 0x1, DF_1_PIE = 0x08000000;
constexpr std::uint32_t SHT_SYMTAB = 2, SHT_STRTAB = 3, SHT_DYNSYM = 11;
constexpr std::uint16_t ET_EXEC = 2, ET_DYN = 3;

class View {
 public:
  virtual ~View() = default;
  virtual std::uint64_t size() const = 0;
  /* Exactly n bytes at off, or false. */
  virtual bool read_at(std::uint64_t off, std::size_t n, char* dst) const = 0;

  bool in_range(std::uint64_t off, std::uint64_t n) const { return off <= size() && n <= size() - off; }

  bool block(std::uint64_t off, std::uint64_t n, std::size_t max, std::string& out) const {
    if (n > max || !in_range(off, n)) return false;
    out.resize(static_cast<std::size_t>(n));
    return n == 0 || read_at(off, static_cast<std::size_t>(n), out.data());
  }
};

class FdView : public View {
 public:
  FdView(int fd, std::uint64_t size) : fd_(fd), size_(size) {}
  std::uint64_t size() const override { return size_; }
  bool read_at(std::uint64_t off, std::size_t n, char* dst) const override {
    if (!in_range(off, n)) return false;
    std::size_t done = 0;
    while (done < n) {
      const ssize_t r = ::pread(fd_, dst + done, n - done, static_cast<off_t>(off + done));
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return false;
      done += static_cast<std::size_t>(r);
    }
    return true;
  }

 private:
  int fd_;
  std::uint64_t size_;
};

class BytesView : public View {
 public:
  explicit BytesView(const std::string& b) : b_(b) {}
  std::uint64_t size() const override { return b_.size(); }
  bool read_at(std::uint64_t off, std::size_t n, char* dst) const override {
    if (!in_range(off, n)) return false;
    if (n) std::memcpy(dst, b_.data() + off, n);
    return true;
  }

 private:
  const std::string& b_;
};

/* Little endian field access with a bounds check against the buffer. */
struct Buf {
  std::string_view b;
  bool bad = false;

  std::uint64_t uint(std::size_t off, std::size_t width) {
    if (off > b.size() || width > b.size() - off) {
      bad = true;
      return 0;
    }
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < width; ++i) {
      v |= static_cast<std::uint64_t>(static_cast<unsigned char>(b[off + i])) << (8 * i);
    }
    return v;
  }
  std::uint16_t u16(std::size_t off) { return static_cast<std::uint16_t>(uint(off, 2)); }
  std::uint32_t u32(std::size_t off) { return static_cast<std::uint32_t>(uint(off, 4)); }
};

struct Phdr {
  std::uint32_t type = 0, flags = 0;
  std::uint64_t offset = 0, vaddr = 0, filesz = 0, memsz = 0;
};

struct Shdr {
  std::uint32_t type = 0, link = 0;
  std::uint64_t offset = 0, size = 0, entsize = 0;
};

const std::set<std::string_view>& fortifiable_names() {
  static const std::set<std::string_view> k = {
      "memcpy",   "memmove",  "mempcpy",   "memset",   "stpcpy",    "stpncpy",       "strcat",        "strcpy",
      "strncat",  "strncpy",  "sprintf",   "snprintf", "vsprintf",  "vsnprintf",     "printf",        "fprintf",
      "vprintf",  "vfprintf", "dprintf",   "vdprintf", "asprintf",  "vasprintf",     "gets",          "fgets",
      "fgets_unlocked",       "read",      "pread",    "pread64",   "recv",          "recvfrom",      "readlink",
      "readlinkat",           "getcwd",    "getwd",    "realpath",  "wcscpy",        "wcsncpy",       "wcscat",
      "wcsncat",  "wmemcpy",  "wmemmove",  "wmemset",  "wcpcpy",    "wcpncpy",       "swprintf",      "vswprintf",
      "mbstowcs", "wcstombs", "wcrtomb",   "mbsrtowcs", "wcsrtombs", "confstr",      "getgroups",     "gethostname",
      "getdomainname",        "ttyname_r", "getlogin_r", "ptsname_r", "poll",         "ppoll",         "longjmp",
      "explicit_bzero",       "fread",     "fread_unlocked",        "syslog",        "vsyslog",       "obstack_printf",
      "obstack_vprintf",      "realpath",  "wprintf",  "fwprintf", "vwprintf",     "vfwprintf",     "fgetws",
      "fgetws_unlocked"};
  return k;
}

class Parser {
 public:
  Parser(const View& v, ElfReport& r) : v_(v), r_(r) {}

  void run() {
    if (v_.size() > kMaxFile) return fail("file too large");
    std::string hdr;
    if (!v_.block(0, std::min<std::uint64_t>(64, v_.size()), 64, hdr) || hdr.size() < 52) return fail("not an ELF file");
    if (hdr.compare(0, 4, "\x7f" "ELF") != 0) return fail("not an ELF file");
    const unsigned char cls = static_cast<unsigned char>(hdr[4]);
    const unsigned char data = static_cast<unsigned char>(hdr[5]);
    if (cls != 1 && cls != 2) return fail("bad ELF class");
    if (data != 1) return fail("big endian ELF not supported");
    is64_ = cls == 2;
    r_.bits = is64_ ? 64 : 32;
    if (is64_ && hdr.size() < 64) return fail("truncated ELF header");

    Buf h{hdr};
    type_ = h.u16(16);
    r_.machine = h.u16(18);
    std::uint64_t phoff, shoff;
    std::uint32_t phentsize, phnum, shentsize, shnum;
    if (is64_) {
      phoff = h.uint(32, 8);
      shoff = h.uint(40, 8);
      phentsize = h.u16(54);
      phnum = h.u16(56);
      shentsize = h.u16(58);
      shnum = h.u16(60);
    } else {
      phoff = h.u32(28);
      shoff = h.u32(32);
      phentsize = h.u16(42);
      phnum = h.u16(44);
      shentsize = h.u16(46);
      shnum = h.u16(48);
    }
    if (h.bad) return fail("truncated ELF header");
    if (type_ != ET_EXEC && type_ != ET_DYN) return fail("not an executable");

    if (!read_phdrs(phoff, phentsize, phnum)) return;
    read_shdrs(shoff, shentsize, shnum); /* optional: stripped files may have none */
    evaluate_segments();
    read_dynamic();
    read_symbols();
    finish();
    r_.ok = true;
  }

 private:
  void fail(const char* why) {
    r_.ok = false;
    r_.error = why;
  }

  bool read_phdrs(std::uint64_t off, std::uint32_t entsize, std::uint32_t num) {
    const std::uint32_t need = is64_ ? 56 : 32;
    if (num == 0) {
      fail("no program headers");
      return false;
    }
    if (num > kMaxPhnum || entsize < need) {
      fail("bad program header table");
      return false;
    }
    std::string tab;
    if (!v_.block(off, static_cast<std::uint64_t>(entsize) * num, std::uint64_t{kMaxPhnum} * 256u, tab)) {
      fail("program header table out of range");
      return false;
    }
    for (std::uint32_t i = 0; i < num; ++i) {
      Buf b{std::string_view(tab).substr(static_cast<std::size_t>(i) * entsize, entsize)};
      Phdr p;
      p.type = b.u32(0);
      if (is64_) {
        p.flags = b.u32(4);
        p.offset = b.uint(8, 8);
        p.vaddr = b.uint(16, 8);
        p.filesz = b.uint(32, 8);
        p.memsz = b.uint(40, 8);
      } else {
        p.offset = b.u32(4);
        p.vaddr = b.u32(8);
        p.filesz = b.u32(16);
        p.memsz = b.u32(20);
        p.flags = b.u32(24);
      }
      if (b.bad) {
        fail("bad program header");
        return false;
      }
      phdrs_.push_back(p);
    }
    return true;
  }

  void read_shdrs(std::uint64_t off, std::uint32_t entsize, std::uint32_t num) {
    const std::uint32_t need = is64_ ? 64 : 40;
    if (off == 0 || num == 0 || num > kMaxShnum || entsize < need) return;
    std::string tab;
    if (!v_.block(off, static_cast<std::uint64_t>(entsize) * num, std::uint64_t{kMaxShnum} * 128u, tab)) return;
    for (std::uint32_t i = 0; i < num; ++i) {
      Buf b{std::string_view(tab).substr(static_cast<std::size_t>(i) * entsize, entsize)};
      Shdr s;
      s.type = b.u32(4);
      if (is64_) {
        s.offset = b.uint(24, 8);
        s.size = b.uint(32, 8);
        s.link = b.u32(40);
        s.entsize = b.uint(56, 8);
      } else {
        s.offset = b.u32(16);
        s.size = b.u32(20);
        s.link = b.u32(24);
        s.entsize = b.u32(36);
      }
      if (b.bad) {
        shdrs_.clear();
        return;
      }
      shdrs_.push_back(s);
    }
  }

  void evaluate_segments() {
    bool stack = false;
    for (const auto& p : phdrs_) {
      if (p.type == PT_INTERP) has_interp_ = true;
      if (p.type == PT_DYNAMIC) has_dynamic_ = true;
      if (p.type == PT_GNU_RELRO) has_relro_ = true;
      if (p.type == PT_GNU_STACK) {
        stack = true;
        r_.execstack = (p.flags & PF_X) != 0;
      }
      if (p.type == PT_LOAD && (p.flags & PF_W) && (p.flags & PF_X)) r_.rwx = true;
    }
    r_.nx = stack && !r_.execstack;
    r_.is_static = !has_interp_ && !has_dynamic_;
  }

  /* File offset of a virtual address inside a PT_LOAD segment. */
  bool vaddr_to_offset(std::uint64_t va, std::uint64_t& off) const {
    for (const auto& p : phdrs_) {
      if (p.type != PT_LOAD) continue;
      if (va >= p.vaddr && va - p.vaddr < p.filesz) {
        const std::uint64_t delta = va - p.vaddr;
        if (p.offset > UINT64_MAX - delta) return false;
        off = p.offset + delta;
        return true;
      }
    }
    return false;
  }

  std::string dyn_string(std::uint64_t strtab_off, std::uint64_t strsz, std::uint64_t idx) const {
    if (idx >= strsz || strtab_off > UINT64_MAX - idx) return {};
    const std::uint64_t start = strtab_off + idx;
    if (!v_.in_range(start, 1)) return {};
    const std::uint64_t avail = std::min<std::uint64_t>({strsz - idx, v_.size() - start, kMaxPath});
    std::string s;
    if (!v_.block(start, avail, kMaxPath, s)) return {};
    auto nul = s.find('\0');
    if (nul != std::string::npos) s.resize(nul);
    return s;
  }

  void read_dynamic() {
    const Phdr* dyn = nullptr;
    for (const auto& p : phdrs_) {
      if (p.type == PT_DYNAMIC) dyn = &p;
    }
    if (!dyn) return;
    std::string tab;
    const std::uint64_t n = std::min<std::uint64_t>(dyn->filesz, kMaxDynamic);
    if (!v_.block(dyn->offset, n, kMaxDynamic, tab)) return;
    const std::size_t ent = is64_ ? 16 : 8;
    const std::size_t half = ent / 2;
    std::uint64_t strtab = 0, strsz = 0, rpath = UINT64_MAX, runpath = UINT64_MAX;
    bool have_strtab = false;
    Buf b{tab};
    for (std::size_t off = 0; off + ent <= tab.size(); off += ent) {
      std::uint64_t raw = b.uint(off, half);
      const std::uint64_t val = b.uint(off + half, half);
      /* d_tag is signed; sign extend the 32 bit form. */
      std::int64_t tag = is64_ ? static_cast<std::int64_t>(raw) : static_cast<std::int32_t>(static_cast<std::uint32_t>(raw));
      if (tag == DT_NULL) break;
      switch (tag) {
        case DT_NEEDED: has_needed_ = true; break;
        case DT_BIND_NOW: bind_now_ = true; break;
        case DT_FLAGS:
          if (val & DF_BIND_NOW) bind_now_ = true;
          break;
        case DT_FLAGS_1:
          if (val & DF_1_NOW) bind_now_ = true;
          if (val & DF_1_PIE) flag_pie_ = true;
          break;
        case DT_STRTAB:
          strtab = val;
          have_strtab = true;
          break;
        case DT_STRSZ: strsz = val; break;
        case DT_RPATH: rpath = val; break;
        case DT_RUNPATH: runpath = val; break;
        default: break;
      }
    }
    std::uint64_t str_off = 0;
    if (have_strtab && vaddr_to_offset(strtab, str_off)) {
      if (strsz == 0 || strsz > kMaxStrtab) strsz = kMaxStrtab;
      if (rpath != UINT64_MAX) r_.rpath = dyn_string(str_off, strsz, rpath);
      if (runpath != UINT64_MAX) r_.runpath = dyn_string(str_off, strsz, runpath);
    }
  }

  void scan_table(const Shdr& sym) {
    if (sym.link >= shdrs_.size()) return;
    const Shdr& str = shdrs_[sym.link];
    if (str.type != SHT_STRTAB) return;
    const std::size_t ent = is64_ ? 24 : 16;
    if (sym.size > kMaxSymtab || str.size > kMaxStrtab) return;
    std::string syms, strs;
    if (!v_.block(sym.offset, sym.size, kMaxSymtab, syms) || !v_.block(str.offset, str.size, kMaxStrtab, strs)) return;
    r_.symbols_read = true;
    Buf b{syms};
    const auto& fort = fortifiable_names();
    for (std::size_t off = 0; off + ent <= syms.size(); off += ent) {
      const std::uint32_t name = b.u32(off);
      if (name == 0 || name >= strs.size()) continue;
      const std::size_t end = strs.find('\0', name);
      const std::string_view s =
          std::string_view(strs).substr(name, (end == std::string::npos ? strs.size() : end) - name);
      if (s.size() > 256) continue;
      if (s == "__stack_chk_fail" || s == "__stack_chk_guard" || s == "__stack_chk_fail_local" ||
          s == "__intel_security_cookie") {
        r_.canary = true;
        continue;
      }
      if (s.size() > 6 && s.substr(0, 2) == "__" && s.substr(s.size() - 4) == "_chk") {
        auto base = s.substr(2, s.size() - 6);
        if (fort.count(base)) chk_.insert(std::string(base));
        continue;
      }
      if (fort.count(s)) plain_.insert(std::string(s));
    }
  }

  void read_symbols() {
    /* The dynamic table is what a dynamically linked program imports;
       a static program keeps its names (if not stripped) in .symtab.
       A static PIE has PT_DYNAMIC for its own relocations but no
       interpreter and no DT_NEEDED: it is static too. */
    if (!has_interp_ && !has_needed_ && flag_pie_) r_.is_static = true;
    for (const auto& s : shdrs_) {
      if (s.type == SHT_DYNSYM) scan_table(s);
    }
    if (r_.is_static || !r_.symbols_read) {
      for (const auto& s : shdrs_) {
        if (s.type == SHT_SYMTAB) scan_table(s);
      }
    }
  }

  void finish() {
    r_.pie = type_ == ET_DYN || flag_pie_;
    if (has_relro_) r_.relro = bind_now_ ? "full" : "partial";
    else r_.relro = "none";
    r_.fortified = static_cast<int>(chk_.size());
    int unfortified = 0;
    for (const auto& p : plain_) {
      if (!chk_.count(p)) ++unfortified;
    }
    r_.fortifiable = r_.fortified + unfortified;
    if (!r_.symbols_read) r_.fortify = "unknown";
    else if (r_.fortified > 0) r_.fortify = "yes";
    else if (unfortified > 0) r_.fortify = "no";
    else r_.fortify = "n/a";
  }

  const View& v_;
  ElfReport& r_;
  bool is64_ = true;
  std::uint16_t type_ = 0;
  std::vector<Phdr> phdrs_;
  std::vector<Shdr> shdrs_;
  bool has_interp_ = false, has_dynamic_ = false, has_relro_ = false;
  bool bind_now_ = false, flag_pie_ = false, has_needed_ = false;
  std::set<std::string> chk_, plain_;
};

}

std::vector<std::string> ElfReport::weaknesses() const {
  std::vector<std::string> w;
  if (!ok) return w;
  if (execstack) w.emplace_back("execstack");
  else if (!nx) w.emplace_back("no-nx");
  if (rwx) w.emplace_back("rwx-segment");
  if (symbols_read && !canary) w.emplace_back("no-canary");
  if (!pie) w.emplace_back("no-pie");
  if (relro == "none") w.emplace_back("no-relro");
  else if (relro == "partial") w.emplace_back("partial-relro");
  if (fortify == "no") w.emplace_back("no-fortify");
  if (unsafe_search_path(rpath)) w.emplace_back("rpath");
  if (unsafe_search_path(runpath)) w.emplace_back("runpath");
  return w;
}

bool unsafe_search_path(const std::string& value) {
  static const char* const kTrusted[] = {"/usr/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/opt/", "/snap/"};
  if (value.empty()) return false;
  std::size_t start = 0;
  while (start <= value.size()) {
    std::size_t end = value.find(':', start);
    if (end == std::string::npos) end = value.size();
    std::string dir = value.substr(start, end - start);
    start = end + 1;
    if (dir.rfind("$ORIGIN", 0) == 0 || dir.rfind("${ORIGIN}", 0) == 0) continue;
    if (dir.empty() || dir[0] != '/') return true; /* empty or relative: the current directory */
    if (dir.find("/..") != std::string::npos) return true;
    if (dir.back() != '/') dir += '/';
    bool ok = false;
    for (const char* t : kTrusted) {
      if (dir.rfind(t, 0) == 0) {
        ok = true;
        break;
      }
    }
    if (!ok) return true;
  }
  return false;
}

ElfReport check_elf_fd(int fd, std::uint64_t size) {
  ElfReport r;
  FdView v(fd, size);
  Parser(v, r).run();
  return r;
}

ElfReport check_elf(const std::string& path) {
  ElfReport r;
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
  if (fd < 0) {
    r.error = std::string("open: ") + std::strerror(errno);
    return r;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    r.error = "not a regular file";
    return r;
  }
  r = check_elf_fd(fd, static_cast<std::uint64_t>(st.st_size));
  ::close(fd);
  return r;
}

ElfReport check_elf_bytes(const std::string& image) {
  ElfReport r;
  BytesView v(image);
  Parser(v, r).run();
  return r;
}

}
