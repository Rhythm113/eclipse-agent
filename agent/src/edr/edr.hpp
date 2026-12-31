/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * EDR logic (Phase 14) that does not depend on eBPF, so it builds and is
 * tested everywhere, also on Ubuntu 18.04 where the probes are missing:
 *
 *   decode     raw ring buffer records into Record
 *   mask_args  hides passwords, tokens and keys in command lines
 *   classify   sorts a written path into "file", "persist" or nothing
 *   Learner    counts the unique items seen while learning
 *   Profile    the allowed items the server generated; match() tells a
 *              deviation from normal activity
 *   Control    learning on/off and the profile, set by the server with the
 *              edr.set command and kept in state_dir/edr.json
 *
 * The agent only observes and reports. Nothing here kills, blocks or
 * changes anything on the host.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::edr {

/* Limits, shared with the docs and the tests. */
constexpr std::size_t kMaxLearnItems = 5000;      /* unique items per learning period */
constexpr std::size_t kMaxArgSamples = 3;         /* masked command lines kept per exec item */
constexpr std::size_t kMaxArgsText = 400;         /* bytes of a masked command line */
constexpr std::size_t kMaxProfileEntries = 4000;  /* patterns in a profile, all kinds */
constexpr std::size_t kMaxProfileBytes = 512u << 10;
constexpr std::size_t kMaxPattern = 512;          /* bytes of one pattern string */

enum class Kind { Exec, Connect, Accept, Listen, File, Dns, Exit };

/* loginuid of a process outside any login session. */
constexpr std::uint32_t kNoAuid = 0xffffffffu;

/* One decoded ring buffer record. */
struct Record {
  Kind kind = Kind::Exec;
  std::uint32_t pid = 0;
  std::uint32_t ppid = 0;
  std::uint32_t uid = 0;
  std::uint64_t ts_ns = 0;
  std::string comm;
  std::string path;              /* exec: file given to execve; file: written path */
  /* file: how it was changed (Phase 27g) */
  std::string op;                /* write, rename, link, symlink, mode */
  std::uint32_t mode = 0;        /* write, mode: the permission bits */
  std::uint32_t owner = 0;       /* mode: the file's user id */
  bool setid = false;            /* it is, or became, setuid or setgid */
  bool holds = false;            /* a folder or symbolic link */
  bool source = false;           /* link: path is the old name, the new one is elsewhere */
  std::vector<std::string> argv; /* exec only */
  int family = 0;                /* 4 or 6, network only */
  std::string laddr, raddr;      /* text form, network only */
  std::uint16_t lport = 0, rport = 0;
  std::uint32_t count = 1;       /* connect, accept: connections the record
                                    stands for (deduplicated in the kernel,
                                    D161); 1 for every other record */
  std::string proto;             /* dns: "udp" or "tcp" */
  std::vector<std::uint8_t> payload; /* dns: the DNS message, TCP length prefix removed */
  /* exec and exit (command monitoring) */
  std::uint32_t euid = 0;
  std::uint32_t auid = kNoAuid; /* loginuid */
  std::uint32_t ses = 0xffffffffu;
  std::string tty;              /* exec: "pts/0", "tty1", or empty */
  std::uint32_t exit_code = 0;  /* exit: the wait status */
  /* The package manager it runs below (core/maint.hpp), 0 for none. */
  std::uint32_t maint_tool = 0;
  std::uint32_t maint_pid = 0;
  bool container = false; /* in a pid namespace of its own */
};

/* Decodes one record; false for a short or unknown one. */
bool decode(const void* data, std::size_t size, Record& out);

/* Splits NUL separated arguments, cutting each to a sane length. */
std::vector<std::string> split_args(const char* buf, std::size_t len);

/* The command line with secrets replaced by "***": values of password,
   token, secret and key style options (--password X, --password=X, -pX
   for mysql style tools, NAME=VALUE pairs), user:password@ in URLs and
   bearer tokens. Printable ASCII, at most max bytes. */
std::string mask_args(const std::vector<std::string>& argv, std::size_t max = kMaxArgsText);

/* Free text (a log message) with the same secrets masked: NAME=VALUE and
   NAME: VALUE pairs with a secret name, --password VALUE, Bearer and
   Basic credentials and user:password@ in URLs. Spacing is kept.
   Printable ASCII, at most max bytes. */
std::string mask_text(std::string_view text, std::size_t max);

/* What a write to path means. kind is empty when the write is not kept
   (a file under /home that is not an SSH key or shell startup file);
   "persist" for places that start programs or let users in, with what
   naming the mechanism; otherwise "file" with target generalised so a
   package upgrade does not produce thousands of items. */
struct WriteClass {
  std::string kind;   /* "", "file" or "persist" */
  std::string what;   /* persist: service, timer, cron, startup, preload, ssh_key, account, setuid */
  std::string target; /* identity target */
};
WriteClass classify(std::string_view path);

/* The same for a whole record. A file that is or became setuid is
   "persist" with what "setuid", on any path. A folder or symbolic link that
   takes the place of one classify() looks into (/root/.ssh,
   /etc/cron.d) counts as what it may hold. A hard link that leads out of
   a watched place (source) is kept only for persistence. */
WriteClass classify(const Record& r);

/* The path of a setuid file with the parts that differ each time a
   container runtime unpacks an image (long hex or numbered folders)
   replaced by "*". */
std::string setid_target(std::string_view path);

/* Drops editor and package manager suffixes (.dpkg-new, +, -, ~, ...)
   from a written path so the real file is named. */
std::string normalise_target(std::string_view path);

/* Shell glob: '*' any run of characters including '/', '?' one
   character. Everything else is literal. */
bool glob(std::string_view pattern, std::string_view text);

/* "*", an address, or a CIDR range (IPv4 or IPv6). */
bool addr_match(std::string_view pattern, std::string_view addr);

/* "*", a port, or a range "LOW-HIGH". */
bool port_match(std::string_view pattern, std::uint16_t port);

/* An observed item: kind ("exec", "connect", "accept", "listen", "file",
   "persist") and its identity fields. */
struct Item {
  std::string kind;
  nlohmann::json key = nlohmann::json::object();
};

/* Counts unique items while learning. */
class Learner {
 public:
  /* Adds n sightings (a deduplicated connect or accept record stands for
     several); sample is an extra value kept for exec items (the masked
     command line), at most kMaxArgSamples different ones. */
  void add(const Item& it, std::int64_t wall_ms, const std::string& sample = {}, std::uint64_t n = 1);

  /* The items seen since the last take, as edr.learn event fields:
     {kind, key..., count, first, last[, samples]}. Clears the table. */
  std::vector<nlohmann::json> take();

  std::size_t size() const { return items_.size(); }
  std::uint64_t overflow() const { return overflow_; }
  std::uint64_t take_overflow();

 private:
  struct Entry {
    Item item;
    std::uint64_t count = 0;
    std::int64_t first = 0, last = 0;
    std::vector<std::string> samples;
  };
  std::map<std::string, Entry> items_;
  std::uint64_t overflow_ = 0;
};

/* The allowed activity of one agent. Every pattern field accepts "*". */
struct Profile {
  struct Exec {
    std::string path, sha256, parent, user;
  };
  struct Net {
    std::string dir; /* connect, accept, listen or * */
    std::string path, addr, port, user;
  };
  struct File {
    std::string path, target;
  };
  struct Persist {
    std::string path, target, what;
  };

  std::int64_t version = 0;
  bool exec_on = true, net_on = true, file_on = true, persist_on = true;
  std::vector<Exec> exec;
  std::vector<Net> net;
  std::vector<File> file;
  std::vector<Persist> persist;

  /* Parses the profile the server sent; nullopt and error when invalid. */
  static std::optional<Profile> parse(const nlohmann::json& j, std::string& error);
  nlohmann::json to_json() const;

  /* True when the kind is watched and no pattern allows the item. */
  bool deviates(const Item& it) const;
  std::size_t entries() const { return exec.size() + net.size() + file.size() + persist.size(); }
};

/* Learning switch and profile, shared by the session (edr.set) and the
   collector. Thread safe. */
class Control {
 public:
  struct Settings {
    bool learning = false;
    std::optional<Profile> profile;
    std::int64_t changed = 0; /* wall ms */
  };

  explicit Control(std::string path) : path_(std::move(path)) {}

  /* Reads edr.json; a missing or broken file leaves EDR idle. */
  void load();

  /* Applies {learning, profile|null}; stores edr.json. Returns the status
     for the command result, or sets error. */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);

  Settings get() const;
  std::uint64_t generation() const;
  nlohmann::json status() const;

 private:
  void store_locked() const;

  std::string path_;
  mutable std::mutex mu_;
  Settings s_;
  std::uint64_t gen_ = 0;
};

}
