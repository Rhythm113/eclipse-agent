/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the /proc and /var/lib readers. These files come from
 * the kernel or the package manager, but a container or a broken mount
 * can serve anything, and a crash here takes the agent down. The first
 * byte picks the parser. Selectors 10 to 13 are the Phase 22d readers:
 * rpm, apk and pacman lists, dnf, zypper and apk update output, and the
 * distribution family.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

#include "collectors/disk.hpp"
#include "collectors/distro.hpp"
#include "collectors/memsec.hpp"
#include "collectors/modules.hpp"
#include "collectors/net.hpp"
#include "collectors/packages.hpp"
#include "collectors/system.hpp"
#include "collectors/updates.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  eclipse::fuzz::Input in(data, size);
  const auto which = in.u8() % 14;
  const std::string text = eclipse::fuzz::own(in.rest());

  switch (which) {
    case 0: {
      auto a = parse_proc_stat(text);
      (void)parse_boot_time(text);
      if (a) (void)cpu_percent(*a, *a);
      break;
    }
    case 1:
      (void)parse_meminfo(text);
      (void)parse_loadavg(text);
      (void)parse_uptime(text);
      break;
    case 2:
      (void)parse_os_release(text);
      (void)parse_cpu_model(text);
      (void)parse_cpu_flags(text);
      break;
    case 3: {
      auto all = parse_mounts(text);
      (void)select_mounts(all, {"/snap/*", "/run/*"});
      std::vector<std::string> names;
      for (const auto& m : all) names.push_back(m.mount);
      (void)unique_slugs(names);
      break;
    }
    case 4:
      for (const auto& [name, io] : parse_diskstats(text)) {
        (void)is_ignored_block_device(name);
        (void)is_stacked_block_device(name);
      }
      break;
    case 5:
      for (const auto& [name, c] : parse_net_dev(text)) (void)iface_ignored(name, {"veth*", "docker*"});
      break;
    case 6: {
      TcpStats st;
      parse_proc_net_tcp(text, false, st);
      parse_proc_net_tcp(text, true, st);
      (void)top_sources(st.syn_sources, 5);
      break;
    }
    case 7: {
      std::map<std::uint64_t, ListenSocket> out;
      parse_listen_table(text, "tcp", out);
      parse_listen_table(text, "udp6", out);
      break;
    }
    case 8:
      (void)parse_proc_modules(text);
      break;
    case 10: {
      if (parse_rpm_qa(text, 500).size() > 500) __builtin_trap();
      if (parse_apk_installed(text, 500).size() > 500) __builtin_trap();
      (void)parse_pacman_desc(text);
      break;
    }
    case 11:
      (void)parse_dnf_check_update(text);
      (void)parse_dnf_updateinfo(text);
      (void)nevra_name(text);
      break;
    case 12:
      (void)parse_zypper_updates(text);
      (void)count_zypper_rows(text);
      (void)parse_apk_version(text);
      break;
    case 13: {
      auto nl = text.find('\n');
      (void)distro::family_of(text.substr(0, nl), nl == std::string::npos ? std::string() : text.substr(nl + 1));
      break;
    }
    default: {
      auto pkgs = parse_dpkg_status(text, 500);
      if (pkgs.size() > 500) __builtin_trap();
      (void)packages_digest(pkgs);
      break;
    }
  }
  return 0;
}
