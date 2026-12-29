/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * See bpfwire.hpp.
 */

#include "privsep/bpfwire.hpp"

#include <cstdio>
#include <cstring>

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

std::string str(const json& j, const char* k) {
  return j.is_object() && j.contains(k) && j.at(k).is_string() ? j.at(k).get<std::string>() : std::string();
}

bool flag(const json& j, const char* k) { return j.is_object() && j.contains(k) && j.at(k).is_boolean() && j.at(k).get<bool>(); }

std::uint64_t num(const json& j, const char* k) {
  return j.is_object() && j.contains(k) && j.at(k).is_number_unsigned() ? j.at(k).get<std::uint64_t>() : 0;
}

std::string to_hex(const std::uint8_t* b, std::size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (std::size_t i = 0; i < n; ++i) {
    s.push_back(d[b[i] >> 4]);
    s.push_back(d[b[i] & 15]);
  }
  return s;
}

bool from_hex(const std::string& s, std::uint8_t* out, std::size_t n) {
  if (s.size() != n * 2) return false;
  auto v = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < n; ++i) {
    const int hi = v(s[2 * i]), lo = v(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>(hi * 16 + lo);
  }
  return true;
}

}

json states_to_json(const std::vector<edr::ProbeState>& v) {
  json a = json::array();
  for (const auto& s : v) a.push_back({{"name", s.name}, {"attached", s.attached}, {"error", s.error}});
  return a;
}

std::vector<edr::ProbeState> states_from_json(const json& j) {
  std::vector<edr::ProbeState> out;
  if (!j.is_array()) return out;
  for (const auto& e : j) {
    if (!e.is_object() || out.size() >= 64) continue;
    edr::ProbeState s;
    s.name = str(e, "name");
    s.attached = flag(e, "attached");
    s.error = str(e, "error");
    out.push_back(std::move(s));
  }
  return out;
}

json info_to_json(const memf::ProbeInfo& i) {
  json hooks = json::array();
  for (const auto& h : i.hooks) hooks.push_back({{"name", h.name}, {"attached", h.attached}, {"error", h.error}, {"via", h.via}});
  return {{"tier", std::string(1, i.tier)},
          {"flavour", i.flavour},
          {"creds", i.creds},
          {"find_vma", i.find_vma},
          {"fallback", i.fallback},
          {"hooks", hooks}};
}

memf::ProbeInfo info_from_json(const json& j) {
  memf::ProbeInfo i;
  const std::string t = str(j, "tier");
  i.tier = (t == "A" || t == "B") ? t[0] : 'C';
  i.flavour = str(j, "flavour");
  i.creds = str(j, "creds");
  i.find_vma = flag(j, "find_vma");
  i.fallback = str(j, "fallback");
  if (j.is_object() && j.contains("hooks") && j.at("hooks").is_array()) {
    for (const auto& h : j.at("hooks")) {
      if (!h.is_object() || i.hooks.size() >= 64) continue;
      memf::HookState s;
      s.name = str(h, "name");
      s.attached = flag(h, "attached");
      s.error = str(h, "error");
      s.via = str(h, "via");
      i.hooks.push_back(std::move(s));
    }
  }
  return i;
}

json inodes_to_json(const std::vector<memf::JitInode>& v) {
  json a = json::array();
  for (const auto& x : v) a.push_back(json::array({x.ino, x.dev}));
  return a;
}

std::vector<memf::JitInode> inodes_from_json(const json& j) {
  std::vector<memf::JitInode> out;
  if (!j.is_array()) return out;
  for (const auto& t : j) {
    if (!t.is_array() || t.size() != 2 || !t[0].is_number_unsigned() || !t[1].is_number_unsigned()) continue;
    out.push_back(memf::JitInode{t[0].get<std::uint64_t>(), static_cast<std::uint32_t>(t[1].get<std::uint64_t>())});
  }
  return out;
}

json maint_to_json(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds) {
  json t = json::array(), s = json::array();
  for (const auto& x : tools) t.push_back(json::array({x.ino, x.dev, x.id}));
  for (const auto& x : seeds) s.push_back(json::array({x.pid, x.start, x.id}));
  return {{"tools", std::move(t)}, {"seeds", std::move(s)}};
}

std::pair<std::vector<maint::Tool>, std::vector<maint::Seed>> maint_from_json(const json& j) {
  std::pair<std::vector<maint::Tool>, std::vector<maint::Seed>> out;
  if (!j.is_object()) return out;
  const auto each = [&](const char* key, auto&& fn) {
    if (!j.contains(key) || !j.at(key).is_array()) return;
    for (const auto& t : j.at(key)) {
      if (!t.is_array() || t.size() != 3 || !t[0].is_number_unsigned() || !t[1].is_number_unsigned() ||
          !t[2].is_number_unsigned())
        continue;
      fn(t[0].template get<std::uint64_t>(), t[1].template get<std::uint64_t>(), t[2].template get<std::uint32_t>());
    }
  };
  each("tools", [&](std::uint64_t ino, std::uint64_t dev, std::uint32_t id) {
    maint::Tool t;
    t.ino = ino;
    t.dev = static_cast<std::uint32_t>(dev);
    t.id = id;
    out.first.push_back(std::move(t));
  });
  each("seeds", [&](std::uint64_t pid, std::uint64_t start, std::uint32_t id) {
    out.second.push_back({static_cast<std::uint32_t>(pid), start, id});
  });
  return out;
}

json exempt_to_json(const std::vector<memf::SocketExempt>& v) {
  json a = json::array();
  for (const auto& x : v) a.push_back(json::array({x.ino, x.dev, x.port}));
  return a;
}

std::vector<memf::SocketExempt> exempt_from_json(const json& j) {
  std::vector<memf::SocketExempt> out;
  if (!j.is_array()) return out;
  for (const auto& t : j) {
    if (!t.is_array() || t.size() != 3 || !t[0].is_number_unsigned() || !t[1].is_number_unsigned() ||
        !t[2].is_number_unsigned())
      continue;
    memf::SocketExempt e;
    e.ino = t[0].get<std::uint64_t>();
    e.dev = static_cast<std::uint32_t>(t[1].get<std::uint64_t>());
    e.port = static_cast<std::uint16_t>(t[2].get<std::uint64_t>());
    out.push_back(e);
  }
  return out;
}

json egress_to_json(const memf::EgressConfig& c) {
  json sv = json::array(), al = json::array(), ns = json::array();
  for (const auto& s : c.services) sv.push_back({{"cgid", s.cgid}, {"id", s.id}, {"accepted", s.accepted}, {"path", s.path}});
  for (const auto& a : c.allow) {
    json ports = json::array();
    for (auto p : a.ports) ports.push_back(p);
    al.push_back({{"cgid", a.cgid}, {"addr", to_hex(a.addr, 16)}, {"prefix", a.prefix}, {"ports", ports}});
  }
  for (const auto& n : c.nets) ns.push_back({{"addr", to_hex(n.addr, 16)}, {"prefix", n.prefix}, {"flags", n.flags}});
  return {{"services", sv}, {"allow", al}, {"nets", ns}};
}

memf::EgressConfig egress_from_json(const json& j) {
  memf::EgressConfig c;
  if (!j.is_object()) return c;
  if (j.contains("services") && j.at("services").is_array()) {
    for (const auto& s : j.at("services")) {
      if (!s.is_object()) continue;
      memf::EgressService e;
      e.cgid = num(s, "cgid");
      e.id = static_cast<std::uint32_t>(num(s, "id"));
      e.accepted = flag(s, "accepted");
      e.path = str(s, "path");
      c.services.push_back(std::move(e));
    }
  }
  if (j.contains("allow") && j.at("allow").is_array()) {
    for (const auto& a : j.at("allow")) {
      if (!a.is_object()) continue;
      memf::EgressAllow e;
      e.cgid = num(a, "cgid");
      if (!from_hex(str(a, "addr"), e.addr, 16)) continue;
      e.prefix = static_cast<std::uint32_t>(num(a, "prefix"));
      if (a.contains("ports") && a.at("ports").is_array()) {
        for (const auto& p : a.at("ports")) {
          if (p.is_number_unsigned() && e.ports.size() < 8) e.ports.push_back(static_cast<std::uint16_t>(p.get<std::uint64_t>()));
        }
      }
      c.allow.push_back(std::move(e));
    }
  }
  if (j.contains("nets") && j.at("nets").is_array()) {
    for (const auto& n : j.at("nets")) {
      if (!n.is_object()) continue;
      memf::EgressNet e;
      if (!from_hex(str(n, "addr"), e.addr, 16)) continue;
      e.prefix = static_cast<std::uint32_t>(num(n, "prefix"));
      e.flags = static_cast<std::uint8_t>(num(n, "flags"));
      c.nets.push_back(e);
    }
  }
  return c;
}

json egress_status_to_json(const memf::EgressStatus& s) {
  return {{"loaded", s.loaded}, {"with_pid", s.with_pid}, {"error", s.error}, {"attached", s.attached}};
}

memf::EgressStatus egress_status_from_json(const json& j) {
  memf::EgressStatus s;
  s.loaded = flag(j, "loaded");
  s.with_pid = flag(j, "with_pid");
  s.error = str(j, "error");
  if (j.is_object() && j.contains("attached") && j.at("attached").is_array()) {
    for (const auto& a : j.at("attached")) {
      if (a.is_string() && s.attached.size() < 256) s.attached.push_back(a.get<std::string>());
    }
  }
  return s;
}

}
