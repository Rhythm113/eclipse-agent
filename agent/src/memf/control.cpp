/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The memf.set command, see control.hpp.
 */

#include "memf/control.hpp"

#include <sstream>

#include "collectors/collector.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::memf {

using nlohmann::json;

namespace {

bool known_mode(const std::string& m) { return m == "off" || m == "shadow" || m == "enforce"; }

bool dest_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
         c == ':' || c == '/' || c == '_';
}

}

bool valid_egress_line(const std::string& line, std::string& error) {
  if (line.size() > control_limits::kMaxLine) {
    error = "egress line longer than 300 characters";
    return false;
  }
  std::istringstream in(line);
  std::vector<std::string> w;
  for (std::string t; in >> t;) w.push_back(t);
  if (w.size() < 2 || w.size() > 3) {
    error = "egress line must be SERVICE DEST[/LEN] [PORT,PORT]: " + line;
    return false;
  }
  for (char c : w[0]) {
    if (!dest_char(c) || c == '/' || c == ':') {
      error = "bad service name in egress line: " + line;
      return false;
    }
  }
  for (char c : w[1]) {
    if (!dest_char(c)) {
      error = "bad destination in egress line: " + line;
      return false;
    }
  }
  if (w.size() == 3) {
    std::stringstream ps(w[2]);
    std::string p;
    int n = 0;
    while (std::getline(ps, p, ',')) {
      if (p.empty() || p.size() > 5 || p.find_first_not_of("0123456789") != std::string::npos) {
        error = "bad port in egress line: " + line;
        return false;
      }
      const long v = std::stol(p);
      if (v < 1 || v > 65535 || ++n > 8) {
        error = "ports must be 1 to 65535, at most 8: " + line;
        return false;
      }
    }
  }
  return true;
}

void Control::load() {
  auto text = fs::read_file(path_, 1u << 20);
  if (!text) return;
  const json j = json::parse(*text, nullptr, false);
  if (!j.is_object()) {
    log::warn("memforensics: ignoring a broken ", path_);
    return;
  }
  Settings s;
  s.changed = j.value("changed", std::int64_t{0});
  if (auto m = j.find("mode"); m != j.end() && m->is_string() && known_mode(m->get<std::string>()))
    s.mode = m->get<std::string>();
  if (auto e = j.find("egress"); e != j.end() && e->is_array()) {
    std::vector<std::string> lines;
    std::string err;
    for (const auto& l : *e)
      if (l.is_string() && valid_egress_line(l.get<std::string>(), err) && lines.size() < control_limits::kMaxLines)
        lines.push_back(l.get<std::string>());
    s.egress = std::move(lines);
  }
  std::lock_guard<std::mutex> lk(mu_);
  s_ = std::move(s);
  ++gen_;
}

json Control::apply(const json& args, std::string& error) {
  if (!args.is_object()) {
    error = "arguments must be an object";
    return {};
  }
  Settings next;
  {
    std::lock_guard<std::mutex> lk(mu_);
    next = s_;
  }
  if (auto m = args.find("mode"); m != args.end()) {
    const std::string v = m->is_string() ? m->get<std::string>() : std::string{};
    if (v == "config") {
      next.mode.reset();
    } else if (known_mode(v)) {
      next.mode = v;
    } else {
      error = "mode must be off, shadow, enforce or config";
      return {};
    }
  }
  if (auto e = args.find("egress"); e != args.end()) {
    if (e->is_string() && e->get<std::string>() == "config") {
      next.egress.reset();
    } else if (e->is_array()) {
      if (e->size() > control_limits::kMaxLines) {
        error = "at most 256 egress lines";
        return {};
      }
      std::vector<std::string> lines;
      for (const auto& l : *e) {
        if (!l.is_string()) {
          error = "egress lines must be strings";
          return {};
        }
        if (!valid_egress_line(l.get<std::string>(), error)) return {};
        lines.push_back(l.get<std::string>());
      }
      next.egress = std::move(lines);
    } else {
      error = "egress must be a list of lines or \"config\"";
      return {};
    }
  }
  next.changed = collectors::wall_now_ms();
  std::lock_guard<std::mutex> lk(mu_);
  const Settings old = s_;
  s_ = std::move(next);
  try {
    store_locked();
  } catch (const std::exception& e) {
    s_ = old;
    error = std::string("cannot store memf-control.json: ") + e.what();
    return {};
  }
  ++gen_;
  json st = {{"mode", s_.mode ? json(*s_.mode) : json("config")}, {"changed", s_.changed}};
  st["egress"] = s_.egress ? json(*s_.egress) : json("config");
  return st;
}

void Control::store_locked() const {
  json j = {{"changed", s_.changed}};
  if (s_.mode) j["mode"] = *s_.mode;
  if (s_.egress) j["egress"] = *s_.egress;
  fs::write_file_atomic(path_, j.dump(), 0600);
}

Control::Settings Control::get() const {
  std::lock_guard<std::mutex> lk(mu_);
  return s_;
}

std::uint64_t Control::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

json Control::status() const {
  std::lock_guard<std::mutex> lk(mu_);
  json st = {{"mode", s_.mode ? json(*s_.mode) : json("config")}, {"changed", s_.changed}};
  st["egress"] = s_.egress ? json(*s_.egress) : json("config");
  return st;
}

}
