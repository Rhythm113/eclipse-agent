/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Learned behaviour of memory forensics; see learned.hpp.
 */

#include "memf/learned.hpp"

#include <algorithm>
#include <cstdio>

namespace eclipse::memf {

namespace {

constexpr std::size_t kMaxKey = 4096; /* a program path or service name */
constexpr std::size_t kMaxItem = 256; /* a destination or program name */
constexpr std::int64_t kMaxLearnMs = 90LL * 86400 * 1000;

std::string base_of(std::string_view p) {
  const auto s = p.rfind('/');
  return std::string(s == std::string_view::npos ? p : p.substr(s + 1));
}

bool shell_name(std::string_view b) {
  return b == "sh" || b == "bash" || b == "dash" || b == "zsh" || b == "ksh" || b == "ash" || b == "busybox";
}

/* The words of a command line made by cmdline_text (spaces between). */
std::vector<std::string_view> words(std::string_view s) {
  std::vector<std::string_view> out;
  std::size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && s[i] == ' ') ++i;
    const std::size_t b = i;
    while (i < s.size() && s[i] != ' ') ++i;
    if (i > b) out.push_back(s.substr(b, i - b));
  }
  return out;
}

}

const char* seen_name(Seen s) {
  switch (s) {
    case Seen::Learning:
      return "learning";
    case Seen::Known:
      return "known";
    case Seen::New:
      return "new";
    case Seen::Full:
      return "full";
  }
  return "new";
}

std::string dest_key(const std::uint8_t a[16], std::uint16_t port) {
  static const std::uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  char buf[96];
  int n = 0;
  if (std::equal(mapped, mapped + 12, a)) {
    n = std::snprintf(buf, sizeof buf, "%u.%u.%u.0/24:%u", a[12], a[13], a[14], static_cast<unsigned>(port));
  } else {
    n = std::snprintf(buf, sizeof buf, "%x:%x:%x::/48:%u", (a[0] << 8) | a[1], (a[2] << 8) | a[3], (a[4] << 8) | a[5],
                  static_cast<unsigned>(port));
  }
  return n > 0 ? std::string(buf) : std::string();
}

std::vector<std::string> command_programs(std::string_view cmdline) {
  std::vector<std::string> out;
  const auto w = words(cmdline);
  if (w.size() < 3 || !shell_name(base_of(w[0])) || w[1] != "-c") return out;
  /* The command string starts after "-c" (and "--"); cmdline_text joined
     the arguments with spaces, so the rest of the line is the string. */
  std::size_t at = static_cast<std::size_t>(w[1].data() + w[1].size() - cmdline.data());
  std::string_view rest = cmdline.substr(at);
  while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1);
  if (rest.substr(0, 3) == "-- ") rest.remove_prefix(3);

  std::vector<std::string_view> segs;
  std::size_t b = 0;
  for (std::size_t i = 0; i <= rest.size(); ++i) {
    std::size_t skip = 0;
    if (i == rest.size()) {
      skip = 1;
    } else if (rest[i] == ';' || rest[i] == '|' || rest[i] == '&' || rest[i] == '\n' || rest[i] == '`' ||
               rest[i] == '?') {
      /* '?' is a newline after cmdline_text */
      skip = 1;
    } else if (rest.compare(i, 2, "$(") == 0) {
      skip = 2;
    }
    if (!skip) continue;
    if (i > b) segs.push_back(rest.substr(b, i - b));
    b = i + skip;
    i += skip - 1;
  }
  for (auto seg : segs) {
    for (auto word : words(seg)) {
      while (!word.empty() && (word.front() == '(' || word.front() == '{' || word.front() == '\'' ||
                               word.front() == '"' || word.front() == '!'))
        word.remove_prefix(1);
      while (!word.empty() && (word.back() == ')' || word.back() == '}' || word.back() == '\'' || word.back() == '"'))
        word.remove_suffix(1);
      if (word.empty()) continue;
      /* Variable assignments and redirections before the command. */
      if (word.find('=') != std::string_view::npos || word.front() == '<' || word.front() == '>' ||
          (word.front() >= '0' && word.front() <= '9'))
        continue;
      if (word == "then" || word == "do" || word == "else" || word == "exec" || word == "nohup" || word == "time")
        continue;
      if (word.front() == '$') break; /* a variable or an arithmetic, not a program */
      std::string name = base_of(word);
      if (name.empty() || name.size() > 64) break;
      if (std::find(out.begin(), out.end(), name) == out.end()) out.push_back(std::move(name));
      break;
    }
    if (out.size() >= 16) break;
  }
  return out;
}

Learned::Learned(const LearnLimits& lim) : lim_(lim) {}

void Learned::set_learn_ms(std::int64_t ms) { learn_ms_ = std::clamp<std::int64_t>(ms, 0, kMaxLearnMs); }

bool Learned::learning(const Entry& e, std::int64_t now_ms) const {
  /* first and now are not negative (parse refuses it), so the difference
     cannot overflow; a first-seen time in the future means still learning. */
  return now_ms - e.first < learn_ms_;
}

Seen Learned::judge(std::map<std::string, Entry>& m, std::size_t max_entries, std::size_t max_items,
                    const std::string& key, const std::vector<std::string>& items, std::int64_t now_ms,
                    std::vector<std::string>* unknown) {
  if (unknown) unknown->clear();
  if (key.empty() || key.size() > kMaxKey) {
    if (unknown) *unknown = items;
    return Seen::New;
  }
  auto it = m.find(key);
  if (it == m.end()) {
    if (m.size() >= max_entries) {
      full_ = true;
      if (unknown) *unknown = items;
      return Seen::Full;
    }
    it = m.emplace(key, Entry{now_ms, {}}).first;
    dirty_ = true;
  }
  Entry& e = it->second;
  if (learning(e, now_ms)) {
    for (const auto& x : items) {
      if (x.empty() || x.size() > kMaxItem || e.items.count(x)) continue;
      if (e.items.size() >= max_items) {
        full_ = true;
        break;
      }
      e.items.insert(x);
      dirty_ = true;
    }
    return Seen::Learning;
  }
  std::vector<std::string> miss;
  for (const auto& x : items)
    if (!e.items.count(x)) miss.push_back(x);
  const bool none = miss.empty();
  if (unknown) *unknown = std::move(miss);
  return none ? Seen::Known : Seen::New;
}

Seen Learned::destination(const std::string& program, const std::string& dest, std::int64_t now_ms) {
  return judge(programs_, lim_.programs, lim_.dests, program, {dest}, now_ms, nullptr);
}

Seen Learned::children(const std::string& service, const std::vector<std::string>& programs, std::int64_t now_ms,
                       std::vector<std::string>& unknown) {
  return judge(services_, lim_.services, lim_.children, service, programs, now_ms, &unknown);
}

std::string Learned::serialize() const {
  auto side = [](const std::map<std::string, Entry>& m) {
    nlohmann::json o = nlohmann::json::object();
    for (const auto& [k, e] : m) o[k] = {{"first", e.first}, {"items", e.items}};
    return o;
  };
  const nlohmann::json j = {{"version", 1}, {"programs", side(programs_)}, {"services", side(services_)}};
  return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

bool Learned::parse(std::string_view text, std::string& err) {
  const auto j = nlohmann::json::parse(text, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    err = "not a JSON object";
    return false;
  }
  if (!j.contains("version") || !j["version"].is_number_integer() || j["version"].get<std::int64_t>() != 1) {
    err = "unknown version";
    return false;
  }
  auto side = [&](const char* name, std::size_t max_entries, std::size_t max_items,
                  std::map<std::string, Entry>& out) -> bool {
    if (!j.contains(name)) return true;
    const auto& o = j[name];
    if (!o.is_object()) {
      err = std::string(name) + " is not an object";
      return false;
    }
    for (const auto& [k, v] : o.items()) {
      if (out.size() >= max_entries) break;
      if (k.empty() || k.size() > kMaxKey || !v.is_object() || !v.contains("first") || !v["first"].is_number_integer() ||
          !v.contains("items") || !v["items"].is_array()) {
        err = std::string("bad entry in ") + name;
        return false;
      }
      Entry e;
      e.first = v["first"].get<std::int64_t>();
      if (e.first < 0) {
        err = std::string("bad first-seen time in ") + name;
        return false;
      }
      for (const auto& x : v["items"]) {
        if (!x.is_string()) {
          err = std::string("bad item in ") + name;
          return false;
        }
        const auto& s = x.get_ref<const std::string&>();
        if (s.empty() || s.size() > kMaxItem) continue;
        if (e.items.size() >= max_items) break;
        e.items.insert(s);
      }
      out.emplace(k, std::move(e));
    }
    return true;
  };
  std::map<std::string, Entry> p, s;
  if (!side("programs", lim_.programs, lim_.dests, p) || !side("services", lim_.services, lim_.children, s))
    return false;
  programs_ = std::move(p);
  services_ = std::move(s);
  dirty_ = false;
  full_ = false;
  return true;
}

nlohmann::json Learned::summary(std::int64_t now_ms, std::size_t max_entries, std::size_t max_items) const {
  auto side = [&](const std::map<std::string, Entry>& m, const char* key_name, std::size_t& learning_n) {
    nlohmann::json list = nlohmann::json::array();
    for (const auto& [k, e] : m) {
      const bool l = learning(e, now_ms);
      if (l) ++learning_n;
      if (list.size() >= max_entries) continue;
      nlohmann::json items = nlohmann::json::array();
      for (const auto& x : e.items) {
        if (items.size() >= max_items) break;
        items.push_back(x);
      }
      list.push_back({{key_name, k},
                      {"state", l ? "learning" : "learned"},
                      {"first", e.first},
                      {"count", e.items.size()},
                      {"items", std::move(items)}});
    }
    return list;
  };
  std::size_t lp = 0, ls = 0;
  nlohmann::json progs = side(programs_, "program", lp);
  nlohmann::json svcs = side(services_, "service", ls);
  return {{"learn_days", learn_ms_ / (86400LL * 1000)},
          {"programs", programs_.size()},
          {"programs_learning", lp},
          {"services", services_.size()},
          {"services_learning", ls},
          {"store_full", full_},
          {"destinations", std::move(progs)},
          {"web_children", std::move(svcs)}};
}

}
