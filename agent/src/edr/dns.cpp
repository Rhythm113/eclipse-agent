/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * DNS query parsing, deduplication and the dns.set switch. See dns.hpp.
 */

#include "edr/dns.hpp"

#include <exception>
#include <utility>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::edr {

using nlohmann::json;

namespace {

constexpr std::size_t kHeader = 12;

void append_label_byte(std::string& out, std::uint8_t b) {
  if (b >= 'A' && b <= 'Z') {
    out.push_back(static_cast<char>(b - 'A' + 'a'));
  } else if (b > 0x20 && b < 0x7f && b != '.' && b != '\\') {
    out.push_back(static_cast<char>(b));
  } else {
    out.push_back('\\');
    out.push_back(static_cast<char>('0' + b / 100));
    out.push_back(static_cast<char>('0' + (b / 10) % 10));
    out.push_back(static_cast<char>('0' + b % 10));
  }
}

std::string server_text(const DnsQuery& q) {
  if (q.server.find(':') != std::string::npos) return "[" + q.server + "]:" + std::to_string(q.port);
  return q.server + ":" + std::to_string(q.port);
}

}

bool parse_dns_query(const std::uint8_t* data, std::size_t size, std::string& qname, std::uint16_t& qtype) {
  qname.clear();
  qtype = 0;
  if (!data || size < kHeader) return false;
  if (data[2] & 0x80) return false; /* a response */
  const unsigned qdcount = (static_cast<unsigned>(data[4]) << 8) | data[5];
  if (qdcount == 0) return false;
  std::size_t p = kHeader;
  std::size_t wire = 0;
  std::string name;
  for (;;) {
    if (p >= size) return false;
    const std::uint8_t len = data[p];
    ++p;
    ++wire;
    if (len == 0) break;
    if (len & 0xC0) return false; /* compression pointer or an extended label type */
    wire += len;
    if (wire + 1 > kDnsMaxName) return false;
    if (len > size - p) return false;
    if (!name.empty()) name.push_back('.');
    for (std::size_t i = 0; i < len; ++i) append_label_byte(name, data[p + i]);
    p += len;
  }
  if (size - p < 4) return false; /* type and class */
  qtype = static_cast<std::uint16_t>((static_cast<unsigned>(data[p]) << 8) | data[p + 1]);
  qname = name.empty() ? "." : std::move(name);
  return true;
}

std::string qtype_name(std::uint16_t qtype) {
  switch (qtype) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 10: return "NULL";
    case 12: return "PTR";
    case 13: return "HINFO";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 29: return "LOC";
    case 33: return "SRV";
    case 35: return "NAPTR";
    case 41: return "OPT";
    case 43: return "DS";
    case 46: return "RRSIG";
    case 47: return "NSEC";
    case 48: return "DNSKEY";
    case 52: return "TLSA";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 99: return "SPF";
    case 251: return "IXFR";
    case 252: return "AXFR";
    case 255: return "ANY";
    case 257: return "CAA";
    default: return std::to_string(qtype);
  }
}

DnsLog::DnsLog(std::size_t per_minute, std::int64_t window_ms, std::size_t max_keys)
    : per_minute_(per_minute), window_ms_(window_ms), max_keys_(max_keys) {}

void DnsLog::clear() {
  keys_.clear();
  dropped_ = 0;
  minute_count_ = 0;
}

void DnsLog::roll(std::int64_t now_ms, std::vector<collectors::Event>& out) {
  const std::int64_t minute = now_ms / 60000;
  if (minute == minute_) return;
  if (dropped_ > 0) {
    collectors::Event e;
    e.ts = now_ms;
    e.category = "dns";
    e.type = "dns.suppressed";
    e.severity = 2;
    e.fields = {{"dropped", dropped_}, {"limit_per_minute", per_minute_}};
    e.raw = std::to_string(dropped_) + " DNS queries over the per-minute limit were not reported";
    out.push_back(std::move(e));
  }
  dropped_ = 0;
  minute_ = minute;
  minute_count_ = 0;
}

bool DnsLog::budget(std::int64_t now_ms, std::vector<collectors::Event>& out) {
  roll(now_ms, out);
  if (minute_count_ >= per_minute_) return false;
  ++minute_count_;
  return true;
}

void DnsLog::emit(const DnsQuery& q, std::uint64_t count, std::int64_t now_ms, std::vector<collectors::Event>& out) {
  collectors::Event e;
  e.ts = now_ms;
  e.category = "dns";
  e.type = "dns.query";
  e.severity = 1;
  e.fields = {{"qname", q.qname}, {"qtype", q.qtype}, {"path", q.path},   {"comm", q.comm},
              {"pid", q.pid},     {"uid", q.uid},     {"user", q.user},   {"server", q.server},
              {"port", q.port},   {"proto", q.proto}, {"count", count}};
  e.raw = "DNS query " + q.qtype + " " + q.qname + " by " + q.path + " to " + server_text(q) + "/" + q.proto;
  if (count > 1) e.raw += " (" + std::to_string(count) + " times)";
  out.push_back(std::move(e));
  ++sent_;
}

void DnsLog::add(const DnsQuery& q, std::int64_t now_ms, std::vector<collectors::Event>& out) {
  roll(now_ms, out);
  std::string key = q.path;
  key += '\n';
  key += q.qname;
  key += '\n';
  key += q.qtype;
  if (auto it = keys_.find(key); it != keys_.end()) {
    Entry& e = it->second;
    e.last = q;
    if (now_ms - e.window_start < window_ms_) {
      ++e.pending;
      return;
    }
    /* The window is over: this query and those counted go out now, or
       wait for the next minute when the cap is reached. */
    if (budget(now_ms, out)) {
      emit(q, e.pending + 1, now_ms, out);
      e.pending = 0;
      e.window_start = now_ms;
    } else {
      ++e.pending;
    }
    return;
  }
  if (keys_.size() >= max_keys_) {
    for (auto it = keys_.begin(); it != keys_.end();) {
      if (it->second.pending == 0 && now_ms - it->second.window_start >= window_ms_) {
        it = keys_.erase(it);
      } else {
        ++it;
      }
    }
  }
  if (keys_.size() >= max_keys_ || !budget(now_ms, out)) {
    ++dropped_;
    ++dropped_total_;
    return;
  }
  emit(q, 1, now_ms, out);
  Entry e;
  e.last = q;
  e.window_start = now_ms;
  keys_.emplace(std::move(key), std::move(e));
}

void DnsLog::tick(std::int64_t now_ms, std::vector<collectors::Event>& out) {
  roll(now_ms, out);
  for (auto it = keys_.begin(); it != keys_.end();) {
    Entry& e = it->second;
    if (now_ms - e.window_start < window_ms_) {
      ++it;
      continue;
    }
    if (e.pending == 0) {
      it = keys_.erase(it);
      continue;
    }
    if (!budget(now_ms, out)) break;
    emit(e.last, e.pending, now_ms, out);
    e.pending = 0;
    e.window_start = now_ms;
    ++it;
  }
}

#if defined(ECLIPSE_HAVE_EDR)
DnsControl::DnsControl(std::string path) : path_(std::move(path)), available_(true) {}
#else
DnsControl::DnsControl(std::string path)
    : path_(std::move(path)), available_(false), reason_("built without eBPF support") {}
#endif

void DnsControl::load(bool default_enabled) {
  bool enabled = default_enabled;
  if (auto text = fs::read_file(path_, 4096)) {
    try {
      const json j = json::parse(*text);
      if (auto e = j.find("enabled"); e != j.end() && e->is_boolean()) enabled = e->get<bool>();
    } catch (const std::exception& e) {
      log::warn("dns: cannot read ", path_, ": ", e.what());
    }
  }
  std::lock_guard<std::mutex> lk(mu_);
  enabled_ = enabled;
  ++gen_;
}

json DnsControl::apply(const json& args, std::string& error) {
  const auto e = args.is_object() ? args.find("enabled") : args.end();
  if (!args.is_object() || e == args.end() || !e->is_boolean()) {
    error = "enabled must be true or false";
    return {};
  }
  const bool want = e->get<bool>();
  std::lock_guard<std::mutex> lk(mu_);
  if (want && !available_) {
    error = "DNS logging is unavailable: " + reason_;
    return {};
  }
  const json j = {{"enabled", want}, {"changed", collectors::wall_now_ms()}};
  try {
    fs::write_file_atomic(path_, j.dump(), 0600);
  } catch (const std::exception& ex) {
    error = std::string("cannot store dns.json: ") + ex.what();
    return {};
  }
  enabled_ = want;
  ++gen_;
  return {{"enabled", want}};
}

bool DnsControl::enabled() const {
  std::lock_guard<std::mutex> lk(mu_);
  return enabled_;
}

std::uint64_t DnsControl::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

void DnsControl::set_available(bool ok, const std::string& reason) {
#if !defined(ECLIPSE_HAVE_EDR)
  (void)ok;
  (void)reason;
  return; /* stays unavailable, built without eBPF support */
#else
  std::lock_guard<std::mutex> lk(mu_);
  available_ = ok;
  if (!ok && !reason.empty()) reason_ = reason;
  if (ok) reason_.clear();
#endif
}

bool DnsControl::available() const {
  std::lock_guard<std::mutex> lk(mu_);
  return available_;
}

std::string DnsControl::reason() const {
  std::lock_guard<std::mutex> lk(mu_);
  return reason_;
}

}
