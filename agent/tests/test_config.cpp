/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Configuration parser tests.
 */

#include "check.hpp"
#include "core/config.hpp"
#include "embedded.hpp"

using namespace eclipse;

TEST_CASE("config: shipped default parses") {
  Config c = parse_config(embedded::kDefaultConfig);
  CHECK_EQ(c.server, std::string(""));
  CHECK_EQ(c.state_dir, std::string("/var/lib/eclipse-agent"));
  CHECK_EQ(c.mode, std::string("none"));
  CHECK_EQ(c.web.catalina_base, std::string("/opt/tomcat"));
  CHECK(c.collectors.syslog.enabled);
  CHECK_EQ(c.collectors.syslog.source, std::string("auto"));
  CHECK_EQ(c.collectors.syslog.min_priority, 4);
  CHECK_EQ(c.collectors.syslog.max_per_minute, 300);
  CHECK(c.collectors.syslog.ignore_programs.size() == 6);
}

/* PLAN 23d: the S3 exemption dict. The default is sshd on 22; {} turns it off. */
TEST_CASE("config: memforensics socket_exempt") {
  Config d = parse_config(R"({})");
  CHECK_EQ(d.memforensics.socket_exempt.size(), std::size_t{1});
  CHECK(d.memforensics.socket_exempt.count("/usr/sbin/sshd") == 1);
  CHECK(d.memforensics.socket_exempt.at("/usr/sbin/sshd") == std::vector<std::uint16_t>{22});

  Config off = parse_config(R"({"memforensics":{"socket_exempt":{}}})");
  CHECK(off.memforensics.socket_exempt.empty());

  Config two = parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":[22,2222,22],"/opt/x/y":[8443]}}})");
  CHECK_EQ(two.memforensics.socket_exempt.size(), std::size_t{2});
  CHECK(two.memforensics.socket_exempt.at("/usr/sbin/sshd") == (std::vector<std::uint16_t>{22, 2222}));
  CHECK(two.memforensics.socket_exempt.at("/opt/x/y") == std::vector<std::uint16_t>{8443});

  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":[22]}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"sshd":[22]}}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":[]}}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":[0]}}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":[65536]}}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":["22"]}}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":[22.5]}}})"));
  CHECK_THROWS(parse_config(R"({"memforensics":{"socket_exempt":{"/usr/sbin/sshd":[1,2,3,4,5,6,7,8,9]}}})"));
}

TEST_CASE("config: block comments and overrides") {
  Config c = parse_config(R"({
    /* comment */ "server": "soc.example.net:9000",
    "mode": "php-nginx", "log_level": "debug",
    "web": { "webroot": "/srv/www" }, "future_key": 1
  })");
  CHECK_EQ(c.server, std::string("soc.example.net:9000"));
  CHECK_EQ(c.mode, std::string("php-nginx"));
  CHECK_EQ(c.log_level, std::string("debug"));
  CHECK_EQ(c.web.webroot, std::string("/srv/www"));
  CHECK_EQ(c.web.php_session_path, std::string("/var/lib/php/sessions"));
}

TEST_CASE("config: invalid values rejected") {
  CHECK_THROWS(parse_config("{"));
  CHECK_THROWS(parse_config("[]"));
  CHECK_THROWS(parse_config(R"({"mode":"iis"})"));
  CHECK_THROWS(parse_config(R"({"log_level":"loud"})"));
  CHECK_THROWS(parse_config(R"({"state_dir":"relative/dir"})"));
  CHECK_THROWS(parse_config(R"({"server":"bad host:1"})"));
  CHECK_THROWS(parse_config(R"({"server":42})"));
}

TEST_CASE("config: web block") {
  Config c = parse_config(R"({
    "mode": "java-tomcat",
    "web": { "manager_user": "eclipse", "status_interval_sec": 60, "min_rps": 5.5,
             "ratio_5xx": 0.5, "fpm_status_url": "fcgi:/run/php/php8.3-fpm.sock" }
  })");
  CHECK_EQ(c.web.manager_user, std::string("eclipse"));
  CHECK_EQ(c.web.status_interval_sec, 60);
  CHECK_EQ(c.web.min_rps, 5.5);
  CHECK_EQ(c.web.ratio_5xx, 0.5);
  CHECK_EQ(c.web.scan_4xx, 60);
  CHECK_EQ(c.web.auth_fail, 10);
  CHECK_EQ(c.web.manager_url, std::string("http://127.0.0.1:8080/manager/text"));

  CHECK_THROWS(parse_config(R"({"web":{"webroot":"www"}})"));
  CHECK_THROWS(parse_config(R"({"web":{"status_interval_sec":1}})"));
  CHECK_THROWS(parse_config(R"({"web":{"auth_fail":0}})"));
  CHECK_THROWS(parse_config(R"({"web":{"ratio_5xx":2}})"));
  CHECK_THROWS(parse_config(R"({"web":{"z":"4"}})"));
  CHECK_THROWS(parse_config(R"({"web":{"apache_status_url":"https://127.0.0.1/server-status"}})"));
  CHECK_THROWS(parse_config(R"({"web":{"fpm_status_url":"tcp://127.0.0.1:9000"}})"));
  CHECK_THROWS(parse_config(R"({"web":{"fpm_status_path":"status"}})"));
  CHECK_THROWS(parse_config(R"({"web":{"manager_user":"a:b"}})"));
}
