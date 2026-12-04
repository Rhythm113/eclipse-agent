/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Interactive setup: "eclipse-agent setup" asks about every setting of
 * agent.conf, section by section. Each section asks its main questions
 * first; its tuning numbers only come after "Change the advanced settings
 * for this part? [y/N]". At any question the user can type b (back),
 * p (pause and exit), r (review the answers and jump to a section) or ?
 * (help).
 *
 * The answers are saved after every question in a draft file
 * (state_dir/setup-draft.json, mode 0600), so a pause, Ctrl-C or a lost
 * SSH session loses nothing: the next "eclipse-agent setup" offers to
 * continue where it stopped. Passwords never go into the draft; they stay
 * in memory and are asked again after a resume. The draft is removed once
 * the configuration is written.
 */

#pragma once

#include <functional>
#include <iosfwd>
#include <string>

#include "core/config.hpp"
#include "setup/dbprep.hpp"

namespace eclipse::setup {

/* Exit code of run() and of "eclipse-agent setup" after a pause. */
inline constexpr int kExitPaused = 3;

struct Options {
  std::string config_path = kDefaultConfigPath;
  /* Empty: state_dir/setup-draft.json. */
  std::string draft_path;
  /* Prefix for the files looked at to suggest defaults (tests). */
  std::string root;
  /* Enable and restart eclipse-agent when the host is enrolled. */
  bool start_service = true;
  /* Reads one password without echo. Prints the prompt itself. False on
     end of input. */
  std::function<bool(const std::string& prompt, std::string& out)> read_secret;
  /* Runs mysql and psql for the database step; empty: the real tools. */
  dbprep::Runner run_tool;
};

/* Runs the questions on in/out. Returns 0 when the configuration was
   written, kExitPaused when the user paused (or the input ended) and 1 on
   an error. */
int run(std::istream& in, std::ostream& out, const Options& opt);

}
