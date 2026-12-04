/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * File helpers: bounded reads (including /proc files that report size 0),
 * atomic writes with explicit modes, and directory creation.
 */

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace eclipse::fs {

/* Reads at most max bytes. Returns nullopt if the file cannot be opened
   or is larger than max. */
std::optional<std::string> read_file(const std::string& path, std::size_t max = 4u << 20);

/* Writes path through a temporary file, fsync and rename. The final file
   has exactly the given mode. Throws std::system_error. */
void write_file_atomic(const std::string& path, std::string_view data, mode_t mode);

/* Creates path (and parents) if missing and forces its mode. Throws. */
void ensure_dir(const std::string& path, mode_t mode);

bool exists(const std::string& path);

std::string join(const std::string& dir, std::string_view name);

std::string trim(std::string_view s);

}
