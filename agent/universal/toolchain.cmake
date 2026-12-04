#[[
  Eclipse - Security Operations Center
  Author: Rhythm113

  CMake toolchain file of the universal agent build (PLAN 13.5, D95). Pass
  -DECLIPSE_UNIVERSAL_TC=x86_64-glibc|x86_64-musl|aarch64-glibc|aarch64-musl;
  the compilers are the crosstool-NG ones in /opt/x-tools/bin and every
  library and package is looked up only in /opt/deps, where build-deps.sh
  put the static archives. Used for libssh and for the agent itself.
]]

if(NOT ECLIPSE_UNIVERSAL_TC)
  set(ECLIPSE_UNIVERSAL_TC "$ENV{ECLIPSE_UNIVERSAL_TC}")
endif()
if(NOT ECLIPSE_UNIVERSAL_TC MATCHES "^(x86_64|aarch64)-(glibc|musl)$")
  message(FATAL_ERROR "set ECLIPSE_UNIVERSAL_TC to x86_64-glibc, x86_64-musl, aarch64-glibc or aarch64-musl")
endif()
set(ENV{ECLIPSE_UNIVERSAL_TC} "${ECLIPSE_UNIVERSAL_TC}")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES ECLIPSE_UNIVERSAL_TC)

set(eclipse_arch ${CMAKE_MATCH_1})
if(CMAKE_MATCH_2 STREQUAL "glibc")
  set(eclipse_triple ${eclipse_arch}-eclipse-linux-gnu)
else()
  set(eclipse_triple ${eclipse_arch}-eclipse-linux-musl)
endif()

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR ${eclipse_arch})
set(CMAKE_C_COMPILER /opt/x-tools/bin/${eclipse_triple}-gcc)
set(CMAKE_CXX_COMPILER /opt/x-tools/bin/${eclipse_triple}-g++)
set(CMAKE_AR /opt/x-tools/bin/${eclipse_triple}-ar CACHE FILEPATH "")
set(CMAKE_RANLIB /opt/x-tools/bin/${eclipse_triple}-ranlib CACHE FILEPATH "")
set(CMAKE_STRIP /opt/x-tools/bin/${eclipse_triple}-strip CACHE FILEPATH "")

set(CMAKE_FIND_ROOT_PATH /opt/deps)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
set(CMAKE_FIND_LIBRARY_SUFFIXES .a)
