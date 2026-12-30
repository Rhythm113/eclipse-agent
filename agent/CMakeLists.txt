#[[
  Eclipse - Security Operations Center
  Author: Rhythm113

  Build definition for eclipse-agent, the C++ host agent.
  Every target is compiled with hardening flags; the agent runs as root.
]]

cmake_minimum_required(VERSION 3.22)
project(eclipse_agent VERSION 0.1.4 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(ECLIPSE_BUILD_TESTS "Build the unit tests" ON)
option(ECLIPSE_BUILD_FUZZ "Build libFuzzer targets (clang only)" OFF)
option(ECLIPSE_FUZZ_STANDALONE "Build the fuzz targets with the replay driver instead of libFuzzer" OFF)
option(ECLIPSE_SANITIZE "Build everything with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(ECLIPSE_WERROR "Treat compiler warnings as errors" OFF)
option(ECLIPSE_EDR "Build the eBPF EDR probes (needs libbpf; without it EDR reports unavailable)" ON)
set(ECLIPSE_EDR_BPF_OBJECT "" CACHE FILEPATH "Prebuilt bpf/edr.bpf.o to embed instead of compiling it with clang")
set(ECLIPSE_MEMF_BPF_OBJECT "" CACHE FILEPATH "Prebuilt bpf/memforensics.bpf.o to embed instead of compiling it with clang")
option(ECLIPSE_STATIC_CXX "Link libstdc++ and libgcc statically (the Ubuntu 18.04 and 20.04 builds, made with a newer gcc)" OFF)
option(ECLIPSE_STATIC_DEPS "Link OpenSSL, libssh, libsodium, libbpf, libelf and zlib from static archives (the universal build, PLAN 13.5)" OFF)
option(ECLIPSE_FULL_STATIC "Link everything, libc included, into one static PIE (the universal musl build)" OFF)

#[[
  Sanitizers apply to every target so the library code under test is
  instrumented, not only the test driver. Any UBSan report is fatal.
  FORTIFY wrappers hide calls from the ASan interceptors, so it is off in
  these builds; release builds keep it.
]]
set(ECLIPSE_SANITIZER_BUILD OFF)
if(ECLIPSE_SANITIZE OR ECLIPSE_BUILD_FUZZ)
  set(ECLIPSE_SANITIZER_BUILD ON)
  set(ECLIPSE_SAN_FLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  if(ECLIPSE_BUILD_FUZZ AND NOT ECLIPSE_FUZZ_STANDALONE)
    list(APPEND ECLIPSE_SAN_FLAGS -fsanitize=fuzzer-no-link)
  endif()
  add_compile_options(${ECLIPSE_SAN_FLAGS})
  add_link_options(-fsanitize=address,undefined)
endif()

#[[
  ECLIPSE_STATIC_DEPS is the universal build (agent/universal): every
  library is a static archive under the toolchain file's find root, linked
  in one group so the order between them does not matter. libbpf comes
  with the archives, so EDR is on whenever ECLIPSE_EDR is.
]]
if(ECLIPSE_STATIC_DEPS)
  set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()
find_package(OpenSSL 1.1.1 REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)
find_package(Threads REQUIRED)
if(ECLIPSE_STATIC_DEPS)
  foreach(lib ssh sodium bpf elf z)
    find_library(ECLIPSE_STATIC_LIB_${lib} NAMES lib${lib}.a REQUIRED)
  endforeach()
  find_path(ECLIPSE_STATIC_INCLUDE libssh/libssh.h REQUIRED)
  set(ECLIPSE_DEP_LIBS -Wl,--start-group
      ${ECLIPSE_STATIC_LIB_ssh} ${ECLIPSE_STATIC_LIB_sodium} ${ECLIPSE_STATIC_LIB_bpf}
      ${ECLIPSE_STATIC_LIB_elf} ${ECLIPSE_STATIC_LIB_z} ${OPENSSL_SSL_LIBRARY} ${OPENSSL_CRYPTO_LIBRARY}
      -Wl,--end-group ${CMAKE_DL_LIBS} rt)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(LIBSSH REQUIRED IMPORTED_TARGET libssh>=0.8)
  pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
  set(ECLIPSE_DEP_LIBS PkgConfig::LIBSSH PkgConfig::SODIUM)
endif()

set(ECLIPSE_WARNINGS -Wall -Wextra -Wshadow -Wformat=2 -Wnon-virtual-dtor -Wcast-qual)
if(ECLIPSE_WERROR)
  list(APPEND ECLIPSE_WARNINGS -Werror)
endif()
set(ECLIPSE_HARDEN
  -fstack-protector-strong
  -fstack-clash-protection)
if(NOT ECLIPSE_SANITIZER_BUILD)
  list(APPEND ECLIPSE_HARDEN
    $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>
    $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
  list(APPEND ECLIPSE_HARDEN -fcf-protection=full)
endif()
if(ECLIPSE_FULL_STATIC)
  set(ECLIPSE_LINK_HARDEN -static-pie)
else()
  set(ECLIPSE_LINK_HARDEN -pie)
endif()
list(APPEND ECLIPSE_LINK_HARDEN -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
#[[
  -static-libstdc++ makes g++ append -Bdynamic after libstdc++, which under
  -static-pie links libc.so into a binary with no interpreter. The full
  static link takes every library statically anyway.
]]
if(ECLIPSE_STATIC_CXX AND NOT ECLIPSE_FULL_STATIC)
  list(APPEND ECLIPSE_LINK_HARDEN -static-libstdc++ -static-libgcc)
endif()

file(READ ${CMAKE_CURRENT_SOURCE_DIR}/packaging/eclipse-agent.service ECLIPSE_UNIT_TEXT)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/packaging/eclipse-agent.openrc ECLIPSE_OPENRC_TEXT)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent.conf ECLIPSE_CONF_TEXT)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/packaging/mysql-setup.sql ECLIPSE_MYSQL_SETUP_TEXT)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/packaging/postgres-setup.sql ECLIPSE_PG_SETUP_TEXT)
configure_file(src/embedded.hpp.in ${CMAKE_CURRENT_BINARY_DIR}/generated/embedded.hpp @ONLY)

add_library(eclipse_agent_core STATIC
  src/core/log.cpp
  src/core/fsutil.cpp
  src/core/privops.cpp
  src/core/config.cpp
  src/core/load.cpp
  src/core/profile.cpp
  src/transport/frame.cpp
  src/transport/endpoint.cpp
  src/transport/pki.cpp
  src/transport/net.cpp
  src/transport/link.cpp
  src/transport/tls.cpp
  src/transport/esc.cpp
  src/transport/ws.cpp
  src/transport/wss.cpp
  src/transport/upload.cpp
  src/transport/session.cpp
  src/privsep/channel.cpp
  src/privsep/envelope.cpp
  src/privsep/sandbox.cpp
  src/privsep/netproc.cpp
  src/privsep/selftest.cpp
  src/privsep/ringbuf.cpp
  src/privsep/bpfwire.cpp
  src/privsep/bpfproc.cpp
  src/privsep/bpfhost.cpp
  src/privsep/bpfclient.cpp
  src/privsep/collectwire.cpp
  src/privsep/runtable.cpp
  src/privsep/collecthost.cpp
  src/privsep/collectproc.cpp
  src/edr/bpf_env.cpp
  src/transport/spool.cpp
  src/enroll/enroll.cpp
  src/core/process.cpp
  src/core/maint.cpp
  src/core/state.cpp
  src/core/http.cpp
  src/collectors/system.cpp
  src/collectors/distro.cpp
  src/collectors/collector.cpp
  src/collectors/disk.cpp
  src/collectors/smart.cpp
  src/collectors/updates.cpp
  src/collectors/audit.cpp
  src/collectors/cmdmon.cpp
  src/collectors/modules.cpp
  src/collectors/journal.cpp
  src/collectors/ssh.cpp
  src/collectors/syslog.cpp
  src/collectors/net.cpp
  src/collectors/weblog.cpp
  src/collectors/webstatus.cpp
  src/collectors/php.cpp
  src/collectors/db.cpp
  src/collectors/mysql.cpp
  src/collectors/postgres.cpp
  src/collectors/elfcheck.cpp
  src/actions/proc.cpp
  src/actions/block.cpp
  src/actions/update.cpp
  src/actions/runner.cpp
  src/collectors/memsec.cpp
  src/collectors/crash.cpp
  src/collectors/packages.cpp
  src/collectors/scripts.cpp
  src/collectors/edr.cpp
  src/edr/edr.cpp
  src/edr/btf_fix.cpp
  src/edr/dns.cpp
  src/memf/plan.cpp
  src/memf/procfs.cpp
  src/memf/bundle.cpp
  src/memf/engine.cpp
  src/memf/collect.cpp
  src/memf/deadman.cpp
  src/memf/enforce.cpp
  src/memf/scanner.cpp
  src/memf/control.cpp
  src/memf/learned.cpp
  src/collectors/memf.cpp
  src/ssh/master.cpp
  src/setup/dbprep.cpp
  src/setup/wizard.cpp
  src/ssh/shell.cpp)
target_include_directories(eclipse_agent_core PUBLIC src bpf ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_compile_definitions(eclipse_agent_core PUBLIC ECLIPSE_AGENT_VERSION="${PROJECT_VERSION}")
target_compile_options(eclipse_agent_core PUBLIC ${ECLIPSE_WARNINGS} ${ECLIPSE_HARDEN})
if(ECLIPSE_STATIC_DEPS)
  target_include_directories(eclipse_agent_core SYSTEM PUBLIC ${ECLIPSE_STATIC_INCLUDE})
  target_link_libraries(eclipse_agent_core PUBLIC nlohmann_json::nlohmann_json ${ECLIPSE_DEP_LIBS} Threads::Threads util)
else()
  target_link_libraries(eclipse_agent_core PUBLIC OpenSSL::SSL OpenSSL::Crypto nlohmann_json::nlohmann_json Threads::Threads
                        ${ECLIPSE_DEP_LIBS} util ${CMAKE_DL_LIBS})
endif()

#[[
  EDR (Phase 14). With libbpf the eBPF object bpf/edr.bpf.c is compiled
  once with clang as a CO-RE object (or taken prebuilt from
  ECLIPSE_EDR_BPF_OBJECT, as the Ubuntu 22.04 package build does) and
  embedded in the agent. Without libbpf (Ubuntu 18.04) the stub probe is
  built and the agent reports EDR as unavailable.
]]
set(ECLIPSE_HAVE_EDR OFF)
if(ECLIPSE_EDR AND ECLIPSE_STATIC_DEPS)
  set(LIBBPF_FOUND ON)
  set(LIBBPF_VERSION "static")
elseif(ECLIPSE_EDR)
  pkg_check_modules(LIBBPF IMPORTED_TARGET libbpf>=0.5)
endif()
if(LIBBPF_FOUND)
  set(ECLIPSE_HAVE_EDR ON)
  set(edr_gen ${CMAKE_CURRENT_BINARY_DIR}/generated)
  if(NOT ECLIPSE_EDR_BPF_OBJECT OR NOT ECLIPSE_MEMF_BPF_OBJECT)
    find_program(ECLIPSE_BPF_CLANG NAMES clang clang-18 clang-17 clang-16 clang-15 clang-14)
    find_program(ECLIPSE_BPF_STRIP NAMES llvm-strip llvm-strip-18 llvm-strip-17 llvm-strip-16 llvm-strip-15 llvm-strip-14)
    if(NOT ECLIPSE_BPF_CLANG)
      message(FATAL_ERROR "libbpf was found but clang was not: install clang, pass ECLIPSE_EDR_BPF_OBJECT, or set ECLIPSE_EDR=OFF")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
      set(edr_arch x86)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
      set(edr_arch arm64)
    else()
      message(FATAL_ERROR "EDR: unsupported architecture ${CMAKE_SYSTEM_PROCESSOR}; set ECLIPSE_EDR=OFF")
    endif()
    #[[
      Native builds take asm/ from the multiarch include directory. The
      universal build takes linux/bpf.h and bpf/ from the libbpf it built
      and asm/ from the cross toolchain's sysroot.
    ]]
    if(ECLIPSE_STATIC_DEPS)
      execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-sysroot
                      OUTPUT_VARIABLE edr_sysroot OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
      set(edr_includes -I${ECLIPSE_STATIC_INCLUDE} -I${edr_sysroot}/usr/include)
    else()
      set(edr_includes -I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE})
    endif()
  endif()
  #[[
    eclipse_bpf_object(<var> <name> <header>) sets <var> to the object for
    bpf/<name>.bpf.c: the prebuilt one when given, else one compiled here.
  ]]
  function(eclipse_bpf_object var name header prebuilt)
    if(prebuilt)
      set(${var} ${prebuilt} PARENT_SCOPE)
      return()
    endif()
    set(obj ${edr_gen}/${name}.bpf.o)
    set(strip_cmd)
    if(ECLIPSE_BPF_STRIP)
      #[[ Drops DWARF only; the BTF that CO-RE needs stays. ]]
      set(strip_cmd COMMAND ${ECLIPSE_BPF_STRIP} -g ${obj})
    endif()
    add_custom_command(OUTPUT ${obj}
      COMMAND ${ECLIPSE_BPF_CLANG} -O2 -g -Wall -target bpf -D__TARGET_ARCH_${edr_arch}
              ${edr_includes} -I${CMAKE_CURRENT_SOURCE_DIR}/bpf
              -c ${CMAKE_CURRENT_SOURCE_DIR}/bpf/${name}.bpf.c -o ${obj}
      ${strip_cmd}
      DEPENDS bpf/${name}.bpf.c bpf/${header} bpf/change.bpf.h bpf/maint.bpf.h bpf/maint_events.h
      COMMENT "Compiling the ${name} eBPF object"
      VERBATIM)
    set(${var} ${obj} PARENT_SCOPE)
  endfunction()
  eclipse_bpf_object(edr_obj edr edr_events.h "${ECLIPSE_EDR_BPF_OBJECT}")
  eclipse_bpf_object(memf_obj memforensics memf_events.h "${ECLIPSE_MEMF_BPF_OBJECT}")
  add_custom_command(OUTPUT ${edr_gen}/edr_bpf_object.hpp
    COMMAND ${CMAKE_COMMAND} -DIN=${edr_obj} -DOUT=${edr_gen}/edr_bpf_object.hpp
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_bpf.cmake
    DEPENDS ${edr_obj} cmake/embed_bpf.cmake
    COMMENT "Embedding the EDR eBPF object"
    VERBATIM)
  #[[ The memory forensics sensor (Phase 23), loaded apart from the EDR probes. ]]
  add_custom_command(OUTPUT ${edr_gen}/memf_bpf_object.hpp
    COMMAND ${CMAKE_COMMAND} -DIN=${memf_obj} -DOUT=${edr_gen}/memf_bpf_object.hpp
            -DNS=eclipse::memf -DNAME=kMemfBpfObject -DSRC=bpf/memforensics.bpf.c
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_bpf.cmake
    DEPENDS ${memf_obj} cmake/embed_bpf.cmake
    COMMENT "Embedding the memory forensics eBPF object"
    VERBATIM)
  add_custom_target(eclipse_edr_bpf DEPENDS ${edr_gen}/edr_bpf_object.hpp ${edr_gen}/memf_bpf_object.hpp)
  add_dependencies(eclipse_agent_core eclipse_edr_bpf)
  target_sources(eclipse_agent_core PRIVATE src/edr/probe_bpf.cpp src/memf/probe_bpf.cpp)
  target_compile_definitions(eclipse_agent_core PUBLIC ECLIPSE_HAVE_EDR=1)
  #[[
    The libbpf 0.5 of RHEL 8 and its rebuilds predates
    bpf_object_open_opts.btf_custom_path; src/edr/bpf_compat.hpp then
    passes the BTF file at load time. The static build has libbpf 1.x.
  ]]
  if(ECLIPSE_STATIC_DEPS)
    set(ECLIPSE_LIBBPF_BTF_CUSTOM_PATH ON)
  else()
    include(CheckCXXSourceCompiles)
    set(CMAKE_REQUIRED_INCLUDES ${LIBBPF_INCLUDE_DIRS})
    check_cxx_source_compiles("#include <bpf/libbpf.h>
int main() { bpf_object_open_opts o{}; o.btf_custom_path = nullptr; return 0; }" ECLIPSE_LIBBPF_BTF_CUSTOM_PATH)
    unset(CMAKE_REQUIRED_INCLUDES)
  endif()
  if(ECLIPSE_LIBBPF_BTF_CUSTOM_PATH)
    target_compile_definitions(eclipse_agent_core PRIVATE ECLIPSE_LIBBPF_BTF_CUSTOM_PATH=1)
  endif()
  if(NOT ECLIPSE_STATIC_DEPS)
    target_link_libraries(eclipse_agent_core PUBLIC PkgConfig::LIBBPF)
  endif()
  message(STATUS "EDR: eBPF probes enabled (libbpf ${LIBBPF_VERSION})")
else()
  target_sources(eclipse_agent_core PRIVATE src/edr/probe_stub.cpp src/memf/probe_stub.cpp)
  message(STATUS "EDR: built without eBPF probes")
endif()

add_executable(eclipse-agent src/main.cpp)
target_link_libraries(eclipse-agent PRIVATE eclipse_agent_core)
target_link_options(eclipse-agent PRIVATE ${ECLIPSE_LINK_HARDEN})

if(ECLIPSE_BUILD_TESTS)
  enable_testing()
  add_executable(eclipse-agent-tests
    tests/runner.cpp
    tests/test_frame.cpp
    tests/test_config.cpp
    tests/test_maint.cpp
    tests/test_system.cpp
    tests/test_transport.cpp
    tests/test_esc.cpp
    tests/test_collectors.cpp
    tests/test_web.cpp
    tests/test_db.cpp
    tests/test_ssh.cpp
    tests/test_memsec.cpp
    tests/test_scripts.cpp
    tests/test_cmdmon.cpp
    tests/test_syslog.cpp
    tests/test_journal.cpp
    tests/test_profile.cpp
    tests/test_edr.cpp
    tests/test_memf.cpp
    tests/test_dns.cpp
    tests/test_setup.cpp
    tests/test_actions.cpp
    tests/test_distro.cpp
    tests/test_load.cpp
    tests/test_upload.cpp
    tests/test_privsep.cpp)
  target_link_libraries(eclipse-agent-tests PRIVATE eclipse_agent_core)
  target_link_options(eclipse-agent-tests PRIVATE ${ECLIPSE_LINK_HARDEN})
  add_test(NAME unit COMMAND eclipse-agent-tests)
endif()

#[[
  Fuzz targets, one per parser family (fuzz/README.md). With clang they
  link libFuzzer; with any compiler ECLIPSE_FUZZ_STANDALONE links
  fuzz/standalone.cpp instead, a corpus replayer and blind mutator, so CI
  can replay the corpus under gcc with ECLIPSE_SANITIZE.
]]
set(ECLIPSE_FUZZ_TARGETS
  fuzz_frame fuzz_elf fuzz_config fuzz_http fuzz_crash fuzz_logs fuzz_procfs
  fuzz_web_status fuzz_smart fuzz_binlog fuzz_pgoutput fuzz_sql fuzz_payload fuzz_scripts
  fuzz_dns fuzz_ws fuzz_memforensics fuzz_privsep fuzz_ringbuf fuzz_bpfreq fuzz_collectreq fuzz_runargv fuzz_learned)

if(ECLIPSE_BUILD_FUZZ OR ECLIPSE_FUZZ_STANDALONE)
  if(ECLIPSE_BUILD_FUZZ AND NOT ECLIPSE_FUZZ_STANDALONE AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "ECLIPSE_BUILD_FUZZ needs clang; use ECLIPSE_FUZZ_STANDALONE with gcc")
  endif()
  if(ECLIPSE_FUZZ_STANDALONE)
    add_library(eclipse_fuzz_driver OBJECT fuzz/standalone.cpp)
  endif()
  foreach(t IN LISTS ECLIPSE_FUZZ_TARGETS)
    add_executable(${t} fuzz/${t}.cpp)
    target_link_libraries(${t} PRIVATE eclipse_agent_core)
    if(ECLIPSE_FUZZ_STANDALONE)
      target_sources(${t} PRIVATE $<TARGET_OBJECTS:eclipse_fuzz_driver>)
    else()
      target_compile_options(${t} PRIVATE -fsanitize=fuzzer)
      target_link_options(${t} PRIVATE -fsanitize=fuzzer)
    endif()
  endforeach()
endif()

install(TARGETS eclipse-agent RUNTIME DESTINATION sbin)
install(FILES packaging/eclipse-agent.service DESTINATION lib/systemd/system)
install(FILES packaging/eclipse-agent-deadman.service packaging/eclipse-agent-deadman.timer DESTINATION lib/systemd/system)
install(FILES packaging/mysql-setup.sql packaging/postgres-setup.sql DESTINATION share/eclipse-agent)
