cmake_minimum_required (VERSION 3.20)

set(basename "util")

project(${basename} C CXX ASM)

hen_module_prologue(C_STANDARD 11 CXX_STANDARD 20)

set(D_CWD "${CMAKE_CURRENT_SOURCE_DIR}")
hen_output_dirs()
set(D_SRC ${D_CWD}/source)

add_executable(${PROJECT_NAME})
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "util.elf")

target_compile_options(${PROJECT_NAME} PUBLIC
	$<$<COMPILE_LANGUAGE:C>:${C_DEFS} ${C_FLAGS}>
	$<$<COMPILE_LANGUAGE:CXX>:${CXX_DEFS} ${CXX_FLAGS}>
	$<$<COMPILE_LANGUAGE:ASM>:${ASM_FLAGS}>
)

file(GLOB SrcFiles CONFIGURE_DEPENDS
  ${D_SRC}/*.c
  ${D_SRC}/*.cpp
  ${D_SRC}/cheats/*.c
  ${D_SRC}/cheats/*.cpp
  ${D_SRC}/cheats/sync/*.cpp
  ${ETAHEN_THIRD_PARTY_DIR}/cheat_support/*.c
  ${D_SRC}/../include/*.h
  ${D_SRC}/../include/*.hpp
  ${D_SRC}/*.s
  ${ETAHEN_THIRD_PARTY_DIR}/cJSON/*.cpp
  ${ETAHEN_THIRD_PARTY_DIR}/cJSON/*.hpp

)

# Legacy standalone FTP servers (ftp.c's init() loop and john_ftp.c's
# ftp_cmd_* handlers) are superseded by the third-party ftpsrv module linked
# below (FTPSRV_SOURCES). They are not referenced anywhere else in util and
# define the same ftp_cmd_* symbols as ftpsrv, so exclude them to avoid
# duplicate-symbol link errors.
list(REMOVE_ITEM SrcFiles
  "${D_SRC}/ftp.c"
  "${D_SRC}/john_ftp.c"
)

# ftpsrv is linked into util as a library-style module.  Its standalone main
# and platform-specific alternatives are intentionally excluded; the service
# facade owns the worker thread and lifecycle.
set(FTPSRV_SOURCE_DIR "${ETAHEN_THIRD_PARTY_DIR}/ftpsrv")
set(FTPSRV_SOURCES
  "${FTPSRV_SOURCE_DIR}/srv.c"
  "${FTPSRV_SOURCE_DIR}/cmd.c"
  "${FTPSRV_SOURCE_DIR}/cmd-proc.c"
  "${FTPSRV_SOURCE_DIR}/cmd-comp.c"
  "${FTPSRV_SOURCE_DIR}/cmd-prospero.c"
  "${FTPSRV_SOURCE_DIR}/notify.c"
  "${FTPSRV_SOURCE_DIR}/io.c"
  "${FTPSRV_SOURCE_DIR}/io-freebsd.c"
  "${FTPSRV_SOURCE_DIR}/self.c"
  "${FTPSRV_SOURCE_DIR}/self-prospero.c"
)

set(CMAKE_C_FLAGS "${HEN_PS5_TARGET_FLAGS} ")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-keyword-macro -fPIC -fPIE -march=znver2 -Wall -Werror -fstack-protector-all -Wno-unused-const-variable -Wno-deprecated-declarations")
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -gfull -gdwarf-2 -pedantic -pedantic-errors")

target_sources(${PROJECT_NAME} PRIVATE ${SrcFiles} ${FTPSRV_SOURCES}
  "${ETAHEN_COMMON_DIR}/elfldr_remote.c"
  "${ETAHEN_THIRD_PARTY_DIR}/tiny-json/tiny-json.cpp")
# tiny-json is a pinned third-party module; keep its upstream warning profile.
set_source_files_properties(
  "${ETAHEN_THIRD_PARTY_DIR}/tiny-json/tiny-json.cpp"
  PROPERTIES COMPILE_FLAGS "-Wno-error -Wno-unused-parameter -Wno-sign-compare")
hen_target_debug_define(${PROJECT_NAME})
target_include_directories(${PROJECT_NAME} PRIVATE
  "${D_CWD}/include"
  "${ETAHEN_THIRD_PARTY_DIR}/tiny-json"
  "${ETAHEN_THIRD_PARTY_DIR}/cJSON"
  # miniz / sha256 / mc4 headers live beside their vendored .c files.
  "${ETAHEN_THIRD_PARTY_DIR}/cheat_support"
  "${ETAHEN_THIRD_PARTY_DIR}/keystone/include"
  "${PROJECT_ROOT}/libhijacker/include"
  "${PROJECT_ROOT}/libhen_settings/include"
  "${PROJECT_ROOT}/libhen_ipc/include"
  "${PROJECT_ROOT}/libhen_proc/include"
  "${PROJECT_ROOT}/libhen_platform/include"
  "${PROJECT_ROOT}/libhen_payload/include"
  "${PROJECT_ROOT}/libhen_elfldr/include"
  "${PROJECT_ROOT}/include"
)
# CBC for MC4 / ShnExt AES
target_compile_definitions(${PROJECT_NAME} PRIVATE CBC=1)
set(HEN_CURL_ROOT "${PS5_PAYLOAD_SDK}/target/user/homebrew")
set(HEN_CURL_CA_BUNDLE "${HEN_CURL_ROOT}/etc/ca-bundle.crt")
if(NOT EXISTS "${HEN_CURL_ROOT}/include/curl/curl.h" OR
   NOT EXISTS "${HEN_CURL_ROOT}/lib/libcurl.a" OR
   NOT EXISTS "${HEN_CURL_CA_BUNDLE}")
	message(FATAL_ERROR
		"PS5 payload SDK libcurl and CA bundle are required for cheat catalog HTTP "
		"(looked in ${HEN_CURL_ROOT}).")
endif()
target_compile_definitions(${PROJECT_NAME} PRIVATE
	CURL_STATICLIB
	HEN_CURL_CA_BUNDLE="${HEN_CURL_CA_BUNDLE}"
  VERSION_TAG="etaHEN ftpsrv module"
)
target_include_directories(${PROJECT_NAME} SYSTEM PRIVATE
	"${HEN_CURL_ROOT}/include")
target_include_directories(${PROJECT_NAME} PRIVATE "${FTPSRV_SOURCE_DIR}")
# The CA bundle is embedded with .incbin, which is invisible to the compiler's
# normal dependency scanner.
set_source_files_properties(
	"${D_SRC}/cheats/sync/http_transport_ps5.cpp"
	PROPERTIES OBJECT_DEPENDS "${HEN_CURL_CA_BUNDLE}"
)
# Upstream ftpsrv is compiled with a less strict warning profile than the
# etaHEN util sources.  Keep the shared target's -Werror for our code while
# allowing the pinned third-party module to retain its upstream implementation.
set_source_files_properties(${FTPSRV_SOURCES} PROPERTIES
  COMPILE_FLAGS "-Wno-error -Wno-unused-parameter -Wno-sign-compare")
target_link_directories(${PROJECT_NAME} PUBLIC
  "${ETAHEN_PS5_STUB_DIR}"
  "${ETAHEN_THIRD_PARTY_DIR}/keystone/lib"
  "${HEN_CURL_ROOT}/lib"
  "${PS5_PAYLOAD_SDK}/target/lib"
)
hen_use_kernel_lock(${PROJECT_NAME})
add_dependencies(${PROJECT_NAME} hijacker hen_settings hen_ipc hen_proc hen_platform hen_payload hen_ready hen_elfldr)
# keystone: ShnExt ASM only
target_link_libraries(${PROJECT_NAME} PUBLIC
    hen_ipc
    hen_settings
    hen_proc
    hen_platform
    hen_payload
    hen_ready
    hen_elfldr
    keystone
    hijacker
    SceSystemService
    SceUserService
    SceAppInstUtil
    SceNetCtl
    SceNet
    kernel_sys
    curl
    psl
    ssl
    crypto
    zstd
    z
    microhttpd
    minizip
)
set_source_files_properties(
  ${ETAHEN_THIRD_PARTY_DIR}/cheat_support/aes.c
  ${ETAHEN_THIRD_PARTY_DIR}/cheat_support/base64.c
  ${ETAHEN_THIRD_PARTY_DIR}/cheat_support/miniz.c
  ${ETAHEN_THIRD_PARTY_DIR}/cheat_support/sha256.c
  PROPERTIES COMPILE_FLAGS "-Wno-error -Wno-unused-function -Wno-sign-compare -Wno-unused-parameter"
)
# miniz.h ships static-inline helpers that trip PS5's global -Werror in C++.
set_source_files_properties(
  ${D_SRC}/cheats/sync/zip_archive.cpp
  PROPERTIES COMPILE_FLAGS "-Wno-error -Wno-unused-function -Wno-sign-compare -Wno-unused-parameter"
)
file(GLOB CHEAT_ENGINE_SRCS CONFIGURE_DEPENDS ${D_SRC}/cheats/*.c)
set_source_files_properties(${CHEAT_ENGINE_SRCS} PROPERTIES
  COMPILE_FLAGS "-Wno-error -Wno-unused-parameter -Wno-sign-compare"
)

hen_strip_debug(${PROJECT_NAME})
