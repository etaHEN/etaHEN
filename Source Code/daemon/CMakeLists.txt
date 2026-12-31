cmake_minimum_required (VERSION 3.20)

set(basename "daemon")
project(${basename} C CXX ASM)

hen_module_prologue(C_STANDARD 11 CXX_STANDARD 20)

set(D_CWD "${CMAKE_CURRENT_SOURCE_DIR}")
hen_output_dirs()
set(D_SRC ${D_CWD}/source)

add_executable(${PROJECT_NAME})
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "${PROJECT_NAME}.elf")

# Finalize main target sources
target_compile_options(${PROJECT_NAME} PUBLIC
	$<$<COMPILE_LANGUAGE:C>:${C_DEFS} ${C_FLAGS}>
	$<$<COMPILE_LANGUAGE:CXX>:${CXX_DEFS} ${CXX_FLAGS}>
	$<$<COMPILE_LANGUAGE:ASM>:${ASM_FLAGS}>
)

file(GLOB SrcFiles CONFIGURE_DEPENDS ${D_SRC}/*.c ${D_SRC}/*.cpp ${D_SRC}/../include/*.h ${D_SRC}/../include/*.hpp ${D_SRC}/*.s ${ETAHEN_THIRD_PARTY_DIR}/cJSON/*.cpp ${ETAHEN_THIRD_PARTY_DIR}/cJSON/*.hpp)

# Stray typo-named duplicate of embedded_payloads.c (note the triple 'd'); it
# re-defines shellui_elf_start et al. The canonical file is embedded_payloads.c
# (referenced explicitly below for OBJECT_DEPENDS), so drop the duplicate.
list(REMOVE_ITEM SrcFiles "${D_SRC}/embeddded_payloads.c")

set(CMAKE_C_FLAGS "${HEN_PS5_TARGET_FLAGS} ")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-keyword-macro -fPIC -fPIE -march=znver2 -Wall -Werror -fstack-protector-all")
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -gfull -gdwarf-2 -pedantic -pedantic-errors")

target_sources(${PROJECT_NAME} PRIVATE ${SrcFiles} "${ETAHEN_COMMON_DIR}/elfldr_remote.c"
  "${ETAHEN_THIRD_PARTY_DIR}/tiny-json/tiny-json.cpp")
# tiny-json is a pinned third-party module; keep its upstream warning profile.
set_source_files_properties(
  "${ETAHEN_THIRD_PARTY_DIR}/tiny-json/tiny-json.cpp"
  PROPERTIES COMPILE_FLAGS "-Wno-error -Wno-unused-parameter -Wno-sign-compare")
# .incbin in embedded_payloads.c is invisible to the compiler dependency scanner.
# Without OBJECT_DEPENDS, embedded payload rebuilds do not re-embed into daemon.elf.
if(DEFINED ETAHEN_OUT_BIN)
	set(_hen_util_elf "${ETAHEN_OUT_BIN}/util.elf")
	set(_hen_elfldr_elf "${ETAHEN_OUT_BIN}/hen_elfldr.elf")
else()
	set(_hen_util_elf "${PROJECT_ROOT}/bin/util.elf")
	set(_hen_elfldr_elf "${PROJECT_ROOT}/bin/hen_elfldr.elf")
endif()
set_source_files_properties(
	${D_SRC}/embedded_payloads.c
	PROPERTIES OBJECT_DEPENDS
		"${ETAHEN_OUT_BIN}/shellui.elf;${_hen_util_elf};${_hen_elfldr_elf}"
)
target_compile_definitions(${PROJECT_NAME} PRIVATE
		ETAHEN_SHELLUI_ELF="${ETAHEN_OUT_BIN}/shellui.elf"
		ETAHEN_UTIL_ELF="${_hen_util_elf}"
		ETAHEN_ELFLDR_ELF="${_hen_elfldr_elf}"
)
hen_target_debug_define(${PROJECT_NAME})
target_include_directories(${PROJECT_NAME} PRIVATE
	"${D_CWD}/include"
	"${ETAHEN_THIRD_PARTY_DIR}/tiny-json"
	"${ETAHEN_THIRD_PARTY_DIR}/cJSON"
	"${PROJECT_ROOT}/libhen_settings/include"
	"${PROJECT_ROOT}/libhen_ipc/include"
	"${PROJECT_ROOT}/libhen_proc/include"
	"${PROJECT_ROOT}/libhen_fps/include"
	"${PROJECT_ROOT}/libhen_platform/include"
	"${PROJECT_ROOT}/include"
)
target_link_directories	(${PROJECT_NAME} PUBLIC "${ETAHEN_PS5_STUB_DIR}")
add_dependencies(${PROJECT_NAME} hen_version util hen_elfldr_server NineS shellui hijacker hen_settings hen_ipc hen_proc hen_fps hen_platform hen_ready hen_elfldr)
# Supervises private :9020 via external :9021, then restarts embedded util via :9020.
target_link_libraries	(${PROJECT_NAME} PUBLIC hen_ipc hen_settings hen_proc hen_fps hen_platform hen_ready hen_elfldr hijacker SceSystemService SceNotification SceUserService SceNetCtl SceSysCore kernel_sys NineS)

hen_use_kernel_lock(${PROJECT_NAME})
hen_strip_debug(${PROJECT_NAME})
