cmake_minimum_required (VERSION 3.20)

set(basename "shellui")
project(${basename} C CXX ASM)

hen_module_prologue(C_STANDARD 11 CXX_STANDARD 20)

set(D_CWD "${CMAKE_CURRENT_SOURCE_DIR}")
hen_output_dirs()
set(D_SRC ${D_CWD}/src)

add_executable(${PROJECT_NAME})
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "${PROJECT_NAME}.elf")

# Finalize main target sources
target_compile_options(${PROJECT_NAME} PUBLIC
	$<$<COMPILE_LANGUAGE:C>:${C_DEFS} ${C_FLAGS}>
	$<$<COMPILE_LANGUAGE:CXX>:${CXX_DEFS} ${CXX_FLAGS}>
	$<$<COMPILE_LANGUAGE:ASM>:${ASM_FLAGS}>
)

# A/B: disable HomeUI top-nav Hermes patch without editing sources.
#   cmake -DETAHEN_SHELLUI_HOMEUI_TOP_NAV_PATCH=OFF ...
option(ETAHEN_SHELLUI_HOMEUI_TOP_NAV_PATCH
	"Patch HomeUI top-nav Fps slot into etaHEN entry" ON)
if(NOT ETAHEN_SHELLUI_HOMEUI_TOP_NAV_PATCH)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SHELLUI_HOMEUI_TOP_NAV_PATCH=0)
	message(STATUS "shellui: HomeUI top-nav patch DISABLED")
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(I18N_DIR "${D_CWD}/../i18n")
set(I18N_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(I18N_CATALOG "${I18N_GENERATED_DIR}/toolbox_i18n_catalog.inc")
file(GLOB I18N_LOCALE_JSON CONFIGURE_DEPENDS "${I18N_DIR}/*.json")
add_custom_command(
	OUTPUT "${I18N_CATALOG}"
	COMMAND "${Python3_EXECUTABLE}" "${I18N_DIR}/generate_catalog.py"
		--locales-dir "${I18N_DIR}"
		--catalog toolbox
		--output "${I18N_CATALOG}"
	DEPENDS
		"${I18N_DIR}/generate_catalog.py"
		${I18N_LOCALE_JSON}
	COMMENT "Generating toolbox i18n catalog"
	VERBATIM
)
add_custom_target(shellui_i18n_catalog DEPENDS "${I18N_CATALOG}")

file(GLOB SrcFiles CONFIGURE_DEPENDS ${D_SRC}/*.c ${D_SRC}/*.cpp ${D_SRC}/../include/*.h ${D_SRC}/../include/*.hpp ${D_SRC}/*.s ${ETAHEN_THIRD_PARTY_DIR}/tiny-json/*.cpp ${ETAHEN_THIRD_PARTY_DIR}/tiny-json/*.hpp ${ETAHEN_THIRD_PARTY_DIR}/cJSON/*.cpp ${ETAHEN_THIRD_PARTY_DIR}/cJSON/*.hpp)

set(CMAKE_C_FLAGS "${HEN_PS5_TARGET_FLAGS} ")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-nested-anon-types -Wno-gnu-anonymous-struct -Wno-c++11-narrowing -Wno-zero-length-array -Wno-keyword-macro -fPIC -fPIE -march=znver2 -Wall -Werror -fstack-protector-all")
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -gfull -gdwarf-2 -pedantic -pedantic-errors")
# The home screen would run our destructors when it exits, while its other threads
# still call our hooks. The process is ending anyway, so leave the objects alone.
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-c++-static-destructors")

target_sources(${PROJECT_NAME} PRIVATE ${SrcFiles})
# .incbin is invisible to the dependency scanner.
set_source_files_properties("${D_SRC}/embedded_resources.s" PROPERTIES OBJECT_DEPENDS
	"${D_CWD}/assets/etaHEN_toolbox.sxml;${D_CWD}/assets/etaHEN_Lite.sxml;${D_CWD}/assets/store.png")
add_dependencies(${PROJECT_NAME} shellui_i18n_catalog hen_version hen_ipc hen_settings hen_detour hen_proc hen_platform hen_ready)
hen_target_debug_define(${PROJECT_NAME})
target_include_directories(${PROJECT_NAME} PRIVATE
	"${D_CWD}/include"
	"${I18N_GENERATED_DIR}"
	"${ETAHEN_THIRD_PARTY_DIR}/cJSON"
	"${ETAHEN_THIRD_PARTY_DIR}/sha1"
	"${ETAHEN_THIRD_PARTY_DIR}/tiny-json"
	"${PROJECT_ROOT}/libhen_ipc/include"
	"${PROJECT_ROOT}/libhen_settings/include"
	"${PROJECT_ROOT}/libhen_detour/include"
	"${PROJECT_ROOT}/libhen_proc/include"
	"${PROJECT_ROOT}/libhen_platform/include"
	"${PROJECT_ROOT}/libhen_fps/include"
	"${PROJECT_ROOT}/include"
)
target_link_directories	(${PROJECT_NAME} PUBLIC "${ETAHEN_PS5_STUB_DIR}")
target_link_libraries	(${PROJECT_NAME} PUBLIC hen_fps hen_detour hen_proc hen_elfldr hen_platform hen_ipc hen_settings hen_ready SceRegMgr SceSystemService SceUserService SceNetCtl SceAppInstUtil)

# Add post-build command
hen_use_kernel_lock(${PROJECT_NAME})
hen_strip_debug(${PROJECT_NAME})
