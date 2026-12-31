###################################################################################################
# etaHEN user Payload helpers (strict private :9020 + exact PID files)
###################################################################################################

cmake_minimum_required(VERSION 3.20)

set(basename "hen_payload")
project(${basename} C)

hen_module_prologue(C_STANDARD 11)
set(D_CWD "${PROJECT_SOURCE_DIR}")

add_library(${PROJECT_NAME} STATIC source/payload.c)
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "${PROJECT_NAME}")

set(CMAKE_C_FLAGS "${HEN_PS5_TARGET_FLAGS_MARCH} -fPIC -fstack-protector-all -O2 -Wall -Wextra -Werror")

target_include_directories(${PROJECT_NAME}
  PUBLIC  "${D_CWD}/include"
  PRIVATE
    "${D_CWD}/../include"
    "${D_CWD}/../libhen_proc/include"
    "${D_CWD}/../libhen_platform/include"
)

target_link_libraries(${PROJECT_NAME} PUBLIC hen_proc hen_platform)
add_dependencies(${PROJECT_NAME} hen_proc hen_platform)

