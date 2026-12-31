cmake_minimum_required(VERSION 3.20)
set(basename "hen_fps")
project(${basename} C CXX)

hen_module_prologue(C_STANDARD 11 CXX_STANDARD 20)
set(D_CWD "${PROJECT_SOURCE_DIR}")

add_library(${PROJECT_NAME} STATIC
  source/fps_formula.cpp
  source/fps_dce.cpp
  source/fps_agc.cpp
  source/fps_publish.cpp
)
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "${PROJECT_NAME}")

set(CMAKE_C_FLAGS "${HEN_PS5_TARGET_FLAGS_MARCH} -fPIC -fstack-protector-all")
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -O2 -Wall -Wextra -Werror -fno-exceptions")

target_include_directories(${PROJECT_NAME}
  PUBLIC  "${D_CWD}/include"
  PRIVATE "${PROJECT_ROOT}/include"
  PRIVATE "${PROJECT_ROOT}/libhen_proc/include"
  PRIVATE "${PROJECT_ROOT}/libhen_platform/include"
)

add_dependencies(${PROJECT_NAME} hen_proc hen_platform)
