# Makes the SDK's kernel read/write calls take turns inside one process.
#
# Each call needs several steps on a pipe the whole process shares. Two threads
# at once can send data to the other thread's kernel address.
#
# Use hen_use_kernel_lock(<target>) on every program that calls them.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/symbols.txt" _symbols)
set_property(DIRECTORY APPEND PROPERTY
	CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/symbols.txt")

set(_calls "")
set(_options "")
foreach(symbol IN LISTS _symbols)
	string(APPEND _calls "HEN_LOCKED_CALL(${symbol})\n")
	list(APPEND _options "LINKER:--wrap=${symbol}")
endforeach()
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/kernel_lock_calls.inc"
	CONTENT "${_calls}" @ONLY)

add_library(hen_kernel_lock OBJECT source/kernel_lock.c)
target_include_directories(hen_kernel_lock PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_options(hen_kernel_lock PRIVATE -O2 -Wall -Werror)
set_property(GLOBAL PROPERTY HEN_KERNEL_LOCK_OPTIONS "${_options}")

function(hen_use_kernel_lock target)
	get_property(options GLOBAL PROPERTY HEN_KERNEL_LOCK_OPTIONS)
	target_sources(${target} PRIVATE $<TARGET_OBJECTS:hen_kernel_lock>)
	target_link_options(${target} PRIVATE ${options})
endfunction()
