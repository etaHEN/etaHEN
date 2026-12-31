/* Copyright (C) 2026 OnionHEN
 *
 * Allocation-free x86-64 trampoline relocator. The caller owns the output
 * buffer and supplies the virtual source/destination execution addresses.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <mutex>

#define HEN_X64_ABSOLUTE_JUMP_SIZE 14u
#define HEN_X64_ATOMIC_PATCH_SIZE 16u

struct hen_x64_atomic_patch {
  uint8_t expected[HEN_X64_ATOMIC_PATCH_SIZE];
  uint8_t desired[HEN_X64_ATOMIC_PATCH_SIZE];
};

/*
 * Build an aligned 16-byte compare/exchange image for:
 *   jmp qword ptr [rip+0]; dq destination
 * Bytes 14..15 are preserved from the original function.
 */
bool hen_x64_build_atomic_patch(
    uintptr_t target_address,
    const uint8_t current[HEN_X64_ATOMIC_PATCH_SIZE],
    uintptr_t destination,
    struct hen_x64_atomic_patch *patch);


namespace hen {

/**
 * Process-lifetime executable storage for detour trampolines.
 *
 * The arena deliberately uses non-fixed mmap hints.  MAP_FIXED|MAP_EXCL is
 * not reliable on every PS5 runtime, and a failed collision check can replace
 * an existing trampoline.  A bump allocator over a private mapping gives each
 * trampoline a unique slot and never unmaps an individual slot.
 */
class TrampolineArena final {
public:
  using ProtectFn = bool (*)(void *address, size_t length);

  explicit TrampolineArena(ProtectFn protect = nullptr) noexcept;
  ~TrampolineArena() noexcept;

  TrampolineArena(const TrampolineArena &) = delete;
  TrampolineArena &operator=(const TrampolineArena &) = delete;

  /** Allocate a page-aligned slot within signed-32-bit reach of target. */
  void *allocate_near(size_t length, uintptr_t target) noexcept;

  /** True when address belongs to one of this arena's live mappings. */
  bool owns(const void *address) const noexcept;

private:
  struct Mapping {
    uintptr_t base = 0;
    size_t length = 0;
    size_t used = 0;
  };

  struct Allocation {
    uintptr_t begin = 0;
    uintptr_t end = 0;
  };

  static constexpr size_t kMaxMappings = 8;
  static constexpr size_t kSlotsPerMapping = 128;
  static constexpr size_t kMaxAllocations = kMaxMappings * kSlotsPerMapping;
  static constexpr uintptr_t kMaxRel32Distance = 0x7fffffffULL;

  size_t page_size_;
  ProtectFn protect_;
  Mapping mappings_[kMaxMappings]{};
  size_t mapping_count_ = 0;
  Allocation allocations_[kMaxAllocations]{};
  size_t allocation_count_ = 0;
  mutable std::mutex mutex_;

  static size_t host_page_size() noexcept;
  static bool within_rel32(uintptr_t a, uintptr_t b) noexcept;
  static size_t align_up(size_t value, size_t alignment) noexcept;
  Mapping *map_near(uintptr_t target) noexcept;
  bool record_unique(uintptr_t address, size_t length) noexcept;
};

} // namespace hen

enum hen_x64_relocate_error {
  HEN_X64_RELOCATE_OK = 0,
  HEN_X64_RELOCATE_INVALID_ARGUMENT,
  HEN_X64_RELOCATE_DECODE_ERROR,
  HEN_X64_RELOCATE_TOO_MANY_INSTRUCTIONS,
  HEN_X64_RELOCATE_OUTPUT_TOO_SMALL,
  HEN_X64_RELOCATE_UNSUPPORTED_RELATIVE,
  HEN_X64_RELOCATE_INTERNAL_TARGET_NOT_BOUNDARY,
  HEN_X64_RELOCATE_RIP_DISPLACEMENT_OUT_OF_RANGE,
};

struct hen_x64_relocate_result {
  size_t source_size;
  size_t trampoline_size;
  size_t error_offset;
  enum hen_x64_relocate_error error;
};

/* Worst-case output when stealing the first 14 bytes of a function. */
#define HEN_X64_TRAMPOLINE_CAPACITY 256u

/* Relocate whole instructions and append an absolute jump back to source. */
bool hen_x64_relocate(const uint8_t *source, uintptr_t source_address,
                      uint8_t *destination, uintptr_t destination_address,
                      size_t min_source_size, size_t destination_capacity,
                      struct hen_x64_relocate_result *result);

const char *hen_x64_relocate_error_string(
    enum hen_x64_relocate_error error);

    

