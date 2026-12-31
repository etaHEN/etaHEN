/* Copyright (C) 2026 OnionHEN & LM */

#include "hde64.h"
#include "DetourExtra.hpp"
#include <climits>
#include <cstdint>
#include <cstring>
#include <limits>
#include <sys/mman.h>
#include <unistd.h>
#include <limits>

namespace {

constexpr size_t kAbsoluteJumpSize = 14;
constexpr size_t kAbsoluteCallSize = 16;
constexpr size_t kConditionalJumpSize = 16;
constexpr size_t kMaxInstructions = 32;

enum class BranchKind : uint8_t {
  None,
  Call,
  Jump,
  ConditionalJump,
};

struct RelocatedInstruction {
  hde64s decoded{};
  size_t source_offset = 0;
  size_t destination_offset = 0;
  size_t destination_size = 0;
  BranchKind branch = BranchKind::None;
  uint8_t condition = 0;
};

void set_error(hen_x64_relocate_result *result,
               hen_x64_relocate_error error, size_t offset) {
  result->error = error;
  result->error_offset = offset;
}

size_t immediate_size(const hde64s &decoded) {
  size_t size = 0;
  if (decoded.flags & F_IMM8)
    size += 1;
  if (decoded.flags & F_IMM16)
    size += 2;
  if (decoded.flags & F_IMM32)
    size += 4;
  if (decoded.flags & F_IMM64)
    size += 8;
  return size;
}

bool is_rip_relative_memory(const hde64s &decoded) {
  return (decoded.flags & F_MODRM) && decoded.modrm_mod == 0 &&
         decoded.modrm_rm == 5 && decoded.p_67 == 0;
}

bool add_signed(uintptr_t base, int64_t displacement, uintptr_t *target) {
  if (displacement >= 0) {
    const uintptr_t amount = static_cast<uintptr_t>(displacement);
    if (base > std::numeric_limits<uintptr_t>::max() - amount)
      return false;
    *target = base + amount;
    return true;
  }

  /* Avoid negating INT64_MIN. Relative x86 displacements are at most int32. */
  const uintptr_t amount = static_cast<uintptr_t>(-displacement);
  if (base < amount)
    return false;
  *target = base - amount;
  return true;
}

bool relative_target(const RelocatedInstruction &instruction,
                     uintptr_t source_address, uintptr_t *target) {
  int64_t displacement = 0;
  if (instruction.decoded.flags & F_IMM8) {
    displacement = static_cast<int8_t>(instruction.decoded.imm.imm8);
  } else if (instruction.decoded.flags & F_IMM32) {
    displacement = static_cast<int32_t>(instruction.decoded.imm.imm32);
  } else {
    return false;
  }

  const uintptr_t next = source_address + instruction.source_offset +
                         instruction.decoded.len;
  return add_signed(next, displacement, target);
}

bool classify_relative(RelocatedInstruction &instruction) {
  const hde64s &decoded = instruction.decoded;
  if (!(decoded.flags & F_RELATIVE))
    return true;

  if (decoded.opcode == 0xe8 && (decoded.flags & F_IMM32)) {
    instruction.branch = BranchKind::Call;
    instruction.destination_size = kAbsoluteCallSize;
    return true;
  }
  if ((decoded.opcode == 0xe9 && (decoded.flags & F_IMM32)) ||
      (decoded.opcode == 0xeb && (decoded.flags & F_IMM8))) {
    instruction.branch = BranchKind::Jump;
    instruction.destination_size = kAbsoluteJumpSize;
    return true;
  }
  if (decoded.opcode >= 0x70 && decoded.opcode <= 0x7f &&
      (decoded.flags & F_IMM8)) {
    instruction.branch = BranchKind::ConditionalJump;
    instruction.condition = decoded.opcode & 0x0f;
    instruction.destination_size = kConditionalJumpSize;
    return true;
  }
  if (decoded.opcode == 0x0f && decoded.opcode2 >= 0x80 &&
      decoded.opcode2 <= 0x8f && (decoded.flags & F_IMM32)) {
    instruction.branch = BranchKind::ConditionalJump;
    instruction.condition = decoded.opcode2 & 0x0f;
    instruction.destination_size = kConditionalJumpSize;
    return true;
  }
  return false;
}

bool write_absolute_jump(uint8_t *destination, size_t capacity,
                         uintptr_t target) {
  if (capacity < kAbsoluteJumpSize)
    return false;
  static constexpr uint8_t prefix[] = {0xff, 0x25, 0, 0, 0, 0};
  std::memcpy(destination, prefix, sizeof(prefix));
  const uint64_t address = target;
  std::memcpy(destination + sizeof(prefix), &address, sizeof(address));
  return true;
}

bool write_absolute_call(uint8_t *destination, size_t capacity,
                         uintptr_t target) {
  if (capacity < kAbsoluteCallSize)
    return false;
  /* call [rip+2]; jmp +8; dq target — preserves every general register. */
  static constexpr uint8_t prefix[] = {0xff, 0x15, 0x02, 0x00,
                                       0x00, 0x00, 0xeb, 0x08};
  std::memcpy(destination, prefix, sizeof(prefix));
  const uint64_t address = target;
  std::memcpy(destination + sizeof(prefix), &address, sizeof(address));
  return true;
}

bool map_internal_target(uintptr_t target, uintptr_t source_address,
                         size_t source_size, uintptr_t destination_address,
                         const RelocatedInstruction *instructions,
                         size_t instruction_count, uintptr_t *mapped) {
  if (target < source_address || target >= source_address + source_size) {
    *mapped = target;
    return true;
  }

  const size_t target_offset = static_cast<size_t>(target - source_address);
  for (size_t i = 0; i < instruction_count; ++i) {
    if (instructions[i].source_offset == target_offset) {
      *mapped = destination_address + instructions[i].destination_offset;
      return true;
    }
  }
  return false;
}

bool relocate_rip_memory(const RelocatedInstruction &instruction,
                         uintptr_t source_address, uintptr_t destination_address,
                         size_t source_size,
                         const RelocatedInstruction *instructions,
                         size_t instruction_count, uint8_t *destination,
                         hen_x64_relocate_result *result) {
  const size_t immediate = immediate_size(instruction.decoded);
  if (instruction.decoded.len < immediate + sizeof(int32_t)) {
    set_error(result, HEN_X64_RELOCATE_DECODE_ERROR,
              instruction.source_offset);
    return false;
  }
  const size_t displacement_offset =
      instruction.decoded.len - immediate - sizeof(int32_t);
  int32_t old_displacement = 0;
  std::memcpy(&old_displacement,
              destination + instruction.destination_offset +
                  displacement_offset,
              sizeof(old_displacement));

  const uintptr_t source_next = source_address + instruction.source_offset +
                                instruction.decoded.len;
  uintptr_t target = 0;
  if (!add_signed(source_next, old_displacement, &target)) {
    set_error(result, HEN_X64_RELOCATE_DECODE_ERROR,
              instruction.source_offset);
    return false;
  }
  if (!map_internal_target(target, source_address, source_size,
                           destination_address, instructions,
                           instruction_count, &target)) {
    set_error(result, HEN_X64_RELOCATE_INTERNAL_TARGET_NOT_BOUNDARY,
              instruction.source_offset);
    return false;
  }

  const uintptr_t destination_next =
      destination_address + instruction.destination_offset +
      instruction.decoded.len;
  const int64_t new_displacement =
      static_cast<int64_t>(target) - static_cast<int64_t>(destination_next);
  if (new_displacement < INT32_MIN || new_displacement > INT32_MAX) {
    set_error(result, HEN_X64_RELOCATE_RIP_DISPLACEMENT_OUT_OF_RANGE,
              instruction.source_offset);
    return false;
  }
  const int32_t encoded = static_cast<int32_t>(new_displacement);
  std::memcpy(destination + instruction.destination_offset +
                  displacement_offset,
              &encoded, sizeof(encoded));
  return true;
}

} // namespace

 bool hen_x64_relocate(
    const uint8_t *source, uintptr_t source_address, uint8_t *destination,
    uintptr_t destination_address, size_t min_source_size,
    size_t destination_capacity, hen_x64_relocate_result *result) {
  if (!result)
    return false;
  *result = {};
  if (!source || !destination || source_address == 0 ||
      destination_address == 0 || min_source_size == 0) {
    set_error(result, HEN_X64_RELOCATE_INVALID_ARGUMENT, 0);
    return false;
  }

  RelocatedInstruction instructions[kMaxInstructions]{};
  size_t instruction_count = 0;
  size_t source_size = 0;
  size_t destination_size = 0;

  while (source_size < min_source_size) {
    if (instruction_count >= kMaxInstructions) {
      set_error(result, HEN_X64_RELOCATE_TOO_MANY_INSTRUCTIONS, source_size);
      return false;
    }
    RelocatedInstruction &instruction = instructions[instruction_count];
    instruction.source_offset = source_size;
    instruction.destination_offset = destination_size;
    const unsigned decoded_size =
        hde64_disasm(source + source_size, &instruction.decoded);
    if (decoded_size == 0 || (instruction.decoded.flags & F_ERROR)) {
      set_error(result, HEN_X64_RELOCATE_DECODE_ERROR, source_size);
      return false;
    }
    instruction.destination_size = instruction.decoded.len;
    if (!classify_relative(instruction)) {
      set_error(result, HEN_X64_RELOCATE_UNSUPPORTED_RELATIVE, source_size);
      return false;
    }
    source_size += instruction.decoded.len;
    destination_size += instruction.destination_size;
    ++instruction_count;
  }

  result->source_size = source_size;
  if (destination_size > destination_capacity ||
      kAbsoluteJumpSize > destination_capacity - destination_size) {
    set_error(result, HEN_X64_RELOCATE_OUTPUT_TOO_SMALL, source_size);
    return false;
  }

  for (size_t i = 0; i < instruction_count; ++i) {
    const RelocatedInstruction &instruction = instructions[i];
    uint8_t *output = destination + instruction.destination_offset;
    if (instruction.branch == BranchKind::None) {
      std::memcpy(output, source + instruction.source_offset,
                  instruction.decoded.len);
      if (is_rip_relative_memory(instruction.decoded) &&
          !relocate_rip_memory(instruction, source_address,
                               destination_address, source_size, instructions,
                               instruction_count, destination, result)) {
        return false;
      }
      continue;
    }

    uintptr_t target = 0;
    if (!relative_target(instruction, source_address, &target)) {
      set_error(result, HEN_X64_RELOCATE_UNSUPPORTED_RELATIVE,
                instruction.source_offset);
      return false;
    }
    if (!map_internal_target(target, source_address, source_size,
                             destination_address, instructions,
                             instruction_count, &target)) {
      set_error(result, HEN_X64_RELOCATE_INTERNAL_TARGET_NOT_BOUNDARY,
                instruction.source_offset);
      return false;
    }

    if (instruction.branch == BranchKind::Call) {
      (void)write_absolute_call(output, instruction.destination_size, target);
    } else if (instruction.branch == BranchKind::Jump) {
      (void)write_absolute_jump(output, instruction.destination_size, target);
    } else {
      /* Invert the condition and skip the following 14-byte absolute jump. */
      output[0] = static_cast<uint8_t>(0x70 | (instruction.condition ^ 1));
      output[1] = static_cast<uint8_t>(kAbsoluteJumpSize);
      (void)write_absolute_jump(output + 2, instruction.destination_size - 2,
                                target);
    }
  }

  (void)write_absolute_jump(destination + destination_size,
                            destination_capacity - destination_size,
                            source_address + source_size);
  result->trampoline_size = destination_size + kAbsoluteJumpSize;
  result->error = HEN_X64_RELOCATE_OK;
  result->error_offset = 0;
  return true;
}

const char *hen_x64_relocate_error_string(
    hen_x64_relocate_error error) {
  switch (error) {
  case HEN_X64_RELOCATE_OK:
    return "ok";
  case HEN_X64_RELOCATE_INVALID_ARGUMENT:
    return "invalid argument";
  case HEN_X64_RELOCATE_DECODE_ERROR:
    return "instruction decode error";
  case HEN_X64_RELOCATE_TOO_MANY_INSTRUCTIONS:
    return "too many instructions";
  case HEN_X64_RELOCATE_OUTPUT_TOO_SMALL:
    return "trampoline output too small";
  case HEN_X64_RELOCATE_UNSUPPORTED_RELATIVE:
    return "unsupported relative instruction";
  case HEN_X64_RELOCATE_INTERNAL_TARGET_NOT_BOUNDARY:
    return "internal target is not an instruction boundary";
  case HEN_X64_RELOCATE_RIP_DISPLACEMENT_OUT_OF_RANGE:
    return "RIP-relative displacement is out of range";
  }
  return "unknown relocation error";
}



bool hen_x64_build_atomic_patch(
    uintptr_t target_address,
    const uint8_t current[HEN_X64_ATOMIC_PATCH_SIZE],
    uintptr_t destination,
    struct hen_x64_atomic_patch *patch) {
  if (!current || !destination || !patch ||
      (target_address % HEN_X64_ATOMIC_PATCH_SIZE) != 0) {
    return false;
  }

  std::memcpy(patch->expected, current, HEN_X64_ATOMIC_PATCH_SIZE);
  std::memcpy(patch->desired, current, HEN_X64_ATOMIC_PATCH_SIZE);

  static constexpr uint8_t prefix[] = {0xff, 0x25, 0, 0, 0, 0};
  std::memcpy(patch->desired, prefix, sizeof(prefix));
  const uint64_t hook_address = destination;
  std::memcpy(patch->desired + sizeof(prefix), &hook_address,
              sizeof(hook_address));
  return true;
}

namespace hen {
namespace {

constexpr uintptr_t kHintStep = 64ULL * 1024ULL * 1024ULL;
constexpr unsigned kHintSteps = 31;

bool within_rel32(uintptr_t a, uintptr_t b) noexcept {
  constexpr uintptr_t kMaxRel32Distance = 0x7fffffffULL;
  return a >= b ? a - b <= kMaxRel32Distance : b - a <= kMaxRel32Distance;
}

bool valid_mapping(uintptr_t base, size_t length, uintptr_t target) noexcept {
  if (!base || length == 0 || base > std::numeric_limits<uintptr_t>::max() - length)
    return false;
  return within_rel32(base, target) && within_rel32(base + length - 1, target);
}

} // namespace

size_t TrampolineArena::host_page_size() noexcept {
  const long value = sysconf(_SC_PAGESIZE);
  return value > 0 ? static_cast<size_t>(value) : 4096u;
}

bool TrampolineArena::within_rel32(uintptr_t a, uintptr_t b) noexcept {
  return a >= b ? a - b <= kMaxRel32Distance : b - a <= kMaxRel32Distance;
}

size_t TrampolineArena::align_up(size_t value, size_t alignment) noexcept {
  if (!alignment || value > std::numeric_limits<size_t>::max() - (alignment - 1))
    return 0;
  return (value + alignment - 1) / alignment * alignment;
}

TrampolineArena::TrampolineArena(ProtectFn protect) noexcept
    : page_size_(host_page_size()), protect_(protect) {}

TrampolineArena::~TrampolineArena() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  for (size_t i = 0; i < mapping_count_; ++i) {
    if (mappings_[i].base && mappings_[i].length) {
      (void)munmap(reinterpret_cast<void *>(mappings_[i].base),
                   mappings_[i].length);
    }
  }
}

TrampolineArena::Mapping *TrampolineArena::map_near(uintptr_t target) noexcept {
  if (mapping_count_ >= kMaxMappings || page_size_ == 0)
    return nullptr;

  const size_t mapping_length =
      page_size_ * kSlotsPerMapping;
  for (unsigned step = 0; step <= kHintSteps; ++step) {
    const uintptr_t distance = static_cast<uintptr_t>(step) * kHintStep;
    const uintptr_t hints[2] = {
        step == 0 ? target : (target <= std::numeric_limits<uintptr_t>::max() - distance
                                  ? target + distance
                                  : 0),
        step == 0 ? 0 : (target >= distance ? target - distance : 0),
    };

    for (const uintptr_t hint : hints) {
      if (step != 0 && hint == 0)
        continue;
      const int map_prot = protect_ ? (PROT_READ | PROT_WRITE | PROT_EXEC)
                                    : (PROT_READ | PROT_WRITE);
      void *mapped = mmap(reinterpret_cast<void *>(hint), mapping_length,
                          map_prot,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (mapped == MAP_FAILED)
        continue;

      const uintptr_t base = reinterpret_cast<uintptr_t>(mapped);
      if (!valid_mapping(base, mapping_length, target) ||
          (protect_ && !protect_(mapped, mapping_length))) {
        (void)munmap(mapped, mapping_length);
        continue;
      }

      Mapping &slot = mappings_[mapping_count_++];
      slot.base = base;
      slot.length = mapping_length;
      slot.used = 0;
      return &slot;
    }
  }
  return nullptr;
}

bool TrampolineArena::record_unique(uintptr_t address, size_t length) noexcept {
  if (!address || length == 0 ||
      address > std::numeric_limits<uintptr_t>::max() - length ||
      allocation_count_ >= kMaxAllocations)
    return false;

  const uintptr_t end = address + length;
  for (size_t i = 0; i < allocation_count_; ++i) {
    const Allocation &other = allocations_[i];
    if (address < other.end && end > other.begin)
      return false;
  }
  allocations_[allocation_count_++] = {address, end};
  return true;
}

void *TrampolineArena::allocate_near(size_t length, uintptr_t target) noexcept {
  if (length == 0 || !target)
    return nullptr;

  std::lock_guard<std::mutex> lock(mutex_);
  const size_t slot_length = align_up(length, page_size_);
  if (slot_length == 0)
    return nullptr;

  for (size_t i = 0; i < mapping_count_; ++i) {
    Mapping &mapping = mappings_[i];
    if (!within_rel32(mapping.base, target) ||
        mapping.used > mapping.length ||
        slot_length > mapping.length - mapping.used)
      continue;

    const uintptr_t address = mapping.base + mapping.used;
    if (!within_rel32(address, target) ||
        !within_rel32(address + slot_length - 1, target))
      continue;
    if (!record_unique(address, slot_length))
      return nullptr;
    mapping.used += slot_length;
    return reinterpret_cast<void *>(address);
  }

  Mapping *mapping = map_near(target);
  if (!mapping)
    return nullptr;
  const uintptr_t address = mapping->base;
  if (!record_unique(address, slot_length))
    return nullptr;
  mapping->used = slot_length;
  return reinterpret_cast<void *>(address);
}

bool TrampolineArena::owns(const void *address) const noexcept {
  if (!address)
    return false;
  const uintptr_t value = reinterpret_cast<uintptr_t>(address);
  std::lock_guard<std::mutex> lock(mutex_);
  for (size_t i = 0; i < mapping_count_; ++i) {
    const Mapping &mapping = mappings_[i];
    if (value >= mapping.base && value < mapping.base + mapping.length)
      return true;
  }
  return false;
}

} // namespace hen