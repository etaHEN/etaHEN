/* Copyright (C) 2025 etaHEN / LightningMods

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#pragma once
extern "C" {
#include <hen/ucred.h>
#include "external_symbols.hpp"
#include "../include/ps5/libmprotect.h"
#include <cstdint>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "ps5/mdbg.h"
}
#include "DetourExtra.hpp"

#define HOOK_LENGTH 14


/*
 * Two-phase detour handle. Prepare builds the trampoline and immutable patch
 * plan; Commit is the only operation that mutates the target function.
 */
struct DetourHandle {
  uint64_t target = 0;
  void *destination = nullptr;
  void *trampoline = nullptr;
  size_t trampoline_capacity = 0;
  size_t stolen_size = 0;
  size_t emitted_size = 0;
  hen_x64_atomic_patch patch{};
  bool prepared = false;
  bool committed = false;
};

bool PrepareDetour(uint64_t address, void *destination, DetourHandle *handle);
bool CommitDetour(DetourHandle *handle);
void AbortDetour(DetourHandle *handle);
/* Puts every hooked function back as it was. Returns how many were restored. */
size_t RemoveAllDetours(size_t *installed);
bool InstallDetour(uint64_t address, void *destination,
                   void **original_storage);

/*
 * Installs a hook whose replacement calls the original. The trampoline is
 * stored in `original` before the hook goes live, so a thread that enters the
 * hook immediately never sees a null original. `original` is null on failure.
 */
template <typename Fn>
bool InstallHook(Fn *&original, uint64_t address, void *destination) {
  if (InstallDetour(address, destination,
                    reinterpret_cast<void **>(&original))) {
    return true;
  }
  original = nullptr;
  return false;
}

/* Compatibility API for hooks that never call an original function. */
void PatchInJump(uint64_t address, void *destination);
void *DetourFunction(uint64_t address, void *destination);
void WriteMemory(uint64_t address, void *buffer, int length);
