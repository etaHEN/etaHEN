/* Remembers installed detours so that all of them can be taken out again. */
#pragma once

/* Include the declaration of hen_x64_atomic_patch first: Detour.h here,
 * <hen/hotpatch.h> elsewhere. The two cannot be combined. */
#include <atomic>
#include <cstddef>
#include <cstdint>

class DetourRegistry {
public:
  static constexpr size_t kCapacity = 96;

  /** Call after the patch went live. */
  void add(uintptr_t target, const hen_x64_atomic_patch &patch) {
    const size_t index = used_.fetch_add(1, std::memory_order_acq_rel);
    if (index >= kCapacity)
      return;
    entries_[index].target = target;
    entries_[index].patch = patch;
    entries_[index].live.store(true, std::memory_order_release);
  }

  size_t installed() const { return used_.load(std::memory_order_acquire); }

  /**
   * Puts the original bytes back, newest first. `exchange(target, patch)` must
   * atomically replace patch.expected with patch.desired. Code that is already
   * inside a hook is safe: trampolines stay mapped. Returns how many were undone.
   */
  template <typename Exchange> size_t restore_all(Exchange &&exchange) {
    size_t count = installed();
    if (count > kCapacity)
      count = kCapacity;
    size_t restored = 0;
    while (count-- > 0) {
      Entry &entry = entries_[count];
      if (!entry.live.exchange(false, std::memory_order_acq_rel))
        continue;
      hen_x64_atomic_patch reverse{};
      for (size_t i = 0; i < sizeof(reverse.expected); ++i) {
        reverse.expected[i] = entry.patch.desired[i];
        reverse.desired[i] = entry.patch.expected[i];
      }
      if (exchange(entry.target, reverse))
        ++restored;
    }
    return restored;
  }

private:
  struct Entry {
    uintptr_t target = 0;
    hen_x64_atomic_patch patch{};
    std::atomic<bool> live{false};
  };
  Entry entries_[kCapacity];
  std::atomic<size_t> used_{0};
};
