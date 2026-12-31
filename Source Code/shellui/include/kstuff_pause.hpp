/* Pausing and resuming kstuff's system call hooks. */
#pragma once

#include <atomic>
#include <cstdint>

/*
 * kstuff hooks system calls in one of two ways, and only the first can be paused:
 *
 *  - Marked: the top 16 bits of the table address in the sysentvec become
 *    0xdeb7. Pausing puts the normal 0xffff back.
 *  - Swapped (kstuff-ng 1.06 and later on 14.xx): the address points to kstuff's own table
 *    and keeps the normal 0xffff.
 *
 * So 0xffff does NOT mean "paused". Writing 0xdeb7 over a swapped address breaks
 * every system call of every process and freezes the console at once. Only undo
 * what was paused here.
 */
class KstuffHookSwitch {
public:
  static constexpr uint16_t kMarked = 0xdeb7;
  static constexpr uint16_t kNormal = 0xffff;

  /** `read` returns the top 16 bits, `write` sets them. True if paused now. */
  template <typename Read, typename Write> bool pause(Read &&read, Write &&write) {
    if (paused_.load(std::memory_order_acquire))
      return true;
    if (static_cast<uint16_t>(read()) != kMarked)
      return false;
    paused_.store(true, std::memory_order_release);
    write(kNormal);
    return true;
  }

  /** True if this call resumed it. */
  template <typename Read, typename Write> bool resume(Read &&read, Write &&write) {
    if (!paused_.exchange(false, std::memory_order_acq_rel))
      return false;
    if (static_cast<uint16_t>(read()) != kNormal)
      return false;
    write(kMarked);
    return true;
  }

private:
  std::atomic<bool> paused_{false};
};
