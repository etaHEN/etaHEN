/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods */
#pragma once

#include <cstdint>

enum class DaemonPowerState : uint8_t {
  Unknown,
  Working,
  MainOnStandby,
  SuspendOnGoing,
  /** Any other state, such as powering off. */
  Other,
};

/** Remembers whether the normal running state was ever seen. */
class PowerLeaveTracker {
public:
  /**
   * True while the console is resting, powering off or changing state. States
   * other than the known ones only count once Working was seen, so firmware
   * with different numbers behaves as if the state were unavailable.
   */
  bool update(DaemonPowerState state) {
    if (state == DaemonPowerState::Working)
      seen_working_ = true;
    /* A failed read says nothing new: keep the last answer. */
    if (state != DaemonPowerState::Unknown)
      leaving_ = state == DaemonPowerState::MainOnStandby ||
                 state == DaemonPowerState::SuspendOnGoing ||
                 (seen_working_ && state == DaemonPowerState::Other);
    return leaving_;
  }

private:
  bool seen_working_ = false;
  bool leaving_ = false;
};

/**
 * True when the system was told to power off or restart.
 *
 * state is the number from SceSystemStateMgrInfo and status the bits from
 * SceSystemStateMgrStatus (0 when unreadable). The request bits come first,
 * while the state still says the console is running normally. A request for
 * rest mode is not a power-off.
 */
constexpr bool power_off_requested(unsigned int state,
                                   unsigned long long status) {
  constexpr unsigned int kShutdownOnGoing = 100;
  constexpr unsigned long long kTurnOff = 0x100, kReboot = 0x200,
                               kEnterStandby = 0x400;
  if (state == kShutdownOnGoing)
    return true;
  return state != 300 && state != 500 && (status & kEnterStandby) == 0 &&
         (status & (kTurnOff | kReboot)) != 0;
}

/**
 * Notices the home screen starting to close, the first sign of a power-off,
 * restart or rest mode. Firmware 14.42 shows no other sign while this process
 * can still act: the state stays 1000 and no request bit appears.
 *
 * Only a change counts, so a bit left over from before etaHEN was loaded does
 * nothing. The answer is true on the fifth reading in a row.
 */
class HomeScreenExitTracker {
public:
  bool update(unsigned long long status) {
    constexpr unsigned long long kHomeScreenClosing = 0x200000;
    if (status == 0) /* unreadable */
      return false;
    if ((status & kHomeScreenClosing) == 0) {
      seen_clear_ = true;
      readings_ = 0;
      return false;
    }
    if (seen_clear_ && readings_ < 5)
      ++readings_;
    return readings_ >= 5;
  }

private:
  bool seen_clear_ = false;
  int readings_ = 0;
};

/** Read the current SceSystemStateMgr state from its kernel event flag. */
DaemonPowerState daemon_power_state_get();

/** True for a sampled state while the console is entering/being suspended. */
bool daemon_power_state_is_sleeping(DaemonPowerState state);

/** True while the console is entering or already in standby suspend. */
bool daemon_power_state_is_sleeping();

/**
 * True while the console is resting or powering off. Hardware must be left
 * alone and stopped processes must not be started again.
 */
bool daemon_power_state_is_leaving();

/** True while the console is powering off or restarting, but not resting. */
bool daemon_power_state_is_powering_off();

/** See HomeScreenExitTracker. Call from one thread, every 0.1 s. */
bool daemon_power_state_home_screen_is_closing();
