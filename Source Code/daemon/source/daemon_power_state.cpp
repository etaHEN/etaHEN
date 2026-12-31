/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods */

#include "daemon_power_state.hpp"
#include <hen/platform.h>
#include <cstdint>
#include <mutex>

extern "C" {
int sceKernelOpenEventFlag(intptr_t *event_flag, const char *name);
int sceKernelPollEventFlag(intptr_t event_flag, uint64_t bits,
                           unsigned int wait_mode, uint64_t *result);
int sceKernelCloseEventFlag(intptr_t event_flag);
}

namespace {

constexpr unsigned int kWaitModeOr = 2;
constexpr unsigned int kStateMask = 0xffff;
constexpr unsigned int kStateSuspendOnGoing = 300;
constexpr unsigned int kStateMainOnStandby = 500;
constexpr unsigned int kStateWorking = 1000;

std::mutex g_power_state_mutex;
intptr_t g_state_event_flag = -1;
int g_last_open_error = 0;
DaemonPowerState g_last_reported_state = DaemonPowerState::Unknown;
unsigned int g_last_raw_state = 0;
intptr_t g_status_event_flag = -1;
uint64_t g_last_status = 0;
PowerLeaveTracker g_leave_tracker;

const char *state_name(DaemonPowerState state) {
  switch (state) {
  case DaemonPowerState::Working:
    return "WORKING";
  case DaemonPowerState::MainOnStandby:
    return "MAIN_ON_STANDBY";
  case DaemonPowerState::SuspendOnGoing:
    return "SUSPEND_ON_GOING";
  case DaemonPowerState::Other:
    return "OTHER";
  case DaemonPowerState::Unknown:
    return "UNKNOWN";
  }
  return "UNKNOWN";
}

/* Request bits; 0 when unavailable, which leaves only the state to go by. */
uint64_t read_status_locked() {
  if (g_status_event_flag < 0 &&
      sceKernelOpenEventFlag(&g_status_event_flag, "SceSystemStateMgrStatus") <
          0) {
    g_status_event_flag = -1;
    return 0;
  }
  uint64_t status = 0;
  if (sceKernelPollEventFlag(g_status_event_flag, UINT64_MAX, kWaitModeOr,
                             &status) < 0) {
    sceKernelCloseEventFlag(g_status_event_flag);
    g_status_event_flag = -1;
    return 0;
  }
  if (status != g_last_status) {
    LOG_INFO("rest: power status 0x%llx -> 0x%llx",
             static_cast<unsigned long long>(g_last_status),
             static_cast<unsigned long long>(status));
    g_last_status = status;
  }
  return status;
}

bool ensure_event_flag_locked() {
  if (g_state_event_flag >= 0) {
    return true;
  }

  const int rc = sceKernelOpenEventFlag(&g_state_event_flag,
                                        "SceSystemStateMgrInfo");
  if (rc < 0) {
    g_state_event_flag = -1;
    if (rc != g_last_open_error) {
      LOG_DEBUG("rest: power state event flag unavailable rc=0x%x", rc);
      g_last_open_error = rc;
    }
    return false;
  }
  g_last_open_error = 0;
  LOG_DEBUG("rest: power state event flag opened handle=%lld",
            static_cast<long long>(g_state_event_flag));
  return true;
}

DaemonPowerState read_state_locked() {
  if (!ensure_event_flag_locked()) {
    return DaemonPowerState::Unknown;
  }

  uint64_t pattern = 0;
  const int rc = sceKernelPollEventFlag(g_state_event_flag, UINT64_MAX,
                                        kWaitModeOr, &pattern);
  if (rc < 0) {
    LOG_DEBUG("rest: power state event flag poll failed rc=0x%x", rc);
    (void)sceKernelCloseEventFlag(g_state_event_flag);
    g_state_event_flag = -1;
    return DaemonPowerState::Unknown;
  }

  const auto raw = static_cast<unsigned int>(pattern & kStateMask);
  if (raw != g_last_raw_state) {
    LOG_INFO("rest: raw power state %u -> %u", g_last_raw_state, raw);
    g_last_raw_state = raw;
  }

  switch (raw) {
  case 0:
    return DaemonPowerState::Unknown;
  case kStateWorking:
    return DaemonPowerState::Working;
  case kStateMainOnStandby:
    return DaemonPowerState::MainOnStandby;
  case kStateSuspendOnGoing:
    return DaemonPowerState::SuspendOnGoing;
  default:
    return DaemonPowerState::Other;
  }
}

} // namespace

DaemonPowerState daemon_power_state_get() {
  std::lock_guard<std::mutex> lock(g_power_state_mutex);
  const DaemonPowerState state = read_state_locked();
  if (state != g_last_reported_state) {
    LOG_INFO("rest: power state -> %s", state_name(state));
    g_last_reported_state = state;
  }
  (void)g_leave_tracker.update(state);
  return state;
}

bool daemon_power_state_is_sleeping(DaemonPowerState state) {
  return state == DaemonPowerState::MainOnStandby ||
         state == DaemonPowerState::SuspendOnGoing;
}

bool daemon_power_state_is_leaving() {
  std::lock_guard<std::mutex> lock(g_power_state_mutex);
  const bool leaving = g_leave_tracker.update(read_state_locked());
  return leaving || power_off_requested(g_last_raw_state, read_status_locked());
}

bool daemon_power_state_is_powering_off() {
  std::lock_guard<std::mutex> lock(g_power_state_mutex);
  (void)g_leave_tracker.update(read_state_locked());
  return power_off_requested(g_last_raw_state, read_status_locked());
}

bool daemon_power_state_is_sleeping() {
  return daemon_power_state_is_sleeping(daemon_power_state_get());
}

bool daemon_power_state_home_screen_is_closing() {
  static HomeScreenExitTracker tracker;
  std::lock_guard<std::mutex> lock(g_power_state_mutex);
  return tracker.update(read_status_locked());
}
