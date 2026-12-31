/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Process-wide resume coordination.  The system-state event flag is the
 * resume source; service recovery and ShellUI reconciliation remain owned by
 * their respective modules.
 */

#include "daemon_ops.hpp"
#include "daemon_power_state.hpp"
#include <hen/ipc_client.hpp>
#include <hen/platform.h>
#include <atomic>
#include <unistd.h>

namespace {

bool listeners_ready() {
  return control_tcp_is_listening() && crit_ipc_is_listening();
}

} // namespace

void *resume_recovery_thread(void *args) noexcept {
  (void)args;
  bool was_sleeping = false;
  int power_off_polls = 0;
  while (!g_stack_shutting_down.load(std::memory_order_acquire)) {
    /* Three polls in a row (0.3 s), so one odd reading cannot stop etaHEN. */
    power_off_polls =
        daemon_power_state_is_powering_off() ? power_off_polls + 1 : 0;
    /* Rest mode stops etaHEN too: it cannot be told from a power-off in time. */
    if (daemon_power_state_home_screen_is_closing() || power_off_polls >= 3)
      stop_for_power_off();

    const DaemonPowerState power_state = daemon_power_state_get();
    if (daemon_power_state_is_sleeping(power_state)) {
      was_sleeping = true;
    }
    if (was_sleeping && power_state == DaemonPowerState::Working) {
      was_sleeping = false;
      LOG_INFO("rest: WORKING transition; starting recovery transaction");

      /* Network interfaces and loopback sockets need time to settle. */
      usleep(1000 * 1000);
      restart_crit_ipc_server();
      control_tcp_restart();
      legacy_cmd_server_restart();

      bool ready = false;
      for (int i = 0; i < 30; ++i) {
        if (listeners_ready()) {
          ready = true;
          break;
        }
        usleep(100 * 1000);
      }
      LOG_INFO("rest: listener recovery %s (tcp9048=%d crit_ipc=%d)",
               ready ? "ready" : "pending",
               control_tcp_is_listening() ? 1 : 0,
               crit_ipc_is_listening() ? 1 : 0);

      /* FTP owns its socket inside util; ask it to restore only when the
       * service was enabled before standby.  Recovery itself is bounded in
       * FtpServiceFacade and remains a best-effort compensation. */
      const bool ftp_recovered = IPC_Client::getInstance(true).RecoverFtp();
      LOG_INFO("rest: FTP listener recovery %s",
               ftp_recovered ? "ready" : "pending");

      /* NOTE_EXEC remains authoritative; this is only compensation. */
      toolbox_on_resume();
    }
    usleep(100 * 1000);
  }
  return nullptr;
}
