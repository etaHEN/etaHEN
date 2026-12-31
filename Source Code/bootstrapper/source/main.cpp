/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.
*/

#include "bootstrap_assets.h"
#include "bootstrap_config.h"
#include "bootstrap_filesystem.h"
#include "bootstrap_notify.h"
#include "bootstrap_runtime.h"
#include "launch_pipeline.h"
#include "payload_autostart.h"

#include <hen/log.h>

static int bootstrap(void) {
  BootstrapConfig config{};
  if (!bootstrap_config_load(&config))
    return -1;

  if (!bootstrap_runtime_prepare())
    return -1;
  bootstrap_runtime_enable_remote_logging();

  LOG_DEBUG("============== Spawner (Bootstrapper) Started =================");
  bootstrap_filesystem_create_directories();
  /* Only the first load needs to write there. Losing power while a system
   * partition is writable can damage it, so keep that as short as possible. */
  if (!bootstrap_assets_system_ready()) {
    if (!bootstrap_filesystem_mount_system())
      return -1;
    bootstrap_assets_write_system();
    bootstrap_filesystem_lock_system();
  }

  LOG_DEBUG("Writing embedded assets ...");
  bootstrap_notify_starting(bootstrap_assets_write());
  LOG_DEBUG("   Written!");

  bootstrap_filesystem_disable_updates();

  const int launch_result = bootstrap_launch_services(
      config.firmware_version, config.kstuff_autoload);
  if (launch_result != 0)
    return launch_result;

  bootstrap_payload_autostart();
  LOG_DEBUG("============== Spawner (Bootstrapper) Finished =================");
  return 0;
}

int main(void) { bootstrap_runtime_finish(bootstrap()); }
