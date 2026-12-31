#pragma once

/** Start the Direct Package Installer: V1 on TCP 9090, V2 (web) on TCP 12800.
 *  True if it is running afterwards. */
bool package_installer_start(bool is_v2);
/** Stop and wait for it; does nothing when it is not running. */
void package_installer_stop(bool is_v2);
