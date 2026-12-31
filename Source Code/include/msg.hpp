#pragma once

#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <string>
#include <sys/param.h>
#include <hen/system_tmp.h>

#define INVAIL -1
#define CRIT_IPC_SOC HEN_SYSTEM_TMP_CRIT_SOCKET
#define UTIL_IPC_SOC HEN_SYSTEM_TMP_UTIL_SOCKET
#define DAEMON_BUFF_MAX 0x1000


enum class IPC_Ret : int {
  NO_ERROR = 0,
  INVALID = -1,
  // Distinct from INVALID so callers can tell "wrong daemon" from "op failed".
  OPERATION_FAILED = -2,
  DEFAULT_RET = -1337
};

/*
 * Underlying type is unsigned: several stable opcodes use the high bit set
 * (e.g. 0xDEADCAFE does not fit a signed int).
 *
 * Opcode values are pinned by util/tests/test_msg_protocol.cpp and the crit
 * (0x9000000) base is the ABI used by released Itemzflow binaries — do not
 * renumber casually. Retired features keep their ordinal slot renamed to
 * BREW[_UTIL]_UNUSED_* so the wire layout never shifts. Legacy names still
 * used by not-yet-migrated ShellUI call sites are defined as aliases to their
 * retired slots, so ShellUI keeps sending the same opcode (handled as a no-op).
 */
enum DaemonCommands : unsigned int {
  // ---- crit daemon (0x9000000 base) ----
  BREW_TEST_CONNECTION = 0x9000000,
  BREW_RETURN_VALUE = 0x9000002,
  BREW_REMOUNT_FOLDER,              // 0x9000003
  BREW_UNUSED_ACTIVATE_DUMPER,      // 0x9000004 (legacy app-dumper removed)
  BREW_STAT_CMD,                    // 0x9000005
  BREW_CALC_DIR_SIZE,               // 0x9000006
  BREW_COPY_FILE,                   // 0x9000007
  BREW_COPY_DIR,                    // 0x9000008
  BREW_DELETE_DIR,                  // 0x9000009
  BREW_UNUSED_1,                    // 0x900000a
  BREW_TEST_SB_FILE,                // 0x900000b
  BREW_DAEMON_PID,                  // 0x900000c
  BREW_UNUSED_STORE_INSTALLER,      // 0x900000d
  BREW_UNUSED_DECRYPT_DIR,          // 0x900000e
  BREW_LAST_RET,                    // 0x900000f
  BREW_UNUSED_TESTKIT_CHECK,        // 0x9000010
  BREW_ENABLE_TOOLBOX,              // 0x9000011
  BREW_CHMOD_DIR,                   // 0x9000012
  BREW_ADJUST_FAN_SPEED,            // 0x9000013

  // ---- util daemon (0x8000000 base) ----
  BREW_UTIL_TEST_CONNECTION = 0x8000000,
  BREW_UTIL_RETURN_VALUE = 0x8000002,
  BREW_UTIL_DAEMON_PID,                   // 0x8000003
  BREW_UTIL_TOGGLE_FTP,                   // 0x8000004
  BREW_UTIL_UNUSED_KLOG,                  // 0x8000005
  BREW_UTIL_UNUSED_DPI,                   // 0x8000006
  BREW_UTIL_LAUNCH_PLUGIN,                // 0x8000007
  BREW_UTIL_UNUSED_SHELLUI_ON_STANDBY,    // 0x8000008
  BREW_UTIL_GET_GAME_VER,                 // 0x8000009
  BREW_UTIL_GET_GAME_CHEAT,               // 0x800000a
  BREW_UTIL_TOGGLE_CHEAT,                 // 0x800000b
  BREW_UTIL_DOWNLOAD_CHEATS,              // 0x800000c
  BREW_UTIL_UNUSED_RELOAD_CHEATS,         // 0x800000d
  BREW_UTIL_UNUSED_DOWNLOAD_KSTUFF,       // 0x800000e
  BREW_UTIL_UNUSED_LEGACY_CMD_SERVER,     // 0x800000f
  BREW_UTIL_CHEAT_SYNC_STATUS,            // 0x8000010
  BREW_UTIL_CANCEL_CHEAT_SYNC,            // 0x8000011
  BREW_UTIL_GET_GAMES_LIST,               // 0x8000012
  BREW_UTIL_LAUNCH_GAME_BY_BUTTON_ID,     // 0x8000013
  BREW_UTIL_FTP_STATUS,                   // 0x8000014
  BREW_UTIL_RECOVER_FTP,                  // 0x8000015
  BREW_UTIL_LAUNCH_LINUX,                 // 0x8000016
  BREW_UTIL_LAUNCH_PAYLOAD,               // 0x8000017
  BREW_UTIL_UNUSED_LEGACY_SERVICE_SCAN,   // 0x8000018
  BREW_UTIL_UNUSED_LEGACY_SERVICE_TOGGLE, // 0x8000019
  BREW_UTIL_SUBMIT_PROBLEM,               // 0x800001a

  // Special command to launch Johns elfldr for lite mode
  BREW_UTIL_LAUNCH_ELFLDR = 0xE1F1D8, // not used if already running
  BREW_RELOAD_SETTINGS = 0xC0FFEE,

  //Special Main daemon command for loading PS5Debug (retired; no-op)
  BREW_TOGGLE_PS5DEBUG = 0xDE8E6,

  //KILL MAIN DAEMON
  BREW_KILL_DAEMON = 0xDEAD0001,
  BREW_SHUTDOWN_STACK = 0xDEAD0002,
  BREW_FORCE_KILL_PID = 0xDEADCAFE,

  // ---- backward-compat aliases (legacy ShellUI senders; same wire value) ----
  BREW_INSTALL_THE_STORE = BREW_UNUSED_STORE_INSTALLER,
  BREW_TESTKIT_CHECK = BREW_UNUSED_TESTKIT_CHECK,
  BREW_LAUNCH_DUMPER = 0x9000014,
  BREW_UTIL_TOGGLE_KLOG = BREW_UTIL_UNUSED_KLOG,
  BREW_UTIL_TOGGLE_DPI = BREW_UTIL_UNUSED_DPI,
  BREW_UTIL_SHELLUI_ON_STANDBY = BREW_UTIL_UNUSED_SHELLUI_ON_STANDBY,
  BREW_UTIL_RELOAD_CHEATS = BREW_UTIL_UNUSED_RELOAD_CHEATS,
  BREW_UTIL_DOWNLOAD_KSTUFF = BREW_UTIL_UNUSED_DOWNLOAD_KSTUFF,
  BREW_UTIL_TOGGLE_LEGACY_CMD_SERVER = BREW_UTIL_UNUSED_LEGACY_CMD_SERVER,
};
/** TCP control port on crit daemon (LAN). Same wire as scripts/shutdown_hen.py. */
#define HEN_CTRL_TCP_PORT 9048
/** TCP control frame magic: ASCII 'ONIO' as BE u32. */
#define HEN_CTRL_TCP_MAGIC 0x4F4E494Fu
/** TCP cmd: full stack shutdown (util + ShellUI + daemon). */
#define HEN_CTRL_TCP_CMD_SHUTDOWN 1u

struct IPCMessage {
  int magic = 0xDEADBABE;
  enum DaemonCommands cmd;
  int error = 0;
  char msg[DAEMON_BUFF_MAX];
};
