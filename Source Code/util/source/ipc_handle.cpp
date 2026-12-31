/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 * Util daemon IPC command dispatch.
 * Transport (listen/accept/thread) stays in msg.cpp.
 */
#include <hen/platform.h>
#include <hen/payload.h>
#include "ipc.hpp"
#include "klog_server.h"
#include "kstuff_download.hpp"
#include "package_installer.hpp"
#include "problem_report.hpp"
#include "service_facade.hpp"
#include <msg.hpp>
#include <hen/settings.hpp>
#include "common_utils.h"
#include <signal.h>
#include <stdint.h>
#include <unistd.h>
extern "C" {
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ioctl.h>
}
#include "hen_cjson.hpp"
#include <elfldr_remote.h>
#include "cheats/cheat_service.hpp"
#include "cheats/runtime.h"
#include "cheats/sync/cheat_sync_service.hpp"
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <fstream>
#include <memory>
#include <sfo.hpp>
#include <sstream>
#include <string>
#include <vector>

extern bool is_handler_enabled;

void reply(int sender_socket, bool error, std::string out_var = "Nothing");
extern "C" {
int launchApp(const char *titleId);
}
bool install_homebrew_store(); // DirectPKGInstaller.cpp
std::string GetPS5Version(const std::string &jsonpath);
std::vector<uint8_t> readFile(std::string filename);

namespace {

std::string make_state_json(const char *state, uint32_t task_id = 0) {
  cJSON *root = cJSON_CreateObject();
  if (!root || !cJSON_AddStringToObject(root, "state", state) ||
      !cJSON_AddNumberToObject(root, "task_id", task_id)) {
    cJSON_Delete(root);
    return {};
  }
  return hen_cjson::print_owned(root);
}

std::string make_sync_status_json(
    const hen::cheats::sync::CheatSyncStatus &status, const char *state) {
  cJSON *root = cJSON_CreateObject();
  const char *mirror = status.mirror == hen::cheats::sync::CheatMirrorId::Cnb
                           ? "cnb"
                           : "github";
  if (!root || !cJSON_AddStringToObject(root, "state", state) ||
      !cJSON_AddNumberToObject(root, "task_id", status.task_id) ||
      !cJSON_AddStringToObject(root, "mirror", mirror) ||
      !cJSON_AddStringToObject(root, "catalog", status.catalog_id.c_str()) ||
      !cJSON_AddStringToObject(root, "error", status.error.c_str()) ||
      !cJSON_AddStringToObject(root, "phase", status.phase.c_str()) ||
      !cJSON_AddNumberToObject(root, "progress", status.progress_percent) ||
      !cJSON_AddNumberToObject(root, "completed", status.completed) ||
      !cJSON_AddNumberToObject(root, "total", status.total)) {
    cJSON_Delete(root);
    return {};
  }
  return hen_cjson::print_owned(root);
}

} // namespace

void handleIPC(clientArgs *client, std::string &inputStr,
               DaemonCommands command) {

  int sender_app = client->socket;

  std::string path_buf, path_buf2, json_path;

  char temp[0x255];
  std::string out_var = "Nothing"; // default send var

  LOG_DEBUG("Received IPC command 0x%X", command);

  hen_cjson::Root my_json(inputStr);
  if (!my_json) {
    LOG_ERROR("Error parsing JSON");
    hen_notify(true, "notify.ipc.json_parse");
    reply(sender_app, true);
    return;
  }

  switch (command) {
  case BREW_UTIL_TEST_CONNECTION: {
    reply(sender_app, false, out_var);
    break;
  }
  case BREW_UTIL_TOGGLE_FTP: {
    const cJSON *toggle = cJSON_GetObjectItemCaseSensitive(my_json.get(),
                                                            "toggle");
    const bool enabled = toggle && cJSON_IsNumber(toggle) && toggle->valueint;
    bool ok = true;
    const hen::Settings settings = g_settings.snapshot();
    if (enabled)
      ok = hen::services::ftpService().start(
          static_cast<uint16_t>(settings.ftp_port));
    else
      hen::services::ftpService().stop();
    reply(sender_app, !ok);
    break;
  }
  case BREW_UTIL_FTP_STATUS: {
    reply(sender_app, false,
          hen::services::ftpService().running() ? "1" : "0");
    break;
  }
  case BREW_UTIL_RECOVER_FTP: {
    reply(sender_app, !hen::services::ftpService().recover());
    break;
  }
  case BREW_UTIL_TOGGLE_KLOG: {
    bool ok = true;
    if (hen_cjson::int_item(my_json.get(), "toggle"))
      ok = klog_server_start(HEN_KLOG_PORT);
    else
      klog_server_stop();
    reply(sender_app, !ok);
    break;
  }
  case BREW_UTIL_TOGGLE_DPI: {
    const bool is_v2 = hen_cjson::int_item(my_json.get(), "is_v2") != 0;
    bool ok = true;
    if (hen_cjson::int_item(my_json.get(), "toggle"))
      ok = package_installer_start(is_v2);
    else
      package_installer_stop(is_v2);
    reply(sender_app, !ok);
    break;
  }
  case BREW_UTIL_UNUSED_LEGACY_SERVICE_SCAN:
  case BREW_UTIL_UNUSED_LEGACY_SERVICE_TOGGLE:
  case BREW_UTIL_UNUSED_SHELLUI_ON_STANDBY:
    /* Removed scan-now / rest-standby IPC; ordinals stay stable. */
    LOG_WARN("Removed-service toggle: unsupported (cmd=%u)", static_cast<unsigned>(command));
    reply(sender_app, true);
    break;
  case BREW_UTIL_DAEMON_PID: {
    snprintf(temp, sizeof(temp), "%d", getpid());
    reply(sender_app, false, temp);
    break;
  }
  case BREW_UTIL_GET_GAME_VER: {
    auto tid = std::string(hen_cjson::string_item(my_json.get(), "tid", ""));
    if (tid.empty()) {
      hen_notify(true, "notify.game.tid_failed");
      reply(sender_app, true);
      break;
    }

    std::string tmp, game_version;
    bool is_PS5 = tid.rfind("PPSA", 0) == 0; // Check if tid starts with "PPSA"
    if (is_PS5) {
      // Attempt to load JSON files for PS5 games
      tmp = "/system_data/priv/appmeta/" + tid + "/param.json";
      if (!if_exists(tmp.c_str())) {
        LOG_DEBUG("%s: json %s does not exist", tid.c_str(), tmp.c_str());
        tmp = "/system_data/priv/appmeta/external/" + tid + "/param.json";

        if (!if_exists(tmp.c_str())) {
          LOG_DEBUG("%s: json %s does not exist", tid.c_str(), tmp.c_str());
          tmp = "/system_ex/app/" + tid + "/sce_sys/param.json";
          if (!if_exists(tmp.c_str())) {
            LOG_DEBUG("%s: json %s does not exist", tid.c_str(), tmp.c_str());
            hen_notify(true, "notify.game.version_failed");
            reply(sender_app, true);
            break;
          }
        }
      }

      game_version = GetPS5Version(tmp);
      if (game_version.empty()) {
        hen_notify(true, "notify.game.version_failed");
        LOG_ERROR("Failed to get game version for PS5 Game");
        reply(sender_app, true);
        break;
      }
    } else {
      // Attempt to load SFO files for PS4 games
      tmp = "/system_data/priv/appmeta/" + tid + "/param.sfo";
      if (!if_exists(tmp.c_str())) {
        LOG_DEBUG("%s: sfo %s does not exist", tid.c_str(), tmp.c_str());
        tmp = "/system_data/priv/appmeta/external/" + tid + "/param.sfo";
        if (!if_exists(tmp.c_str())) {
          LOG_DEBUG("%s: sfo %s does not exist", tid.c_str(), tmp.c_str());
          hen_notify(true, "notify.game.version_failed");
          reply(sender_app, true);
          break;
        }
      }

      std::vector<uint8_t> sfo_data = readFile(tmp);
      if (sfo_data.empty()) {
        hen_notify(true, "notify.game.sfo_failed");
        reply(sender_app, true);
        break;
      }

      SfoReader sfo(sfo_data);
      // VERSION key holds the original version, it doesn't change if updated
      try {
          std::string version_str = sfo.GetValueFor<std::string>("VERSION");
          std::string app_ver_str = sfo.GetValueFor<std::string>("APP_VER");

          float version_val = std::stof(version_str);
          float app_ver_val = std::stof(app_ver_str);

          game_version = (version_val > app_ver_val) ? version_str : app_ver_str;
      }
      catch (const std::exception& e) {
          // Fallback to APP_VER if there's an issue
          game_version = sfo.GetValueFor<std::string>("APP_VER");
      }
    }

    LOG_DEBUG("Resolved %s version: %s", tid.c_str(), game_version.c_str());
    reply(sender_app, false, game_version);

    break;
  }
  case BREW_UTIL_LAUNCH_PAYLOAD: {
    std::string payload_path =
        std::string(hen_cjson::string_item(my_json.get(), "payload_path", ""));
    std::string title_id =
        std::string(hen_cjson::string_item(my_json.get(), "title_id", ""));
    LOG_INFO("Launching payload %s (key: %s)", payload_path.c_str(),
                 title_id.c_str());
    if (!load_payload(payload_path.c_str())) {
      hen_notify(true, "notify.payload.load_failed",
                   payload_path.c_str(), title_id.c_str());
      reply(sender_app, true);
      break;
    }
    hen_notify(true, "notify.payload.launched",
                 payload_path.c_str(), title_id.c_str());
    reply(sender_app, false);
    break;
  }

  case BREW_UTIL_GET_GAME_CHEAT: {
    std::string title_id =
        std::string(hen_cjson::string_item(my_json.get(), "tid", ""));
    std::string version =
        std::string(hen_cjson::string_item(my_json.get(), "version", ""));
    int pid = hen_cjson::int_item(my_json.get(), "pid");
    int appid = hen_cjson::int_item(my_json.get(), "appid");
    std::string shm_path = "/user/data/etaHEN/" + title_id + "_cheats";

    auto &cheats = hen::cheats::CheatService::instance();
    cheats.ensureDir();
    if (cheats.exportList(title_id, version, pid, appid, shm_path) == 0) {
      reply(sender_app, false, shm_path);
    } else {
      hen_notify(true, "notify.cheats.none", title_id.c_str(),
             version.c_str());
      reply(sender_app, true);
    }
    break;
  }

  case BREW_UTIL_TOGGLE_CHEAT: {
    std::string title_id =
        std::string(hen_cjson::string_item(my_json.get(), "tid", ""));
    std::string version =
        std::string(hen_cjson::string_item(my_json.get(), "version", ""));
    int pid = hen_cjson::int_item(my_json.get(), "pid");
    int appid = hen_cjson::int_item(my_json.get(), "appid");
    int cheat_id = hen_cjson::int_item(my_json.get(), "cheat_id");
    std::string status;

    LOG_DEBUG("Received toggle command for cheat %d on %s PID %d", cheat_id,
              title_id.c_str(), pid);

    auto &cheats = hen::cheats::CheatService::instance();
    if (cheats.toggle(pid, appid, title_id, version, cheat_id, status) == 0) {
      LOG_DEBUG("Cheat toggle reply: %s", status.c_str());
      reply(sender_app, false, status);
    } else {
      LOG_ERROR("Cheat toggle failed: %s", status.c_str());
      reply(sender_app, true, status);
    }
    break;
  }
  case BREW_UTIL_LAUNCH_ELFLDR:
    /* Manual elfldr launch removed; embedded 9020 is bootstrapper-managed. */
    LOG_WARN("BREW_UTIL_LAUNCH_ELFLDR: unsupported (bootstrapper-managed)");
    reply(sender_app, true);
    break;
  case BREW_UTIL_DOWNLOAD_CHEATS: {
    const char *catalog = hen_cjson::string_item(my_json.get(), "catalog", "");
    const char *mirror = hen_cjson::string_item(my_json.get(), "mirror", "");
    using hen::cheats::sync::CheatSyncService;
    uint32_t task_id = 0;
    const auto started = CheatSyncService::instance().start(
        g_settings.snapshot(),
        (catalog && catalog[0]) ? catalog : nullptr,
        (mirror && mirror[0]) ? mirror : nullptr, &task_id);
    if (started == CheatSyncService::StartResult::AlreadyRunning) {
      hen_notify(true, "notify.cheats.sync.busy");
      const std::string body = make_state_json("already_running", task_id);
      reply(sender_app, body.empty(), body);
    } else if (started == CheatSyncService::StartResult::Rejected) {
      const std::string body = make_state_json("rejected", task_id);
      reply(sender_app, true, body);
    } else {
      const std::string body = make_state_json("started", task_id);
      reply(sender_app, body.empty(), body);
    }
    break;
  }
  case BREW_UTIL_CHEAT_SYNC_STATUS: {
    const auto st = hen::cheats::sync::CheatSyncService::instance().status();
    const char *state = "idle";
    switch (st.state) {
    case hen::cheats::sync::CheatSyncStatus::State::Running:
      state = "running";
      break;
    case hen::cheats::sync::CheatSyncStatus::State::Ok:
      state = "ok";
      break;
    case hen::cheats::sync::CheatSyncStatus::State::Error:
      state = "error";
      break;
    case hen::cheats::sync::CheatSyncStatus::State::Idle:
    default:
      state = "idle";
      break;
    }
    const std::string body = make_sync_status_json(st, state);
    reply(sender_app, body.empty(), body);
    break;
  }
  case BREW_UTIL_CANCEL_CHEAT_SYNC: {
    const int requested_task_id =
        hen_cjson::int_item(my_json.get(), "task_id", 0);
    const bool requested =
        requested_task_id > 0 &&
        hen::cheats::sync::CheatSyncService::instance().cancel(
            static_cast<uint32_t>(requested_task_id));
    const std::string body = make_state_json(
        requested ? "cancel_requested" : "cancel_ignored",
        requested_task_id > 0 ? static_cast<uint32_t>(requested_task_id) : 0);
    reply(sender_app, body.empty(), body);
    break;
  }
  case BREW_UTIL_DOWNLOAD_KSTUFF:
    reply(sender_app, !kstuff_download_start());
    break;
  case BREW_UTIL_SUBMIT_PROBLEM:
    reply(sender_app, !problem_report_start(hen_cjson::string_item(
                          my_json.get(), "message", "")));
    break;
  case BREW_UTIL_UNUSED_RELOAD_CHEATS:
    /* Old full-tree index rebuild removed; load uses file signature hot-reload. */
    LOG_WARN("RELOAD_CHEATS: unsupported (hot-reload only)");
    reply(sender_app, true);
    break;
  case BREW_UTIL_UNUSED_LEGACY_CMD_SERVER:
    LOG_WARN("LEGACY_CMD_SERVER: controlled by config.ini in the daemon");
    reply(sender_app, true);
    break;
  case BREW_INSTALL_THE_STORE:
    reply(sender_app, !install_homebrew_store());
    break;
  case BREW_KILL_DAEMON:{
    /* Reply before exiting — the previous order put exit(1337) first, so the
     * kill() and reply() below it were unreachable and the caller never got a
     * response. Matches the daemon's handler. */
    is_handler_enabled = false;
    reply(sender_app, false);
    usleep(50 * 1000);
    exit(1337);
    break;
  }
  case BREW_RELOAD_SETTINGS: {
    LoadSettings();
    //hen_notify(true, "notify.settings.reloaded");
    reply(sender_app, false);
    break;
  }
  default:
    hen_notify(true, "notify.ipc.unknown_command", command);
    reply(sender_app, true);
    break;
  }
}
