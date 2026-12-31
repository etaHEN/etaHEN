/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Process-local settings store + dual-path mtime reload gate.
 */

#include "daemon_ops.hpp"
#include "globalconf.hpp"
#include <hen/platform.h>
#include <hen/notify_i18n.h>
#include <hen/settings.hpp>
#include <hen/log_settings.hpp>

extern "C" int sceSystemServiceParamGetInt(int param_id, int *value);
bool copyFile(const char *source, const char *destination) ;
namespace {

struct ConfigState {
  /** Max mtime of twin paths at last successful store update. */
  time_t last_modified = 0;
  bool ever_loaded = false;
  /** Consecutive failed reads of an existing file; reset on success. */
  int read_failures = 0;
};

/* The FPS thread polls every second. Tolerate a read that races a writer, then
   warn once per outage instead of on every poll. */
constexpr int kReadFailuresBeforeNotify = 3;

ConfigState config_state;

} // namespace

hen::SettingsStore g_settings;

bool LoadSettings(bool force) {
  const hen::Settings previous = g_settings.snapshot();
  const time_t newest = hen::settings_config_newest_mtime();

  // Skip disk I/O when neither twin is newer than the last applied snapshot.
  if (!force && config_state.ever_loaded &&
      !hen::settings_config_is_newer_than(config_state.last_modified)) {
    return true;
  }

  if (newest == 0) {
    LOG_ERROR("[Daemon] Config file not found. Creating default schema...");
    if (hen::settings_ensure_default()) {
      hen_notify(true, "notify.settings.created");
    }
  }

  if (config_state.read_failures == 0) {
    LOG_INFO("[Daemon] Loading Settings from shared schema...");
  }
  hen::Settings s{};
  const bool from_file = hen::settings_load(&s);
  if (!from_file && newest != 0) {
    if (config_state.read_failures < kReadFailuresBeforeNotify &&
        ++config_state.read_failures == kReadFailuresBeforeNotify) {
      LOG_ERROR("[Daemon] Config file is unreadable; keeping current settings");
      hen_notify(true, "notify.settings.read_failed");
      const std::string backupPath =
          std::string(hen::kConfigPathPrimary) + ".bak";
      copyFile(hen::kConfigPathPrimary, backupPath.c_str());
    }
    return false;
  }
  config_state.read_failures = 0;

  if (from_file) {
    LOG_INFO("[Daemon] Reading Settings from %s",
             hen::settings_last_loaded_path());
  } else {
    LOG_INFO("[Daemon] Using default settings (no config file)");
  }
  LOG_DEBUG("fan_threshold: %d", s.fan_threshold);
  LOG_DEBUG("enable_fan_speed: %d", s.enable_fan_speed ? 1 : 0);

  /* Apply before the rest: a reload that raises the level should take effect
     for the messages that follow it in this same call. */
  const hen_log_level effective = hen::apply_log_settings(s);
  if (effective != static_cast<hen_log_level>(s.log_level)) {
    LOG_WARN("[Daemon] log level '%s' unavailable in this build; using '%s'",
                 hen_log_level_name(static_cast<hen_log_level>(s.log_level)),
                 hen_log_level_name(effective));
  }

  g_settings.store(s);
  app_jailbreak_set_enabled(s.app_jailbreak_enabled);
  legacy_cmd_server_set_enabled(s.legacy_cmd_server);

  /* Immediate apply on config change. fan_maintenance_thread keeps rewriting
     the threshold so firmware cannot silently restore its own curve. */
  if (s.enable_fan_speed) {
    (void)set_fan_threshold(s.fan_threshold);
  } else if (config_state.ever_loaded && previous.enable_fan_speed) {
    (void)restore_automatic_fan();
  }

  int system_language = 1;
  if (s.ui_lang == hen::kUiLanguageSystem)
    (void)sceSystemServiceParamGetInt(1, &system_language);
  hen_notify_apply_ui_language(s.ui_lang, system_language);
  config_state.last_modified = hen::settings_config_newest_mtime();
  config_state.ever_loaded = true;
  return true;
}

void SettingsNoteDiskWritten() {
  config_state.last_modified = hen::settings_config_newest_mtime();
  config_state.ever_loaded = true;
}
