/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods */

#include "bootstrap_config.h"

#include <hen/log_settings.hpp>
#include <hen/notify.h>
#include <hen/settings.hpp>

#include <cstdint>

namespace {

struct OrbisKernelSwVersion {
  uint64_t pad0;
  char version_str[0x1C];
  uint32_t version;
  uint64_t pad1;
};

struct OrbisNotificationRequest;

extern "C" {
int sceKernelSendNotificationRequest(int32_t device,
                                     OrbisNotificationRequest *request,
                                     size_t size, int32_t blocking);
int sceNotificationSend(int user_id, bool is_logged, const char *payload);
int sceSystemServiceParamGetInt(int param_id, int *value);
int sceKernelGetProsperoSystemSwVersion(OrbisKernelSwVersion *version);
int sceKernelIsGenuineDevKit();
}

} // namespace

bool bootstrap_config_load(BootstrapConfig *config) {
  if (!config)
    return false;

  hen_notify_set_send(reinterpret_cast<hen_notify_send_fn>(
      sceKernelSendNotificationRequest));
  hen_notify_set_rich_send(reinterpret_cast<hen_notify_rich_send_fn>(
      sceNotificationSend));

  hen::Settings settings{};
  (void)hen::settings_load(&settings);
  (void)hen::apply_log_settings(settings);

  int system_language = 1;
  if (settings.ui_lang == hen::kUiLanguageSystem)
    (void)sceSystemServiceParamGetInt(1, &system_language);
  hen_notify_apply_ui_language(settings.ui_lang, system_language);

  OrbisKernelSwVersion version{};
  if (sceKernelGetProsperoSystemSwVersion(&version) != 0) {
    LOG_ERROR("Failed to resolve the system software version");
    return false;
  }

  if (version.version < 0x3000000 && !sceKernelIsGenuineDevKit()) {
    LOG_DEBUG("FW %s is below 3.00 and no HV path is available",
              version.version_str);
  }

  config->firmware_version = version.version;
  config->kstuff_autoload = settings.kstuff_autoload;
  return true;
}
