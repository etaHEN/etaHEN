/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods */

#include "startup_navigation.hpp"

#include <hen/platform.h>
#include <hen/settings.hpp>
#include <ps5/kernel.h>

#include <cstddef>
#include <cstdint>

extern "C" {
int sceKernelLoadStartModule(const char *name, size_t argc, const void *argv,
                             uint32_t flags, void *unknown, int *result);
int sceUserServiceGetForegroundUser(int *user_id);
}

namespace hen::daemon {
namespace {

struct ShellUIUtilLaunchByUriParam {
  unsigned int size;
  uint32_t user_id;
};

int open_uri(const char *uri) {
  using ShellUIUtilInitialize = int (*)(void);
  using ShellUIUtilLaunchByUri =
      int (*)(const char *, ShellUIUtilLaunchByUriParam *);

  const int module = sceKernelLoadStartModule(
      "/system_ex/common_ex/lib/libSceShellUIUtil.sprx", 0, nullptr, 0,
      nullptr, nullptr);
  if (module < 0) {
    LOG_WARN("Failed to load libSceShellUIUtil.sprx: 0x%x",
             static_cast<unsigned int>(module));
    return module;
  }

  const auto initialize = reinterpret_cast<ShellUIUtilInitialize>(
      kernel_dynlib_dlsym(-1, static_cast<uint32_t>(module),
                          "sceShellUIUtilInitialize"));
  const auto launch_by_uri = reinterpret_cast<ShellUIUtilLaunchByUri>(
      kernel_dynlib_dlsym(-1, static_cast<uint32_t>(module),
                          "sceShellUIUtilLaunchByUri"));
  if (!initialize || !launch_by_uri) {
    LOG_WARN("Failed to resolve ShellUIUtil URI entry points");
    return -1;
  }

  ShellUIUtilLaunchByUriParam param{};
  param.size = sizeof(param);
  initialize();
  (void)sceUserServiceGetForegroundUser(
      reinterpret_cast<int *>(&param.user_id));
  return launch_by_uri(uri, &param);
}

} // namespace

void apply_startup_destination(const Settings &settings,
                               const char *toolbox_uri, bool toolbox_loaded) {
  const char *uri = "pshomeui:navigateToHome?bootCondition=psButton";
  const char *name = "Home Menu";
  switch (settings.startup_open_after_load) {
  case kStartupOpenHomeMenu:
    break;
  case kStartupOpenSettings:
    uri = "pssettings:play?mode=settings";
    name = "Settings";
    break;
  case kStartupOpenToolbox:
    if (toolbox_loaded) {
      uri = toolbox_uri;
      name = "etaHEN Toolbox";
    }
    break;
  default:
    LOG_DEBUG("Startup destination: none");
    return;
  }

  const int result = open_uri(uri);
  if (result < 0) {
    LOG_WARN("Failed to open %s after startup: 0x%x", name,
             static_cast<unsigned int>(result));
    return;
  }
  LOG_INFO("Opened %s after startup", name);
}

void eject_disc() {
  using RequestEjectDevice = int (*)(const char *);
  const int module = sceKernelLoadStartModule(
      "/system/common/lib/libSceSystemService.sprx", 0, nullptr, 0, nullptr,
      nullptr);
  if (module < 0) {
    LOG_WARN("Disc eject: libSceSystemService.sprx did not load: 0x%x",
             static_cast<unsigned int>(module));
    return;
  }
  const auto request_eject = reinterpret_cast<RequestEjectDevice>(
      kernel_dynlib_dlsym(-1, static_cast<uint32_t>(module),
                          "sceShellCoreUtilRequestEjectDevice"));
  if (!request_eject) {
    LOG_WARN("Disc eject: not available on this firmware");
    return;
  }
  LOG_INFO("Disc eject: 0x%x",
           static_cast<unsigned int>(request_eject("/dev/cd0")));
}

} // namespace hen::daemon
