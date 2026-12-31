/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods
 *
 * Shared /system_tmp namespace for etaHEN runtime state.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#if defined(HEN_HOST_TEST)
#define HEN_SYSTEM_TMP_ROOT "/tmp/etaHEN"
#else
#define HEN_SYSTEM_TMP_ROOT "/system_tmp/etaHEN"
#endif

#define HEN_SYSTEM_TMP_READY_ROOT HEN_SYSTEM_TMP_ROOT "/ready"
#define HEN_SYSTEM_TMP_PID_ROOT HEN_SYSTEM_TMP_ROOT "/pid"

#define HEN_SYSTEM_TMP_CRIT_SOCKET "/system_tmp/etaHEN_crit_service"
#define HEN_SYSTEM_TMP_UTIL_SOCKET "/system_tmp/etaHEN_util_service"

#define HEN_SYSTEM_TMP_ELFLDR_STATE                                      \
  HEN_SYSTEM_TMP_PID_ROOT "/hen_elfldr_9020.PID"
#define HEN_SYSTEM_TMP_ELFLDR_BUSY                                       \
  HEN_SYSTEM_TMP_PID_ROOT "/hen_elfldr_9020.busy"
#define HEN_SYSTEM_TMP_APP_LAUNCHED HEN_SYSTEM_TMP_ROOT "/app_launched"
#define HEN_SYSTEM_TMP_PATCH_PLUGIN HEN_SYSTEM_TMP_ROOT "/patch_plugin"
#define HEN_SYSTEM_TMP_FPS_SAMPLE HEN_SYSTEM_TMP_ROOT "/fps_sample"

static inline bool hen_system_tmp_pid_path(char *out, size_t out_sz,
                                             const char *key) {
  if (!out || out_sz == 0) {
    return false;
  }
  int n = snprintf(out, out_sz, "%s/%s.PID", HEN_SYSTEM_TMP_PID_ROOT,
                   key ? key : "");
  return n > 0 && (size_t)n < out_sz;
}
