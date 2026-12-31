/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Portable process lookup (sysctl allproc) shared by util / daemon / shellui /
 * bootstrapper. Complements the kernel allproc helpers in hen/proc.h.
 */

#pragma once

#include <sys/types.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Exact match on kinfo_proc.ki_comm. Returns pid or -1. */
pid_t hen_find_pid(const char *name);

/** Substring match on ki_comm. Returns first match or -1. */
pid_t hen_find_pid_substr(const char *substr);

/**
 * Extended lookup used by ShellUI toolbox / cheats / daemon inject.
 * @param needle     if true, substring match process name; else exact.
 * @param for_bigapp if true, match running big-app (requires host SCE helpers
 *                   via hen_proc_set_sce_hooks).
 * @param need_eboot if true with for_bigapp, require eboot-style name match.
 * Pass name="" + for_bigapp=true + need_eboot=false for "any process of the
 * running BigApp" (daemon get_game_pid).
 */
pid_t hen_find_pid_ex(const char *name, bool needle, bool for_bigapp,
                        bool need_eboot);

/** True if pid still exists (KERN_PROC_PID). */
bool hen_proc_is_alive(pid_t pid);

typedef int (*hen_get_process_name_fn)(int pid, char *name);
typedef int (*hen_get_app_info_fn)(pid_t pid, void *app_info /* app_info_t */);
typedef int (*hen_get_bigapp_id_fn)(void);

void hen_proc_set_sce_hooks(hen_get_process_name_fn get_name,
                              hen_get_app_info_fn get_app_info,
                              hen_get_bigapp_id_fn get_bigapp);

/* Historical name used across the tree. */
pid_t find_pid(const char *name);

#ifdef __cplusplus
} // extern "C"

inline bool isProcessAlive(int pid) noexcept {
  return hen_proc_is_alive(static_cast<pid_t>(pid));
}
#else
static inline bool isProcessAlive(pid_t pid) { return hen_proc_is_alive(pid); }
#endif
