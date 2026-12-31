/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods */
#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

void bootstrap_filesystem_create_directories(void);
/** Make /system_ex writable. Undo with bootstrap_filesystem_lock_system(). */
bool bootstrap_filesystem_mount_system(void);
/** Write everything to storage and make /system_ex read-only again. */
void bootstrap_filesystem_lock_system(void);
void bootstrap_filesystem_disable_updates(void);

#ifdef __cplusplus
}
#endif
