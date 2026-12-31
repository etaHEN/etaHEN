/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Shared filesystem helpers (if_exists / touch / rmtree).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** True if path exists (stat succeeds). */
bool if_exists(const char *path);

/** Create or truncate empty file at path (mode 0777). */
bool touch_file(const char *path);

/** Recursively delete directory tree at path. */
bool rmtree(const char *path);

typedef void (*hen_fs_progress_fn)(size_t completed, size_t total,
                                     void *user);

/** Recursively delete a tree and report completed entries, including dirs. */
bool rmtree_with_progress(const char *path, hen_fs_progress_fn progress,
                          void *user);

#ifdef __cplusplus
}
#endif
