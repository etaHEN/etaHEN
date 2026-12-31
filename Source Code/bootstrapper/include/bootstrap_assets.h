/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods */
#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Materialize embedded assets and report whether the startup icon is ready. */
bool bootstrap_assets_write(void);
/** True when the icons on /system_ex are already there and complete. */
bool bootstrap_assets_system_ready(void);
/** Write those icons. /system_ex must be writable. */
void bootstrap_assets_write_system(void);

#ifdef __cplusplus
}
#endif
