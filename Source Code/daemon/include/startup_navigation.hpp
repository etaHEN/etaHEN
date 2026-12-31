/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods */

#pragma once

namespace hen {
struct Settings;

namespace daemon {

/** toolbox_uri opens the Toolbox page on this firmware. */
void apply_startup_destination(const Settings &settings,
                               const char *toolbox_uri, bool toolbox_loaded);
void eject_disc();

} // namespace daemon
} // namespace hen
