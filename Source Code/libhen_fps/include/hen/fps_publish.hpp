/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods */
#pragma once

#include <hen/fps_sample.h>

namespace hen {
namespace fps {

bool publish_open();
void publish_close();
void publish(const OnionFpsSample &sample);

} // namespace fps
} // namespace hen
