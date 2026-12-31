/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Bridges the config schema to the logger.
 *
 * libhen_settings deliberately does not depend on libhen_platform, so the
 * level constants exist in both. This header is the one place that sees both
 * and is where the two are checked against each other.
 */

#pragma once

#include <hen/log.h>
#include <hen/settings.hpp>

namespace hen {

static_assert(kLogLevelOff == static_cast<int>(HEN_LOG_OFF),
              "config log level drifted from hen_log_level");
static_assert(kLogLevelError == static_cast<int>(HEN_LOG_ERROR),
              "config log level drifted from hen_log_level");
static_assert(kLogLevelWarn == static_cast<int>(HEN_LOG_WARN),
              "config log level drifted from hen_log_level");
static_assert(kLogLevelInfo == static_cast<int>(HEN_LOG_INFO),
              "config log level drifted from hen_log_level");
static_assert(kLogLevelDebug == static_cast<int>(HEN_LOG_DEBUG),
              "config log level drifted from hen_log_level");
static_assert(kLogLevelTrace == static_cast<int>(HEN_LOG_TRACE),
              "config log level drifted from hen_log_level");

/**
 * Apply the configured threshold to the logger.
 *
 * Levels stripped by HEN_LOG_COMPILE_LEVEL cannot be restored here — asking
 * for trace in a release build still yields info — so the effective level is
 * reported back for the caller to log.
 */
inline hen_log_level apply_log_settings(const Settings &s) {
  hen_log_level want = static_cast<hen_log_level>(s.log_level);
  if (want > HEN_LOG_COMPILE_LEVEL) {
    want = static_cast<hen_log_level>(HEN_LOG_COMPILE_LEVEL);
  }
  hen_log_set_level(want);
  return want;
}

} // namespace hen
