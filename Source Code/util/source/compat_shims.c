/* Compatibility definitions for symbols that are declared across the util
 * daemon but whose definitions are absent from this source tree:
 *   - etaHEN_log (C linkage, for the C translation units)
 *   - rest_mode_action (shared atomic flag)
 *
 * etaHEN_log is a thin wrapper over the platform logger (hen_log_write). The
 * C++ translation units reference a C++-linkage etaHEN_log; that twin is
 * defined in compat_shims.cpp. See also notify() there. */

#include "common_utils.h"

#include <hen/log.h>
#include <stdarg.h>
#include <stdio.h>

atomic_bool rest_mode_action = false;

void etaHEN_log(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    hen_log_write(HEN_LOG_INFO, "%s", buf);
}
