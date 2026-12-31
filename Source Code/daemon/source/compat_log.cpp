/* Compatibility definition of etaHEN_log for the daemon.
 *
 * etaHEN_log is declared across the daemon (e.g. commands.cpp) but defined
 * nowhere in this source tree; it is a thin wrapper over the platform logger
 * (hen_log_write from libhen_platform). All daemon callers are C++, so a single
 * C++-linkage definition suffices. notify() and rest_mode_action already have
 * daemon definitions in commands.cpp. */

#include <hen/log.h>
#include <stdarg.h>
#include <stdio.h>

void etaHEN_log(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    hen_log_write(HEN_LOG_INFO, "%s", buf);
}
