/* C++-linkage twins of the util compatibility shims (see compat_shims.c).
 *
 * Several C++ translation units declare etaHEN_log / notify without an
 * extern "C" wrapper, so they reference the C++-mangled symbols. These
 * definitions satisfy those references; the C-linkage etaHEN_log lives in
 * compat_shims.c. notify() mirrors the daemon implementation
 * (source/daemon/source/commands.cpp). */

/* common_utils.h includes <stdatomic.h>, whose macros (memory_order_*,
 * atomic_*) break any libc++ header parsed afterwards. Fully parse the C++
 * standard headers first (as the other C++ TUs that include common_utils.h
 * do via <string>/<vector>/...), so they are complete before the macros land. */
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

/* common_utils.h guards its own C declarations with extern "C". */
#include "common_utils.h"

#include <hen/log.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void etaHEN_log(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    hen_log_write(HEN_LOG_INFO, "%s", buf);
}

void notify(bool show_watermark, const char *text, ...) {
    OrbisNotificationRequest req;
    (void)memset(&req, 0, sizeof(OrbisNotificationRequest));

    char buff[1024];
    va_list args;
    va_start(args, text);
    vsnprintf(buff, sizeof(buff), text, args);
    va_end(args);

    if (show_watermark)
        snprintf(req.message, sizeof(req.message), "[etaHEN] %s", buff);
    else
        snprintf(req.message, sizeof(req.message), "[Itemzflow] %s", buff);

    req.type = 0;
    req.unk3 = 0;
    req.use_icon_image_uri = 1;
    req.target_id = -1;
    strcpy(req.uri, "cxml://psnotification/tex_icon_system");

    etaHEN_log("Notify: %s", req.message);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}
