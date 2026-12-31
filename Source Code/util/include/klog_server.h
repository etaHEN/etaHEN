#pragma once

#include <stdbool.h>
#include <stdint.h>

#define HEN_KLOG_PORT 9081

#ifdef __cplusplus
extern "C" {
#endif

/** Stream the kernel log to TCP clients; true if it is running afterwards. */
bool klog_server_start(uint16_t port);
/** Stop and wait for the server; does nothing when it is not running. */
void klog_server_stop(void);

#ifdef __cplusplus
}
#endif
