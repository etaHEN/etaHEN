/* Copyright (C) 2025 etaHEN / LightningMods
 *
 * Shared system notification toast.
 *
 * Use hen_notify(show_wm, fmt, ...) everywhere for the watermark form.
 * ShellUI keeps a separate notify(const char*, ...) overload in shellui_notify.cpp
 * (string literals would be ambiguous with a bool-first overload).
 *
 * Pure C call sites may use:  #define notify(wm, ...) hen_notify((wm), __VA_ARGS__)
 *
 * IMPORTANT (ShellUI injectees):
 *   Do NOT call sceKernelSendNotificationRequest by name from this library.
 *   Injected payloads resolve that symbol as a *function pointer* via dlsym;
 *   a direct CALL would execute the pointer's storage as code (SIGSEGV/SIGILL).
 *   Hosts must register the real sender with hen_notify_set_send().
 */

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <hen/notify_i18n.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Kernel/userland toast send — matches sceKernelSendNotificationRequest. */
typedef int32_t (*hen_notify_send_fn)(int32_t device, void *req, size_t size,
                                        int32_t blocking);
typedef int32_t (*hen_notify_rich_send_fn)(int32_t user_id, bool is_logged,
                                             const char *payload);

/**
 * Install the send implementation for this process.
 * - util/daemon/bootstrapper: pass the real linked sceKernelSendNotificationRequest
 * - shellui: pass a trampoline that calls through the dlsym'd pointer
 * Must be called before any hen_notify / notify().
 */
void hen_notify_set_send(hen_notify_send_fn fn);
void hen_notify_set_rich_send(hen_notify_rich_send_fn fn);

void hen_notify_v(int show_watermark, const char *fmt, va_list ap);
void hen_notify(int show_watermark, const char *fmt, ...);
/**
 * Debug-style toast (SDK notify_debug): text only, no system icon.
 * Uses the same key + hen_notify_tr i18n path as hen_notify.
 * Pass stable notify.* keys from the i18n notifications catalog.
 */
void hen_notify_debug_v(const char *fmt, va_list ap);
void hen_notify_debug(const char *fmt, ...);
void hen_notify_rich(const char *message, const char *sub_message,
                       const char *icon_url, const char *preview_icon,
                       const char *notification_id);

/**
 * Format a notification body: hen_notify_tr(key) then vsnprintf.
 * show_watermark non-zero prefixes "[etaHEN] ".
 */
void hen_notify_format(char *out, size_t out_sz, int show_watermark,
                         const char *fmt, va_list ap);

#if !defined(__cplusplus) && !defined(HEN_NOTIFY_NO_LEGACY_MACRO)
/* Historical C name — not defined in C++ (avoids overload ambiguity). */
#define notify(show_wm, ...) hen_notify((show_wm), __VA_ARGS__)
#endif

#ifdef __cplusplus
}
#endif
