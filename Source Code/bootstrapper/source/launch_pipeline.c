/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods */

#include "launch_pipeline.h"

#include "bootstrap_notify.h"
#include "kstuff_probe.h"

#include <elfldr_remote.h>
#include <hen/log.h>
#include <hen/payload.h>
#include <hen/platform.h>
#include <hen/proc_query.h>
#include <hen/ready.h>

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern uint8_t daemon_start[];
extern const unsigned int daemon_size;
extern uint8_t util_start[];
extern const unsigned int util_size;
extern uint8_t hen_elfldr_start[];
extern const unsigned int hen_elfldr_size;
extern uint8_t kstuff_start[];
extern const unsigned int kstuff_size;

int sceKernelGetProcessName(int pid, char *name);
int sceKernelMprotect(void *addr, size_t len, int prot);

typedef struct LaunchContext {
  uint16_t loader_port;
} LaunchContext;

static void stop_owned_service(const char *ready_name,
                               const char *expected_process_name) {
  pid_t pid = -1;
  if (!hen_ready_read_pid(ready_name, &pid) || pid <= 1) {
    hen_ready_clear(ready_name);
    return;
  }

  char process_name[32] = {0};
  if (!hen_proc_is_alive(pid) ||
      sceKernelGetProcessName(pid, process_name) != 0 ||
      strcmp(process_name, expected_process_name) != 0) {
    LOG_WARN("Ignoring stale %s ownership marker pid=%d", ready_name,
             (int)pid);
    hen_ready_clear(ready_name);
    return;
  }

  LOG_INFO("Stopping owned %s pid=%d", ready_name, (int)pid);
  if (kill(pid, SIGKILL) != 0 && errno != ESRCH)
    LOG_ERROR("Failed to stop owned %s pid=%d: %s", ready_name, (int)pid,
              strerror(errno));
  hen_ready_clear(ready_name);
}

static bool loader_available(uint16_t port) {
  return port == HEN_ELFLDR_PORT ? elfldr_remote_hen_available()
                                   : elfldr_remote_available_on(port);
}

static bool wait_hen_loader(int timeout_ms) {
  const int poll_ms = 200;
  for (int waited = 0; waited < timeout_ms; waited += poll_ms) {
    if (elfldr_remote_hen_available())
      return true;
    usleep((useconds_t)poll_ms * 1000);
  }
  return false;
}

static bool ensure_private_loader(void) {
  if (elfldr_remote_hen_available()) {
    LOG_WARN("embedded elfldr :9020 already available");
    return true;
  }

  LOG_DEBUG("Starting embedded elfldr on %u via external %u ...",
            HEN_ELFLDR_PORT, ELFLDR_REMOTE_PORT);
  if (!elfldr_remote_send_bytes_to(ELFLDR_REMOTE_PORT, hen_elfldr_start,
                                   hen_elfldr_size)) {
    LOG_ERROR("  embedded elfldr launch send failed");
    return false;
  }

  if (wait_hen_loader(10000)) {
    LOG_DEBUG("  embedded elfldr :9020 ready");
    return true;
  }

  LOG_DEBUG("  embedded elfldr :9020 did not become ready");
  return false;
}

static bool launch_blob(LaunchContext *context, const uint8_t *elf, size_t size,
                        const char *label, const char *wait_name) {
  if (context->loader_port != ELFLDR_REMOTE_PORT &&
      !loader_available(context->loader_port)) {
    context->loader_port = ELFLDR_REMOTE_PORT;
  }

  LOG_DEBUG("%u memory ELF: %s (%zu bytes)", context->loader_port, label,
            size);
  if (!elfldr_remote_send_bytes_to(context->loader_port, elf, size)) {
    if (context->loader_port != ELFLDR_REMOTE_PORT &&
        elfldr_remote_send_bytes_to(ELFLDR_REMOTE_PORT, elf, size)) {
      LOG_ERROR("  send via %u failed; fallback %u accepted %s",
                context->loader_port, ELFLDR_REMOTE_PORT, label);
      context->loader_port = ELFLDR_REMOTE_PORT;
    } else {
      LOG_ERROR("  send FAILED %s", label);
      return false;
    }
  }

  for (int i = 0; i < 30; ++i) {
    if (wait_name && hen_find_pid_substr(wait_name) > 0) {
      LOG_DEBUG("  running: %s", wait_name);
      return true;
    }
    sleep(1);
  }
  LOG_DEBUG("  sent %s (process name not seen yet, continuing)", label);
  return true;
}

static void prepare_service_markers(void) {
  stop_owned_service(HEN_READY_DAEMON, "hen_daemon.elf");
  stop_owned_service(HEN_READY_UTIL, "hen_util.elf");
  hen_ready_clear(HEN_READY_KSTUFF);
  hen_ready_clear(HEN_FLAG_UTIL_BOOTED);
  hen_ready_clear(HEN_FLAG_FPS_OVERLAY);
}

static bool launch_util(LaunchContext *context) {
  LOG_DEBUG("Starting util via %u ...", context->loader_port);
  if (!launch_blob(context, util_start, util_size, "util", "hen_util.elf")) {
    bootstrap_notify("notify.elfldr.launch_util");
    return false;
  }
  if (!hen_ready_wait(HEN_READY_UTIL, 15000, 200))
    LOG_WARN("util ready timeout -- continuing (process may still be starting)");
  return true;
}

static void launch_kstuff(LaunchContext *context, uint32_t firmware_version,
                          bool autoload) {
  char probe[100] = {0};
  const bool disabled_by_usb = if_exists("/mnt/usb0/no_kstuff");
  if (disabled_by_usb || !autoload) {
    LOG_DEBUG("kstuff disabled (%s)",
              disabled_by_usb ? "usb no_kstuff" : "kstuff.autoload=false");
    hen_ready_signal(HEN_READY_KSTUFF);
    return;
  }

  if (firmware_version < 0x3000000) {
    hen_ready_signal(HEN_READY_KSTUFF);
    return;
  }

  if (kstuff_already_running()) {
    LOG_WARN("kstuff already running / mprotect OK -- skip launch");
    hen_ready_signal(HEN_READY_KSTUFF);
    return;
  }

  LOG_DEBUG("Loading kstuff via %u (before daemon/toolbox) ...",
            context->loader_port);
  size_t override_size = 0;
  uint8_t *override_elf = NULL;
  if (if_exists("/data/etaHEN/kstuff.elf"))
    override_elf = hen_payload_read_file("/data/etaHEN/kstuff.elf",
                                           &override_size);

  /* The bundled build is only tested with etaHEN on 14.00 and later. */
  if (!override_elf && firmware_version < 0x14000000) {
    LOG_WARN("bundled kstuff needs firmware 14.00+ (running %08x) -- skipped",
             firmware_version);
    hen_ready_signal(HEN_READY_KSTUFF);
    bootstrap_notify("notify.kstuff.load_failed");
    return;
  }

  const uint8_t *elf = override_elf ? override_elf : kstuff_start;
  const size_t size = override_elf ? override_size : (size_t)kstuff_size;
  const bool sent =
      launch_blob(context, elf, size, "kstuff", "kstuff.elf");
  free(override_elf);
  if (!sent) {
    bootstrap_notify("notify.kstuff.load_elfldr_failed");
    return;
  }

  for (int waited = 0; waited <= 15; ++waited) {
    if (sceKernelMprotect(probe, sizeof(probe), 0x7) == 0) {
      LOG_DEBUG("kstuff mprotect OK -- signal ready");
      hen_ready_signal(HEN_READY_KSTUFF);
      sleep(1);
      return;
    }
    sleep(1);
  }
  bootstrap_notify("notify.kstuff.load_failed");
}

static bool launch_daemon(LaunchContext *context) {
  LOG_DEBUG("Starting daemon via %u (toolbox inject) ...",
            context->loader_port);
  if (!launch_blob(context, daemon_start, daemon_size, "daemon",
                   "hen_daemon.elf")) {
    bootstrap_notify("notify.elfldr.launch_daemon");
    return false;
  }
  if (!hen_ready_wait(HEN_READY_DAEMON, 20000, 200))
    LOG_WARN("daemon ready timeout -- continuing");
  return true;
}

int bootstrap_launch_services(uint32_t firmware_version, bool kstuff_autoload) {
  if (!elfldr_remote_available()) {
    LOG_DEBUG("FATAL: no elfldr on 127.0.0.1:9021");
    bootstrap_notify("notify.elfldr.need_9021");
    return -2;
  }

  LaunchContext context = {
      .loader_port = ensure_private_loader() ? HEN_ELFLDR_PORT
                                             : ELFLDR_REMOTE_PORT,
  };
  LOG_DEBUG("payload loader port: %u", context.loader_port);
  LOG_DEBUG("launching embedded ELFs (serialized)");
  sleep(3);

  prepare_service_markers();
  if (!launch_util(&context))
    return -2;
  launch_kstuff(&context, firmware_version, kstuff_autoload);
  return launch_daemon(&context) ? 0 : -2;
}
