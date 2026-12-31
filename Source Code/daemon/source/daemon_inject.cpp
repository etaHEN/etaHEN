/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Toolbox injection for explicit commands and SceShellUI lifecycle recovery.
 */

#include "daemon_ops.hpp"
#include "globalconf.hpp"
#include "daemon_power_state.hpp"
#include "toolbox_injection.hpp"
#include <hen/platform.h>
#include <hen/proc_query.h>
#include <hen/ready.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

extern "C" {
bool Inject_Toolbox(int pid, uint8_t *elf);
extern uint8_t shellui_elf_start[];
int sceKernelMprotect(void *addr, size_t len, int prot);
}

namespace {

hen::ToolboxInject g_toolbox_inject;
std::atomic<pid_t> g_last_shellui{0};
/* Same path in shellui/src/prx.cpp. */
constexpr const char *kHomeScreenClosingFile = "/system_tmp/etahen_home_closing";
std::atomic<uint32_t> g_rest_gen{0};

struct RestInjectJob {
  pid_t exec_pid;
  pid_t previous_pid;
  uint32_t gen;
};

pid_t toolbox_live_pid() {
  return static_cast<pid_t>(get_shellui_pid());
}

bool toolbox_already_ready(pid_t pid) {
  return pid > 0 && g_toolbox_inject.is_ready_for(pid);
}

void toolbox_remember_pid(pid_t pid) {
  if (pid > 1) {
    g_last_shellui.store(pid, std::memory_order_release);
  }
}

/*
 * Same gate kstuff uses before touching a just-exec'd NPXS40087: userland
 * libs are mapped.  Each name is 60 x 500ms (ps5-kstuff-ldr/src/shellui_patch.c).
 * Poll is on a known pid inside the rest worker, not a process scanner.
 */
constexpr const char *kShellUiReadySprx[] = {
    "libSceNpTrophy.sprx",
    "libSceNpTrophy2.sprx",
};
constexpr useconds_t kSprxPollUs = 500 * 1000;
constexpr int kSprxPollMax = 60;
constexpr int kRestRetryMax = 4;
constexpr useconds_t kRestRetryDelayUs[] = {
    500 * 1000,
    1000 * 1000,
    2000 * 1000,
};

bool toolbox_sprx_loaded(pid_t pid, const char *name) {
  uint32_t handle = static_cast<uint32_t>(-1);
  return kernel_dynlib_handle(pid, name, &handle) == 0 &&
         handle != static_cast<uint32_t>(-1);
}

bool toolbox_wait_one_sprx(pid_t pid, uint32_t gen, const char *name) {
  for (int i = 0; i < kSprxPollMax; ++i) {
    if (g_rest_gen.load(std::memory_order_acquire) != gen) {
      LOG_DEBUG("rest: sprx wait superseded gen=%u pid=%d name=%s", gen,
                static_cast<int>(pid), name);
      return false;
    }
    if (!isProcessAlive(pid)) {
      LOG_DEBUG("rest: sprx wait pid=%d died at try=%d name=%s",
                static_cast<int>(pid), i, name);
      return false;
    }
    if (toolbox_sprx_loaded(pid, name)) {
      LOG_DEBUG("rest: %s loaded pid=%d after %d ms", name,
                static_cast<int>(pid), i * 500);
      return true;
    }
    usleep(kSprxPollUs);
  }
  LOG_DEBUG("rest: %s still missing pid=%d after %d ms", name,
            static_cast<int>(pid), kSprxPollMax * 500);
  return false;
}

bool toolbox_wait_shellui_sprx(pid_t pid, uint32_t gen) {
  for (const char *name : kShellUiReadySprx) {
    if (!toolbox_wait_one_sprx(pid, gen, name)) {
      return false;
    }
  }
  return true;
}

void toolbox_wait_kstuff() {
  if (!hen_ready_wait(HEN_READY_KSTUFF, /*timeout_ms=*/5000,
                        /*poll_ms=*/200))
    sleep(1);
}

/* Only kstuff lets a process ask for writable and executable memory. */
bool kstuff_is_active() {
  constexpr size_t kPage = 0x4000;
  void *page = mmap(nullptr, kPage, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (page == MAP_FAILED) {
    return false;
  }
  const bool active = sceKernelMprotect(page, kPage, 0x7) == 0;
  munmap(page, kPage);
  return active;
}

/*
 * kstuff's last edit in SceShellUI replaces this function with a stub that
 * reports trophies as offline (kstuff-ng src/ldr/shellui_patch.c).
 */
bool kstuff_patched_shellui(pid_t pid) {
  constexpr uint8_t kStub[] = {0xC6, 0x07, 0x00, 0x31, 0xC0, 0xC3};
  uint32_t handle = 0;
  if (kernel_dynlib_handle(pid, "libSceNpTrophy2.sprx", &handle) != 0) {
    return false;
  }
  /* sceNpTrophy2SystemIsServerAvailable */
  const intptr_t address = kernel_dynlib_resolve(pid, handle, "7xSkVM0yhV0");
  uint8_t code[sizeof(kStub)] = {};
  return address >= 0x10000 &&
         mdbg_copyout(pid, address, code, sizeof(code)) == 0 &&
         std::memcmp(code, kStub, sizeof(kStub)) == 0;
}

void toolbox_wait_kstuff_patch(pid_t expected_pid) {
  if (!kstuff_is_active()) {
    LOG_INFO("toolbox: kstuff not active, nothing to wait for");
    return;
  }
  const bool patched = hen::wait_for_kstuff_patch(
      [expected_pid]() -> pid_t {
        return expected_pid > 1 ? expected_pid : toolbox_live_pid();
      },
      kstuff_patched_shellui, []() { usleep(500 * 1000); },
      /*max_polls=*/40);
  if (patched) {
    LOG_INFO("toolbox: kstuff has finished with SceShellUI");
  } else {
    LOG_WARN("toolbox: no kstuff edit seen in SceShellUI after 20 s, continuing");
  }
}

void toolbox_notify_outcome(const hen::ToolboxInjectionOutcome &outcome) {
  switch (outcome.result) {
  case hen::ToolboxInjectionResult::AlreadyReady:
    LOG_WARN("Toolbox already active in SceShellUI pid=%d",
             static_cast<int>(outcome.pid));
    LOG_DEBUG("rest: skip inject, ready marker matches pid=%d",
              static_cast<int>(outcome.pid));
    break;
  case hen::ToolboxInjectionResult::Injected:
    LOG_INFO("Toolbox online for SceShellUI pid=%d (ready protocol)",
             static_cast<int>(outcome.pid));
    LOG_DEBUG("rest: ensure Injected pid=%d", static_cast<int>(outcome.pid));
    break;
  case hen::ToolboxInjectionResult::TargetNotFound:
    LOG_DEBUG("rest: ensure TargetNotFound");
    hen_notify(true, "notify.toolbox.no_shellui_pid");
    break;
  case hen::ToolboxInjectionResult::InjectFailed:
    LOG_DEBUG("rest: ensure InjectFailed pid=%d",
              static_cast<int>(outcome.pid));
    hen_notify(true, "notify.toolbox.inject_failed");
    break;
  case hen::ToolboxInjectionResult::ReadyTimeout:
    LOG_DEBUG("rest: ensure ReadyTimeout pid=%d",
              static_cast<int>(outcome.pid));
    hen_notify(true, "notify.toolbox.load_timeout");
    break;
  case hen::ToolboxInjectionResult::TargetChanged:
    LOG_DEBUG("rest: ensure TargetChanged pid=%d",
              static_cast<int>(outcome.pid));
    hen_notify(true, "notify.toolbox.shellui_restarted");
    break;
  }
}

/*
 * The SDK's start-up code runs inside SceShellUI too. It replaces two bytes of the
 * process's capabilities (0x1c and 0x40) instead of adding to them, so SceShellUI
 * loses rights the system gave it. Keep the originals, to add them back once the
 * Toolbox is loaded and to restore them exactly before SceShellUI closes.
 */
struct ShellUiPermissions {
  std::atomic<pid_t> pid{0};
  uint8_t caps[16] = {};
  uint8_t attrs[32] = {};
};
ShellUiPermissions g_shellui_permissions;

void log_caps(const char *label, const uint8_t (&caps)[16]) {
  char text[33];
  for (int i = 0; i < 16; ++i)
    snprintf(text + i * 2, 3, "%02x", caps[i]);
  LOG_INFO("toolbox: SceShellUI permissions %s: %s", label, text);
}

void remember_shellui_permissions(pid_t pid) {
  /* A second attempt on the same process would save the changed values. */
  if (g_shellui_permissions.pid.load() == pid)
    return;
  g_shellui_permissions.pid.store(0);
  if (kernel_get_ucred_caps(pid, g_shellui_permissions.caps) != 0 ||
      kernel_get_ucred_attrs(pid, g_shellui_permissions.attrs) != 0)
    return;
  g_shellui_permissions.pid.store(pid);
  log_caps("before", g_shellui_permissions.caps);
}

void add_back_shellui_permissions(pid_t pid) {
  uint8_t caps[16];
  if (pid <= 1 || g_shellui_permissions.pid.load() != pid ||
      kernel_get_ucred_caps(pid, caps) != 0)
    return;
  log_caps("after loading", caps);
  for (int i = 0; i < 16; ++i)
    caps[i] |= g_shellui_permissions.caps[i];
  (void)kernel_set_ucred_caps(pid, caps);
}

bool toolbox_inject_immediate(pid_t expected_pid = 0) {
  const pid_t observed_pid = expected_pid > 1 ? expected_pid : toolbox_live_pid();
  /* For finding faults: create this file to run etaHEN without the Toolbox. */
  if (access("/data/etaHEN/no_toolbox", F_OK) == 0) {
    LOG_INFO("toolbox: skipped, /data/etaHEN/no_toolbox exists");
    toolbox_remember_pid(observed_pid);
    return true;
  }
  LOG_DEBUG("rest: cmd_enable_toolbox shellui_pid=%d",
            static_cast<int>(observed_pid));
  if (toolbox_already_ready(observed_pid)) {
    toolbox_remember_pid(observed_pid);
    toolbox_notify_outcome({hen::ToolboxInjectionResult::AlreadyReady,
                            observed_pid});
    return true;
  }

  toolbox_wait_kstuff();
  toolbox_wait_kstuff_patch(expected_pid);
  LOG_INFO("Activating toolbox...");

  const hen::ToolboxInjectionOutcome outcome = g_toolbox_inject.inject(
      []() -> pid_t { return toolbox_live_pid(); },
      [](pid_t pid) -> bool {
        LOG_DEBUG("Injecting toolbox into SceShellUI pid=%d",
                  static_cast<int>(pid));
        unlink(kHomeScreenClosingFile);
        remember_shellui_permissions(pid);
        return Inject_Toolbox(static_cast<int>(pid), shellui_elf_start);
      },
      /*timeout_ms=*/45 * 1000, /*poll_ms=*/250, expected_pid);

  toolbox_remember_pid(outcome.pid);
  if (outcome.ready())
    add_back_shellui_permissions(outcome.pid);
  toolbox_notify_outcome(outcome);
  return outcome.ready();
}

bool toolbox_inject_rest(pid_t exec_pid, pid_t previous_pid, uint32_t gen) {
  LOG_DEBUG("rest: SysCore EXEC shellui pid=%d previous=%d gen=%u",
            static_cast<int>(exec_pid), static_cast<int>(previous_pid), gen);
  const bool replacement = previous_pid > 1 && previous_pid != exec_pid;
  LOG_DEBUG("rest: shellui pid %d -> %d, wait trophy sprx",
            static_cast<int>(previous_pid), static_cast<int>(exec_pid));
  if (!toolbox_wait_shellui_sprx(exec_pid, gen)) {
    LOG_DEBUG("rest: skip inject, pid=%d not ready for ELF load",
              static_cast<int>(exec_pid));
    return false;
  }
  if (g_rest_gen.load(std::memory_order_acquire) != gen) {
    LOG_DEBUG("rest: inject superseded after sprx wait gen=%u pid=%d", gen,
              static_cast<int>(exec_pid));
    return false;
  }
  if (replacement) {
    hen_notify(true, "notify.rest.reactivating");
  }
  return toolbox_inject_immediate(exec_pid);
}

void *toolbox_rest_worker(void *arg) {
  RestInjectJob job = *static_cast<RestInjectJob *>(arg);
  delete static_cast<RestInjectJob *>(arg);
  const int delay = g_settings.snapshot().rest_toolbox_delay_seconds;
  for (int s = 0; s < delay && g_rest_gen.load() == job.gen; ++s)
    usleep(1000 * 1000);
  for (int attempt = 0; attempt < kRestRetryMax; ++attempt) {
    if (g_rest_gen.load(std::memory_order_acquire) != job.gen) {
      LOG_DEBUG("rest: inject retry superseded gen=%u", job.gen);
      break;
    }
    pid_t target = job.exec_pid;
    if (target <= 1) {
      for (int resolve_try = 0; resolve_try < 30 && target <= 1;
           ++resolve_try) {
        target = toolbox_live_pid();
        if (target <= 1) {
          usleep(1000 * 1000);
        }
      }
    }
    if (target > 1 && toolbox_inject_rest(target, job.previous_pid, job.gen)) {
      toolbox_remember_pid(target);
      return nullptr;
    }
    if (attempt + 1 < kRestRetryMax) {
      LOG_DEBUG("rest: inject retry=%d/%d target=%d", attempt + 1,
                kRestRetryMax - 1, static_cast<int>(target));
      usleep(kRestRetryDelayUs[attempt]);
    }
  }
  LOG_WARN("rest: toolbox recovery exhausted gen=%u requested_pid=%d", job.gen,
           static_cast<int>(job.exec_pid));
  return nullptr;
}

void start_rest_inject(pid_t exec_pid) {
  if (exec_pid > 1 && daemon_power_state_is_sleeping()) {
    toolbox_remember_pid(exec_pid);
    LOG_INFO("rest: defer ShellUI injection during standby pid=%d",
             static_cast<int>(exec_pid));
    return;
  }
  const hen::Settings settings = g_settings.snapshot();
  if (!settings.startup_load_toolbox || !settings.rest_reload_toolbox) {
    toolbox_remember_pid(exec_pid > 1 ? exec_pid : toolbox_live_pid());
    LOG_INFO("rest: Toolbox not loaded again, switched off in config.ini");
    return;
  }
  if (exec_pid <= 1 && toolbox_live_pid() <= 1) {
    LOG_DEBUG("rest: no SceShellUI pid yet; compensation worker will retry");
  }
  const pid_t previous = exec_pid > 1
                             ? g_last_shellui.exchange(exec_pid,
                                                       std::memory_order_acq_rel)
                             : g_last_shellui.load(std::memory_order_acquire);
  const uint32_t gen =
      g_rest_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
  auto *job = new RestInjectJob{exec_pid, previous, gen};
  pthread_t thread = nullptr;
  if (pthread_create(&thread, nullptr, toolbox_rest_worker, job) != 0) {
    LOG_ERROR("rest: pthread_create for shellui exec pid=%d failed",
              static_cast<int>(exec_pid));
    delete job;
    (void)toolbox_inject_rest(exec_pid, previous, gen);
    return;
  }
  pthread_detach(thread);
}

} // namespace

void toolbox_announce_home_screen_closing() {
  const pid_t pid = g_shellui_permissions.pid.load();
  if (pid <= 1)
    return;
  const int fd =
      open(kHomeScreenClosingFile, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) {
    LOG_ERROR("power off: could not tell the Toolbox: %s", strerror(errno));
    return;
  }
  char text[16];
  const int size = snprintf(text, sizeof(text), "%d", static_cast<int>(pid));
  (void)write(fd, text, static_cast<size_t>(size));
  close(fd);
}

pid_t toolbox_restore_shellui_permissions() {
  const pid_t pid = g_shellui_permissions.pid.load();
  if (pid <= 1 || pid != toolbox_live_pid())
    return 0;
  const bool ok =
      kernel_set_ucred_caps(pid, g_shellui_permissions.caps) == 0 &&
      kernel_set_ucred_attrs(pid, g_shellui_permissions.attrs) == 0;
  LOG_INFO("power off: SceShellUI permissions %s",
           ok ? "restored" : "could NOT be restored");
  return pid;
}

void toolbox_on_new_shellui(pid_t pid) {
  g_shellui_permissions.pid.store(0); /* belongs to the previous one */
  /* NOTE_EXEC denotes a new image, even when the kernel reuses the PID. */
  hen_ready_clear(HEN_READY_TOOLBOX);
  if (daemon_power_state_is_sleeping()) {
    toolbox_remember_pid(pid);
    LOG_INFO("rest: NOTE_EXEC during standby; defer ShellUI injection pid=%d",
             static_cast<int>(pid));
    return;
  }
  start_rest_inject(pid);
}

void toolbox_on_resume() {
  if (daemon_power_state_is_sleeping()) {
    LOG_DEBUG("rest: resume compensation still in standby; defer");
    return;
  }
  const pid_t pid = toolbox_live_pid();
  if (pid <= 1) {
    start_rest_inject(0);
    return;
  }
  if (toolbox_already_ready(pid)) {
    toolbox_remember_pid(pid);
    LOG_DEBUG("rest: resume compensation sees ready toolbox pid=%d",
              static_cast<int>(pid));
    return;
  }
  LOG_INFO("rest: resume compensation scheduling ShellUI pid=%d",
           static_cast<int>(pid));
  start_rest_inject(pid);
}

bool cmd_enable_toolbox() {
  return toolbox_inject_immediate();
}
