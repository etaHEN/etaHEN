/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Serialized Toolbox ELF inject into one SceShellUI PID.
 * When to inject (immediate vs rest) lives in daemon_inject.cpp.
 */
#pragma once

#include <mutex>
#include <sys/types.h>

#include <hen/ready.h>

namespace hen {

enum class ToolboxInjectionResult {
  AlreadyReady,
  Injected,
  TargetNotFound,
  InjectFailed,
  ReadyTimeout,
  TargetChanged,
};

struct ToolboxInjectionOutcome {
  ToolboxInjectionResult result;
  pid_t pid;

  bool ready() const noexcept {
    return result == ToolboxInjectionResult::AlreadyReady ||
           result == ToolboxInjectionResult::Injected;
  }
};

/*
 * kstuff edits SceShellUI too, and answers mprotect requests some time before it
 * gets there. Wait until its edit is in place so the two never overlap.
 * Returns false on timeout. resolve_pid is asked again on every round because
 * SceShellUI may restart meanwhile.
 */
template <typename ResolvePid, typename IsPatched, typename Pause>
bool wait_for_kstuff_patch(ResolvePid resolve_pid, IsPatched is_patched,
                           Pause pause, int max_polls) {
  for (int i = 0;; ++i) {
    const pid_t pid = resolve_pid();
    if (pid > 1 && is_patched(pid)) {
      if (i > 0) {
        pause(); /* let it finish restoring the page it just wrote */
      }
      return true;
    }
    if (i >= max_polls) {
      return false;
    }
    pause();
  }
}

class ToolboxInject final {
public:
  bool is_ready_for(pid_t pid) const noexcept {
    return hen_ready_matches_pid(HEN_READY_TOOLBOX, pid);
  }

  template <typename ResolvePid, typename InjectFn>
  ToolboxInjectionOutcome inject(ResolvePid resolve_pid, InjectFn inject_fn,
                                 int timeout_ms, int poll_ms,
                                 pid_t expected_pid = 0) {
    std::lock_guard<std::mutex> lock(mutex_);

    const pid_t resolved_before = resolve_pid();
    if (expected_pid > 1) {
      /* An event PID is authoritative; reject only an observed replacement. */
      if (resolved_before > 1 && resolved_before != expected_pid) {
        return {ToolboxInjectionResult::TargetChanged, expected_pid};
      }
    }
    const pid_t pid = expected_pid > 1 ? expected_pid : resolved_before;
    if (pid <= 0) {
      return {ToolboxInjectionResult::TargetNotFound, pid};
    }
    if (is_ready_for(pid)) {
      return {ToolboxInjectionResult::AlreadyReady, pid};
    }

    /* Stale marker is another PID; ready file is not the rest-resume signal. */
    hen_ready_clear(HEN_READY_TOOLBOX);
    if (!inject_fn(pid)) {
      hen_ready_clear(HEN_READY_TOOLBOX);
      return {ToolboxInjectionResult::InjectFailed, pid};
    }
    if (!hen_ready_wait_pid(HEN_READY_TOOLBOX, pid, timeout_ms, poll_ms)) {
      hen_ready_clear(HEN_READY_TOOLBOX);
      return {ToolboxInjectionResult::ReadyTimeout, pid};
    }

    const pid_t resolved_after = resolve_pid();
    if (resolved_after > 1 && resolved_after != pid) {
      hen_ready_clear(HEN_READY_TOOLBOX);
      return {ToolboxInjectionResult::TargetChanged, pid};
    }
    return {ToolboxInjectionResult::Injected, pid};
  }

private:
  mutable std::mutex mutex_;
};

} // namespace hen
