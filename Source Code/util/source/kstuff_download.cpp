/* Copyright (C) 2025 etaHEN / LightningMods
 *
 * Downloads the latest Kstuff-NG for this firmware to
 * /data/etaHEN/kstuff.elf, which the bootstrapper prefers at the next launch.
 */

#include "kstuff_download.hpp"

#include "cheats/sync/http_transport_ps5.hpp"
#include "kstuff_release.hpp"

#include <hen/payload.h>
#include <hen/platform.h>

#include <atomic>
#include <cstdio>
#include <fcntl.h>
#include <pthread.h>
#include <string>
#include <unistd.h>

extern "C" {
#include <ps5/kernel.h>
#include "sha256.h"
}

namespace {

using hen::cheats::sync::HttpRequest;
using hen::cheats::sync::Ps5HttpTransport;
using hen::cheats::sync::SyncStatus;

constexpr char kLatestRelease[] =
    "https://api.github.com/repos/EchoStretch/kstuff-ng/releases/latest";
constexpr char kTarget[] = "/data/etaHEN/kstuff.elf";
constexpr char kTemporary[] = "/data/etaHEN/kstuff.elf.download";

std::atomic_bool g_busy{false};

SyncStatus fetch(const char *url, const char *host, size_t limit,
                 std::string *body) {
  HttpRequest request;
  request.url = url;
  request.host_allow = host;
  request.timeout_ms = 120 * 1000;
  request.max_body_bytes = limit;
  body->clear();
  return Ps5HttpTransport().perform(
      request, [body](const void *data, size_t size) {
        body->append(static_cast<const char *>(data), size);
        return SyncStatus::Ok;
      });
}

std::string sha256_hex(const std::string &data) {
  SHA256_CTX ctx;
  uint8_t hash[32];
  sha256_init(&ctx);
  sha256_update(&ctx, reinterpret_cast<const uint8_t *>(data.data()),
                data.size());
  sha256_final(&ctx, hash);
  std::string hex;
  for (const uint8_t byte : hash) {
    char digits[3];
    snprintf(digits, sizeof(digits), "%02x", byte);
    hex += digits;
  }
  return hex;
}

/* Written beside the target and renamed, so a cut-off write is never loaded. */
bool save(const std::string &elf) {
  const int fd = open(kTemporary, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0)
    return false;
  size_t done = 0;
  while (done < elf.size()) {
    const ssize_t n = write(fd, elf.data() + done, elf.size() - done);
    if (n <= 0)
      break;
    done += static_cast<size_t>(n);
  }
  const bool synced = done == elf.size() && fsync(fd) == 0;
  const bool ok = close(fd) == 0 && synced && rename(kTemporary, kTarget) == 0;
  if (!ok)
    unlink(kTemporary);
  return ok;
}

void download() {
  const uint32_t firmware = kernel_get_fw_version();
  const char *asset = hen::kstuff::asset_name(firmware);
  if (!asset) {
    LOG_ERROR("kstuff download: no build for firmware %08x", firmware);
    hen_notify(true, "There is no Kstuff download for this firmware");
    return;
  }

  std::string body;
  hen::kstuff::Release release;
  SyncStatus status =
      fetch(kLatestRelease, "api.github.com", 1024 * 1024, &body);
  if (status != SyncStatus::Ok) {
    LOG_ERROR("kstuff download: release lookup failed (%s)",
              sync_status_name(status));
    hen_notify(true, "Kstuff download failed\nCheck your internet connection");
    return;
  }
  if (!hen::kstuff::parse_release(body, asset, &release)) {
    LOG_ERROR("kstuff download: latest release has no usable %s", asset);
    hen_notify(true, "The latest Kstuff release has no file for this firmware");
    return;
  }

  status = fetch(release.url.c_str(), "github.com", 16 * 1024 * 1024, &body);
  if (status != SyncStatus::Ok) {
    LOG_ERROR("kstuff download: %s failed (%s)", release.url.c_str(),
              sync_status_name(status));
    hen_notify(true, "Kstuff download failed\nCheck your internet connection");
    return;
  }
  if (!hen_payload_is_elf(body.data(), body.size()) ||
      sha256_hex(body) != release.sha256) {
    LOG_ERROR("kstuff download: %s does not match its checksum", asset);
    hen_notify(true, "Kstuff download was damaged and has been discarded");
    return;
  }
  if (!save(body)) {
    LOG_ERROR("kstuff download: cannot write %s", kTarget);
    hen_notify(true, "Kstuff could not be saved");
    return;
  }
  LOG_INFO("kstuff download: saved %s %s", asset, release.version.c_str());
  hen_notify(true,
             "Kstuff-NG %s downloaded\nIt will be used after you restart the "
             "console and load etaHEN",
             release.version.c_str());
}

void *worker(void *) {
  download();
  g_busy = false;
  return nullptr;
}

} // namespace

bool kstuff_download_start() {
  if (g_busy.exchange(true)) {
    hen_notify(true, "Kstuff is already downloading");
    return true;
  }
  pthread_t thread;
  if (pthread_create(&thread, nullptr, worker, nullptr) != 0) {
    g_busy = false;
    return false;
  }
  pthread_detach(thread);
  return true;
}
