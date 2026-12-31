/* Copyright (C) 2025 etaHEN / LightningMods
 *
 * Toolbox > Submit a Problem: sends the logs and the user's description to the
 * same PKG-Zone inbox the Homebrew Store and pkg-zone.com/crash use
 * (POST /api/v1/me/crash-logs).
 */

#include "problem_report.hpp"

#include "cheats/sync/http_transport_ps5.hpp"
#include "hen_cjson.hpp"

#include <hen/platform.h>
#include <hen/version.h>
#include <miniz.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <pthread.h>
#include <sys/stat.h>
#include <vector>

extern "C" {
#include <ps5/kernel.h>
}

#ifndef HEN_REPORT_URL
#define HEN_REPORT_URL "https://pkg-zone.com/api/v1/me/crash-logs"
#define HEN_REPORT_HOST "pkg-zone.com"
#endif
#ifndef HEN_REPORT_DIR
#define HEN_REPORT_DIR "/data/etaHEN/"
#endif

namespace {

using hen::cheats::sync::HttpRequest;
using hen::cheats::sync::Ps5HttpTransport;
using hen::cheats::sync::SyncStatus;

/* The site takes 25 MB zipped and keeps 2000 characters of the message. */
constexpr long kMaxFileBytes = 4 * 1024 * 1024;
constexpr size_t kMaxMessageBytes = 1800;

/* The .1 files hold what was logged before the last rotation. */
constexpr const char *kFiles[] = {
    "etaHEN.log",           "etaHEN.log.1",
    "etaHEN_util_daemon.log", "etaHEN_util_daemon.log.1",
    "etaHEN_crash.log",     "etaHEN_poweroff.log",
    "config.ini",           "shellui.ini",
};

std::atomic_bool g_busy{false};
std::string g_last_sent; // only touched while g_busy is held

std::string trim(const std::string &text) {
  const size_t first = text.find_first_not_of(" \t\r\n");
  if (first == std::string::npos)
    return {};
  return text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

/* Never cuts through a UTF-8 character. */
void clip_utf8(std::string *text, size_t max) {
  if (text->size() <= max)
    return;
  while (max > 0 && (static_cast<unsigned char>((*text)[max]) & 0xC0) == 0x80)
    --max;
  text->resize(max);
}

/* The end of a log is the part that shows what went wrong. */
std::string read_tail(const std::string &path) {
  std::string data;
  FILE *file = fopen(path.c_str(), "rb");
  if (!file)
    return data;
  if (fseek(file, 0, SEEK_END) == 0) {
    const long size = ftell(file);
    const long want = size > kMaxFileBytes ? kMaxFileBytes : size;
    if (want > 0 && fseek(file, size - want, SEEK_SET) == 0) {
      data.resize(static_cast<size_t>(want));
      data.resize(fread(data.data(), 1, data.size(), file));
    }
  }
  fclose(file);
  return data;
}

std::string describe_console() {
  const uint32_t firmware = kernel_get_fw_version();
  char when[40] = "unknown";
  const time_t now = time(nullptr);
  struct tm local {};
  if (localtime_r(&now, &local))
    strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", &local);
  struct stat st {};
  const bool custom_kstuff = stat(HEN_REPORT_DIR "kstuff.elf", &st) == 0;
  const std::string kstuff =
      custom_kstuff ? "/data/etaHEN/kstuff.elf, " +
                          std::to_string(static_cast<long long>(st.st_size)) +
                          " bytes"
                    : "built-in";
  char text[512];
  snprintf(text, sizeof(text),
           "etaHEN problem report\n"
           "etaHEN: %s\n"
           "Console: PS5, firmware %x.%02x\n"
           "Console clock: %s\n"
           "Kstuff: %s\n",
           ETAHEN_VERSION, firmware >> 24, (firmware >> 16) & 0xff, when,
           kstuff.c_str());
  return text;
}

bool pack(std::string *out) {
  mz_zip_archive zip{};
  if (!mz_zip_writer_init_heap(&zip, 0, 64 * 1024))
    return false;
  const auto add = [&zip](const std::string &name, const std::string &data) {
    return mz_zip_writer_add_mem(&zip, name.c_str(), data.data(), data.size(),
                                 MZ_DEFAULT_COMPRESSION) != 0;
  };
  bool ok = add("info.txt", describe_console());
  for (const char *name : kFiles) {
    const std::string data = read_tail(std::string(HEN_REPORT_DIR) + name);
    if (ok && !data.empty())
      ok = add(std::string("logs/") + name, data);
  }
  void *bytes = nullptr;
  size_t size = 0;
  ok = ok && mz_zip_writer_finalize_heap_archive(&zip, &bytes, &size);
  if (ok)
    out->assign(static_cast<const char *>(bytes), size);
  if (bytes)
    mz_free(bytes);
  mz_zip_writer_end(&zip);
  return ok;
}

std::string base64url(const std::string &in) {
  static constexpr char kDigits[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  uint32_t bits = 0;
  int count = 0;
  for (const char c : in) {
    bits = (bits << 8) | static_cast<unsigned char>(c);
    count += 8;
    while (count >= 6) {
      count -= 6;
      out += kDigits[(bits >> count) & 63];
    }
  }
  if (count > 0)
    out += kDigits[(bits << (6 - count)) & 63];
  return out;
}

/* The inbox is shared with the Homebrew Store, so the first line says etaHEN. */
std::string meta_header(const std::string &message) {
  cJSON *root = cJSON_CreateObject();
  if (!root)
    return {};
  const std::string text = "[etaHEN " ETAHEN_VERSION "] " + message;
  cJSON_AddStringToObject(root, "message", text.c_str());
  cJSON_AddStringToObject(root, "contact", "");
  cJSON_AddStringToObject(root, "name", "etahen-logs.zip");
  char *json = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  if (!json)
    return {};
  const std::string header = "X-Crash-Meta: " + base64url(json);
  cJSON_free(json);
  return header;
}

void send_report(std::string message) {
  clip_utf8(&message, kMaxMessageBytes);
  std::string zip;
  const std::string meta = meta_header(message);
  if (meta.empty() || !pack(&zip)) {
    LOG_ERROR("problem report: cannot pack the logs");
    hen_notify(true, "The problem report could not be created");
    return;
  }

  const char *headers[] = {"X-Requested-With: pkgzone", meta.c_str(),
                           "Expect:", nullptr};
  long code = 0;
  HttpRequest request;
  request.url = HEN_REPORT_URL;
  request.host_allow = HEN_REPORT_HOST;
  request.method = "POST";
  request.content_type = "application/zip";
  request.headers = headers;
  request.http_status = &code;
  request.follow_redirects = false; // a redirect would drop the zip
  request.body = zip.data();
  request.body_len = zip.size();
  request.timeout_ms = 120 * 1000;
  request.max_body_bytes = 64 * 1024;

  LOG_INFO("problem report: sending %zu bytes", zip.size());
  std::string body;
  const SyncStatus status = Ps5HttpTransport().perform(
      request, [&body](const void *data, size_t size) {
        body.append(static_cast<const char *>(data), size);
        return SyncStatus::Ok;
      });
  if (status != SyncStatus::Ok) {
    LOG_ERROR("problem report: failed (%s, http %ld)", sync_status_name(status),
              code);
    if (code == 429)
      hen_notify(true, "Too many reports were sent\nTry again in an hour");
    else if (code == 413)
      hen_notify(true, "The etaHEN logs are too big to send");
    else if (code != 0)
      hen_notify(true, "PKG-Zone did not accept the report (error %ld)\n"
                       "Try again later", code);
    else
      hen_notify(true, "The problem report could not be sent\n"
                       "Check your internet connection");
    return;
  }

  g_last_sent = message;
  hen_cjson::Root root(body);
  const int id = root ? hen_cjson::int_item(root.get(), "id", 0) : 0;
  LOG_INFO("problem report: sent as #%d", id);
  if (id > 0)
    hen_notify(true, "Problem report #%d sent\nThank you!", id);
  else
    hen_notify(true, "Problem report sent\nThank you!");
}

void *worker(void *arg) {
  auto *message = static_cast<std::string *>(arg);
  send_report(std::move(*message));
  delete message;
  g_busy = false;
  return nullptr;
}

} // namespace

bool problem_report_start(const std::string &message) {
  std::string text = trim(message);
  if (text.empty()) {
    hen_notify(true, "Describe the problem first, no report was sent");
    return true;
  }
  if (g_busy.exchange(true)) {
    hen_notify(true, "Your last problem report is still being sent");
    return true;
  }
  /* The text box keeps its text, so pressing it again would send a copy. */
  std::string clipped = text;
  clip_utf8(&clipped, kMaxMessageBytes);
  if (clipped == g_last_sent) {
    g_busy = false;
    hen_notify(true, "This problem report was already sent");
    return true;
  }
  auto *arg = new std::string(std::move(text));
  pthread_t thread;
  if (pthread_create(&thread, nullptr, worker, arg) != 0) {
    delete arg;
    g_busy = false;
    return false;
  }
  pthread_detach(thread);
  hen_notify(true, "Sending your problem report...");
  return true;
}
