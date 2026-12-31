/* Copyright (C) 2026 OnionHEN / etaHEN / LightningMods */

#include "payload_autostart.h"

#include "bootstrap_notify.h"

#include <elfldr_remote.h>
#include <hen/log.h>
#include <hen/payload.h>
#include <hen/platform.h>

#include <dirent.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct PayloadEntry {
  char *path;
  char *filename;
} PayloadEntry;

typedef struct PayloadList {
  PayloadEntry *entries;
  size_t count;
} PayloadList;

static const char *const kPayloadDirectories[] = {
    "/mnt/usb0/etaHEN/payloads", "/mnt/usb0/etaHEN/payloads",
    "/mnt/usb1/etaHEN/payloads", "/mnt/usb2/etaHEN/payloads",
    "/mnt/usb3/etaHEN/payloads", "/user/data/etaHEN/payloads",
    "/user/data/etaHEN/payloads", "/data/etaHEN/payloads",
};

static void payload_list_destroy(PayloadList *list) {
  if (!list)
    return;
  for (size_t i = 0; i < list->count; ++i) {
    free(list->entries[i].path);
    free(list->entries[i].filename);
  }
  free(list->entries);
  list->entries = NULL;
  list->count = 0;
}

static bool payload_list_contains(const PayloadList *list,
                                  const char *filename) {
  for (size_t i = 0; i < list->count; ++i) {
    if (strcmp(list->entries[i].filename, filename) == 0)
      return true;
  }
  return false;
}

static bool payload_list_append(PayloadList *list, const char *path,
                                const char *filename) {
  PayloadEntry *entries = (PayloadEntry *)realloc(
      list->entries, (list->count + 1) * sizeof(*list->entries));
  if (!entries)
    return false;

  list->entries = entries;
  PayloadEntry *entry = &list->entries[list->count];
  entry->path = strdup(path);
  entry->filename = strdup(filename);
  if (!entry->path || !entry->filename) {
    free(entry->path);
    free(entry->filename);
    entry->path = NULL;
    entry->filename = NULL;
    return false;
  }
  ++list->count;
  return true;
}

static bool is_elf_filename(const char *filename) {
  const char *extension = strrchr(filename, '.');
  return extension && strcmp(extension, ".elf") == 0;
}

static void scan_payload_directory(PayloadList *list, const char *directory) {
  DIR *dir = opendir(directory);
  if (!dir)
    return;

  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_type != DT_REG || !is_elf_filename(entry->d_name))
      continue;

    char path[512];
    char marker_path[512];
    const int path_len =
        snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);
    const int marker_len = snprintf(marker_path, sizeof(marker_path),
                                    "%s/%s.auto_start", directory,
                                    entry->d_name);
    if (path_len <= 0 || (size_t)path_len >= sizeof(path) || marker_len <= 0 ||
        (size_t)marker_len >= sizeof(marker_path)) {
      LOG_WARN("skipping payload with oversized path: %s", entry->d_name);
      continue;
    }

    if (!if_exists(marker_path)) {
      LOG_WARN("skipping auto start for payload: %s", path);
      continue;
    }
    if (payload_list_contains(list, entry->d_name)) {
      LOG_WARN("skipping duplicate payload: %s", path);
      continue;
    }
    if (!payload_list_append(list, path, entry->d_name)) {
      LOG_ERROR("failed to record payload for auto start: %s", path);
      break;
    }
  }
  closedir(dir);
}

static PayloadList find_autostart_payloads(void) {
  PayloadList list = {0};
  for (size_t i = 0;
       i < sizeof(kPayloadDirectories) / sizeof(kPayloadDirectories[0]); ++i) {
    scan_payload_directory(&list, kPayloadDirectories[i]);
  }
  return list;
}

void bootstrap_payload_autostart(void) {
  if (!elfldr_remote_hen_available()) {
    LOG_WARN("Skipping user payload autostart: private elfldr :9020 unavailable");
    bootstrap_notify("notify.payload.autostart_skipped");
    return;
  }

  PayloadList list = find_autostart_payloads();
  int loaded = 0;
  for (size_t i = 0; i < list.count; ++i) {
    const PayloadEntry *entry = &list.entries[i];
    if (strstr(entry->filename, "elfldr") != NULL)
      continue;

    LOG_DEBUG("Loading payload: %s", entry->path);
    if (!hen_payload_load(entry->path, entry->filename)) {
      bootstrap_notify("notify.payload.load_failed_path", entry->path);
      LOG_ERROR("FAILED!");
      continue;
    }
    LOG_DEBUG("Loaded!");
    ++loaded;
  }

  LOG_DEBUG("Successfully loaded %d payloads", loaded);
  payload_list_destroy(&list);
}
