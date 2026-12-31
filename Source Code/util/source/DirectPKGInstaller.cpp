/* Copyright (C) 2025 etaHEN / LightningMods

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <memory>
#include <string>
#include "package_installer.hpp"
#include <pthread.h>
#include "error_translator.hpp"
#include "pkg_types.h"
#include <tiny-json.hpp>
extern "C" {
#include "common_utils.h"
#include <dirent.h>
#include <microhttpd.h>
#include <poll.h>
#include <signal.h>
#include <sys/time.h>
}
#include <hen/platform.h>


enum AppInstErrorCodes {
  SCE_APP_INSTALLER_ERROR_UNKNOWN = -2136801279,
  SCE_APP_INSTALLER_ERROR_NOSPACE,
  SCE_APP_INSTALLER_ERROR_PARAM,
  SCE_APP_INSTALLER_ERROR_APP_NOT_FOUND,
  SCE_APP_INSTALLER_ERROR_DISC_NOT_INSERTED,
  SCE_APP_INSTALLER_ERROR_PKG_INVALID_DRM_TYPE,
  SCE_APP_INSTALLER_ERROR_OUT_OF_MEMORY,
  SCE_APP_INSTALLER_ERROR_APP_BROKEN,
  SCE_APP_INSTALLER_ERROR_PKG_INVALID_CONTENT_TYPE,
  SCE_APP_INSTALLER_ERROR_USED_APP_NOT_FOUND,
  SCE_APP_INSTALLER_ERROR_ADDCONT_BROKEN,
  SCE_APP_INSTALLER_ERROR_APP_IS_RUNNING,
  SCE_APP_INSTALLER_ERROR_SYSTEM_VERSION,
  SCE_APP_INSTALLER_ERROR_NOT_INSTALL,
  SCE_APP_INSTALLER_ERROR_CONTENT_ID_DISAGREE,
  SCE_APP_INSTALLER_ERROR_NOSPACE_KERNEL,
  SCE_APP_INSTALLER_ERROR_APP_VER,
  SCE_APP_INSTALLER_ERROR_DB_DISABLE,
  SCE_APP_INSTALLER_ERROR_CANCELED,
  SCE_APP_INSTALLER_ERROR_ENTRYDIGEST,
  SCE_APP_INSTALLER_ERROR_BUSY,
  SCE_APP_INSTALLER_ERROR_DLAPP_ALREADY_INSTALLED,
  SCE_APP_INSTALLER_ERROR_NEED_ADDCONT_INSTALL,
  SCE_APP_INSTALLER_ERROR_APP_MOUNTED_BY_HOST_TOOL,
  SCE_APP_INSTALLER_ERROR_INVALID_PATCH_PKG,
  SCE_APP_INSTALLER_ERROR_NEED_ADDCONT_INSTALL_NO_CHANGE_TYPE = -2136801248,
  SCE_APP_INSTALLER_ERROR_ADDCONT_IS_INSTALLING,
  SCE_APP_INSTALLER_ERROR_ADDCONT_ALREADY_INSTALLED,
  SCE_APP_INSTALLER_ERROR_CANNOT_READ_DISC,
  SCE_APP_INSTALLER_ERROR_DATA_DISC_NOT_INSTALLED,
  SCE_APP_INSTALLER_ERROR_NOT_TRANSFER_DISC_VERSION,
  SCE_APP_INSTALLER_ERROR_NO_SLOT_SPACE,
  SCE_APP_INSTALLER_ERROR_NO_SLOT_INFORMATION,
  SCE_APP_INSTALLER_ERROR_INSTALL_MAIN_MISSING,
  SCE_APP_INSTALLER_ERROR_INSTALL_TIME_VALID_IN_FUTURE,
  SCE_APP_INSTALLER_ERROR_SYSTEM_FILE_DISAGREE,
  SCE_APP_INSTALLER_ERROR_INSTALL_BLANK_SLOT,
  SCE_APP_INSTALLER_ERROR_INSTALL_LINK_SLOT,
  SCE_APP_INSTALLER_ERROR_INSTALL_PKG_NOT_COMPLETED,
  SCE_APP_INSTALLER_ERROR_NOSPACE_IN_EXTERNAL_HDD,
  SCE_APP_INSTALLER_ERROR_NOSPACE_KERNEL_IN_EXTERNAL_HDD,
  SCE_APP_INSTALLER_ERROR_COMPILATION_DISC_INSERTED,
  SCE_APP_INSTALLER_ERROR_COMPILATION_DISC_INSERTED_NOT_VISIBLE_DISC_ICON,
  SCE_APP_INSTALLER_ERROR_ACCESS_FAILED_IN_EXTERNAL_HDD,
  SCE_APP_INSTALLER_ERROR_MOVE_FAILED_SOME_APPLICATIONS,
  SCE_APP_INSTALLER_ERROR_DUPLICATION,
  SCE_APP_INSTALLER_ERROR_INVALID_STATE,
  SCE_APP_INSTALLER_ERROR_NOSPACE_DISC,
  SCE_APP_INSTALLER_ERROR_NOSPACE_DISC_IN_EXTERNAL_HDD,
  SCE_APP_INST_UTIL_ERROR_NOT_INITIALIZED = -2136797184,
  SCE_APP_INST_UTIL_ERROR_OUT_OF_MEMORY
};

typedef struct {
  int32_t error_code;
  int32_t version;
  char description[512];
  char type[9];
} SceAppInstallErrorInfo;

typedef struct {
  char status[16];
  char src_type[8];
  uint32_t remain_time;
  uint64_t downloaded_size;
  uint64_t initial_chunk_size;
  uint64_t total_size;
  uint32_t promote_progress;
  SceAppInstallErrorInfo error_info;
  int32_t local_copy_percent;
  bool is_copy_only;
} SceAppInstallStatusInstalled;

void etaHEN_log(const char *fmt, ...);
extern "C" {
int sceAppInstUtilInstallByPackage(MetaInfo *arg1,
                                   SceAppInstallPkgInfo *pkg_info,
                                   PlayGoInfo *arg2);
int sceAppInstUtilInitialize(void);
int sceAppInstUtilGetInstallStatus(const char *content_id,
                                   SceAppInstallStatusInstalled *status);
int sceAppInstUtilGetContentIdFromPkg(const char *pkg_path, char *content_id,
                                      bool *is_app);
}
#define UNUSED(x) (void)x

static constexpr int kPortV1 = 9090;
static constexpr int kPortV2 = 12800;
static constexpr int kWaitMs = 500;

/* Every wait is short, so stopping never depends on waking a blocked thread. */
struct InstallerServer {
  pthread_t thread = {};
  bool started = false; // guarded by g_servers_lock
  atomic_bool stop = false;
  int listener = -1;
};
static pthread_mutex_t g_servers_lock = PTHREAD_MUTEX_INITIALIZER;
static InstallerServer g_v1, g_v2;

/* Uploads are gigabytes: take them from the network and give them to the disk
   in large pieces instead of a few KB at a time. */
static constexpr size_t kUploadMemory = 4 * 1024 * 1024;
static constexpr size_t kUploadStep = 1024 * 1024;
static constexpr size_t kUploadFormBuffer = 256 * 1024;
static constexpr size_t kUploadFileBuffer = 1024 * 1024;
static constexpr int kUploadSocketBuffer = 1024 * 1024;

static int open_listener(int port) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  const int on = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  /* Set before listen() so every connection starts with it. */
  if (port == kPortV2 &&
      setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &kUploadSocketBuffer,
                 sizeof(kUploadSocketBuffer)) != 0)
    LOG_WARN("DPIv2: default receive buffer kept: %s", strerror(errno));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(fd, 5) != 0) {
    LOG_ERROR("DPI: cannot listen on TCP %d: %s", port, strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

/** The next client, or -1 once the server has to stop. */
static int next_client(InstallerServer &server, struct sockaddr_in *addr) {
  while (!server.stop) {
    struct pollfd fd = {.fd = server.listener, .events = POLLIN, .revents = 0};
    const int ready = poll(&fd, 1, kWaitMs);
    if (ready == 0 || (ready < 0 && errno == EINTR))
      continue;
    socklen_t size = sizeof(*addr);
    const int client =
        ready > 0 ? accept(server.listener, (struct sockaddr *)addr, &size) : -1;
    if (client >= 0)
      return client;
    usleep(kWaitMs * 1000);
  }
  return -1;
}

static int install_package(MetaInfo *meta) {
  /* Too large for the small stacks these requests run on. */
  auto playgo = std::make_unique<PlayGoInfo>();
  SceAppInstallPkgInfo pkg_info = {};
  return sceAppInstUtilInstallByPackage(meta, &pkg_info, playgo.get());
}

static void handle_v1_client(int client) {
  char buffer[4096] = {0};
  const ssize_t size = recv(client, buffer, sizeof(buffer) - 1, 0);
  if (size <= 0)
    return;

  json_t pool[64];
  json_t const *root = json_create(buffer, pool, 64);
  const char *url = root ? json_getPropertyValue(root, "url") : NULL;
  if (!url || !url[0]) {
    hen_notify(true, "DPI: the request does not contain a URL");
    return;
  }
  etaHEN_log("DPI: URL Received: %s", url);

  const char* content_name = json_getPropertyValue(root, "content_name");
  if (content_name) etaHEN_log("DPI: content_name: %s", content_name);

  const char* content_id = json_getPropertyValue(root, "content_id");
  if (content_id) etaHEN_log("DPI: content_id: %s", content_id);

  const char* playgo_scenario_id = json_getPropertyValue(root, "playgo_scenario_id");
  if (playgo_scenario_id) etaHEN_log("DPI: playgo_scenario_id: %s", playgo_scenario_id);

  const char* ex_uri = json_getPropertyValue(root, "ex_uri");
  if (ex_uri) etaHEN_log("DPI: ex_uri: %s", ex_uri);

  const char* icon_url = json_getPropertyValue(root, "icon_url");
  if (icon_url) etaHEN_log("DPI: icon_url: %s", icon_url);

  MetaInfo meta = {.uri = url,
                   .ex_uri = ex_uri ? ex_uri : "",
                   .playgo_scenario_id = playgo_scenario_id ? playgo_scenario_id : "",
                   .content_id = content_id ? content_id : "",
                   .content_name = content_name ? content_name : "etaHEN DPI",
                   .icon_url = icon_url ? icon_url : ""};
  const int num = install_package(&meta);
  if (num == 0)
    hen_notify(true, "DPI: Download and Install console Task initiated");
  else
    hen_notify(true, "DPI: Install failed with error code %d", num);

  char reply[64];
  snprintf(reply, sizeof(reply), "{\"res\":\"%d\"}", num);
  send(client, reply, strlen(reply), MSG_NOSIGNAL);
}

static void *run_v1(void *) {
  struct sockaddr_in addr;
  for (int client; (client = next_client(g_v1, &addr)) >= 0;) {
    struct timeval timeout = {};
    timeout.tv_sec = 5;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    handle_v1_client(client);
    close(client);
  }
  return NULL;
}

/* pkg-zone.com's PS5 build of the Homebrew Store (NPXS39041). The console's own
 * installer downloads it, so progress shows in the system download list. */
bool install_homebrew_store() {
  static constexpr const char *kStoreUrl =
      "https://pkg-zone.com/update/Store-R2-PS5.pkg";

  int ret = sceAppInstUtilInitialize();
  if (ret != 0) {
    LOG_ERROR("[Store] sceAppInstUtilInitialize failed: 0x%X", ret);
    hen_notify(true, "Unable to start the PKG installer (error: 0x%X)", ret);
    return false;
  }

  MetaInfo meta = {.uri = kStoreUrl,
                   .ex_uri = "",
                   .playgo_scenario_id = "",
                   .content_id = "",
                   .content_name = "The Homebrew Store",
                   .icon_url = ""};
  SceAppInstallPkgInfo pkg_info = {};
  auto playgo = std::make_unique<PlayGoInfo>();

  ret = sceAppInstUtilInstallByPackage(&meta, &pkg_info, playgo.get());
  if (ret != 0) {
    LOG_ERROR("[Store] install request failed: 0x%X", ret);
    hen_notify(true,
               "Unable to download the Homebrew Store (error: 0x%X)\n"
               "Check your internet connection and try again",
               ret);
    return false;
  }
  LOG_INFO("[Store] download started: %s", kStoreUrl);
  hen_notify(true, "The Homebrew Store is now downloading");
  return true;
}

/*======================================= DPI V2
 * ================================================================*/
 /*======================================= DPI V2
  * ================================================================*/

#define PAGE_404                                                               \
  "<html>"                                                                     \
  "<head>"                                                                     \
  "<title>File not found</title>"                                              \
  "</head>"                                                                    \
  "<body>File not found</body>"                                                \
  "</html>"

  // Structure definitions
typedef struct post_data {
    char* key;
    uint8_t* val;
    size_t len = 0;
    struct post_data* next;
} post_data_t;

typedef struct post_request {
    struct MHD_PostProcessor* pp;
    post_data_t* data;
    FILE* temp_file;
    size_t offset;
    char* orig_filename;
} post_request_t;

typedef struct asset {
    const char* path;
    const char* mime;
    void* data;
    size_t size;
    struct asset* next;
} asset_t;

static asset_t* g_asset_head = 0;

// Function declarations
static post_data_t* post_data_get(post_data_t* data, const char* key);
static const char* post_data_val(post_data_t* data, const char* key);
static enum MHD_Result post_iterator(void* cls, enum MHD_ValueKind kind,
    const char* key, const char* filename,
    const char* mime, const char* encoding,
    const char* value, uint64_t off,
    size_t size);
static enum MHD_Result queue_response(struct MHD_Connection* conn,
    unsigned int status,
    struct MHD_Response* resp);
static void asset_normalize_path(const char* url, char* path);
void asset_register(const char* path, void* data, size_t size,
    const char* mime);
static enum MHD_Result asset_request(struct MHD_Connection* conn,
    const char* url);
static enum MHD_Result handle_clear_tmp(struct MHD_Connection* conn);
static enum MHD_Result handle_file_download(struct MHD_Connection* conn,
    const char* url);
static enum MHD_Result dpiv2_on_request(void* cls, struct MHD_Connection* conn,
    const char* url, const char* method,
    const char* version,
    const char* upload_data,
    size_t* upload_data_size,
    void** con_cls);
static void dpiv2_on_completed(void* cls, struct MHD_Connection* connection,
    void** con_cls,
    enum MHD_RequestTerminationCode toe);

// Implementation
static post_data_t* post_data_get(post_data_t* data, const char* key) {
    if (!data)
        return 0;
    if (!strcmp(key, data->key))
        return data;
    return post_data_get(data->next, key);
}

static const char* post_data_val(post_data_t* data, const char* key) {
    data = post_data_get(data, key);
    return data ? (const char*)data->val : 0;
}

static enum MHD_Result post_iterator(void* cls, enum MHD_ValueKind kind,
    const char* key, const char* filename,
    const char* mime, const char* encoding,
    const char* value, uint64_t off,
    size_t size) {
    post_request_t* req = (post_request_t*)cls;
    post_data_t* data = post_data_get(req->data, key);

    if (!data) {
        data = (post_data_t*)malloc(sizeof(post_data_t));
        if (!data)
            return MHD_NO;
        data->key = strdup(key);
        data->val = NULL;
        data->len = 0;
        data->next = req->data;
        req->data = data;
    }

    if (strcmp(key, "file") == 0) {
        if (!req->temp_file) {
            static int temp_id = 0;
            char temp_path[256];
            snprintf(temp_path, sizeof(temp_path), "/user/data/tmp/upload_%d_%lu.pkg",
                temp_id++, (unsigned long)time(NULL));
            req->temp_file = fopen(temp_path, "wb");
            if (!req->temp_file) {
                return MHD_NO;
            }

            setvbuf(req->temp_file, NULL, _IOFBF, kUploadFileBuffer);

            data->val = (uint8_t*)strdup(temp_path);
            data->len = strlen(temp_path);
            req->offset = 0;

            if (!req->orig_filename && filename && strlen(filename) > 0) {
                req->orig_filename = strdup(filename);
            }
        }
        else if (off != req->offset) {
            /* Only when out of order: every seek writes out the buffer. */
            if (fseek(req->temp_file, off, SEEK_SET) != 0) {
                fclose(req->temp_file);
                req->temp_file = 0;
                return MHD_NO;
            }
        }

        size_t written = fwrite(value, 1, size, req->temp_file);
        if (written != size) {
            fclose(req->temp_file);
            req->temp_file = 0;
            return MHD_NO;
        }
        req->offset = off + size;
    }
    else {
        if (!data->val) {
            data->val = (uint8_t*)malloc(size + 1);
            if (!data->val)
                return MHD_NO;
            memcpy(data->val, value, size);
            data->val[size] = '\0';
            data->len = size;
        }
        else {
            uint8_t* new_val = (uint8_t*)realloc(data->val, data->len + size + 1);
            if (!new_val)
                return MHD_NO;
            data->val = new_val;
            memcpy(data->val + data->len, value, size);
            data->len += size;
            data->val[data->len] = '\0';
        }
    }

    return MHD_YES;
}

static enum MHD_Result queue_response(struct MHD_Connection* conn,
    unsigned int status,
    struct MHD_Response* resp) {
    MHD_add_response_header(resp, MHD_HTTP_HEADER_ACCESS_CONTROL_ALLOW_ORIGIN,
        "*");
    return MHD_queue_response(conn, status, resp);
}

static void format_file_size(char* buffer, size_t buffer_size, size_t bytes) {
    const char* units[] = { "bytes", "KB", "MB", "GB", "TB" };
    int unit_index = 0;
    double size = bytes;

    while (size >= 1024 && unit_index < 4) {
        size /= 1024;
        unit_index++;
    }

    if (unit_index == 0) {
        snprintf(buffer, buffer_size, "%.0f %s", size, units[unit_index]);
    }
    else {
        snprintf(buffer, buffer_size, "%.2f %s", size, units[unit_index]);
    }
}

static void asset_normalize_path(const char* url, char* path) {
    char* ptr = path;
    for (size_t i = 0; i < strlen(url); i++) {
        if (url[i] == '/' && url[i + 1] == '/') {
            continue;
        }
        *ptr = url[i];
        ptr++;
    }
    *ptr = '\0';
}

void asset_register(const char* path, void* data, size_t size,
    const char* mime) {
    asset_t* a = (asset_t*)calloc(1, sizeof(asset_t));
    a->path = path;
    a->mime = mime;
    a->data = data;
    a->size = size;
    a->next = g_asset_head;
    g_asset_head = a;
}

static enum MHD_Result asset_request(struct MHD_Connection* conn,
    const char* url) {
    unsigned int status = MHD_HTTP_NOT_FOUND;
    enum MHD_Result ret = MHD_NO;
    size_t size = strlen(PAGE_404);
    struct MHD_Response* resp;
    void* data = (void*)PAGE_404;
    const char* mime = 0;
    char path[PATH_MAX];

    asset_normalize_path(url, path);
    for (asset_t* a = g_asset_head; a != 0; a = a->next) {
        if (!strcmp(path, a->path)) {
            data = a->data;
            size = a->size;
            mime = a->mime;
            status = MHD_HTTP_OK;
            break;
        }
    }

    if ((resp = MHD_create_response_from_buffer(size, data,
        MHD_RESPMEM_PERSISTENT))) {
        if (mime) {
            MHD_add_response_header(resp, "Content-Type", mime);
        }
        ret = queue_response(conn, status, resp);
        MHD_destroy_response(resp);
    }

    return ret;
}

static enum MHD_Result handle_clear_tmp(struct MHD_Connection* conn) {
    const char* tmp_dir = "/user/data/tmp/";
    char response_buffer[1024];
    int files_deleted = 0;
    int error_count = 0;

    DIR* dir = opendir(tmp_dir);
    if (dir) {
        struct dirent* entry;
        while ((entry = readdir(dir)) != NULL) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }

            char full_path[512];
            snprintf(full_path, sizeof(full_path), "%s%s", tmp_dir, entry->d_name);

            if (unlink(full_path) == 0) {
                files_deleted++;
            }
            else {
                error_count++;
            }
        }
        closedir(dir);

        snprintf(response_buffer, sizeof(response_buffer),
            "SUCCESS: Deleted %d temporary files. %s", files_deleted,
            error_count > 0 ? "Some files could not be deleted." : "");
    }
    else {
        snprintf(response_buffer, sizeof(response_buffer),
            "FAILED: Could not open temporary directory.");
    }

    struct MHD_Response* response = MHD_create_response_from_buffer(
        strlen(response_buffer), response_buffer, MHD_RESPMEM_MUST_COPY);

    enum MHD_Result ret = MHD_queue_response(conn, MHD_HTTP_OK, response);
    MHD_destroy_response(response);

    return ret;
}

static enum MHD_Result handle_file_download(struct MHD_Connection* conn,
    const char* url) {
    char file_path[PATH_MAX];
    struct stat st;
    FILE* fp;
    enum MHD_Result ret = MHD_NO;
    struct MHD_Response* response;

    // Convert URL to file path (remove leading slash from URL if present)
    const char* path_start = url;
    if (path_start[0] == '/')
        path_start++;

    snprintf(file_path, sizeof(file_path), "/%s", path_start);

    // Check if file exists
    if (stat(file_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        const char* error_msg = "File not found";
        response = MHD_create_response_from_buffer(
            strlen(error_msg), (void*)error_msg, MHD_RESPMEM_PERSISTENT);
        ret = MHD_queue_response(conn, MHD_HTTP_NOT_FOUND, response);
        MHD_destroy_response(response);
        return ret;
    }

    fp = fopen(file_path, "rb");
    if (!fp) {
        const char* error_msg = "Cannot open file";
        response = MHD_create_response_from_buffer(
            strlen(error_msg), (void*)error_msg, MHD_RESPMEM_PERSISTENT);
        ret = MHD_queue_response(conn, MHD_HTTP_INTERNAL_SERVER_ERROR, response);
        MHD_destroy_response(response);
        return ret;
    }

    // Check for Range header
    const char* range_header = MHD_lookup_connection_value(
        conn, MHD_HEADER_KIND, MHD_HTTP_HEADER_RANGE);

    uint64_t start = 0;
    uint64_t end = st.st_size > 0 ? st.st_size - 1 : 0;
    uint64_t content_length = st.st_size;
    unsigned int status_code = MHD_HTTP_OK;

    // Parse range header if present
    if (range_header && strncmp(range_header, "bytes=", 6) == 0) {
        const char* range_spec = range_header + 6;
        const char* dash = strchr(range_spec, '-');

        if (dash) {
            if (dash != range_spec) {
                start = strtoull(range_spec, NULL, 10);
            }
            if (*(dash + 1) != '\0') {
                end = strtoull(dash + 1, NULL, 10);
            }

            if (start > end || start >= (uint64_t)st.st_size) {
                fclose(fp);
                const char* error_msg = "Invalid range";
                response = MHD_create_response_from_buffer(
                    strlen(error_msg), (void*)error_msg, MHD_RESPMEM_PERSISTENT);
                ret = MHD_queue_response(
                    conn, MHD_HTTP_RANGE_NOT_SATISFIABLE, response);
                MHD_destroy_response(response);
                return ret;
            }

            if (end >= (uint64_t)st.st_size) {
                end = st.st_size - 1;
            }

            content_length = end - start + 1;
            status_code = MHD_HTTP_PARTIAL_CONTENT;

        }
    }

    // Streamed from disk: packages are far larger than the free memory.
    fclose(fp);
    const int fd = open(file_path, O_RDONLY);
    if (fd < 0)
        return MHD_NO;
    response = MHD_create_response_from_fd_at_offset64(content_length, fd, start);
    if (!response) {
        close(fd);
        return MHD_NO;
    }

    // Add headers
    MHD_add_response_header(response, MHD_HTTP_HEADER_ACCEPT_RANGES, "bytes");

    // Determine content type
    const char* content_type = "application/octet-stream";
    if (strstr(file_path, ".pkg"))
        content_type = "application/octet-stream";
    else if (strstr(file_path, ".html"))
        content_type = "text/html";
    else if (strstr(file_path, ".json"))
        content_type = "application/json";
    else if (strstr(file_path, ".txt"))
        content_type = "text/plain";

    MHD_add_response_header(response, MHD_HTTP_HEADER_CONTENT_TYPE,
        content_type);

    // Add Content-Disposition with filename
    char* filename = strrchr(file_path, '/');
    if (filename) {
        filename++;
        char disposition[512];
        snprintf(disposition, sizeof(disposition), "attachment; filename=\"%s\"",
            filename);
        MHD_add_response_header(response, MHD_HTTP_HEADER_CONTENT_DISPOSITION,
            disposition);
    }

    // Add range-specific headers
    if (status_code == MHD_HTTP_PARTIAL_CONTENT) {
        char content_range[128];
        snprintf(content_range, sizeof(content_range),
            "bytes %llu-%llu/%lld", (unsigned long long)start,
            (unsigned long long)end, (long long)st.st_size);
        MHD_add_response_header(response, MHD_HTTP_HEADER_CONTENT_RANGE,
            content_range);
    }

    // No CORS header: other websites must not be able to read console files.
    ret = MHD_queue_response(conn, status_code, response);
    MHD_destroy_response(response);

    return ret;
}

static enum MHD_Result dpiv2_on_request(void* cls, struct MHD_Connection* conn,
    const char* url, const char* method,
    const char* version,
    const char* upload_data,
    size_t* upload_data_size,
    void** con_cls) {
    post_request_t* req = (post_request_t*)*con_cls;
    enum MHD_Result ret = MHD_NO;

    if (!strcmp(method, MHD_HTTP_METHOD_POST) && !strcmp(url, "/cleartmp")) {
        return handle_clear_tmp(conn);
    }

    if (!strcmp(method, MHD_HTTP_METHOD_GET)) {
        if (!strcmp("/", url) || !url[0]) {
            const char* page =
                "<!DOCTYPE html>\n"
                "<html>\n"
                "<head>\n"
                "  <title>etaHEN DPIv2</title>\n"
                "  <style>\n"
                "    body { font-family: Arial, sans-serif; max-width: 600px; "
                "margin: 0 auto; padding: 20px; }\n"
                "    .container { border: 1px solid #ccc; padding: 20px; "
                "border-radius: 5px; }\n"
                "    .form-group { margin-bottom: 15px; }\n"
                "    label { display: block; margin-bottom: 5px; }\n"
                "    .btn { background: #4285f4; color: white; border: none; "
                "padding: 10px 15px; border-radius: 4px; cursor: pointer; }\n"
                "    .btn-warning { background: #ff9800; }\n"
                "    input[type=text], input[type=file] { width: 100%; padding: 8px; "
                "box-sizing: border-box; }\n"
                "    .or-divider { text-align: center; margin: 15px 0; position: "
                "relative; }\n"
                "    .or-divider:before { content: ''; position: absolute; top: 50%; "
                "left: 0; right: 0; height: 1px; background: #ccc; }\n"
                "    .or-divider span { background: white; padding: 0 10px; "
                "position: relative; }\n"
                "    .progress-container { margin-top: 20px; display: none; }\n"
                "    .progress { width: 100%; height: 20px; background-color: "
                "#f3f3f3; border-radius: 10px; overflow: hidden; }\n"
                "    .progress-bar { height: 100%; background-color: #4CAF50; width: "
                "0%; transition: width 0.3s; }\n"
                "    .progress-info { text-align: center; margin-top: 5px; "
                "font-size: 0.9em; color: #666; }\n"
                "    .success { color: #4CAF50; font-weight: bold; }\n"
                "    .error { color: #f44336; font-weight: bold; }\n"
                "    .success-box { background-color: #e8f5e9; border: 1px solid "
                "#4CAF50; padding: 10px; border-radius: 5px; margin-top: 15px; }\n"
                "    .error-box { background-color: #ffebee; border: 1px solid "
                "#f44336; padding: 10px; border-radius: 5px; margin-top: 15px; }\n"
                "    .note { font-size: 0.9em; color: #666; margin-top: 5px; "
                "font-style: italic; }\n"
                "    .maintenance { margin-top: 30px; border-top: 1px solid #eee; "
                "padding-top: 20px; }\n"
                "    .btn-row { display: flex; gap: 10px; margin-top: 15px; }\n"
                "    .btn-row .btn { flex: 1; text-align: center; }\n"
                "    .advanced-toggle { background: #666; font-size: 14px; }\n"
                "    .advanced-toggle:hover { background: #555; }\n"
                "    .advanced-options { display: none; margin-top: 15px; margin-bottom: 15px; padding: 15px; background: #f9f9f9; border-radius: 5px; border: 1px dashed #ccc; }\n"
                "    .advanced-options.visible { display: block; }\n"
                "    .advanced-options h4 { margin-top: 0; color: #666; font-size: 14px; }\n"
                "    .advanced-options label { font-size: 13px; color: #555; }\n"
                "    .advanced-options input { font-size: 13px; }\n"
                "  </style>\n"
                "</head>\n"
                "<body>\n"
                "  <div class='container'>\n"
                "    <h2>etaHEN DPIv2 Web Interface</h2>\n"
                "    <form id='uploadForm' action='/upload' method='post' "
                "enctype='multipart/form-data'>\n"
                "      <div class='form-group'>\n"
                "        <label for='file'>Upload and Install PKG file:</label>\n"
                "        <input type='file' id='file' name='file' accept='.pkg'>\n"
                "      </div>\n"
                "      <div class='or-divider'><span>OR</span></div>\n"
                "      <div class='form-group'>\n"
                "        <label for='url'>PKG HTTP Url (Fastest Option):</label>\n"
                "        <input type='text' id='url' name='url' "
                "placeholder='http://xxx.xxx.xx.xx/game.pkg'>\n"
                "      </div>\n"
                "      <div class='btn-row'>\n"
                "        <button type='button' class='btn advanced-toggle' id='advancedToggle'>Show Advanced Options</button>\n"
                "        <button type='submit' class='btn'>Upload and Install</button>\n"
                "      </div>\n"
                "      <div class='advanced-options' id='advancedOptions'>\n"
                "        <h4>Advanced Options</h4>\n"
                "        <div class='form-group'>\n"
                "          <label for='content_name'>Content Name:</label>\n"
                "          <input type='text' id='content_name' name='content_name' placeholder='My Game (optional)'>\n"
                "        </div>\n"
                "        <div class='form-group'>\n"
                "          <label for='content_id'>Content ID:</label>\n"
                "          <input type='text' id='content_id' name='content_id' placeholder='UP0001-CUSA00001_00-... (optional)'>\n"
                "        </div>\n"
                "        <div class='form-group'>\n"
                "          <label for='playgo_scenario_id'>PlayGo Scenario ID:</label>\n"
                "          <input type='text' id='playgo_scenario_id' name='playgo_scenario_id' placeholder='(optional)'>\n"
                "        </div>\n"
                "        <div class='form-group'>\n"
                "          <label for='ex_uri'>Extra URI:</label>\n"
                "          <input type='text' id='ex_uri' name='ex_uri' placeholder='(optional)'>\n"
                "        </div>\n"
                "        <div class='form-group'>\n"
                "          <label for='icon_url'>Icon URL:</label>\n"
                "          <input type='text' id='icon_url' name='icon_url' placeholder='http://xxx.xxx.xx.xx/icon.png (optional)'>\n"
                "        </div>\n"
                "      </div>\n"
                "    </form>\n"
                "    <div class='progress-container' id='progressContainer'>\n"
                "      <div class='progress'>\n"
                "        <div class='progress-bar' id='progressBar'></div>\n"
                "      </div>\n"
                "      <div class='progress-info' id='progressInfo'>0%</div>\n"
                "    </div>\n"
                "    <div id='result'></div>\n"
                "    <div class='maintenance'>\n"
                "      <h3>Maintenance</h3>\n"
                "      <button id='clearTmpBtn' class='btn btn-warning'>Clear "
                "Temporary Files</button>\n"
                "      <p class='note'>This will delete all temporary PKG files that "
                "were uploaded to the console. \n"
                "      Use this to free up disk space after installing "
                "packages.</p>\n"
                "      <div id='clearResult'></div>\n"
                "    </div>\n"
                "  </div>\n"
                "  <script>\n"
                "    function formatSpeed(bytesPerSecond) {\n"
                "      if (bytesPerSecond < 1024) {\n"
                "        return bytesPerSecond.toFixed(1) + ' B/s';\n"
                "      } else if (bytesPerSecond < 1024 * 1024) {\n"
                "        return (bytesPerSecond / 1024).toFixed(1) + ' KB/s';\n"
                "      } else if (bytesPerSecond < 1024 * 1024 * 1024) {\n"
                "        return (bytesPerSecond / (1024 * 1024)).toFixed(1) + ' "
                "MB/s';\n"
                "      } else {\n"
                "        return (bytesPerSecond / (1024 * 1024 * 1024)).toFixed(1) + "
                "' GB/s';\n"
                "      }\n"
                "    }\n"
                "    \n"
                "    "
                "document.getElementById('uploadForm').addEventListener('submit', "
                "function(e) {\n"
                "      e.preventDefault();\n"
                "      \n"
                "      var fileInput = document.getElementById('file');\n"
                "      var urlInput = document.getElementById('url');\n"
                "      var resultDiv = document.getElementById('result');\n"
                "      \n"
                "      if (fileInput.files.length === 0 && urlInput.value.trim() === "
                "'') {\n"
                "        resultDiv.innerHTML = '<div class=\"error-box\"><h3 "
                "class=\"error\">Validation Error</h3>' +\n"
                "                             '<p class=\"error\">Please either "
                "select a PKG file to upload or enter a URL.</p></div>';\n"
                "        return;\n"
                "      }\n"
                "      \n"
                "      var formData = new FormData(this);\n"
                "      var xhr = new XMLHttpRequest();\n"
                "      var progressContainer = "
                "document.getElementById('progressContainer');\n"
                "      var progressBar = document.getElementById('progressBar');\n"
                "      var progressInfo = document.getElementById('progressInfo');\n"
                "      \n"
                "      resultDiv.innerHTML = '<h3>Processing...</h3>';\n"
                "      \n"
                "      if (fileInput.files.length > 0) {\n"
                "        progressContainer.style.display = 'block';\n"
                "        progressBar.style.width = '0%';\n"
                "        progressInfo.textContent = '0%';\n"
                "      }\n"
                "      \n"
                "      xhr.upload.addEventListener('progress', function(e) {\n"
                "        if (e.lengthComputable) {\n"
                "          var percentComplete = (e.loaded / e.total) * 100;\n"
                "          progressBar.style.width = percentComplete + '%';\n"
                "          progressInfo.textContent = Math.round(percentComplete) + "
                "'%';\n"
                "          \n"
                "          if (window.uploadStartTime) {\n"
                "            var elapsed = (new Date().getTime() - "
                "window.uploadStartTime) / 1000;\n"
                "            var bytesPerSecond = e.loaded / elapsed;\n"
                "            var speedText = formatSpeed(bytesPerSecond);\n"
                "            var remainingBytes = e.total - e.loaded;\n"
                "            var remainingTime = remainingBytes / bytesPerSecond;\n"
                "            \n"
                "            var timeText = '';\n"
                "            \n"
                "            if (remainingTime < 60) {\n"
                "              timeText = Math.round(remainingTime) + ' seconds "
                "remaining';\n"
                "            } else if (remainingTime < 3600) {\n"
                "              timeText = Math.round(remainingTime/60) + ' minutes "
                "remaining';\n"
                "            } else {\n"
                "              var hours = Math.floor(remainingTime / 3600);\n"
                "              var minutes = Math.floor((remainingTime % 3600) / "
                "60);\n"
                "              timeText = hours + ' hours ' + minutes + ' minutes "
                "remaining';\n"
                "            }\n"
                "            \n"
                "            progressInfo.textContent = Math.round(percentComplete) "
                "+ '% - ' + speedText + ' - ' + timeText;\n"
                "          }\n"
                "        }\n"
                "      });\n"
                "      \n"
                "      xhr.addEventListener('load', function() {\n"
                "        if (xhr.status === 200) {\n"
                "          var response = xhr.responseText;\n"
                "          if (response.includes('SUCCESS')) {\n"
                "            resultDiv.innerHTML = '<div class=\"success-box\"><h3 "
                "class=\"success\">Installation Started!</h3>' + \n"
                "                                 '<p class=\"success\">' + response "
                "+ '</p></div>';\n"
                "            \n"
                "            fileInput.value = '';\n"
                "            urlInput.value = '';\n"
                "            document.getElementById('content_name').value = '';\n"
                "            document.getElementById('content_id').value = '';\n"
                "            document.getElementById('playgo_scenario_id').value = '';\n"
                "            document.getElementById('ex_uri').value = '';\n"
                "            document.getElementById('icon_url').value = '';\n"
                "            \n"
                "            progressBar.style.width = '0%';\n"
                "            progressInfo.textContent = '0%';\n"
                "          } else if (response.includes('FAILED')) {\n"
                "            resultDiv.innerHTML = '<div class=\"error-box\"><h3 "
                "class=\"error\">Installation Failed!</h3>' + \n"
                "                                 '<p class=\"error\">' + response + "
                "'</p></div>';\n"
                "          } else {\n"
                "            resultDiv.innerHTML = '<h3>Result:</h3><p>' + response "
                "+ '</p>';\n"
                "          }\n"
                "        } else {\n"
                "          resultDiv.innerHTML = '<div class=\"error-box\"><h3 "
                "class=\"error\">Error!</h3>' + \n"
                "                               '<p class=\"error\">Status: ' + "
                "xhr.status + '</p></div>';\n"
                "        }\n"
                "        progressContainer.style.display = 'none';\n"
                "      });\n"
                "      \n"
                "      xhr.addEventListener('error', function() {\n"
                "        resultDiv.innerHTML = '<div class=\"error-box\"><h3 "
                "class=\"error\">Connection Error!</h3>' + \n"
                "                             '<p class=\"error\">Failed to connect "
                "to the server.</p></div>';\n"
                "        progressContainer.style.display = 'none';\n"
                "      });\n"
                "      \n"
                "      xhr.addEventListener('abort', function() {\n"
                "        resultDiv.innerHTML = '<div class=\"error-box\"><h3 "
                "class=\"error\">Upload Aborted</h3>' + \n"
                "                             '<p class=\"error\">The file upload "
                "was canceled.</p></div>';\n"
                "        progressContainer.style.display = 'none';\n"
                "      });\n"
                "      \n"
                "      window.uploadStartTime = new Date().getTime();\n"
                "      xhr.open('POST', '/upload');\n"
                "      xhr.send(formData);\n"
                "    });\n"
                "    \n"
                "    document.getElementById('advancedToggle').addEventListener('click', function() {\n"
                "      var opts = document.getElementById('advancedOptions');\n"
                "      var btn = document.getElementById('advancedToggle');\n"
                "      if (opts.classList.contains('visible')) {\n"
                "        opts.classList.remove('visible');\n"
                "        btn.textContent = 'Show Advanced Options';\n"
                "      } else {\n"
                "        opts.classList.add('visible');\n"
                "        btn.textContent = 'Hide Advanced Options';\n"
                "      }\n"
                "    });\n"
                "    \n"
                "    "
                "document.getElementById('clearTmpBtn').addEventListener('click', "
                "function() {\n"
                "      var clearResultDiv = document.getElementById('clearResult');\n"
                "      clearResultDiv.innerHTML = '<p>Clearing temporary "
                "files...</p>';\n"
                "      \n"
                "      var xhr = new XMLHttpRequest();\n"
                "      xhr.onload = function() {\n"
                "        if (xhr.status === 200) {\n"
                "          var response = xhr.responseText;\n"
                "          if (response.includes('SUCCESS')) {\n"
                "            clearResultDiv.innerHTML = '<div "
                "class=\"success-box\"><p class=\"success\">' + response + "
                "'</p></div>';\n"
                "          } else {\n"
                "            clearResultDiv.innerHTML = '<div class=\"error-box\"><p "
                "class=\"error\">' + response + '</p></div>';\n"
                "          }\n"
                "        } else {\n"
                "          clearResultDiv.innerHTML = '<div class=\"error-box\"><p "
                "class=\"error\">Error: ' + xhr.status + '</p></div>';\n"
                "        }\n"
                "      };\n"
                "      xhr.onerror = function() {\n"
                "        clearResultDiv.innerHTML = '<div class=\"error-box\"><p "
                "class=\"error\">Connection error occurred</p></div>';\n"
                "      };\n"
                "      xhr.open('POST', '/cleartmp');\n"
                "      xhr.send();\n"
                "    });\n"
                "  </script>\n"
                "</body>\n"
                "</html>\n";

            struct MHD_Response* response = MHD_create_response_from_buffer(
                strlen(page), (void*)page, MHD_RESPMEM_PERSISTENT);

            if (!response)
                return MHD_NO;

            MHD_add_response_header(response, "Content-Type", "text/html");
            ret = MHD_queue_response(conn, MHD_HTTP_OK, response);
            MHD_destroy_response(response);

            return ret;
        }

        // Handle file download requests for paths starting with /data, /user, etc.
        if (strncmp(url, "/data/", 6) == 0 || strncmp(url, "/user/", 6) == 0 ||
            strncmp(url, "/system/", 8) == 0 || strncmp(url, "/mnt/", 5) == 0) {
            return handle_file_download(conn, url);
        }

        return asset_request(conn, url);
    }

    if (strcmp(method, MHD_HTTP_METHOD_POST)) {
        return MHD_NO;
    }

    if (!req) {
        req = (post_request_t*)malloc(sizeof(post_request_t));
        if (!req)
            return MHD_NO;
        req->pp = MHD_create_post_processor(conn, kUploadFormBuffer, &post_iterator, req);
        if (!req->pp) { // not a form
            free(req);
            return MHD_NO;
        }
        *con_cls = req;
        req->data = NULL;
        req->temp_file = NULL;
        req->offset = 0;
        req->orig_filename = NULL;
        return MHD_YES;
    }

    if (*upload_data_size) {
        ret = MHD_post_process(req->pp, upload_data, *upload_data_size);
        *upload_data_size = 0;
        return ret;
    }

    char response_buffer[1024] = "No data received";

    MetaInfo arg1 = { .uri = "",
                     .ex_uri = "",
                     .playgo_scenario_id = "",
                     .content_id = "",
                     .content_name = "etaHEN DPIv2",
                     .icon_url = "" };

    if (req->data) {
        const char* url_value = post_data_val(req->data, "url");
        int install_result = -1;

        auto applyMetaInfo = [&]() {
            const char* content_name = post_data_val(req->data, "content_name");
            const char* content_id = post_data_val(req->data, "content_id");
            const char* playgo_scenario_id = post_data_val(req->data, "playgo_scenario_id");
            const char* ex_uri = post_data_val(req->data, "ex_uri");
            const char* icon_url = post_data_val(req->data, "icon_url");

            if (content_name && strlen(content_name) > 0) {
                arg1.content_name = content_name;
                etaHEN_log("DPIv2: content_name: %s", content_name);
            }
            if (content_id && strlen(content_id) > 0) {
                arg1.content_id = content_id;
                etaHEN_log("DPIv2: content_id: %s", content_id);
            }
            if (playgo_scenario_id && strlen(playgo_scenario_id) > 0) {
                arg1.playgo_scenario_id = playgo_scenario_id;
                etaHEN_log("DPIv2: playgo_scenario_id: %s", playgo_scenario_id);
            }
            if (ex_uri && strlen(ex_uri) > 0) {
                arg1.ex_uri = ex_uri;
                etaHEN_log("DPIv2: ex_uri: %s", ex_uri);
            }
            if (icon_url && strlen(icon_url) > 0) {
                arg1.icon_url = icon_url;
                etaHEN_log("DPIv2: icon_url: %s", icon_url);
            }
        };

        if (url_value && strlen(url_value) > 0) {
            etaHEN_log("Received URL: %s", url_value);
            arg1.uri = url_value;
            applyMetaInfo();

            install_result = install_package(&arg1);

            if (install_result == 0) {
                snprintf(response_buffer, sizeof(response_buffer),
                    "SUCCESS: Direct install console Task started for URL: %s",
                    url_value);
                hen_notify(true, "DPI: Direct install console Task started for %s",
                    url_value);
            }
            else {
                std::string error_message =
                    std::string(ErrorTranslator::instance().get(install_result));
                snprintf(response_buffer, sizeof(response_buffer),
                    "FAILED: Install failed with error %s, code %d (0x%X) for "
                    "URL: %s",
                    error_message.c_str(), install_result, install_result,
                    url_value);
                hen_notify(true, "DPI: Install failed with error %s, code %d (0x%X)",
                    error_message.c_str(), install_result, install_result);
            }
        }
        else {
            post_data_t* file_data = post_data_get(req->data, "file");
            if (file_data && file_data->len > 0) {
                char* temp_path = (char*)file_data->val;

                /* Closing writes the last piece, so a full disk can show up here. */
                bool saved = true;
                if (req->temp_file) {
                    saved = fclose(req->temp_file) == 0;
                    req->temp_file = 0;
                }

                arg1.uri = temp_path;
                const std::string tempstr = std::string("etaHEN DPIv2 | ") +
                    (req->orig_filename ? req->orig_filename : "");
                arg1.content_name =
                    req->orig_filename ? tempstr.c_str() : "etaHEN DPIv2";

                applyMetaInfo();

                const char* display_filename =
                    req->orig_filename ? req->orig_filename : temp_path;

                install_result = saved ? install_package(&arg1) : -1;

                if (!saved) {
                    unlink(temp_path);
                    snprintf(response_buffer, sizeof(response_buffer),
                        "FAILED: could not save %s, is the storage full?",
                        display_filename);
                    hen_notify(true, "DPI: The uploaded PKG could not be saved");
                }
                else if (install_result == 0) {
                    char size_str[50];
                    format_file_size(size_str, sizeof(size_str), req->offset);

                    snprintf(response_buffer, sizeof(response_buffer),
                        "SUCCESS: PKG installation started from file: %s (size: %s)",
                        display_filename, size_str);
                    hen_notify(true, "DPI: Installation started for uploaded PKG");
                }
                else {
                    std::string error_message =
                        std::string(ErrorTranslator::instance().get(install_result));
                    snprintf(response_buffer, sizeof(response_buffer),
                        "FAILED: Install failed with error %s, code %d (0x%X) for "
                        "file: %s",
                        error_message.c_str(), install_result, install_result,
                        display_filename);
                    hen_notify(true, "DPI: Install failed with error %s, code %d",
                        error_message.c_str(), install_result);
                }
            }
        }

        struct MHD_Response* response = MHD_create_response_from_buffer(
            strlen(response_buffer), response_buffer, MHD_RESPMEM_MUST_COPY);

        ret = MHD_queue_response(conn, MHD_HTTP_OK, response);
        MHD_destroy_response(response);
    }

    return ret;
}

static void dpiv2_on_completed(void* cls, struct MHD_Connection* connection,
    void** con_cls,
    enum MHD_RequestTerminationCode toe) {
    post_request_t* req = (post_request_t*)*con_cls;

    if (!req)
        return;

    if (req->temp_file) {
        fclose(req->temp_file);
        req->temp_file = 0;
    }

    if (req->orig_filename) {
        etaHEN_log("freeing og %p", req->orig_filename);
        free(req->orig_filename), req->orig_filename = NULL;
    }

    etaHEN_log("freeing data");
    post_data_t* data;
    while ((data = req->data)) {
        req->data = data->next;
        if (data->key)
            free(data->key);
        if (data->val)
            free(data->val);
        free(data);
    }

    MHD_destroy_post_processor(req->pp);
    free(req);
}

static void *run_v2(void *) {
  struct MHD_Daemon *httpd = MHD_start_daemon(
      MHD_USE_THREAD_PER_CONNECTION | MHD_USE_ITC | MHD_USE_NO_LISTEN_SOCKET |
          MHD_USE_DEBUG | MHD_USE_INTERNAL_POLLING_THREAD,
      0, NULL, NULL, &dpiv2_on_request, NULL, MHD_OPTION_NOTIFY_COMPLETED,
      &dpiv2_on_completed, NULL, MHD_OPTION_CONNECTION_MEMORY_LIMIT,
      kUploadMemory, MHD_OPTION_CONNECTION_MEMORY_INCREMENT, kUploadStep,
      MHD_OPTION_END);
  if (!httpd) {
    LOG_ERROR("DPIv2: MHD_start_daemon failed");
    hen_notify(true, "DPIv2: the web server could not start");
    return NULL;
  }
  struct sockaddr_in addr;
  for (int client; (client = next_client(g_v2, &addr)) >= 0;) {
    /* Takes over the socket, and closes it on failure too. */
    if (MHD_add_connection(httpd, client, (struct sockaddr *)&addr,
                           sizeof(addr)) != MHD_YES)
      LOG_WARN("DPIv2: connection refused");
  }
  MHD_stop_daemon(httpd);
  return NULL;
}

bool package_installer_start(bool is_v2) {
  InstallerServer &server = is_v2 ? g_v2 : g_v1;
  const int port = is_v2 ? kPortV2 : kPortV1;

  pthread_mutex_lock(&g_servers_lock);
  bool ok = server.started;
  if (!ok) {
    const int rv = sceAppInstUtilInitialize();
    if (rv != 0) {
      LOG_ERROR("DPI: sceAppInstUtilInitialize failed: 0x%X", rv);
    } else if ((server.listener = open_listener(port)) >= 0) {
      if (is_v2) {
        signal(SIGPIPE, SIG_IGN);
        mkdir("/user/data/tmp/", 0777);
      }
      server.stop = false;
      ok = pthread_create(&server.thread, NULL, is_v2 ? run_v2 : run_v1,
                          NULL) == 0;
      if (!ok) {
        close(server.listener);
        server.listener = -1;
      }
    }
    server.started = ok;
    if (ok)
      LOG_INFO("DPI: listening on TCP %d", port);
  }
  pthread_mutex_unlock(&g_servers_lock);
  return ok;
}

void package_installer_stop(bool is_v2) {
  InstallerServer &server = is_v2 ? g_v2 : g_v1;
  pthread_mutex_lock(&g_servers_lock);
  if (server.started) {
    server.stop = true;
    pthread_join(server.thread, NULL);
    close(server.listener);
    server.listener = -1;
    server.started = false;
  }
  pthread_mutex_unlock(&g_servers_lock);
}
