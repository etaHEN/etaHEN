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

#include <hijacker/hijacker.hpp>
#include <notify.hpp>
#include <util.hpp>
#include "hijacker.hpp"
#include "launcher.hpp"
#include "globalconf.hpp"
#include <hen/app_jailbreak_policy.hpp>
#include "ipc.hpp"
#include <set>
#include <tiny-json.hpp>

#include <atomic>
#include <map>
#include <sstream>
#include <iomanip>
#include <unordered_set>

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/dirent.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <netinet/in.h>
#include <sys/event.h>
#include "cJSON.hpp"
#include "hen_cjson.hpp"
#include <hen/pt.h>
#include <hen/ucred.h>
#include <hen/proc.h>

#include <hen/net.h>
#include <ps5/net_ctl.h>
extern "C" {
#include <ps5/kernel.h>
pid_t elfldr_spawn(const char* cwd, int stdio, uint8_t* elf, const char* name);
}

using namespace std;
/* 'global_conf' (legacy 'struct daemon_settings') has been superseded by the
 * shared hen::SettingsStore (g_settings). The three surviving reads below were
 * migrated to g_settings.snapshot(), so the stale extern is dropped.
 *
 * Dump_Option is a vestigial dumper enum: Start_Dumper is declared but never
 * called in this build and dump_opt is only emitted as an int, so a minimal
 * definition is enough to keep the surviving references compiling. */
enum Dump_Option { DUMP_ALL = 0, DUMP_BASE, DUMP_PATCH };

/* Sony user-service login list (mirrors source/include/global.h). */
struct UserServiceLoginUserIdList { int user_id[4]; };
extern "C" int sceUserServiceGetLoginUserIdList(struct UserServiceLoginUserIdList *list);

// Global variables
std::string dump_path;
std::string dump_title;
std::string dumping_tid;
bool is_dumper_enabled = false;
Dump_Option dump_opt = DUMP_ALL;
atomic_bool cmd_srv_Running = false;
atomic_bool rest_mode_action = false;
extern atomic_bool sce_cmd_srv_Running;
extern atomic_bool ipc_server_2_running;
extern atomic_int ipc_2_ret;
extern pthread_t klog_srv;
extern pthread_t discordRpcServerThread;
extern int shellui_pid_for_comp;
extern int DISCORD_RPC_SERVER_PORT;

// Locks and synchronization objects
pthread_mutex_t jb_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t lock;

inline constexpr std::size_t kMaxAppJailbreakExactTitleIds = 20;
inline constexpr std::size_t kMaxAppJailbreakTitleIdPrefixes = 20;

struct AppJailbreakAllowlist {
  std::array<std::string, kMaxAppJailbreakExactTitleIds> exact_title_ids = {
      "ITEM00001", "NPXS39041", "PKGI13337", "PKGI12345", "TOOL00001"};
  std::size_t exact_title_id_count = 5;

  std::array<std::string, kMaxAppJailbreakTitleIdPrefixes>
      title_id_prefixes = {"LAPY"};
  std::size_t title_id_prefix_count = 1;
};
// Command enum
enum Commands : int {
  INVALID_CMD = -1,
  ACTIVE_CMD = 0,
  LAUNCH_CMD,
  PROCLIST_CMD,
  KILL_CMD,
  KILL_APP_CMD,
  JAILBREAK_CMD,
  REMOUNT_FOLDER_CMD,
  ETAHEN_VER_CMD,
  PATCH_LNC_DEBUG_CMD,
  ACTIVATE_DUMPER_CMD,
  TEST_CMD,
  SYMLINK_CMD,
};

// Constants
#define MAX_TID_SIZE 10

// App information structure
typedef struct app_info {
  uint32_t app_id;
  uint64_t unknown1;
  uint32_t app_type;
  char title_id[10];
  char unknown2[0x3c];
} app_info_t;

// Function declarations
void etaHEN_log(const char *fmt, ...);
void crash_log(const char *fmt, ...);
bool if_exists(const char *path);
void jailbreak_proc(int pid);
bool isProcessAlive(int pid) noexcept;
bool GetFileContents(const char *path, char **buffer);
void notify(bool show_watermark, const char *text, ...);
bool rmtree(const char *path);
bool Get_Running_App_TID(std::string& title_id, int& BigAppid);
bool is_whitelisted_app(const std::string &tid);
void *Play_time_thread(void *args) noexcept;
bool enable_toolbox();
bool isUserLoggedIn();
pid_t find_pid(const char *name);
bool Open_Utility_Elf(const char *path, uint8_t **buffer);
void *recovery_and_dumper_thr(void *args) noexcept;
void *runDirectPKGInstaller(void *args);
void *startDiscordRpcServerThread(void *arg);
void Start_Dumper(const char *source, const char *destination, const char *title_id, Dump_Option opt);
void activate_shellui_patch(void);

// External function declarations
extern "C" {
  int sceNetCtlGetInfo(int32_t s, SceNetCtlInfo *b);
  void sceNetCtlTerm(void);
  int sceKernelLoadStartModule(const char *name, size_t argc, const void *argv, uint32_t flags, void *unknown, int *result);
  int sceKernelDlsym(uint32_t lib, const char *name, void **fun);
  int PS5Debug_connect();
  int unmount(const char *dir, int flags);
  int sceLncUtilLaunchApp(const char *tid, const char *argv[], LncAppParam *param);
  int sceSysUtilSendSystemNotificationWithText(int messageType, const char *message);
  int sceNotificationSendById(int userid, bool logged_in, const char *useCaseId, const char *message);
  int sceUserServiceGetForegroundUser(int *userId);
  int sceSystemServiceGetAppIdOfRunningBigApp();
  int sceSystemServiceGetAppTitleId(int app_id, char *title_id);
  int32_t sceKernelPrepareToSuspendProcess(pid_t pid);
  int32_t sceKernelSuspendProcess(pid_t pid);
  int sceSystemServiceGetAppId(const char *title_id);
  int sceUserServiceGetUserName(const int userId, char *userName, const size_t size);
  int sceKernelGetAppInfo(int pid, app_info_t *title);
  int sceKernelGetProcessName(int pid, char *name);
}

// Global variables
char ip_address[20];
int last_BigAppid = -1;
bool shown_dead_noti = false;
const hen::AppJailbreakAllowlist app_jailbreak_allowlist{};

// Function implementations
bool if_exists(const char *path) {
  struct stat buffer;
  return stat(path, &buffer) == 0;
}

void jailbreak_proc(int pid) {
  kernel_set_proc_rootdir(pid, kernel_get_root_vnode());
}

bool isProcessAlive(int pid) noexcept {
  int mib[]{CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
  return sysctl(mib, 4, nullptr, nullptr, nullptr, 0) == 0;
}

static bool writeRecord(const char *filename, const char *tid, uint64_t duration) {
  FILE *file = fopen(filename, "a+b"); // Open in append mode to add new records without deleting old ones
  if (file == NULL) {
    etaHEN_log("Failed to open file for writing: %s", strerror(errno));
    return false;
  }

  char tid_padded[MAX_TID_SIZE] = {0};    // Initialize all to zero
  strncpy(tid_padded, tid, MAX_TID_SIZE); // Safely copy the TID

  if (fwrite(tid_padded, sizeof(char), MAX_TID_SIZE, file) < MAX_TID_SIZE) {
    etaHEN_log("Failed to write TID to file: %s", strerror(errno));
    fclose(file);
    return false;
  }
  
  if (fwrite(&duration, sizeof(uint64_t), 1, file) < 1) {
    etaHEN_log("Failed to write duration to file: %s", strerror(errno));
    fclose(file);
    return false;
  }

  fclose(file);
  return true;
}

static bool modifyRecordDuration(const char *filename, const char *target_tid, uint64_t &new_duration) {
  FILE *file = fopen(filename, "r+b"); // Read/Write mode, binary
  if (!file) {
    etaHEN_log("Failed to open file for reading and writing: %s", strerror(errno));
    return false;
  }

  char tid[MAX_TID_SIZE];
  uint64_t duration = 0;
  bool found = false;

  while (fread(tid, sizeof(char), MAX_TID_SIZE, file) == MAX_TID_SIZE) {
    if (fread(&duration, sizeof(uint64_t), 1, file) == 1) {
      if (strncmp(tid, target_tid, MAX_TID_SIZE) == 0) {
        found = true;
        // Move the file pointer back to the beginning of the duration to overwrite it
        fseek(file, -((long)sizeof(uint64_t)), SEEK_CUR);
        fwrite(&new_duration, sizeof(uint64_t), 1, file);
        break;
      }
    }
  }

  fclose(file);
  return found;
}

static bool getDurationForTID(const char *filename, const char *target_tid, uint64_t &duration) {
  if (!if_exists(filename)) {
    return writeRecord(filename, target_tid, duration);
  }

  FILE *file = fopen(filename, "rb");
  if (file == NULL) {
    etaHEN_log("Failed to open file for reading: %s", strerror(errno));
    return false;
  }

  char tid[MAX_TID_SIZE];
  bool found = false;

  while (fread(tid, sizeof(char), MAX_TID_SIZE, file) == MAX_TID_SIZE) {
    if (fread((void *)&duration, sizeof(uint64_t), 1, file) == 1) {
      if (strncmp(tid, target_tid, MAX_TID_SIZE) == 0) {
        found = true;
        break;
      }
    } else {
      // If we fail to read the duration after the TID, break the loop
      duration = 0;
      break;
    }
  }

  fclose(file);
  return (found == true) ? true : writeRecord(filename, target_tid, 0);
}

extern "C" {
  int sceKernelTerminateProcess(int pid, int *ret);
}




void notify(bool show_watermark, const char *text, ...) {
  OrbisNotificationRequest req;
  (void)memset(&req, 0, sizeof(OrbisNotificationRequest));
  char buff[3075];

  va_list args{};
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

  etaHEN_log("Notify: %s\n", req.message);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

int get_ip_address(char *ip_address, size_t size)
{
	const hen_net_ip_status status = hen_net_get_ip_address(ip_address, size);

	if (status == HEN_NET_IP_DISCONNECTED || status == HEN_NET_IP_UNAVAILABLE) {
		etaHEN_log("Network is disconnected or unavailable.");
	}

	return status == HEN_NET_IP_OK ? 0 : -1;
}



void *Play_time_thread(void *args) noexcept {
  const char *filename = "/data/etaHEN/playtime.bin";
  std::string tid;
  uint64_t duration = 0;
  int appid;
  
  while (true) {
    if (!Get_Running_App_TID(tid, appid)) {
      continue;
    }
    
    etaHEN_log("getting duration for %s", tid.c_str());
    if (!getDurationForTID(filename, tid.c_str(), duration)) {
      continue;
    }
    
    etaHEN_log("got duration for %s: %llu", tid.c_str(), duration);
    duration++;
    if (!modifyRecordDuration(filename, tid.c_str(), duration)) {
      etaHEN_log("Failed to modify record duration for %s", tid.c_str());
      continue;
    }
    
    etaHEN_log("Record duration for %s changed to %llu", tid.c_str(), duration);
    sleep(59);
  }

  return nullptr;
}

bool isUserLoggedIn() {
  bool isLoggedIn = false;
  UserServiceLoginUserIdList userIdList;
  (void)memset(&userIdList, 0, sizeof(UserServiceLoginUserIdList));
  
  if (sceUserServiceGetLoginUserIdList(&userIdList) < 0) {
    return false;
  }

  for (int i = 0; i < 4; i++) {
    char username[500] = {0};
    int userid = userIdList.user_id[i];
    if (userid != -1) {
      int ret = sceUserServiceGetUserName(userid, &username[0], sizeof(username));
      etaHEN_log("sceUserServiceGetUserName returned %d", ret);
      if (ret == 0) {
        isLoggedIn = true;
        break;
      }
    }
  }
  
  sleep(5);
  return isLoggedIn;
}

pid_t find_pid(const char *name) {
  int mib[4] = {
    CTL_KERN,
    KERN_PROC,
    KERN_PROC_PROC,
    0
  };
  app_info_t appinfo;
  size_t buf_size;
  void *buf;

  int pid = -1;
  // determine size of query response
  if (sysctl(mib, 4, NULL, &buf_size, NULL, 0)) {
    etaHEN_log("sysctl failed: %s", strerror(errno));
    return -1;
  }

  // allocate memory for query response
  if (!(buf = malloc(buf_size))) {
    etaHEN_log("malloc failed %s", strerror(errno));
    return -1;
  }

  // query the kernel for proc info
  if (sysctl(mib, 4, buf, &buf_size, NULL, 0)) {
    etaHEN_log("sysctl failed: %s", strerror(errno));
    free(buf);
    return -1;
  }

  for (char *ptr = static_cast<char *>(buf); 
       ptr < (static_cast<char *>(buf) + buf_size);) {
    struct kinfo_proc *ki = reinterpret_cast<struct kinfo_proc *>(ptr);
    ptr += ki->ki_structsize;

    if (sceKernelGetAppInfo(ki->ki_pid, &appinfo)) {
      memset(&appinfo, 0, sizeof(appinfo));
    }

    if (strlen(ki->ki_comm) < 2)
      continue;

    if (strstr(ki->ki_comm, name) != NULL) {
      pid = ki->ki_pid;
      break;
    }
  }

  free(buf);
  return pid;
}

extern "C" {
#include <ps5/kernel.h>

int sceKernelGetAppInfo(pid_t pid, app_info_t *info);
int sceKernelGetProcessName(int pid, char *name);
}

namespace {

pthread_mutex_t jb_control_lock = PTHREAD_MUTEX_INITIALIZER;
std::atomic_bool jb_listener_enabled{true};
int jb_control_write_fd = -1;

/** Same authid etaHEN / Hijacker::jailbreak historically used. */
constexpr uint64_t kJbAuthId = 0x4801000000000013ull;
constexpr size_t kMaxRequestBytes = 4096;
constexpr int kProcResolveAttempts = 3;
constexpr useconds_t kProcResolveUsleep = 30 * 1000;
constexpr const char *kMountRoot = "/mnt";
constexpr const char *kSandboxRoot = "/mnt/sandbox";
constexpr const char *kJailbreakReqNames[] = {
    "etahen_jailbreak",
};

bool is_whitelisted_app(const std::string &tid,
                        const hen::AppJailbreakAllowlist &allowlist) {
  return hen::app_jailbreak::is_whitelisted(tid, allowlist);
}

int jb_read_uid(pid_t pid) {
  if (kernel_get_proc(pid) == 0) {
    return -1;
  }
  return static_cast<int>(kernel_get_ucred_uid(pid));
}

uint64_t jb_read_authid(pid_t pid) {
  if (kernel_get_proc(pid) == 0) {
    return 0;
  }
  return kernel_get_ucred_authid(pid);
}

/**
 * Full app jailbreak (uid0 + authid + caps + optional sandbox escape).
 * Uses ps5-payload-sdk kernel helpers so it tracks the FW symbols the HEN
 * already resolved into KERNEL_ADDRESS_*.
 */
bool jb_apply_privileges(pid_t pid, bool escape_sandbox) {
  static const uint8_t kFullCaps[16] = {
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  };

  const intptr_t kproc = kernel_get_proc(pid);
  if (kproc == 0) {
    etaHEN_log("[JB] kernel_get_proc(%d)=0 (ALLPROC=0x%lx rootvnode=0x%lx)",
             static_cast<int>(pid),
             static_cast<unsigned long>(KERNEL_ADDRESS_ALLPROC),
             static_cast<unsigned long>(KERNEL_ADDRESS_ROOTVNODE));
    return false;
  }

  if (kernel_set_ucred_uid(pid, 0) != 0) {
    etaHEN_log("[JB] kernel_set_ucred_uid failed pid=%d",
              static_cast<int>(pid));
    return false;
  }
  (void)kernel_set_ucred_ruid(pid, 0);
  (void)kernel_set_ucred_svuid(pid, 0);
  (void)kernel_set_ucred_rgid(pid, 0);

  /* cr_ngroups is not exposed by SDK helpers; its ucred offset is 0x10. */
  const intptr_t ucred = kernel_get_proc_ucred(pid);
  if (ucred) {
    const uint32_t ngroups = 0;
    (void)kernel_copyin(&ngroups, ucred + 0x10, sizeof(ngroups));
  }

  if (kernel_set_ucred_authid(pid, kJbAuthId) != 0) {
    etaHEN_log("[JB] kernel_set_ucred_authid failed pid=%d",
              static_cast<int>(pid));
    return false;
  }
  if (kernel_set_ucred_caps(pid, kFullCaps) != 0) {
    etaHEN_log("[JB] kernel_set_ucred_caps failed pid=%d",
              static_cast<int>(pid));
    return false;
  }

  /* sceAttr byte at ucred+0x83 = 0x80 enables ptrace. */
  uint8_t attrs[32] = {};
  if (kernel_get_ucred_attrs(pid, attrs) != 0) {
    etaHEN_log("[JB] kernel_get_ucred_attrs failed pid=%d",
              static_cast<int>(pid));
    return false;
  }
  attrs[3] = 0x80;
  if (kernel_set_ucred_attrs(pid, attrs) != 0) {
    etaHEN_log("[JB] kernel_set_ucred_attrs failed pid=%d",
              static_cast<int>(pid));
    return false;
  }

  if (escape_sandbox) {
    const intptr_t root = kernel_get_root_vnode();
    if (root == 0) {
      etaHEN_log("[JB] kernel_get_root_vnode()=0 - cannot escape sandbox");
      return false;
    }
    if (kernel_set_proc_rootdir(pid, root) != 0) {
      etaHEN_log("[JB] kernel_set_proc_rootdir failed pid=%d",
                static_cast<int>(pid));
      return false;
    }
    if (kernel_set_proc_jaildir(pid, root) != 0) {
      etaHEN_log("[JB] kernel_set_proc_jaildir failed pid=%d",
                static_cast<int>(pid));
      return false;
    }
  }

  return kernel_get_ucred_uid(pid) == 0;
}

bool path_is_directory(const std::string &path) {
  struct stat st {};
  return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool path_is_within(const std::string &path, const std::string &root) {
  return path == root ||
         (path.size() > root.size() &&
          path.compare(0, root.size(), root) == 0 &&
          path[root.size()] == '/');
}

enum class WatchKind {
  MountRoot,
  SandboxRoot,
  SlotDirectory,
  DownloadDirectory,
  RequestFile,
};

const char *watch_kind_name(WatchKind kind) {
  switch (kind) {
  case WatchKind::MountRoot:
    return "mount-root";
  case WatchKind::SandboxRoot:
    return "sandbox-root";
  case WatchKind::SlotDirectory:
    return "slot";
  case WatchKind::DownloadDirectory:
    return "download0";
  case WatchKind::RequestFile:
    return "request";
  }
  return "unknown";
}

struct VnodeWatch {
  int fd = -1;
  WatchKind kind = WatchKind::MountRoot;
  std::string path;
  std::string tid;
  std::string slot_path;
};

struct TrackedApp {
  uint32_t app_id = 0;
  std::set<pid_t> pids;
};

class JailbreakEventLoop {
public:
  explicit JailbreakEventLoop(int control_read_fd)
      : control_read_fd_(control_read_fd) {}

  ~JailbreakEventLoop() {
    close_vnode_watches();
    if (kq_ >= 0) {
      close(kq_);
    }
  }

  void run() {
    if (!rebuild()) {
      return;
    }

    struct kevent events[16];
    while (true) {
      const int count = kevent(kq_, nullptr, 0, events,
                               sizeof(events) / sizeof(events[0]), nullptr);
      if (count < 0) {
        if (errno == EINTR) {
          continue;
        }
        etaHEN_log("[JB] kevent wait failed: %s", strerror(errno));
        break;
      }

      for (int i = 0; i < count; ++i) {
        const struct kevent &event = events[i];
        if (event.filter == EVFILT_READ &&
            event.ident == static_cast<uintptr_t>(control_read_fd_)) {
          drain_control_pipe();
          /* Replacing kqueue invalidates every remaining event in this batch. */
          if (!rebuild()) {
            return;
          }
          break;
        }

        if (event.flags & EV_ERROR) {
          etaHEN_log("[JB] kqueue event error filter=%d ident=%lu error=%lld",
                    static_cast<int>(event.filter),
                    static_cast<unsigned long>(event.ident),
                    static_cast<long long>(event.data));
          continue;
        }

        if (event.filter == EVFILT_PROC) {
          handle_process_event(event);
        } else if (event.filter == EVFILT_VNODE) {
          handle_vnode_event(event);
        }
      }
    }
  }

private:
  bool install_control_watch(int kq) const {
    struct kevent event;
    EV_SET(&event, static_cast<uintptr_t>(control_read_fd_), EVFILT_READ,
           EV_ADD | EV_ENABLE | EV_CLEAR, 0, 0, nullptr);
    return kevent(kq, &event, 1, nullptr, 0, nullptr) == 0;
  }

  bool rebuild() {
    const int new_kq = kqueue();
    if (new_kq < 0) {
      etaHEN_log("[JB] kqueue create failed: %s", strerror(errno));
      return false;
    }
    if (!install_control_watch(new_kq)) {
      etaHEN_log("[JB] control-pipe watch failed: %s", strerror(errno));
      close(new_kq);
      return false;
    }

    close_vnode_watches();
    if (kq_ >= 0) {
      close(kq_);
    }
    kq_ = new_kq;
    syscore_pid_ = -1;
    pid_to_tid_.clear();
    active_apps_.clear();

    const bool enabled =
        jb_listener_enabled.load(std::memory_order_acquire);
    if (!enabled) {
      etaHEN_log("[JB] event listener idle (App jailbreak disabled)");
      return true;
    }

    syscore_pid_ = find_pid("SceSysCore.elf");
    if (syscore_pid_ <= 0) {
      etaHEN_log("[JB] cannot find SceSysCore.elf; lifecycle listener inactive");
      return true;
    }

    struct kevent event;
    EV_SET(&event, static_cast<uintptr_t>(syscore_pid_), EVFILT_PROC,
           EV_ADD | EV_ENABLE | EV_CLEAR,
           NOTE_FORK | NOTE_EXEC | NOTE_TRACK, 0, nullptr);
    if (kevent(kq_, &event, 1, nullptr, 0, nullptr) != 0) {
      etaHEN_log("[JB] cannot watch SceSysCore pid=%d: %s",
                static_cast<int>(syscore_pid_), strerror(errno));
      syscore_pid_ = -1;
      return true;
    }

    etaHEN_log("[JB] event listener active: SceSysCore pid=%d, "
             "fflags=NOTE_FORK|NOTE_EXEC|NOTE_TRACK, no polling/fallback",
             static_cast<int>(syscore_pid_));
    return true;
  }

  void drain_control_pipe() const {
    char buffer[64];
    while (read(control_read_fd_, buffer, sizeof(buffer)) > 0) {
    }
  }

  void handle_process_event(const struct kevent &event) {
    const pid_t pid = static_cast<pid_t>(event.ident);

    etaHEN_log("[JB][diag] proc event pid=%d fflags=0x%x data=%lld flags=0x%x",
             static_cast<int>(pid), event.fflags,
             static_cast<long long>(event.data), event.flags);

    if (event.fflags & NOTE_TRACKERR) {
      etaHEN_log("[JB][diag] NOTE_TRACKERR pid=%d parent=%lld; no fallback",
                static_cast<int>(pid), static_cast<long long>(event.data));
    }
    if (event.fflags & NOTE_EXEC) {
      inspect_app_process(pid, "exec");
    }
    if (event.fflags & NOTE_EXIT) {
      if (pid == syscore_pid_) {
        etaHEN_log("[JB] SceSysCore exited; lifecycle listener inactive");
        syscore_pid_ = -1;
      } else {
        remove_app_process(pid);
      }
    }
  }

bool Get_Running_App_TID(std::string &title_id) {
  char tid[255];
  
  int BigAppid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (BigAppid < 0) {
    return false;
  }
  (void)memset(tid, 0, sizeof tid);

  if (sceSystemServiceGetAppTitleId(BigAppid, &tid[0]) != 0) {
    return false;
  }

  title_id = std::string(tid);
  return true;
}
  void inspect_app_process(pid_t pid, const char *source) {
    if (pid <= 1 || pid_to_tid_.find(pid) != pid_to_tid_.end()) {
      return;
    }

    char process_name[64] = {};
    const int name_rc = sceKernelGetProcessName(pid, process_name);
    app_info_t info {};
    const int app_info_rc = sceKernelGetAppInfo(pid, &info);
    if (app_info_rc != 0) {
      etaHEN_log("[JB][diag] %s pid=%d name_rc=%d name='%s' "
               "GetAppInfo rc=%d errno=%d",
               source, static_cast<int>(pid), name_rc, process_name,
               app_info_rc, errno);
      return;
    }
    std::string tid;
    if(!Get_Running_App_TID(tid)) {
      etaHEN_log("[JB][diag] %s pid=%d name_rc=%d name='%s' "
               "Get_Running_App_TID failed",
               source, static_cast<int>(pid), name_rc, process_name);
      return;
    }

    const bool whitelisted =
        !tid.empty() &&
        is_whitelisted_app(tid, app_jailbreak_allowlist);
    etaHEN_log("[JB][diag] %s pid=%d name_rc=%d name='%s' appid=%u "
             "tid='%s' whitelist=%s",
             source, static_cast<int>(pid), name_rc, process_name, info.app_id,
             tid.c_str(),
             hen::app_jailbreak::whitelist_reason(
                 tid, app_jailbreak_allowlist));
    if (!whitelisted) {
      return;
    }

    struct kevent event;
    EV_SET(&event, static_cast<uintptr_t>(pid), EVFILT_PROC,
           EV_ADD | EV_ENABLE | EV_CLEAR, NOTE_EXIT, 0, nullptr);
    if (kevent(kq_, &event, 1, nullptr, 0, nullptr) != 0) {
      etaHEN_log("[JB] cannot watch exit pid=%d tid=%s: %s",
                static_cast<int>(pid), tid.c_str(), strerror(errno));
      return;
    }

    TrackedApp &app = active_apps_[tid];
    const bool first_process = app.pids.empty();
    app.app_id = info.app_id;
    app.pids.insert(pid);
    pid_to_tid_[pid] = tid;

    etaHEN_log("[JB] allowed App %s pid=%d tid=%s appid=%u whitelist=%s",
             source, static_cast<int>(pid), tid.c_str(), info.app_id,
             hen::app_jailbreak::whitelist_reason(
                 tid, app_jailbreak_allowlist));

    if (first_process) {
      ensure_sandbox_root_watch();
      discover_slots(tid);
    }
  }

  void remove_app_process(pid_t pid) {
    const auto pid_it = pid_to_tid_.find(pid);
    if (pid_it == pid_to_tid_.end()) {
      return;
    }
    const std::string tid = pid_it->second;
    pid_to_tid_.erase(pid_it);

    const auto app_it = active_apps_.find(tid);
    if (app_it == active_apps_.end()) {
      return;
    }
    app_it->second.pids.erase(pid);
    if (!app_it->second.pids.empty()) {
      return;
    }

    active_apps_.erase(app_it);
    remove_tid_watches(tid);
    etaHEN_log("[JB] allowed App exited tid=%s; sandbox watches removed",
             tid.c_str());
    if (active_apps_.empty()) {
      close_vnode_watches();
    }
  }

  bool add_vnode_watch(WatchKind kind, const std::string &path,
                       const std::string &tid = {},
                       const std::string &slot_path = {}) {
    if (path_to_fd_.find(path) != path_to_fd_.end()) {
      return true;
    }

    int flags = O_RDONLY | O_NONBLOCK;
    const bool is_directory = kind != WatchKind::RequestFile;
    if (is_directory) {
      flags |= O_DIRECTORY;
    }
    const int fd = open(path.c_str(), flags);
    if (fd < 0) {
      etaHEN_log("[JB][diag] open watcher failed kind=%s path=%s errno=%d (%s)",
                watch_kind_name(kind), path.c_str(), errno, strerror(errno));
      return false;
    }

    const uint32_t vnode_flags =
        is_directory
            ? NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE |
                  NOTE_RENAME | NOTE_REVOKE
            : NOTE_WRITE | NOTE_EXTEND | NOTE_CLOSE_WRITE | NOTE_DELETE |
                  NOTE_RENAME | NOTE_REVOKE;
    struct kevent event;
    EV_SET(&event, static_cast<uintptr_t>(fd), EVFILT_VNODE,
           EV_ADD | EV_ENABLE | EV_CLEAR, vnode_flags, 0, nullptr);
    if (kevent(kq_, &event, 1, nullptr, 0, nullptr) != 0) {
      etaHEN_log("[JB] cannot watch path=%s: %s", path.c_str(),
                strerror(errno));
      close(fd);
      return false;
    }

    vnode_watches_.emplace(
        fd, VnodeWatch{fd, kind, path, tid, slot_path});
    path_to_fd_.emplace(path, fd);
    etaHEN_log("[JB][diag] vnode watch added kind=%s fd=%d path=%s tid=%s",
             watch_kind_name(kind), fd, path.c_str(),
             tid.empty() ? "-" : tid.c_str());
    return true;
  }

  void remove_vnode_watch(int fd) {
    const auto it = vnode_watches_.find(fd);
    if (it == vnode_watches_.end()) {
      return;
    }
    path_to_fd_.erase(it->second.path);
    close(it->second.fd);
    vnode_watches_.erase(it);
  }

  void remove_watch_tree(const std::string &root) {
    std::vector<int> remove;
    for (const auto &entry : vnode_watches_) {
      if (path_is_within(entry.second.path, root)) {
        remove.push_back(entry.first);
      }
    }
    for (const int fd : remove) {
      remove_vnode_watch(fd);
    }
  }

  void remove_tid_watches(const std::string &tid) {
    std::vector<int> remove;
    for (const auto &entry : vnode_watches_) {
      if (entry.second.tid == tid) {
        remove.push_back(entry.first);
      }
    }
    for (const int fd : remove) {
      remove_vnode_watch(fd);
    }
  }

  void close_vnode_watches() {
    for (const auto &entry : vnode_watches_) {
      close(entry.second.fd);
    }
    vnode_watches_.clear();
    path_to_fd_.clear();
  }

  void ensure_sandbox_root_watch() {
    if (active_apps_.empty()) {
      return;
    }
    if (path_is_directory(kSandboxRoot)) {
      const auto mount_it = path_to_fd_.find(kMountRoot);
      if (mount_it != path_to_fd_.end()) {
        remove_vnode_watch(mount_it->second);
      }
      (void)add_vnode_watch(WatchKind::SandboxRoot, kSandboxRoot);
      return;
    }

    etaHEN_log("[JB][diag] sandbox root absent; watching %s", kMountRoot);
    remove_watch_tree(kSandboxRoot);
    if (!add_vnode_watch(WatchKind::MountRoot, kMountRoot)) {
      etaHEN_log("[JB] cannot watch %s while waiting for sandbox root: %s",
                kMountRoot, strerror(errno));
    }
  }

  void discover_all_slots() {
    ensure_sandbox_root_watch();
    if (path_to_fd_.find(kSandboxRoot) == path_to_fd_.end()) {
      return;
    }
    for (const auto &app : active_apps_) {
      discover_slots(app.first);
    }
  }

  void discover_slots(const std::string &tid) {
    if (active_apps_.find(tid) == active_apps_.end() ||
        !path_is_directory(kSandboxRoot)) {
      etaHEN_log("[JB][diag] slot discovery deferred tid=%s sandbox_root=%d",
               tid.c_str(), path_is_directory(kSandboxRoot) ? 1 : 0);
      return;
    }

    int found = 0;
    for (int slot = 0; slot <= 50; ++slot) {
      char suffix[5];
      snprintf(suffix, sizeof(suffix), "_%03d", slot);
      const std::string slot_path =
          std::string(kSandboxRoot) + "/" + tid + suffix;
      if (!path_is_directory(slot_path)) {
        continue;
      }
      ++found;
      etaHEN_log("[JB][diag] sandbox slot found tid=%s slot=%03d path=%s",
               tid.c_str(), slot, slot_path.c_str());
      (void)add_vnode_watch(WatchKind::SlotDirectory, slot_path, tid,
                            slot_path);
      ensure_download_watch(tid, slot_path);
    }
    etaHEN_log("[JB][diag] slot discovery complete tid=%s checked=51 found=%d",
             tid.c_str(), found);
  }

  void ensure_download_watch(const std::string &tid,
                             const std::string &slot_path) {
    if (active_apps_.find(tid) == active_apps_.end()) {
      return;
    }
    const std::string download_path = slot_path + "/download0";
    if (!path_is_directory(download_path)) {
      remove_watch_tree(download_path);
      return;
    }
    (void)add_vnode_watch(WatchKind::DownloadDirectory, download_path, tid,
                          slot_path);
    ensure_request_watches(tid, slot_path);
  }

  void ensure_request_watches(const std::string &tid,
                              const std::string &slot_path) {
    const std::string download_path = slot_path + "/download0";
    for (const char *name : kJailbreakReqNames) {
      const std::string request_path = download_path + "/" + name;
      if (path_to_fd_.find(request_path) != path_to_fd_.end()) {
        continue;
      }
      struct stat st {};
      if (stat(request_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        continue;
      }
      if (!add_vnode_watch(WatchKind::RequestFile, request_path, tid,
                           slot_path)) {
        continue;
      }
      const int request_fd = path_to_fd_[request_path];
      etaHEN_log("[JB] request file discovered: %s", request_path.c_str());
      if (process_request(request_fd, 0)) {
        remove_vnode_watch(request_fd);
      }
    }
  }

  void handle_vnode_event(const struct kevent &event) {
    const int fd = static_cast<int>(event.ident);
    const auto it = vnode_watches_.find(fd);
    if (it == vnode_watches_.end()) {
      return;
    }
    const VnodeWatch watch = it->second;
    const bool invalidated =
        (event.fflags & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE)) != 0;
    etaHEN_log("[JB][diag] vnode event kind=%s fd=%d fflags=0x%x path=%s",
             watch_kind_name(watch.kind), fd, event.fflags,
             watch.path.c_str());

    switch (watch.kind) {
    case WatchKind::MountRoot:
      ensure_sandbox_root_watch();
      if (path_is_directory(kSandboxRoot)) {
        discover_all_slots();
      }
      break;
    case WatchKind::SandboxRoot:
      if (invalidated) {
        remove_watch_tree(kSandboxRoot);
        ensure_sandbox_root_watch();
      } else {
        discover_all_slots();
      }
      break;
    case WatchKind::SlotDirectory:
      if (invalidated) {
        remove_watch_tree(watch.path);
        discover_slots(watch.tid);
      } else {
        ensure_download_watch(watch.tid, watch.slot_path);
      }
      break;
    case WatchKind::DownloadDirectory:
      if (invalidated) {
        remove_watch_tree(watch.path);
        ensure_download_watch(watch.tid, watch.slot_path);
      } else {
        ensure_request_watches(watch.tid, watch.slot_path);
      }
      break;
    case WatchKind::RequestFile:
      if (invalidated) {
        remove_vnode_watch(fd);
        ensure_request_watches(watch.tid, watch.slot_path);
      } else if (event.fflags &
                 (NOTE_WRITE | NOTE_EXTEND | NOTE_CLOSE_WRITE)) {
        if (process_request(fd, event.fflags)) {
          remove_vnode_watch(fd);
        }
      }
      break;
    }
  }

  bool read_request(int fd, std::string *body, bool *too_large) const {
    *too_large = false;
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
      return false;
    }
    if (static_cast<uint64_t>(st.st_size) > kMaxRequestBytes) {
      *too_large = true;
      return false;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
      return false;
    }

    body->assign(static_cast<size_t>(st.st_size), '\0');
    size_t offset = 0;
    while (offset < body->size()) {
      const ssize_t count =
          read(fd, body->data() + offset, body->size() - offset);
      if (count < 0 && errno == EINTR) {
        continue;
      }
      if (count <= 0) {
        return false;
      }
      offset += static_cast<size_t>(count);
    }
    return true;
  }

  pid_t parse_request_pid(const cJSON *root) const {
    const cJSON *value = hen_cjson::item(root, "PID");
    if (cJSON_IsNumber(value)) {
      if (value->valuedouble != static_cast<double>(value->valueint) ||
          value->valueint <= 1) {
        return -1;
      }
      return static_cast<pid_t>(value->valueint);
    }
    if (!cJSON_IsString(value) || value->valuestring == nullptr) {
      return -1;
    }

    errno = 0;
    char *end = nullptr;
    const long parsed = strtol(value->valuestring, &end, 10);
    if (errno != 0 || end == value->valuestring || *end != '\0' ||
        parsed <= 1 || parsed > INT_MAX) {
      return -1;
    }
    return static_cast<pid_t>(parsed);
  }

  bool clear_request(const std::string &path) const {
    if (unlink(path.c_str()) != 0 && errno != ENOENT) {
      etaHEN_log("[JB] unlink request failed path=%s: %s", path.c_str(),
                strerror(errno));
      return false;
    } else {
      etaHEN_log("[JB] cleared request file %s", path.c_str());
    }
    return true;
  }

  bool process_request(int fd, uint32_t event_flags) {
    const auto watch_it = vnode_watches_.find(fd);
    if (watch_it == vnode_watches_.end()) {
      return false;
    }
    const std::string path = watch_it->second.path;
    const std::string tid = watch_it->second.tid;

    std::string body;
    bool too_large = false;
    if (!read_request(fd, &body, &too_large)) {
      if (too_large) {
        etaHEN_log("[JB] request exceeds %lu bytes: %s",
                  static_cast<unsigned long>(kMaxRequestBytes), path.c_str());
        return clear_request(path);
      }
      return false;
    }

    hen_cjson::Root json(body);
    if (!json) {
      if (event_flags & NOTE_CLOSE_WRITE) {
        etaHEN_log("[JB] incomplete/invalid request JSON retained for retry: %s",
                  path.c_str());
      }
      return false;
    }

    const pid_t target_pid = parse_request_pid(json.get());
    if (target_pid <= 1) {
      etaHEN_log("[JB] invalid or missing PID in request: %s", path.c_str());
      return clear_request(path);
    }

    
    if (!jb_listener_enabled.load(std::memory_order_acquire) ||
        active_apps_.find(tid) == active_apps_.end() ||
        !is_whitelisted_app(tid, app_jailbreak_allowlist)) {
      etaHEN_log("[JB] request deferred because App jailbreak is inactive: %s",
               path.c_str());
      return false;
    }

    if (!isProcessAlive(target_pid)) {
      etaHEN_log("[JB] pid=%d is dead; clearing stale request %s",
                static_cast<int>(target_pid), path.c_str());
      return clear_request(path);
    }
    if (KERNEL_ADDRESS_ALLPROC == 0) {
      etaHEN_log("[JB] KERNEL_ADDRESS_ALLPROC=0; clearing request %s",
                path.c_str());
      return clear_request(path);
    }

    const int uid_before = jb_read_uid(target_pid);
    const uint64_t auth_before = jb_read_authid(target_pid);
    etaHEN_log("[JB] request pid=%d tid=%s pre-jb uid=%d authid=0x%llx",
             static_cast<int>(target_pid), tid.c_str(), uid_before,
             static_cast<unsigned long long>(auth_before));

    bool ok = false;
    for (int attempt = 1; attempt <= kProcResolveAttempts && !ok; ++attempt) {
      if (kernel_get_proc(target_pid) == 0) {
        etaHEN_log("[JB] kernel_get_proc(%d)=0 attempt=%d/%d",
                 static_cast<int>(target_pid), attempt, kProcResolveAttempts);
        if (!isProcessAlive(target_pid)) {
          break;
        }
        if (attempt < kProcResolveAttempts) {
          usleep(kProcResolveUsleep);
        }
        continue;
      }
      if (!jb_listener_enabled.load(std::memory_order_acquire)) {
        etaHEN_log("[JB] listener disabled before privilege apply; deferring %s",
                 path.c_str());
        return false;
      }
      ok = jb_apply_privileges(target_pid, /*escape_sandbox=*/true);
      break;
    }

    const int uid_after = jb_read_uid(target_pid);
    const uint64_t auth_after = jb_read_authid(target_pid);
    etaHEN_log("[JB] post-jb pid=%d uid=%d (was %d) authid=0x%llx "
             "(was 0x%llx) ok=%d",
             static_cast<int>(target_pid), uid_after, uid_before,
             static_cast<unsigned long long>(auth_after),
             static_cast<unsigned long long>(auth_before), ok ? 1 : 0);

    if (ok && uid_after == 0) {
      if (g_settings.snapshot().debug_app_jb_msg) {
        notify(true, "App (PID %i) has been granted a jailbreak",
                     static_cast<int>(target_pid));
      }
      etaHEN_log("[JB] OK: pid=%d tid=%s fully jailbroken",
               static_cast<int>(target_pid), tid.c_str());
    } else {
      etaHEN_log("[JB] FAIL: privilege apply did not stick for pid=%d uid=%d",
                static_cast<int>(target_pid), uid_after);
    }

    return clear_request(path);
  }

  int control_read_fd_ = -1;
  int kq_ = -1;
  pid_t syscore_pid_ = -1;
  std::map<int, VnodeWatch> vnode_watches_;
  std::map<std::string, int> path_to_fd_;
  std::map<pid_t, std::string> pid_to_tid_;
  std::map<std::string, TrackedApp> active_apps_;
};

bool set_nonblocking_close_on_exec(int fd) {
  const int status_flags = fcntl(fd, F_GETFL, 0);
  const int descriptor_flags = fcntl(fd, F_GETFD, 0);
  return status_flags >= 0 && descriptor_flags >= 0 &&
         fcntl(fd, F_SETFL, status_flags | O_NONBLOCK) == 0 &&
         fcntl(fd, F_SETFD, descriptor_flags | FD_CLOEXEC) == 0;
}

} // namespace


void *fifo_thread(void *args) {
  (void)args;
  int control_pipe[2] = {-1, -1};
  if (pipe(control_pipe) != 0 ||
      !set_nonblocking_close_on_exec(control_pipe[0]) ||
      !set_nonblocking_close_on_exec(control_pipe[1])) {
    etaHEN_log("[JB] control pipe setup failed: %s", strerror(errno));
    if (control_pipe[0] >= 0) {
      close(control_pipe[0]);
    }
    if (control_pipe[1] >= 0) {
      close(control_pipe[1]);
    }
    return nullptr;
  }

  pthread_mutex_lock(&jb_control_lock);
  jb_control_write_fd = control_pipe[1];
  pthread_mutex_unlock(&jb_control_lock);

  etaHEN_log("[JB] worker started (SceSysCore lifecycle + sandbox vnode events)");
  etaHEN_log("[JB] kernel symbols: ALLPROC=0x%lx ROOTVNODE=0x%lx",
           static_cast<unsigned long>(KERNEL_ADDRESS_ALLPROC),
           static_cast<unsigned long>(KERNEL_ADDRESS_ROOTVNODE));

  {
    JailbreakEventLoop loop(control_pipe[0]);
    loop.run();
  }

  pthread_mutex_lock(&jb_control_lock);
  if (jb_control_write_fd == control_pipe[1]) {
    jb_control_write_fd = -1;
  }
  close(control_pipe[1]);
  pthread_mutex_unlock(&jb_control_lock);
  close(control_pipe[0]);

  etaHEN_log("[JB] event listener worker stopped");
  return nullptr;
}

void LoadSettings();
extern bool is_800;
bool set_fan_threshold(int THRESHOLDTEMP);
void *recovery_and_dumper_thr(void *args) noexcept {
  std::string tid, sandbox_dir_base;
  int retries = 0;

#define MAX_RETIRES 5
  uint8_t* util_elf = nullptr;

  while (true) {
      std::string sandbox_dir;
      // restart the util services daemon if it crashes or exits
      if (find_pid("etaHEN Utility") < 0 && retries != MAX_RETIRES) {
          if (retries == 0 || !util_elf) {
              notify(true, "etaHEN Utility is not running, restarting...");
              if (!Open_Utility_Elf("/data/etaHEN/daemons/util.elf", &util_elf)) {
                  if (++retries >= MAX_RETIRES){
                      notify(true, "Failed to open etaHEN Utility, please resend the payload or restart the console");
                      free(util_elf), util_elf = nullptr;
                      continue;
                  }
                  continue;
              }
          }

          if (elfldr_spawn("/", STDOUT_FILENO, util_elf, "etaHEN Utility Daemon") >= 0) {
              etaHEN_log("  Launched!");
              notify(true, "etaHEN Utility services successfully restarted");
              free(util_elf), util_elf = nullptr;
              retries = 0;
          }
          else {
              etaHEN_log("failed to launch utility daemon, retry: %d", retries);

              if (++retries >= MAX_RETIRES) {
                  notify(true, "etaHEN Utility services failed to restart, please resend the payload or restart the console");
                  free(util_elf), util_elf = nullptr;
                  continue;
              }
          }
      }

    pthread_mutex_lock(&jb_lock);

    {
       const hen::Settings fan_cfg = g_settings.snapshot();
       if (fan_cfg.enable_fan_speed)
          set_fan_threshold(fan_cfg.fan_threshold);
    }

    int bappid;
    if (!Get_Running_App_TID(tid, bappid)) {
      pthread_mutex_unlock(&jb_lock);
      continue;
    }

    if (is_dumper_enabled) {
      if (strstr(tid.c_str(), "ITEM00001") != 0) {
        pthread_mutex_unlock(&jb_lock);
        continue;
      }
      
      sandbox_dir = "/mnt/sandbox/pfsmnt/" + tid + "-app0/";
      while (!if_exists(sandbox_dir.c_str())) {
        puts("waiting for Game filesystem ...");
        sleep(1);
      }

      etaHEN_log("Game filesystem mounted @ %s", sandbox_dir.c_str());

      int id = 0;
      uint32_t res = sceUserServiceGetForegroundUser(&id);
      if (res != 0) {
        printf("sceUserServiceGetForegroundUser failed: 0x%x\n", res);
        pthread_mutex_unlock(&jb_lock);
        continue;
      }
      etaHEN_log("[LA] user id %u", id);

      // the thread will clean this up
      Flag flag = Flag_None;
      LncAppParam param{sizeof(LncAppParam), id, 0, 0, flag};
      char buffer[255];
      snprintf(buffer, sizeof(buffer), "%d", dump_opt);
      const char *argv[5] = {dump_title.c_str(), dump_path.c_str(), tid.c_str(), &buffer[0], nullptr};

      dumping_tid = tid;
      // LAUNCH THE DUMP UTIL WITH ARGS FROM ITEMZFLOW
      int err = sceLncUtilLaunchApp("DUMP00000", argv, &param);
      if (0 < err) {
        etaHEN_log("sceLncUtilLaunchApp returned 0x%x", (uint32_t)err);
      }
      is_dumper_enabled = false;
    }

    pthread_mutex_unlock(&jb_lock);
  }

  return nullptr;
}
