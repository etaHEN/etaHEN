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

#include "kstuff_pause.hpp"
#include <hen/settings.hpp>
#include <hen/system_tmp.h>
#include <atomic>
#include "HookedFuncs.hpp"
#include "RemotePlay.h"
#include "Detour.h"
#include "ipc.hpp"
#include <climits>
#include <msg.hpp>
#include <pthread.h>
#include <sys/_pthreadtypes.h>
#include <sys/signal.h>
#include <sys/stat.h>
#include <fstream>
#include <unistd.h>
//#include <util.hpp>
#include <vector>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
extern "C"{
#include <ps5/kernel.h>

long pt_call3(pid_t pid, intptr_t addr,
              uint64_t a1, uint64_t a2, uint64_t a3,
              uint64_t a4, uint64_t a5, uint64_t a6);
}

#include <hen/pt.h>
#include <unordered_set>
#include <dirent.h>
#include <algorithm>
#include <string>


extern bool is_6xx, is_3xx;
/* ================================= ORIG HOOKED MONO FUNCS ============================================= */
int (*oOnPress)(MonoObject* Instance, MonoObject* element, MonoObject* e) = nullptr;
int (*oOnPreCreate)(MonoObject* Instance, MonoObject* element) = nullptr;
MonoString* (*CxmlUri)(MonoObject* obj, MonoString* uri) = nullptr;
uint64_t(*GetManifestResourceStream_Original)(uint64_t inst, MonoString* FileName) = nullptr;
uint64_t(*GetManifestResourceInternal_Orig)(MonoObject* instance, MonoString* name, int* size, MonoObject& module) = nullptr;
void (*UpdateImposeStatusFlag_Orig)(MonoObject* Instance, MonoObject* a) = nullptr;
bool (*CheckRemotePlayRestriction_Orig)(MonoObject* instance) = nullptr;
GamePadData (*GetData)(int deviceIndex) = nullptr;
void (*ReactNavigatorManager_UpdateNavigationState_Orig)(MonoObject* instance, MonoObject* state) = nullptr;

int (*GetHwSerialNumber)(MonoArray* serial) = nullptr;
int (*GetHwModelName)(MonoArray* serial) = nullptr;
int (*PupExpirationGetStatus)(PupStatus& status, uint32_t& time) = nullptr;
MonoString* (*getIpMacHost)(uint64_t inst, SceNetIfName name) = nullptr;
bool (*boot_orig)(MonoString* uri, int opt, MonoString* titleIdForBootAction) = nullptr;
void (*OnShareButton_orig)(MonoObject* data) = nullptr;
bool (*boot_orig_2)(MonoString* uri, int opt) = nullptr;

void (*CaptureScreen_orig_old)(MonoObject * inst, int userId, long deviceId, int capType, MonoObject* capacityInfo) = nullptr;
void (*CaptureScreen_orig_new)(MonoObject * inst, int userId, long deviceId, int capType, MonoString* format, MonoObject* capacityInfo) = nullptr;
void(*CallDecrypt_orig)(unsigned char* bundleData, int bundleOffset, int bundleSize, int* payloadOffset, int* realPayloadSize) = nullptr;

void (*createJson)(MonoObject*, MonoObject* array, MonoString* id, MonoString* label, MonoString* actionUrl, MonoString* actionId, MonoString* messageId, MonoObject* subMenu, bool enable) = nullptr;

int (*__sys_regmgr_call)(long, long, int*, int*, long) = nullptr;

MonoString *(*oGetString)(MonoObject *Instance, MonoString *str) = nullptr;
int (*LaunchApp_orig)(MonoString* titleId, uint64_t* args, int argsSize, LaunchAppParam *param) = nullptr;

// Store original function pointer
DecryptRnpsBundle_t DecryptRnpsBundle = NULL;



/* ================================= HOOKED GLOBAL VARS ============================================= */
MonoClass* MemoryStream_IO = nullptr;

/*
      <list id="id_activate_dumper" title="Activate Itemzflow Game Dumper"  confirm="The Game Dumper has been activated and will automatically dump the next Game Launched (decryption not included)" confirm_phrase="OK" >
        <list_item id="id_dump_all" title="Dump Based Game + Patch" value="0"/>
        <list_item id="id_dump_base" title="Dump Base Game Only" value="1"/>
        <list_item id="id_dump_patch" title="Dump Game Patch Only" value="2"/>
        <list_item id="id_fuck_uu" title="Placeholder" value="90"/>
      </list>


            <toggle_switch id="id_ps5debug_service" title="PS5Debug (Dizz)" second_title="PS5Debug on Port 9027 (Requires Dizz's PS5Debug Plugin)" value="0"/>

*/
std::atomic_bool install_thread_in_progress(false);
std::atomic_bool cheat_action_in_progress(false);
std::atomic_bool download_kstuff_thread_in_progress(false);

static std::string current_menu_tid;
int usbpath();
#define MAX_CHEATS 256

bool is_plugin = false;
bool is_su_menu = false;
bool is_custom_pkg = false;
bool is_debug_settings = false;
bool is_cheats = false;
bool is_auto_plugin = false;
bool is_app_plugin = false;
bool is_tk_menu = false;
bool is_remote_play = false;
bool is_hb_loader = false;
bool is_plapps = false;
bool cheats_shortcut_activated = false;
bool cheats_shortcut_activated_not_open = false;
bool game_shortcut_activated = false;
bool game_shortcut_activated_media = false;

void (*DebugSettings_GetModel_Orig)(MonoObject* instance, MonoObject* param, MonoObject* promise) = nullptr;

extern int cheatEnabledMap[MAX_CHEATS]; // holds the current activated/deactivated cheats, used for onPreCreateHook
std::string currentCheatTID; // holds current title ID being cheated, this is used to reset the map above

static constexpr auto kLegacyNavDebounce = std::chrono::milliseconds(750);
static std::chrono::steady_clock::time_point g_last_legacy_nav{};

static bool within_legacy_nav_debounce() {
  const auto now = std::chrono::steady_clock::now();
  if (g_last_legacy_nav.time_since_epoch().count() != 0 &&
      (now - g_last_legacy_nav) < kLegacyNavDebounce) {
    return true;
  }
  g_last_legacy_nav = now;
  return false;
}

namespace {

hen::debug_settings_route::DebugSettingsRoutePolicy g_debug_settings_route;

} // namespace

void shellui_configure_debug_settings_route(uint32_t system_version) {
  g_debug_settings_route =
      hen::debug_settings_route::DebugSettingsRoutePolicy::for_system_version(
          system_version);
}

bool shellui_debug_settings_uses_old_route(void) {
  return g_debug_settings_route.uses_old_route();
}

const char *shellui_debug_settings_toolbox_uri(void) {
  return g_debug_settings_route.toolbox_uri(
      hen::debug_settings_route::UriKind::WithMode);
}

const char *shellui_debug_settings_toolbox_uri_simple(void) {
  return g_debug_settings_route.toolbox_uri(
      hen::debug_settings_route::UriKind::Simple);
}

std::string shellui_rewrite_debug_settings_route(const std::string &uri) {
  return g_debug_settings_route.rewrite(uri);
}

static void clear_legacy_nav_debounce(const char *why) {
  g_last_legacy_nav = {};
  shellui_log("[DBG-NAV] debounce cleared (%s)", why);
}


void RemoveGameWidget(RemoveWidget widget) {

    // Helper lambda to remove widgets by name
    auto removeWidgets = [](const std::vector<const char*>& widgetNames) {
        MonoClass* widgetClass = mono_class_from_name(pui_img, "Sce.PlayStation.PUI.UI2", "Widget");
        MonoObject* rootWidget = Get_Property<MonoObject*>(pui_img, "Sce.PlayStation.PUI.UI2", "Scene", Game, "RootWidget");
        for (const char* name : widgetNames) {
            MonoObject* child = Invoke<MonoObject*>(pui_img, widgetClass, rootWidget, "FindWidgetByName", mono_string_new(Root_Domain, name));
            if (child) {
                Invoke<void>(pui_img, widgetClass, child, "RemoveFromParent");
            }
        }
    };

    switch (widget) {
    case REMOVE_GPU_OVERLAY:
        removeWidgets({ "id_gpu_temp_value", "id_gpu_usage_value", "id_gpu_label" });
        break;
    case REMOVE_CPU_OVERLAY:
        removeWidgets({ "id_cpu_label", "id_cpu_temp_value", "id_cpu_usage_value" });
        break;
    case REMOVE_RAM_OVERLAY:
        removeWidgets({ "id_ram_label", "id_ram_value" });
        break;
    case REMOVE_FPS_OVERLAY:
        removeWidgets({ "id_fps_label", "id_fps_value" });
        break;
    case REMOVE_IP_OVERLAY:
		removeWidgets({ "id_ip_label", "id_ip_value" });
		break;
    case REMOVE_ALL_OVERLAYS:
        removeWidgets({ "id_gpu_temp_value", "id_gpu_usage_value", "id_gpu_label",
                        "id_cpu_label", "id_cpu_temp_value", "id_cpu_usage_value",
                        "id_ram_label", "id_ram_value",
                        "id_fps_label", "id_fps_value", 
                        "id_ip_label", "id_ip_value" });
		break;
    case REMOVE_KSTUFF_DISABLED:
		removeWidgets({ "id_kstuff_disabled_label" });
		break;
    }
}

void CreateGameWidget(CreateWidget widget) {
    MonoObject* font = CreateUIFont(22, 0, 0);
    MonoObject* rootWidget = Get_Property<MonoObject*>(pui_img, "Sce.PlayStation.PUI.UI2", "Scene", Game, "RootWidget");

    std::vector<WidgetConfig> configs;

    switch (widget) {
    case CREATE_GPU_OVERLAY:
        configs = {
            {"id_gpu_label", global_conf.overlay_gpu_x, global_conf.overlay_gpu_y, "GPU", 1, 0.0f, 1.0f, 0.0f, 1.0f},        // Green + Bold
            {"id_gpu_temp_value", global_conf.overlay_gpu_x + 70.0f, global_conf.overlay_gpu_y, "--C", 0, 1.0f, 0.6f, 0.0f, 1.0f},   // Orange
            {"id_gpu_usage_value", global_conf.overlay_gpu_x + 115.0f, global_conf.overlay_gpu_y, "--%", 0, 1.0f, 0.6f, 0.0f, 1.0f}  // Orange
        };
        break;

    case CREATE_CPU_OVERLAY:
        configs = {
            {"id_cpu_label", global_conf.overlay_cpu_x, global_conf.overlay_cpu_y, "CPU", 1, 0.0f, 1.0f, 1.0f, 1.0f},        // Cyan + Bold
            {"id_cpu_temp_value", global_conf.overlay_cpu_x + 70.0f, global_conf.overlay_cpu_y, "--C", 0, 1.0f, 0.6f, 0.0f, 1.0f},   // Orange
            {"id_cpu_usage_value", global_conf.overlay_cpu_x + 115.0f, global_conf.overlay_cpu_y, "--%", 0, 1.0f, 0.6f, 0.0f, 1.0f}  // Orange
        };
        break;

    case CREATE_RAM_OVERLAY:
        configs = {
            {"id_ram_label", global_conf.overlay_ram_x, global_conf.overlay_ram_y, "RAM", 1, 0.0f, 1.0f, 1.0f, 1.0f},        // Cyan + Bold
            {"id_ram_value", global_conf.overlay_ram_x + 70.0f, global_conf.overlay_ram_y, "----- MB", 0, 1.0f, 0.6f, 0.0f, 1.0f}    // Orange
        };
        break;

    case CREATE_FPS_OVERLAY:
        configs = {
            {"id_fps_label", global_conf.overlay_fps_x, global_conf.overlay_fps_y, "FPS:", 1, 1.0f, 0.0f, 1.0f, 1.0f},       // Magenta + Bold
            {"id_fps_value", global_conf.overlay_fps_x + 70.0f, global_conf.overlay_fps_y, "--- FPS", 0, 1.0f, 1.0f, 1.0f, 1.0f}     // White
        };
        break;
    case CREATE_IP_OVERLAY:
		configs = {
           { "id_ip_label", global_conf.overlay_ip_x, global_conf.overlay_ip_y, "PS5 IP:", 1, 0.0f, 1.0f, 0.0f, 1.0f},       // Green + Bold
		   { "id_ip_value", global_conf.overlay_ip_x + 70.0f, global_conf.overlay_ip_y, "---.---.---.---", 0, 1.0f, 1.0f, 1.0f, 1.0f }     // White
	     };
	     break;
    case CREATE_ALL_OVERLAYS:
        configs = {
            // GPU Overlay
            {"id_gpu_label", global_conf.overlay_gpu_x, global_conf.overlay_gpu_y, "GPU", 1, 0.0f, 1.0f, 0.0f, 1.0f},        // Green + Bold
            {"id_gpu_temp_value", global_conf.overlay_gpu_x + 70.0f, global_conf.overlay_gpu_y, "--C", 0, 1.0f, 0.6f, 0.0f, 1.0f},   // Orange
            {"id_gpu_usage_value", global_conf.overlay_gpu_x + 115.0f, global_conf.overlay_gpu_y, "--%", 0, 1.0f, 0.6f, 0.0f, 1.0f},  // Orange
            // CPU Overlay
            {"id_cpu_label", global_conf.overlay_cpu_x, global_conf.overlay_cpu_y, "CPU", 1, 0.0f, 1.0f, 1.0f, 1.0f},        // Cyan + Bold
            {"id_cpu_temp_value", global_conf.overlay_cpu_x + 70.0f, global_conf.overlay_cpu_y, "--C", 0, 1.0f, 0.6f, 0.0f, 1.0f},   // Orange
            {"id_cpu_usage_value", global_conf.overlay_cpu_x + 115.0f, global_conf.overlay_cpu_y, "--%", 0, 1.0f, 0.6f, 0.0f, 1.0f},  // Orange
            // RAM Overlay
            {"id_ram_label", global_conf.overlay_ram_x, global_conf.overlay_ram_y, "RAM", 1, 0.0f, 1.0f, 1.0f, 1.0f},        // Cyan + Bold
            {"id_ram_value", global_conf.overlay_ram_x + 70.0f, global_conf.overlay_ram_y, "----- MB", 0, 1.0f, 0.6f, 0.0f, 1.0f},    // Orange
            // FPS Overlay
			{"id_fps_label", global_conf.overlay_fps_x, global_conf.overlay_fps_y, "FPS:", 1, 1.0f, 0.0f, 1.0f, 1.0f},       // Magenta + Bold
            {"id_fps_value", global_conf.overlay_fps_x + 70.0f, global_conf.overlay_fps_y, "--- FPS", 0, 1.0f, 1.0f, 1.0f, 1.0f},     // White

            { "id_ip_label", global_conf.overlay_ip_x, global_conf.overlay_ip_y, "IP:", 1, 0.0f, 1.0f, 0.0f, 1.0f },       // Green + Bold
            { "id_ip_value", global_conf.overlay_ip_x + 70.0f, global_conf.overlay_ip_y, "---.---.---.---", 0, 1.0f, 1.0f, 1.0f, 1.0f }     // White
		};
        break;
      case CREATE_KSTUFF_DISABLED:
          configs = {
             {"id_kstuff_disabled_label", 850.0f, 20.0f, "KStuff is Disabled via Shortcut", 1, 1.0f, 0.0f, 0.0f, 1.0f} // Red + Bold
          };
		break;
}



    // Create and append all widgets
    for (const auto& config : configs) {
        MonoObject* label = CreateLabel(config.id, config.x, config.y, config.text, font,
            config.bold, 0, config.r, config.g, config.b, config.a);
        Widget_Append_Child(rootWidget, label);
    }
}

extern "C"{
int sceShellCoreUtilIsUsbMassStorageMounted(int num);
int sceNetCtlGetInfo(int number,  SceNetCtlInfo *info);
int sceNetSend(int sockfd, const void *buf, size_t len, int flags);
}

MonoString *GetString_Hook(MonoObject *Instance, MonoString *str) {
    if (!str || !Instance) {
      shellui_log("GetString_Hook: Invalid Parameters");
      return nullptr;
    }
    std::string resourceName = Mono_to_String(str);
    shellui_log("Resource Name: %s", resourceName.c_str());
    if (resourceName == "msg_options") {
      return mono_string_new(Root_Domain, "PKG Installer Options");
    } else if (resourceName == "msg_installing") {
      return mono_string_new(Root_Domain,
                             "etaHEN is currently installing the selected PKG");
    } else if (resourceName == "msg_yes") {
      return mono_string_new(Root_Domain, "Yes");
    } else if (resourceName == "msg_no") {
      return mono_string_new(Root_Domain, "No");
    } else if (resourceName == "msg_sort") {
      return mono_string_new(Root_Domain, "etaHEN PKG Sort");
    } else if (resourceName == "msg_sort_name_az") {
      return mono_string_new(Root_Domain, "Name (A-Z)");
    } else if (resourceName == "msg_sort_name_za") {
      return mono_string_new(Root_Domain, "Name (Z-A)");
    } else if (resourceName == "msg_updated") {
      return mono_string_new(Root_Domain, "Updated");
    } else if (resourceName == "msg_wait") {
      return mono_string_new(Root_Domain, "Please wait...");
    }
    else if (resourceName == "msg_ok"){
      return mono_string_new(Root_Domain, "OK");
    }
    else if (resourceName == "msg_cancel_vb"){
        return mono_string_new(Root_Domain, "Cancel");
    }
    //else if (resourceName == "msg_deselect_all") {
   //   return mono_string_new(Root_Domain, "Deselect All"); // IDK WHY BUT ONLY 1 CAN BE ACTIVE OR SHELLUI CRASHES
  //  }
    else if (resourceName == "msg_select_all") {
      return mono_string_new(Root_Domain, "Select All");
    }
    
    return oGetString(Instance, str);
  }
  

bool if_exists(const char* path) {
	struct stat buffer;
	return (stat(path, &buffer) == 0);
}

#include <hen/net.h>
#include <ps5/net_ctl.h>

int get_ip_address(char *ip_address, size_t size)
{
	const hen_net_ip_status status = hen_net_get_ip_address(ip_address, size);

	if (status == HEN_NET_IP_DISCONNECTED || status == HEN_NET_IP_UNAVAILABLE) {
		shellui_log("get_ip_address: Network is disconnected or unavailable");
	}

	return status == HEN_NET_IP_OK ? 0 : -1;
}


void patch_bundle_strings(unsigned char* buffer, int* size_ptr, int actual_size) {
  if (!buffer || !size_ptr) {
      return;
  }
  #if 0
  // Replace "Debug Settings" with "etaHEN Toolbox"
  int count = replace_all(buffer, size_ptr, actual_size, "Debug Settings", "etaHEN Toolbox");
#if SHELL_DEBUG == 1
  if (count > 0) {
      shellui_log("patch_bundle_strings: Replaced %d occurrences of 'Debug Settings' with 'etaHEN Toolbox'", count);
  } else {
      shellui_log("patch_bundle_strings: No occurrences of 'Debug Settings' found");
  }
#else
  (void)count;
#endif
#endif
  
  // Replace "icon_setting" with "etahen_sicon"
  replace_all(buffer, size_ptr, actual_size, "icon_setting", "etahen_sicon");
}

void ShellHexDump(const void *data, size_t size);

int ioctl_hook(int fd, unsigned long request, void *argp) {
  const int IOCTL_SYSCALL = 0x36;
  const unsigned long  DECRYPT_RNPS_BUNDLE = 0xC0105203; // RNPS request code for ioctl

  int ret = __syscall(IOCTL_SYSCALL, fd, request, argp);
  if ( ret == 0 && request == DECRYPT_RNPS_BUNDLE) {
      ioctl_C0105203_args *args = (ioctl_C0105203_args *)argp;
#if SHELL_DEBUG == 1
      shellui_log("ioctl_hook called with fd: %d, request: 0x%lX, argp: %p", fd, request, argp);
#endif
      if (!args || !args->buffer || args->size <= 0) {
#if SHELL_DEBUG == 1
          shellui_log("homeui_top_nav_patch: ioctl RNPS args invalid");
#endif
          return ret;
      }
#if SHELL_DEBUG == 1
      const unsigned char *p = (const unsigned char *)args->buffer;
      const unsigned char b0 = args->size > 0 ? p[0] : 0;
      const unsigned char b1 = args->size > 1 ? p[1] : 0;
      const unsigned char b2 = args->size > 2 ? p[2] : 0;
      const unsigned char b3 = args->size > 3 ? p[3] : 0;
      shellui_log("homeui_top_nav_patch: ioctl RNPS buffer=%p size=%d "
                  "head=%02x %02x %02x %02x",
                  args->buffer, args->size, b0, b1, b2, b3);
#endif
      unsigned char *buffer = static_cast<unsigned char *>(args->buffer);
      patch_settings_bundle(buffer, args->size);
      patch_homeui_top_nav(buffer, &args->size, args->size);
      patch_bundle_strings((unsigned char*)args->buffer, &args->size, args->size);
  }
  return ret;
}

void CallDecrypt(unsigned char* bundleData, int bundleOffset, int bundleSize, int* payloadOffset, int* realPayloadSize) {
#if SHELL_DEBUG == 1
  shellui_log("CallDecrypt: bundleData: %p, bundleOffset: %d, bundleSize: %d, payloadOffset: %p, realPayloadSize: %p", 
      bundleData, bundleOffset, bundleSize, payloadOffset, realPayloadSize);
#endif
  
  if (!bundleData || !payloadOffset || !realPayloadSize) {
#if SHELL_DEBUG == 1
      shellui_log("CallDecrypt: Invalid Parameters");
#endif
      return;
  }
  
  CallDecrypt_orig(bundleData, bundleOffset, bundleSize, payloadOffset, realPayloadSize);
  patch_bundle_strings(bundleData, realPayloadSize, *realPayloadSize);
}



void pause_resume_kstuff(KstuffPauseStatus opt, bool notify_user)
{
  intptr_t sysentvec = 0;
  intptr_t sysentvec_ps4 = 0;
  bool success = false;
  switch(kernel_get_fw_version() & 0xffff0000) {
  case 0x1000000:
  case 0x1010000:
  case 0x1020000:
  case 0x1050000:
  case 0x1100000:
  case 0x1110000:
  case 0x1120000:
  case 0x1130000:
  case 0x1140000:
  case 0x2000000:
  case 0x2200000:
  case 0x2250000:
  case 0x2260000:
  case 0x2300000:
  case 0x2500000:
  case 0x2700000:
  if(notify_user)
    notify("1.xx-2.xx doesnt use kstuff, aborting...");
  return;       
  case 0x3000000:
  case 0x3100000:
  case 0x3200000:
  case 0x3210000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xca0cd8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xca0e50;
    success = true;
    break;
 
  case 0x4000000:
  case 0x4020000:
  case 0x4030000:
  case 0x4500000:
  case 0x4510000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xd11bb8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xd11d30;
    success = true;
    break;
 
  case 0x5000000:
  case 0x5020000:
  case 0x5100000:
  case 0x5500000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xe00be8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xe00d60;
    success = true;
    break;
 
  case 0x6000000:
  case 0x6020000:
  case 0x6500000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xe210a8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xe21220;
    success = true;
    break;

  case 0x7000000:
  case 0x7010000:
     sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xe21ab8;
     sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xe21c30;
     success = true;
     break;
  case 0x7200000:
  case 0x7400000:
  case 0x7600000:
  case 0x7610000:
     sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xe21b78;
     sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xe21cf0;
     success = true;
     break;

  case 0x8000000:
  case 0x8200000:
  case 0x8400000:
  case 0x8600000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xe21ca8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xe21e20;
    success = true;
    break;

  case 0x9000000:
  case 0x9050000:
  case 0x9200000:
  case 0x9400000:
  case 0x9600000:
      sysentvec = KERNEL_ADDRESS_DATA_BASE + 0xdba648;
      sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xdba7c0;
    success = true;
    break;

  case 0x10000000:
  case 0x10010000:
  case 0x10200000:
  case 0x10400000:
  case 0x10600000:
      sysentvec = KERNEL_ADDRESS_DATA_BASE + 0xdba6d8;
      sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xdba850;
    success = true;
    break;

  case 0x11000000:
  case 0x11200000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xdcbc78;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xdcbdf0;
        success = true;
    break;
    
  case 0x11400000:
  case 0x11600000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xdcbc98;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xdcbe10;
        success = true;
    break;

  case 0x12000000:
  case 0x12020000:
  case 0x12100000:
  case 0x12200000:
  case 0x12400000:
  case 0x12600000:
  case 0x12700000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xdcc978;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xdccaf0;
        success = true;
    break;

  case 0x13000000:
  case 0x13200000:
    // NOTE: kstuff-ng (Fenix46/ReSo72) 13_00/13_20 list sysentvec 0xddd8b8 /
    // sysentvec_ps4 0xddda30 (differs by 0x10 from the values below). Left as-is
    // pending confirmation against the bundled kstuff.elf build.
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xddd8a8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xddda20;
        success = true;
    break;

  case 0x13400000:
  case 0x13420000:
  case 0x13600000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xddd8f8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xddda70;
        success = true;
    break;

  case 0x14000000:
  case 0x14100000:
  case 0x14200000:
  case 0x14220000:
  case 0x14230000:
  case 0x14400000:
  case 0x14420000:
    sysentvec     = KERNEL_ADDRESS_DATA_BASE + 0xdeddb8;
    sysentvec_ps4 = KERNEL_ADDRESS_DATA_BASE + 0xdedf48;
        success = true;
    break;


  default:
    notify("Unsupported firmware");
  }

  if(!success){
      notify("Failed to get sysentvec address, aborting...");
      return;
  }

  static KstuffHookSwitch ps5_hooks;
  static KstuffHookSwitch ps4_hooks;
  const auto reader = [](intptr_t vec) {
    return [vec] { return kernel_getshort(vec + 14); };
  };
  const auto writer = [](intptr_t vec) {
    return [vec](uint16_t value) { kernel_setshort(vec + 14, value); };
  };

  if (opt == NOT_PAUSED) {
    global_conf.kstuff_pause_opt = NOT_PAUSED;
    const bool ps4_unpaused = ps4_hooks.resume(reader(sysentvec_ps4), writer(sysentvec_ps4));
    const bool ps5_unpaused = ps5_hooks.resume(reader(sysentvec), writer(sysentvec));

    if(notify_user){
        if (ps5_unpaused && ps4_unpaused) {
            if (global_conf.overlay_kstuff) {
                RemoveGameWidget(REMOVE_KSTUFF_DISABLED);
                global_conf.overlay_kstuff_active = false;
            }
            else {
                notify("[Kstuff] both sysentvecs unpaused");
            }
        }
        else if(ps5_unpaused)
           notify("[Kstuff] PS5 sysentvec unpaused");
        else if(ps4_unpaused)
           notify("[Kstuff] PS4 sysentvec unpaused");
    }
    return;
  }

  // PS5_ONLY keeps the PS5 hooks and pauses the PS4 ones, PS4_ONLY the reverse.
  bool paused = true;
  if (opt == PS5_ONLY || opt == BOTH_PAUSED)
    paused = ps4_hooks.pause(reader(sysentvec_ps4), writer(sysentvec_ps4)) && paused;
  if (opt == PS4_ONLY || opt == BOTH_PAUSED)
    paused = ps5_hooks.pause(reader(sysentvec), writer(sysentvec)) && paused;

  if (!paused) {
    global_conf.kstuff_pause_opt = NOT_PAUSED;
    if (notify_user)
      notify("[Kstuff] this kstuff version cannot be paused");
    return;
  }

  global_conf.kstuff_pause_opt = opt;
  if (notify_user) {
    if (opt == PS5_ONLY)
      notify("[Kstuff] PS4 sysentvec paused");
    else if (opt == PS4_ONLY)
      notify("[Kstuff] PS5 sysentvec paused");
    else if (global_conf.overlay_kstuff) {
      CreateGameWidget(CREATE_KSTUFF_DISABLED);
      global_conf.overlay_kstuff_active = true;
    }
    else
      notify("[Kstuff] both sysentvec paused");
  }
}

void* kstuff_pause_thread(void* arg){
    sleep(2);
    sleep(global_conf.pause_kstuff_on_open_secs);

    if(global_conf.kstuff_autoload && !if_exists("/usb0/etaHEN/no_kstuff")){
        pause_resume_kstuff(BOTH_PAUSED, true);
    }
    return nullptr;
}

extern "C" int sceKernelGetSocSensorTemperature(int numb, int *temp);

extern "C" int sceNetGetIfList(SceNetIfName ifName_num, SceNetIfList* ifListArray, int n);

MonoString* Hook_getIpMacHost(uint64_t inst, SceNetIfName name) {

    char ip_address[32];
    char full_text[400];
    int temp = 0;


    if(!inst) {
        shellui_log("inst is null");
    }

  //  shellui_log("Hook_getIpMacHost: inst: %llx, name: %d", inst, name);

    if (global_conf.kit_panel_info == 3) { // OFF

        return getIpMacHost(inst, name);
    }

    SceNetIfList ifArray[1];
    sceNetGetIfList(name, ifArray, 1);
    
    // Extract IP address bytes from the s_addr value
    uint8_t bytes[4];
    bytes[0] = (ifArray[0].addrs[0].addr.s_addr) & 0xFF;
    bytes[1] = (ifArray[0].addrs[0].addr.s_addr >> 8) & 0xFF;
    bytes[2] = (ifArray[0].addrs[0].addr.s_addr >> 16) & 0xFF;
    bytes[3] = (ifArray[0].addrs[0].addr.s_addr >> 24) & 0xFF;
    
    // Format the IP address as a string
    sprintf(ip_address, "%d.%d.%d.%d", bytes[0], bytes[1], bytes[2], bytes[3]);

    if(name == SCE_NET_IF_NAME_DBG0 ){
        return mono_string_new(Root_Domain, std::string(std::string("IP (DEV): ") + std::string(ip_address) + "\n").c_str());
    }

    //SCE_NET_IF_NAME_PHYSICAL

    snprintf(full_text, sizeof(full_text), "etaHEN Version: %s\nIP: %s", etaHEN_VERSION, ip_address);
    if (global_conf.kit_panel_info == 0 || sceKernelGetSocSensorTemperature(0, &temp)) { // ON (ONLY)
        return mono_string_new(Root_Domain, full_text);
    }


    snprintf(full_text, sizeof(full_text), "%s\nAPU Temp: %d °C", full_text, temp);
    if (global_conf.kit_panel_info == 1) { // ON + temp
        return mono_string_new(Root_Domain, full_text);
    }

    snprintf(full_text, sizeof(full_text), "%s\nFTP: 1337\nDPI: 9090\nELF Loader: 9021", full_text);
    return mono_string_new(Root_Domain, full_text);
}


int PupExpirationGetStatus_hook(PupStatus& status, uint32_t& time) {
    int opt = global_conf.trial_soft_expire_time;

    time = 0;
    if (opt == TRIAL_EXPIREING_OFF) {
        status = PUP_EXPIRATION_STATUS_OK;
    }
    else if (opt == TRIAL_EXPIREING_1_DAY) {
        status = PUP_EXPIRATION_STATUS_EXPIRING;
        time = PUP_EXPIRATION_1_DAY;
    }
    else if (opt == TRIAL_EXPIREING_2_DAYS) {
        status = PUP_EXPIRATION_STATUS_EXPIRING;
        time = PUP_EXPIRATION_MAX_EXPIRING_TIME;
    }
    else if (opt == TRIAL_EXPIRED) {
        status = PUP_EXPIRATION_STATUS_EXPIRED;
    }

    return 0;
}

int Hook_GetHwSerialNumber(MonoArray* serial) {
    // Ensure there's an array to work with

 //   shellui_log("Hook_GetHwSerialNumber: serial: %llx", serial);
    mono_array_set(serial, uint8_t, 0, '1');
    mono_array_set(serial, uint8_t, 1, '3');
    mono_array_set(serial, uint8_t, 2, '3');
    mono_array_set(serial, uint8_t, 3, '7');

    // Return a success status
    return SCE_OK;
}


int Hook_GetHwModelName(MonoArray* serial) {
    // Ensure there's an array to work with


   // shellui_log("Hook_GetHwModelName: serial: %p", serial);
    mono_array_set(serial, uint8_t, 0, 'e');
    mono_array_set(serial, uint8_t, 1, 't');
    mono_array_set(serial, uint8_t, 2, 'a');
    mono_array_set(serial, uint8_t, 3, 'H');
    mono_array_set(serial, uint8_t, 4, 'E');
    mono_array_set(serial, uint8_t, 5, 'N');
    mono_array_set(serial, uint8_t, 6, ' ');
    
#if SHELL_DEBUG == 1
    mono_array_set(serial, uint8_t, 7, '(');
    mono_array_set(serial, uint8_t, 8, 'D');
    mono_array_set(serial, uint8_t, 9, 'E');
    mono_array_set(serial, uint8_t, 10, 'V');
    mono_array_set(serial, uint8_t, 11, ')');
#else
    mono_array_set(serial, uint8_t, 7, '(');
    mono_array_set(serial, uint8_t, 8, 'K');
    mono_array_set(serial, uint8_t, 9, 'I');
    mono_array_set(serial, uint8_t, 10,'T');
    mono_array_set(serial, uint8_t, 11, ')');
#endif

    // Return a success status
    return SCE_OK;
}


/*================================NOT USED ================================*/
int (*GetIfList)(SceNetIfName name, MonoArray* ifListArray, int n) = nullptr;

int Hook_GetIfList(SceNetIfName name, MonoArray* ifListArray, int n) {

   // shellui_log("Hook_GetIfList: name: %d, n: %d", name, n);
    if(!ifListArray){
        shellui_log("ifListArray is null");
    
    }

    if(global_conf.kit_panel_info == 3) // OFF
       return -1;
    else
		return GetIfList(name, ifListArray, n);
}

extern MonoString* (*getIpMacHost)(uint64_t inst, SceNetIfName name);

MonoString* Hook_getIpMacHost(uint64_t inst, SceNetIfName name);

bool Toggle_Devkit_Panel(int pot) {

    // leaving this here but it crashes past 3.00
    if (false) {
        MonoAssembly* SysBridge_Assembly = mono_domain_assembly_open(Root_Domain, "/system_ex/common_ex/lib/Sce.Vsh.SysBridge.dll");
        if(!SysBridge_Assembly){
            shellui_log("Failed to open SysBridge Assembly");
            return false;
        }
        MonoImage* SysBridge_img = mono_assembly_get_image(SysBridge_Assembly);
        if (!SysBridge_img) {
           shellui_log("Failed to get ReactNativeShellApp image");
           return false;
        }
    
        InstallHook(GetIfList, Get_Address_of_Method(SysBridge_img, "Sce.Vsh.SysBridge", "Net", "GetIfList", 3), (void*)&Hook_GetIfList);
        if (!GetIfList) {
            notify("Failed to detour Func GetIfList");
            return false;
        }
    }
    
    if(!getIpMacHost){
        
        MonoAssembly* Assembly = mono_domain_assembly_open(Root_Domain, "/system_ex/common_ex/lib/Sce.Vsh.ShellUI.ReactNativeShellApp.dll");
        if(!Assembly) {
            shellui_log("Failed to open ReactNativeShellApp Assembly");
            return false;
        }

        MonoImage* ReactNativeShellApp_image = mono_assembly_get_image(Assembly);

        if (!ReactNativeShellApp_image) {
           shellui_log("Failed to get ReactNativeShellApp image");
           return false;
        }


        InstallHook(getIpMacHost, Get_Address_of_Method(ReactNativeShellApp_image, "ReactNative.Components.ShellUI.HomeUI", "DebugInfoView", "getIpMacHost", 1), (void*)&Hook_getIpMacHost);
        if (!getIpMacHost) {
            notify("Failed to detour Func getIpMacHost");
            return false;
        }

    }

	global_conf.kit_panel_info = pot;

    return true;

}
int DevActGetRemainingTime(int* time){
    *time = INT_MAX-1;
    return 0;
} 

//GetHwModelNam
bool Start_Kit_Hooks() {
    //Sce.Vsh.SysBridge.dll
    MonoAssembly* KernelSysWrapper_Assembly = mono_domain_assembly_open(Root_Domain, "/system_ex/common_ex/lib/Sce.Vsh.KernelSysWrapper.dll");

    MonoImage* KernelSysWrapper_img = mono_assembly_get_image(KernelSysWrapper_Assembly);

    if (!KernelSysWrapper_img) {
        shellui_log("Failed to get ReactNativeShellApp image");
        return false;
    }

    //if(if_exists("/system_tmp/actipatched")){
       void* unused = DetourFunction(Get_Address_of_Method(KernelSysWrapper_img, "Sce.Vsh", "KernelSysWrapperSbl", "DevActGetRemainingTime", 1), (void*)&DevActGetRemainingTime);
       if (!unused) {
           notify("Failed to detour Func DevActGetRemainingTime");
           return false;
       }
    //}



    InstallHook(PupExpirationGetStatus, Get_Address_of_Method(KernelSysWrapper_img, "Sce.Vsh", "KernelSysWrapperSbl", "PupExpirationGetStatus", 2), (void*)&PupExpirationGetStatus_hook);
    if (!PupExpirationGetStatus) {
        notify("Failed to detour Func PupExpirationGetStatus");
        return false;
    }

    MonoAssembly* SysBridge_Assembly = mono_domain_assembly_open(Root_Domain, "/system_ex/common_ex/lib/Sce.Vsh.SysBridge.dll");
    MonoImage* SysBridge_img = mono_assembly_get_image(SysBridge_Assembly);
    if (!SysBridge_img) {
        shellui_log("Failed to get ReactNativeShellApp image");
        return false;
    }


#if SHELL_DEBUG == 1
    InstallHook(GetHwSerialNumber, Get_Address_of_Method(SysBridge_img, "Sce.Vsh.SysBridge", "Kernel", "GetHwSerialNumber", 1), (void*)&Hook_GetHwSerialNumber);
    if (!GetHwSerialNumber) {
        notify("Failed to detour Func GetHwSerialNumber");
        return false;
    }
#endif

  //GetManufacturingMode

    InstallHook(GetHwModelName, Get_Address_of_Method(SysBridge_img, "Sce.Vsh.SysBridge", "Kernel", "GetHwModelName", 1), (void*)&Hook_GetHwModelName);
    if (!GetHwModelName) {
        notify("Failed to detour Func GetHwModelName");
        return false;
    }

    MonoAssembly* Assembly = mono_domain_assembly_open(Root_Domain, "/system_ex/common_ex/lib/Sce.Vsh.ShellUI.ReactNativeShellApp.dll");

    MonoImage* ReactNativeShellApp_image = mono_assembly_get_image(Assembly);

    if (!ReactNativeShellApp_image) {
        shellui_log("Failed to get ReactNativeShellApp image");
        return false;
    }

    InstallHook(getIpMacHost, Get_Address_of_Method(ReactNativeShellApp_image, "ReactNative.Components.ShellUI.HomeUI", "DebugInfoView", "getIpMacHost", 1), (void*)&Hook_getIpMacHost);
    if (!getIpMacHost) {
        notify("Failed to detour Func getIpMacHost");
        return false;
    }

    Toggle_Devkit_Panel(global_conf.kit_panel_info);
	shellui_log("We are all set captain!");
	return true;

}
std::atomic_int sockfd = -1;

int connect_to_host(int port) {
    int fd = -1;
    // Configure the address structure
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    memset(address.sin_zero, 0, sizeof(address.sin_zero));

    // Convert IP address to binary form
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) <= 0) {
        fprintf(stderr, "inet_pton failed");
        return -1;
    }

    // Create the socket
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        shellui_log("socket creation failed");
        return -1;
    }

    // Connect to the server
    if (connect(fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        shellui_log("connect failed");
        close(fd);
        return -1;
    }

    shellui_log("Connected to host %d",  port);
    return fd;
}

bool Try_connect_to_host(int port) {
    sockfd = connect_to_host(port);
    if (sockfd.load() >= 0) {
        close(sockfd.load()), sockfd = -1; // Close the socket after successful connection
        return true; // Successfully connected
    }
    return false; // Failed to connect after retries
}
bool send_payload(const unsigned char *payload, size_t size) {
  int fd = connect_to_host(9021);
  int ret = sceNetSend(fd, payload, size, MSG_NOSIGNAL);
  shellui_log("sceNetSend ret: 0x%08X", ret);
  close(fd), fd = -1; // Close the socket after sending the payload
  return ret >= 0;
}

bool read_and_send_file(const std::string& filePath) {
    // Open the file in binary mode and seek to the end to get the size
    std::ifstream file(filePath, std::ios::binary | std::ios::ate);
    if (!file) {
        shellui_log("Failed to open file: %s", filePath.c_str());
        return false;
    }

    // Get the file size
    std::streamsize size = file.tellg();
    if (size <= 0) {
        shellui_log("File is empty or failed to determine size: %s", filePath.c_str());
        return false;
    }

    file.seekg(0, std::ios::beg);

    // Read the file into a buffer
    std::vector<unsigned char> buffer(size);
    if (!file.read(reinterpret_cast<char*>(buffer.data()), size)) {
        shellui_log("Failed to read file: %s", filePath.c_str());
        return false;
    }

    file.close();
    shellui_log("File read successfully: %s, size: %zu bytes", filePath.c_str(), size);
    // Send the payload using the provided function
    if(!send_payload(buffer.data(), buffer.size())){
        shellui_log("Failed to send payload from file: %s", filePath.c_str());
        return false;
    }
    return true;
}
void* launch_thr(void*) {
    pause_resume_kstuff(NOT_PAUSED, false);

    if(!read_and_send_file("/user/data/etaHEN/etaHEN.bin")){
        notify("Failed to send etaHEN payload!, failed to exit lite mode");
        return nullptr;
    }

    GoToHome();
    shellui_log("launch_thr exiting");
    notify("Lite Mode is disabled, relaunching the home menu in 3 secs, remember to relaunch your plugins after");
    sleep(3);
    kill(getpid(), SIGKILL); // Forcefully exit the process
    global_conf.lite_mode = !global_conf.lite_mode;
    pthread_exit(nullptr);
    return nullptr;
}

void* switch_to_lite(void*) {
    int sec = 0;
    notify("Verifiying the elfldr is running (max 15 secs), please wait...");
    while((!Try_connect_to_host(9021))){
        if(sec > 15){
            notify("Failed to connect to Johns elf loader on port 9021, unable to enter lite mode");
            return nullptr;
        }
        sleep(1);
        sec++;
    }
    global_conf.lite_mode = !global_conf.lite_mode;
    GoToHome();
    touch_file("/system_tmp/lite_mode");

    // kill etaHEN
    IPC_Client& util_ipc = IPC_Client::getInstance(true);
    util_ipc.KillDaemon();
    IPC_Client& main_ipc = IPC_Client::getInstance(false);
    main_ipc.KillDaemon();

    notify("Lite mode is active!");
    pthread_exit(nullptr);
	return nullptr;

}

void ParseCheatID(const char* id, char* tid, int* cheat_id)
{
    sscanf(id, "id_cheat_%[^_]_%d", tid, cheat_id);
}

//
// Scene has changed, stop Remote Play thread if is running
//
void UpdateImposeStatusFlag_hook(MonoObject* scene, MonoObject* frontActiveScene)
{
    // Never swallow the call: the home screen also makes it with no front scene.
    if (!is_remote_play && IsRunningConfirmRegistLoop)
    {
        StopConfirmRegistLoop();
    }

    if (is_remote_play)
    {
        //
        // If the scene is switching, means that we exiting from the current state, a state machine would be good here
        // otherwise we would need to reverse the SceneBase     
        //
        is_remote_play = false; 
    }

    [[clang::musttail]] return UpdateImposeStatusFlag_Orig(scene, frontActiveScene);
}

static std::string url_escape_path(const std::string& path) {
    std::string out;
    for (const unsigned char c : path) {
        if (isalnum(c) || strchr("/-_.~", c)) {
            out += static_cast<char>(c);
        } else {
            char hex[4];
            snprintf(hex, sizeof(hex), "%%%02X", c);
            out += hex;
        }
    }
    return out;
}

// The running process of a payload etaHEN launched, or -1. The key matches
// hen_payload_elf_key_from_name(): the file name without ".elf".
static int running_payload_pid(const std::string& file_name) {
    const std::string key = file_name.substr(0, file_name.rfind(".elf")).substr(0, 63);
    char path[256];
    if (key.empty() || !hen_system_tmp_pid_path(path, sizeof(path), key.c_str()))
        return -1;

    int pid = -1;
    std::ifstream file(path);
    char name[32];
    if (!(file >> pid) || pid <= 1 || sceKernelGetProcessName(pid, name) < 0)
        return -1;
    return pid;
}

void* load_plugin_thread(void* args) {
    Plugins *plugin = (Plugins*)args;

    notify("Loading %s ...", plugin->name.c_str());
    IPC_Client& util_ipc = IPC_Client::getInstance(true);
    if (util_ipc.LaunchPayload(plugin->path, plugin->tid) != IPC_Ret::NO_ERROR) {
        notify("Failed to launch %s", plugin->name.c_str());
    }

    delete plugin;
    pthread_exit(nullptr);
    return nullptr;
}
extern std::string remote_play_info;
void* store_install_thread(void* args) {
    if(install_thread_in_progress){
        notify("Install action already in progress, please wait for it to complete...");
        pthread_exit(nullptr);
        return nullptr;
    }
    install_thread_in_progress = true;
    // util shows the result notification
    IPC_Client& util_ipc = IPC_Client::getInstance(true);
    shellui_log("Homebrew Store install request ret: %d", static_cast<int>(util_ipc.DownloadTheStore()));
    install_thread_in_progress = false;
    pthread_exit(nullptr);
    return nullptr;
}

void* load_ps5debug_thr(void*){
    IPC_Client& main_ipc = IPC_Client::getInstance(false);
    if(!main_ipc.Toggle_ps5debug()){
        notify("Failed to toggle PS5Debug");
    }
    pthread_exit(nullptr);
    return nullptr;
}
void* download_cheats_thr(void*){
    if(cheat_action_in_progress){
        notify("Cheat action already in progress, please wait for it to complete...");
        pthread_exit(nullptr);
        return nullptr;
    }
    cheat_action_in_progress = true;
    notify("Preparing to download the %s cheats repo...", global_conf.selected_cheats_repo == CHEATS_REPO_ETAHEN ? "etaHEN PS5" : "GoldHEN PS4");
    IPC_Client& util_ipc = IPC_Client::getInstance(true);
    // daemon shows notification when done
    util_ipc.Cheats_Action(DOWNLOAD_CHEATS, global_conf.selected_cheats_repo);
    
    cheat_action_in_progress = false;
    pthread_exit(nullptr);
    return nullptr;
}

void* reload_cheats_thr(void*){
    if(cheat_action_in_progress){
        notify("Cheat action already in progress, please wait for it to complete...");
        pthread_exit(nullptr);
        return nullptr;
    }
    cheat_action_in_progress = true;
    IPC_Client& util_ipc = IPC_Client::getInstance(true);
    if (util_ipc.Cheats_Action(RELOAD_CHEATS, 0)) 
       notify("The Cheats have been Cache and cheats list has been successfully reloaded");

    cheat_action_in_progress = false;
    pthread_exit(nullptr);
    return nullptr;
}

void* kstuff_download_thread(void* args) {
    if (download_kstuff_thread_in_progress) {
        notify("Download action already in progress, please wait for it to complete...");
        pthread_exit(nullptr);
        return nullptr;
    }
    download_kstuff_thread_in_progress = true;
    IPC_Client& util_ipc = IPC_Client::getInstance(true);
    shellui_log("Ret: 0x%X", util_ipc.DownloadKstuff());
    download_kstuff_thread_in_progress = false;
    pthread_exit(nullptr);
    return nullptr;
}

void* submit_problem_thread(void* args) {
    std::string* message = static_cast<std::string*>(args);
    if (IPC_Client::getInstance(true).SubmitProblem(*message) != IPC_Ret::NO_ERROR) {
        notify("The problem report could not be sent\nThe etaHEN utility daemon did not answer");
    }
    delete message;
    pthread_exit(nullptr);
    return nullptr;
}

#pragma region ITSJOKERZZ PLUGIN LOADER CODE 

void ensure_pluginldr_ini_exists() {
    const char *path = "/user/data/etaHEN/plugins/apps/plugins.ini";
    FILE *f = fopen(path, "r");
    if (f) { fclose(f); return; }

    f = fopen(path, "w");
    if (!f) return;

    fprintf(f,
        "; Semi-colons as well as # can be used for commenting lines.\n"
        "; [DEFAULT] ; The default header entries are loaded for all apps.\n"
        "; /data/etaHEN/plugins/apps/plugin.sprx ; path is not limited!\n\n"
        "; [CUSA00001] ; This will load when toggled for this title ID.\n"
        "; /data/etaHEN/plugins/apps/plugin.sprx\n\n"
        "; [CUSA00002] ; This will autoload when title ID is launched.\n"
        "; /data/plugin.sprx?autoload ; ?autoload prefix with enable.\n\n"
        "; You can also allow an SPRX to load on multiple title IDs.\n"
        "; [CUSA00003]\n"
        "; [CUSA00004]\n"
        "; /mnt/usb0/plugin.sprx\n");

    fclose(f);
}

int parse_pluginldr_ini_file(proc_list_t &plist) {
    ensure_pluginldr_ini_exists();
    const char *path = "/user/data/etaHEN/plugins/apps/plugins.ini";
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[512];
    std::vector<std::string> current_sections; 

    while (fgets(line, sizeof(line), f)) {
        char *s = line;

        if ((unsigned char)s[0] == 0xEF && (unsigned char)s[1] == 0xBB && (unsigned char)s[2] == 0xBF)
            memmove(s, s + 3, strlen(s + 3) + 1);

        while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') 
            ++s;
        
        if (!*s || *s == ';' || *s == '#')
            continue;

        if (s[0] == '[') {
            char *end_bracket = strchr(s, ']');
            if (!end_bracket) 
                continue;

            current_sections.push_back(std::string(s + 1, end_bracket - s - 1));
        } else {
            bool is_autoload = false;
            
            char *comment_start = strpbrk(s, ";#");
            if (comment_start) 
                *comment_start = '\0'; 

            char *end = s + strlen(s) - 1;
            while (end > s && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')) --end;
            *(end + 1) = '\0';

            if (*s) {
                std::string path_str(s);

                const std::string suffix = "?autoload";
                if (path_str.size() >= suffix.size() && 
                    path_str.compare(path_str.size() - suffix.size(), suffix.size(), suffix) == 0) {
                    
                    is_autoload = true;
                    path_str.erase(path_str.size() - suffix.size());
                }

                const auto &sections = current_sections.empty() ? 
                    std::vector<std::string>{"DEFAULT"} : current_sections;

                for (const auto &section : sections)
                    plist.get_or_create_for_path(section, &path_str, is_autoload);

                current_sections.clear();
            }
        }
    }

    fclose(f);
    
    return plist.entries.empty() ? -1 : 0;
}

struct remote_executor
{
    pid_t target_pid;
    uint32_t libkernel_handle = 0;
    bool is_attached = false;

    remote_executor(pid_t pid) : target_pid(pid)
    {
        is_attached = (pt_attach(target_pid) == 0);
        if (is_attached)
            kernel_dynlib_handle(target_pid, "libkernel.sprx", &libkernel_handle);
    }

    ~remote_executor()
    {
        if (is_attached)
            pt_detach(target_pid, 0);
    }

    int execute_call(const char *symbol_name, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0, uint64_t a6 = 0)
    {
        if (!is_attached || !libkernel_handle)
            return -1;

        intptr_t fn_addr = kernel_dynlib_dlsym(target_pid, libkernel_handle, symbol_name);
        if (!fn_addr)
            return -1;

        return static_cast<int>(pt_call3(target_pid, fn_addr, a1, a2, a3, a4, a5, a6));
    }
};

struct remote_memory_block
{
    pid_t target_pid;
    intptr_t address = -1;
    size_t block_size;

    remote_memory_block(pid_t pid, size_t size) : target_pid(pid), block_size(size)
    {
        address = pt_mmap(target_pid, 0, block_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }

    remote_memory_block(remote_memory_block &&other) noexcept
        : target_pid(other.target_pid), address(other.address), block_size(other.block_size)
    {
        other.address = -1;
    }

    ~remote_memory_block()
    {
        if (address >= 0)
            pt_munmap(target_pid, address, block_size);
    }

    static remote_memory_block from_string(pid_t pid, const char *str, size_t size = 0x4000)
    {
        remote_memory_block block(pid, size);
        if (block.is_valid())
            pt_copyin(pid, str, block.address, strlen(str) + 1);

        return block;
    }

    bool is_valid() const { return address >= 0; }
    remote_memory_block(const remote_memory_block &) = delete;
    remote_memory_block &operator=(const remote_memory_block &) = delete;
};

std::string get_filename_from_path(const std::string &full_path)
{
  const size_t last_slash = full_path.find_last_of("/\\");
  return (last_slash == std::string::npos) ? full_path : full_path.substr(last_slash + 1);
}

bool is_prx_loaded_remote(pid_t pid, const std::string &full_path, uint64_t *out_handle)
{
  std::string filename = get_filename_from_path(full_path);
  uint32_t handle = 0;
  if (kernel_dynlib_handle(pid, filename.c_str(), &handle) != 0)
    return false;

  if (out_handle)
    *out_handle = handle;

  return handle > 0;
}

int unload_prx_remote(pid_t pid, uint64_t handle)
{
  if (handle <= 0)
    return -1;

  remote_executor executor(pid);
  return executor.execute_call("sceKernelStopUnloadModule", handle);
}

int unload_prx_remote(pid_t pid, const char *prx_path)
{
  uint64_t handle = 0;
  if (!is_prx_loaded_remote(pid, prx_path, &handle))
    return -1;

  return unload_prx_remote(pid, handle);
}

int load_prx_remote(pid_t pid, const char *prx_path)
{
  uint64_t existing_handle = 0;
  if (is_prx_loaded_remote(pid, prx_path, &existing_handle))
    return static_cast<int>(existing_handle);

  remote_executor executor(pid);
  if (!executor.is_attached)
    return -1;

  auto path_buffer = remote_memory_block::from_string(pid, prx_path);
  if (!path_buffer.is_valid())
    return -1;

  return executor.execute_call("sceKernelLoadStartModule", path_buffer.address);
}

int call_plugin_function(pid_t pid, const char *prx_path, const char *func_name)
{
  uint64_t handle = 0;
  if (!is_prx_loaded_remote(pid, prx_path, &handle))
    return -1;

  remote_executor executor(pid);
  if (!executor.is_attached)
    return -1;

  intptr_t func_addr = kernel_dynlib_dlsym(pid, (uint32_t)handle, func_name);
  if (!func_addr)
    return -1;

  return static_cast<int>(pt_call3(pid, func_addr, 0, 0, 0, 0, 0, 0));
}

int plugin_start_remote(pid_t pid, const char *prx_path)
{
  return call_plugin_function(pid, prx_path, "plugin_start");
}

int plugin_stop_remote(pid_t pid, const char *prx_path)
{
  return call_plugin_function(pid, prx_path, "plugin_stop");
}

bool loadStart_plugin_remote(pid_t pid, const char* prx_path)
{
    int handle = load_prx_remote(pid, prx_path);
    if (handle <= 0) 
        return false;

    plugin_start_remote(pid, prx_path);
    
    return handle > 0;
}

bool unloadStop_plugin_remote(pid_t pid, const char* prx_path)
{
    int stop_result = plugin_stop_remote(pid, prx_path);
    int unload_result = unload_prx_remote(pid, prx_path);
    return (stop_result == 0 && unload_result == 0);
}

#pragma endregion

int OnPress_Hook(MonoObject* Instance, MonoObject* element, MonoObject* e)
{
    bool& FTP = global_conf.FTP;
    bool& Klog = global_conf.Klog;
    bool& DPI = global_conf.DPI;
    bool& Auto_ItemzFlow = global_conf.launch_itemzflow;
    bool& Data_SB = global_conf.allow_data_sandbox;
    bool& FTP_Dev_Access = global_conf.ftp_dev_access;
    int& StartOption = global_conf.start_option;
    bool& lite_mode = global_conf.lite_mode;
    bool& sis_PS5Debug = global_conf.PS5Debug;
    bool& util_rest_kill = global_conf.util_rest_kill;
    bool& game_rest_kill = global_conf.game_rest_kill;
    int& trial_expire = global_conf.trial_soft_expire_time;
    int& kit_panel = global_conf.kit_panel_info;
    uint64_t& delay_secs = global_conf.rest_delay_seconds;
    bool& DPI_v2 = global_conf.DPI_v2;
    int& kstuff_pause_opt = global_conf.kstuff_pause_opt;
    bool& dis_tids = global_conf.display_tids;
    cheats_repo_source& selected_cheats_repo = global_conf.selected_cheats_repo;

    // Define the array of IDs to exclude (you can put this at the top of your function or as a static/global)
    const std::vector<std::string> excludedIds = {
        "id_download_store",
        "id_dl_cheats",
        "id_reload_cheats",
        "id_save_rp_info",
        "id_download_kstuff",
        "id_delete_kstuff"
    };

#if SHELL_DEBUG==1
shellui_log("[LM HOOK] OnPress_Hook: %p, %p, %p", Instance, element, e);
#endif
    if (!Instance || !element)
    {
#if SHELL_DEBUG==1
        shellui_log("[LM HOOK] OnPress_Hook: args are null");
#endif
        return oOnPress(Instance, element, e);
    }

    std::string id = GetPropertyValue(element, "Id");
    std::string value = GetPropertyValue(element, "Value");
    std::string title = GetPropertyValue(element, "Title");

    bool is_game = (id.rfind("id_etahen_game_loader_") != std::string::npos);
    bool is_cust_pkg = (id.rfind("id_pkg_") != std::string::npos);

    if (id.rfind("id_cheat_") != std::string::npos && !is_current_game_open) {
        notify("The Game is not running, to activate cheats launch the game first");
#if SHELL_DEBUG==1
        shellui_log("Failed to activate %s, game is not running", id.c_str());
#endif
        return oOnPress(Instance, element, e);
    }

    // Check if id is in the excluded list
    bool isExcludedId = std::find(excludedIds.begin(), excludedIds.end(), id) != excludedIds.end();
    if (value.empty() && !isExcludedId && !is_game && !is_cust_pkg) {
#if SHELL_DEBUG==1
        shellui_log("[LM HOOK] OnPress_Hook: Id: %s has no value set", id.c_str());
#endif
        return oOnPress(Instance, element, e);
    }


    bool reload_main_settings = false;
    bool reload_util_settings = false;

#if SHELL_DEBUG==1
    shellui_log("[LM HOOK] OnPress_Hook: Id: %s, Value: %s", id.c_str(), value.c_str());
#endif
    if (id == "id_download_kstuff") {
        pthread_t thr;
        pthread_create(&thr, nullptr, kstuff_download_thread, nullptr);
        pthread_detach(thr);
    }
    else if (id == "id_overlay_gpu") {
		if (atoi(value.c_str()) == global_conf.overlay_gpu) {
			return oOnPress(Instance, element, e);
		}
        if (!atoi(value.c_str())) {
            RemoveGameWidget(REMOVE_GPU_OVERLAY);
        }
        else {
			CreateGameWidget(CREATE_GPU_OVERLAY);
        }

        global_conf.overlay_gpu = !global_conf.overlay_gpu;
    }
    else if (id == "id_overlay_cpu") {
		if (atoi(value.c_str()) == global_conf.overlay_cpu) {
			return oOnPress(Instance, element, e);
		}
        if (!atoi(value.c_str())) {
            if (!global_conf.all_cpu_usage) {
				RemoveGameWidget(REMOVE_CPU_OVERLAY);
            }
            else {
				notify("To disable CPU overlay, please disable the All CPU usage option first");
				return oOnPress(Instance, element, e);
            }
        }
        else {
			CreateGameWidget(CREATE_CPU_OVERLAY);
            
        }

        global_conf.overlay_cpu = !global_conf.overlay_cpu;
    }
    else if (id == "id_overlay_ram") {
		if (atoi(value.c_str()) == global_conf.overlay_ram) {
			return oOnPress(Instance, element, e);
		}
        if (!atoi(value.c_str())) {
			RemoveGameWidget(REMOVE_RAM_OVERLAY);
        }
        else {
			CreateGameWidget(CREATE_RAM_OVERLAY);   
        }

        global_conf.overlay_ram = !global_conf.overlay_ram;
    }
    else if (id == "id_overlay_fps") {
		if (atoi(value.c_str()) == global_conf.overlay_fps) {
			return oOnPress(Instance, element, e);
		}
        if (!atoi(value.c_str())) {
			RemoveGameWidget(REMOVE_FPS_OVERLAY);
            unlink("/system_tmp/fps_enabled");
            
        }
        else {
			CreateGameWidget(CREATE_FPS_OVERLAY);
            touch_file("/system_tmp/fps_enabled");
        }

        global_conf.overlay_fps = !global_conf.overlay_fps;
    }
    else if (id == "id_overlay_ip") {
		if (atoi(value.c_str()) == global_conf.overlay_ip) {
			return oOnPress(Instance, element, e);
		}
        if (!atoi(value.c_str())) {
            RemoveGameWidget(REMOVE_IP_OVERLAY);
        }
        else {
            CreateGameWidget(CREATE_IP_OVERLAY);
        }

        global_conf.overlay_ip = !global_conf.overlay_ip;
	}
    else if (id == "id_overlay_kstuff") {
        if (atoi(value.c_str()) == global_conf.overlay_kstuff) {
            return oOnPress(Instance, element, e);
        }
        global_conf.overlay_kstuff = !global_conf.overlay_kstuff;
        if(!global_conf.overlay_kstuff && global_conf.overlay_kstuff_active){
            RemoveGameWidget(REMOVE_KSTUFF_DISABLED);
            global_conf.overlay_kstuff_active = false;
		}
    }
    else if (id == "id_all_cpu_usage") {
        if (global_conf.all_cpu_usage == atoi(value.c_str())) {
            return oOnPress(Instance, element, e);
		}
        if(!global_conf.overlay_cpu){
            notify("To change CPU overlay mode, please enable the CPU overlay first");
            return oOnPress(Instance, element, e);
		}
        global_conf.all_cpu_usage = !global_conf.all_cpu_usage;
    }
    else if (id == "id_overlay_change_pos") {

        if((overlay_positions)atoi(value.c_str()) == global_conf.overlay_pos){
            return oOnPress(Instance, element, e);
		}

        global_conf.overlay_pos = (overlay_positions)atoi(value.c_str());

        if (global_conf.overlay_pos == OVERLAY_POS_TOP_LEFT) {
            global_conf.overlay_fps_x = 10.0f;
            global_conf.overlay_fps_y = 10.0f;

            global_conf.overlay_gpu_x = 10.0f;
            global_conf.overlay_gpu_y = 35.0f;

            global_conf.overlay_cpu_x = 10.0f;
            global_conf.overlay_cpu_y = 60.0f;

            global_conf.overlay_ram_x = 10.0f;
            global_conf.overlay_ram_y = 85.0f;

            global_conf.overlay_ip_x = 10.0f;
            global_conf.overlay_ip_y = 110.0f;
        }
        else if (global_conf.overlay_pos == OVERLAY_POS_BOTTOM_LEFT) {
            global_conf.overlay_ram_x = 10.0f;
            global_conf.overlay_ram_y = 970.0f;
            global_conf.overlay_cpu_x = 10.0f;
            global_conf.overlay_cpu_y = 990.0f;
            global_conf.overlay_gpu_x = 10.0f;
            global_conf.overlay_gpu_y = 1010.0f;
            global_conf.overlay_fps_x = 10.0f;
            global_conf.overlay_fps_y = 1030.0f;
            global_conf.overlay_ip_x = 10.0f;
            global_conf.overlay_ip_y = 1050.0f;
        }
        else if (global_conf.overlay_pos == OVERLAY_POS_TOP_RIGHT) {
            global_conf.overlay_fps_x = 1720.0f;
            global_conf.overlay_fps_y = 10.0f;
            global_conf.overlay_gpu_x = 1720.0f;
            global_conf.overlay_gpu_y = 35.0f;
            global_conf.overlay_cpu_x = 1720.0f;
            global_conf.overlay_cpu_y = 60.0f;
            global_conf.overlay_ram_x = 1720.0f;
            global_conf.overlay_ram_y = 85.0f;
            global_conf.overlay_ip_x = 1670.0f;;
            global_conf.overlay_ip_y = 110.0f;
        }
        else if (global_conf.overlay_pos == OVERLAY_POS_BOTTOM_RIGHT) {
            global_conf.overlay_ram_x = 1720.0f;
            global_conf.overlay_ram_y = 970.0f;
            global_conf.overlay_cpu_x = 1720.0f;
            global_conf.overlay_cpu_y = 990.0f;
            global_conf.overlay_gpu_x = 1720.0f;
            global_conf.overlay_gpu_y = 1010.0f;
            global_conf.overlay_fps_x = 1720.0f;
            global_conf.overlay_fps_y = 1030.0f;
            global_conf.overlay_ip_x = 1670.0f;
            global_conf.overlay_ip_y = 1050.0f;
        }
       
        if (global_conf.overlay_cpu) {
            RemoveGameWidget(REMOVE_CPU_OVERLAY);
            CreateGameWidget(CREATE_CPU_OVERLAY);
		}
        if (global_conf.overlay_ram) {
            RemoveGameWidget(REMOVE_RAM_OVERLAY);
			CreateGameWidget(CREATE_RAM_OVERLAY);
        }
		if (global_conf.overlay_gpu) {
			RemoveGameWidget(REMOVE_GPU_OVERLAY);
			CreateGameWidget(CREATE_GPU_OVERLAY);
        }
        if (global_conf.overlay_fps) {
            RemoveGameWidget(REMOVE_FPS_OVERLAY);
            CreateGameWidget(CREATE_FPS_OVERLAY);
        }
        if (global_conf.overlay_ip) {
            RemoveGameWidget(REMOVE_IP_OVERLAY);
            CreateGameWidget(CREATE_IP_OVERLAY);
		}
    }
    else if (id == "id_enable_kstuff_on_close"){
        global_conf.enable_kstuff_on_close = atoi(value.c_str());
    }
    else if (id == "id_pause_kstuff_on_open"){
        global_conf.pause_kstuff_on_open = atoi(value.c_str());
    }
    else if (id == "id_pause_kstuff_on_open_secs") {
        global_conf.pause_kstuff_on_open_secs = atol(value.c_str());
    }
    else if (id == "id_kstuff_autoload") {
        global_conf.kstuff_autoload = atol(value.c_str()) != 0;
        if(global_conf.kstuff_autoload){
            notify("Kstuff will be loaded on next boot");
        }
        else{
            notify("Kstuff will NOT be loaded on next boot");
		}
    }
    else if (id == "id_submit_problem") {
        std::string* message = new std::string(value);
        pthread_t thr;
        if (pthread_create(&thr, nullptr, submit_problem_thread, message) == 0) {
            pthread_detach(thr);
        }
        else {
            delete message;
        }
    }
    else if (id == "id_delete_kstuff") {
       unlink("/user/data/etaHEN/kstuff.elf");
	   notify("The external kstuff download has been deleted");
    }
    else if (id == "id_change_custom_pkg_path") {
		custom_pkg_path.path = value;
	}
    else if (id == "id_auto_eject") {
        global_conf.auto_eject_disc = atol(value.c_str());
    }
    else if (id.rfind("id_plugin") != std::string::npos)
    {
        if (!plugins_list.empty())
        {
            for (auto plugin : plugins_list)
            {
                if (plugin.id == id)
                {
                    const int pid = running_payload_pid(plugin.tid);
                    if (pid > 0 && atol(value.c_str()) == 0)
                    {
                        shellui_log("killing pid: 0x%X", pid);
                        IPC_Client::getInstance(false).ForceKillPID(pid);

                        notify("%s killed", plugin.tid.c_str());
                        break;
                    }
                    else if (pid <= 0 && atol(value.c_str()) == 1)
                    {
                        pthread_t thr;
                        shellui_log("Plugin %s not running", plugin.tid.c_str());
                        auto plugin_info = new Plugins(plugin);
                        pthread_create(&thr, nullptr, load_plugin_thread, (void *)plugin_info);
                        pthread_detach(thr);
                    }
                }
            }
        }
    }
    else if (id.rfind("id_auto_plugin") != std::string::npos) {
		if (!auto_list.empty()) {
			for (auto plugin : auto_list) {
				if (plugin.id == id) {
                    std::string auto_path = plugin.shellui_path + ".auto_start";
                    shellui_log("Auto start path: %s", auto_path.c_str());
                    if (if_exists(auto_path.c_str()) && !atol(value.c_str())) {
					            	unlink(auto_path.c_str());
					           }
                    else if(atol(value.c_str())){
						int fd = open(auto_path.c_str(), O_CREAT | O_RDWR, 0777);
						if (fd < 0) {
							notify("Failed to create auto start file");
						}
						else {
							close(fd);
						}
					}
				}
			}
		}
	}
    else if (id.rfind("id_app_plugin") != std::string::npos)
    {
   		if (!app_list.empty()) {

            proc_list_t plist;
            parse_pluginldr_ini_file(plist); 
            
            int bigAppId;
            Get_Running_App_TID(running_tid, bigAppId);
            
            int pid = find_pid(running_tid.c_str(), false, true, true);
            
            auto sanitize_path = [](const std::string &path) -> std::string
            {
                std::string result = path;
                const std::string target = "/user/data/";
                size_t pos = result.find(target);
              
                if (pos != std::string::npos)
                    result.erase(pos, 5);

                return result;
            };

            for (auto plugin : app_list) {
                if (plugin.id == id) {
                    if (!is_current_game_open)
                    {
                        notify("The Game is not running, to activate plugins launch the game first");
                        return oOnPress(Instance, element, e);
                    }
                    
                    if (pid == -1)
                        return oOnPress(Instance, element, e);
                        
                    const std::string plugin_sanitized = sanitize_path(plugin.shellui_path);

                    for (const auto &entry : plist.entries)
                    {
                        if (entry.prx_paths.empty())
                            continue;
                            
                        bool load_for_this_title = false;
                        
                        if (entry.proc_names.size() == 1 && entry.proc_names[0] == "DEFAULT") 
                            load_for_this_title = true;
                        else if (entry.proc_names.size() == 1) 
                            load_for_this_title = (entry.proc_names[0] == running_tid);
                        else 
                            load_for_this_title = std::find(entry.proc_names.begin(), entry.proc_names.end(), running_tid) != entry.proc_names.end();

                        if (!load_for_this_title)
                            continue;

                        for (const auto &prx : entry.prx_paths)
                        {
                            std::string sanitized_prx = sanitize_path(prx);
                            
                            if (sanitized_prx != plugin_sanitized)
                                continue;
                                
                            if (is_prx_loaded_remote(pid, sanitized_prx))
                            {
                                unloadStop_plugin_remote(pid, sanitized_prx.c_str());
                                return oOnPress(Instance, element, e);
                            }
                            
                            if (!loadStart_plugin_remote(pid, sanitized_prx.c_str()))
                                {
                                    return oOnPress(Instance, element, e);
                                    notify("failed to load plugin!");
                                }
                        }
                    }
                }
            }
        }
    }
    else if (is_cust_pkg) {
        if (custom_pkg_list.empty()) {
            return oOnPress(Instance, element, e);
        }
        for (auto selected_pkgs : custom_pkg_list) {
            if (selected_pkgs.id == id) {
                if (is_6xx && !global_conf.DPI_v2) {
                    notify("Turn on Direct Package Installer V2 in the Services menu first");
                    break;
                }
#if SHELL_DEBUG==1
                shellui_log("[Clicked %s] %s path: %s", selected_pkgs.id.c_str(), selected_pkgs.name.c_str(), selected_pkgs.shellui_path.c_str());
#endif
                std::string dl_url;
                if (is_6xx)
                    dl_url = "http://127.0.0.1:12800" + url_escape_path(selected_pkgs.path);
                else
                    dl_url = (selected_pkgs.path.rfind("/data") != std::string::npos) ? selected_pkgs.shellui_path : selected_pkgs.path;

                playgo_info_t playgoinfo = {};
                pkg_info_t pkginfo = {};
                pkg_metadata_t metainfo;
                metainfo.playgo_scenario_id = "";
                metainfo.content_name = "";
                metainfo.content_id = "";
                metainfo.icon_url = "";
                metainfo.ex_uri = "";
                metainfo.uri = dl_url.c_str();
                

                // msgok(MSG_DIALOG::NORMAL, "trying InstallByPackage");
				shellui_log("Installing package from: %s", metainfo.uri);
                int num = sceAppInstUtilInstallByPackage(&metainfo, &pkginfo, &playgoinfo);
                if (num != 0) {
					notify("Failed to install %s\nError: 0x%X", selected_pkgs.name.c_str(), num);
                }
                else
                {
                    notify("%s installation started successfully", selected_pkgs.name.c_str());
                }
            }
        }
    }
    else if (is_game) {
        if(IPC_Client::getInstance(true).Launch_Game_By_ID(id) && global_conf.pause_kstuff_on_open){
            pthread_t thread;
            pthread_create(&thread, nullptr, kstuff_pause_thread, nullptr);
        }
    }
    else if (id.rfind("id_cheat_") != std::string::npos) {
        if(!is_current_game_open){
            notify("The Game is not running, to activate cheats launch the game first");
            shellui_log("Failed to activate %s, game is not running", id.c_str());
            return oOnPress(Instance, element, e);
        }
        char tid[32];
        int cheat_id;
        std::string cheat_name;
        ParseCheatID(id.c_str(), tid, &cheat_id);
        shellui_log("Getting PID for %s", id.c_str());
        int pid = find_pid(tid, false, true, true);
        if(pid < 0) {
            notify("[ERROR] Failed to activate %s\nfailed to find game pid", cheat_name.c_str());   
            shellui_log("Failed to get pid for %s", tid);
            return oOnPress(Instance, element, e);
        }
        
        shellui_log("Got proc for %s, tid %s, pid %i", id.c_str(), tid, pid);
        
        if (IPC_Client::getInstance(true).ToggleGameCheat(pid, tid, cheat_id, cheat_name))
        {
            if (currentCheatTID != tid)
            {
                currentCheatTID = tid;
                bzero(cheatEnabledMap, MAX_CHEATS);
            }

            bool enabled = value == "1";
            cheatEnabledMap[cheat_id] = enabled;
            notify("★ %s [%s] ★", cheat_name.c_str(), enabled ? "ON" : "OFF");
        }
        else{
            notify("[ERROR] Failed to activate %s", cheat_name.c_str());   
        }
    }  //payloads_apps_list
    else if (id.rfind("id_plapp_") != std::string::npos) {
        if(payloads_apps_list.empty()){
           return oOnPress(Instance, element, e);
        }
        // Handle payloads_apps_list
        std::string plapp_id = id;
        for (const auto& plapp : payloads_apps_list) {
            if (plapp.id == plapp_id) {
                // Do something with the matching payload
                break;
            }
        }
    }
    else if (id == "id_save_rp_info"){
      if(usbpath() == -1){
        notify("Failed to save Remote Play info, USB not found");
        return oOnPress(Instance, element, e);
      }

      std::string usb_rp_path = "/usb" + std::to_string(usbpath()) + "/remote_play_info.txt";
      shellui_log("Saving Remote Play info to %s", usb_rp_path.c_str());
      std::ofstream rp_file(usb_rp_path);
      if (!rp_file.is_open()) {
          notify("Failed to open Remote Play info file");
          return oOnPress(Instance, element, e);
      }
      rp_file << remote_play_info;
      rp_file.close();
      notify("Remote Play info saved to /mnt%s", usb_rp_path.c_str());

    }
    else if (id == "id_disp_titleids"){
        if (atol(value.c_str()) == dis_tids) {
            shellui_log("Display TIDs already %s", dis_tids ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        dis_tids = !dis_tids;
        ReloadRNPSApp("NPXS40002");
    }
    else if (id == "id_enable_fan_speed") {
        if (atol(value.c_str()) == global_conf.enable_fan_speed) {
            shellui_log("Fan speed control already %s", global_conf.enable_fan_speed ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        global_conf.enable_fan_speed = !global_conf.enable_fan_speed;
        IPC_Client::getInstance(false).Set_Fan_Threshold(global_conf.fan_threshold, global_conf.enable_fan_speed);

    }
    else if (id == "id_lm_test")
    {
        shellui_log("LM's Test Button Pressed");
        //call_show_alert(element, "msg_error_remoteplay_use_feature");
        //SendShelluiNotify();
        // notify("LM's Test Button Pressed (123)");
    }
    else if (id == "id_ftp_service") {
        if (atol(value.c_str()) == FTP) {
#if SHELL_DEBUG==1
            shellui_log("FTP already %s", FTP ? "Enabled" : "Disabled");
#endif
            return oOnPress(Instance, element, e);
        }
        FTP = !FTP;
        if (IPC_Client::getInstance(true).ToggleSetting(BREW_UTIL_TOGGLE_FTP, FTP) != IPC_Ret::NO_ERROR) {
            notify(FTP ? "FTP Server Failed to Start ..." : "FTP Server Failed to Stop ...");
            FTP = !FTP;
        }
    }
    else if (id == "id_etahen_credits") {
        // notify("Home Menu Button Pressed");
        return oOnPress(Instance, element, e);
    }//
    else if (id == "id_dl_cheats") {
        pthread_t thr;
        pthread_create(&thr, nullptr, download_cheats_thr, nullptr);
        pthread_detach(thr);
        return oOnPress(Instance, element, e);
    }//
    else if (id == "id_reload_cheats") {
        pthread_t thr;
        pthread_create(&thr, nullptr, reload_cheats_thr, nullptr);
        pthread_detach(thr);
        return oOnPress(Instance, element, e);
    }//
    else if (id == "id_klog_service") {
        // see if the resaults agress
        if (atoi(value.c_str()) == Klog) {
            shellui_log("Klog already %s", Klog ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        Klog = !Klog;
        if (IPC_Client::getInstance(true).ToggleSetting(BREW_UTIL_TOGGLE_KLOG, Klog) != IPC_Ret::NO_ERROR) {
            notify(Klog ? "Klog Server Failed to Start ..." : "Klog Server Failed to Stop ...");
            Klog = !Klog;
        }//
    }
    else if (id == "id_dpi_service") {
        if (atoi(value.c_str()) == DPI) {
            shellui_log("DPI already %s", DPI ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        DPI = !DPI;
        if (!IPC_Client::getInstance(true).ToggleDPI(DPI, false)) {
            notify(DPI ? "DPI Server Failed to Start ..." : "DPI Server Failed to Stop ...");
            DPI = !DPI;
        }
    }
    else if (id == "id_DPI_v2_service") {
        if (atoi(value.c_str()) == DPI_v2) {
            shellui_log("DPI_v2 already %s", DPI_v2 ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        DPI_v2 = !DPI_v2;
        if (!IPC_Client::getInstance(true).ToggleDPI(DPI_v2, true)) {
            notify(DPI_v2 ? "DPI_v2 Server Failed to Start ..." : "DPI_v2 Server Failed to Stop ...");
            DPI_v2 = !DPI_v2;
        }
    }
    else if (id == "id_download_store") {
        pthread_t thr;
        pthread_create(&thr, nullptr, store_install_thread, nullptr);
        pthread_detach(thr);

    }
    else if (id == "id_auto_itemzflow") {
        if (atoi(value.c_str()) == Auto_ItemzFlow) {
            shellui_log("ItemzFlow auto launch already %s", Auto_ItemzFlow ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
		}
        Auto_ItemzFlow = !Auto_ItemzFlow;
        //(global_conf.launch_itemzflow ? "ItemzFlow will automatically be opened after" : "ItemzFlow will not be launched on boot");
    }
    else if (id == "id_debug_jb") {
        if (atoi(value.c_str()) == global_conf.debug_app_jb_msg) {
            shellui_log("Debug JB already %s", global_conf.debug_app_jb_msg ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        global_conf.debug_app_jb_msg = !global_conf.debug_app_jb_msg;
        reload_main_settings = true;
    }
    else if (id == "id_debug_legacy_cmd") {
        if (atoi(value.c_str()) == global_conf.debug_legacy_cmd_server) {
            shellui_log("Debug cmd already %s", global_conf.debug_legacy_cmd_server ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        global_conf.debug_legacy_cmd_server = !global_conf.debug_legacy_cmd_server;
        // The daemon starts or stops the server when it reloads config.ini
        reload_main_settings = true;
    }
    else if (id == "id_activate_dumper") {
        int dump_option = atoi(value.c_str());
        shellui_log("Dump option: %d", dump_option);
    }
    else if (id == "id_custom_game_opts") {
        if (atoi(value.c_str()) == global_conf.etaHEN_game_opts) {
            shellui_log("etaHEN Game Options already %s", global_conf.etaHEN_game_opts ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        global_conf.etaHEN_game_opts = !global_conf.etaHEN_game_opts;
        shellui_log("etaHEN Game Options: %s", global_conf.etaHEN_game_opts ? "Enabled" : "Disabled");
    }
    else if (id == "id_start_opt") {
        StartOption = atoi(value.c_str());
        Auto_ItemzFlow = false;
        shellui_log("Start option: %d", StartOption);
    }
    else if (id == "id_selected_cheats_repo") {
        selected_cheats_repo = static_cast<cheats_repo_source>(atoi(value.c_str()));
        shellui_log("Selected cheats repo: %s", selected_cheats_repo == CHEATS_REPO_ETAHEN ? "etaHEN PS5" : "GoldHEN PS4");
    }
    else if (id == "id_lite_mode") {
        if (atoi(value.c_str()) == lite_mode) {
            shellui_log("Lite Mode already %s", lite_mode ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        lite_mode = !lite_mode;
    }
    else if (id == "id_trial_soft") {
	      	trial_expire = atoi(value.c_str());
    }
    else if (id == "id_kit_panel") {
	    	kit_panel = atoi(value.c_str());
        shellui_log("Kit Panel: %d", kit_panel);

        if (!Toggle_Devkit_Panel(kit_panel)) {
		      	notify("Failed to toggle devkit panel");
        }
    }
    else if (id == "id_data_sb") {
        if (atoi(value.c_str()) == Data_SB) {
            shellui_log("Data Sandbox already %s", Data_SB ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        Data_SB = !Data_SB;
    }
    else if (id == "id_ftp_dev_access") {
        if (atoi(value.c_str()) == FTP_Dev_Access) {
            shellui_log("FTP Dev Access already %s", FTP_Dev_Access ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        FTP_Dev_Access = !FTP_Dev_Access;
    }
    else if (id == "id_toolbox_auto_start"){
        if (atoi(value.c_str()) == global_conf.toolbox_auto_start) {
            shellui_log("toolbox Access already %s", global_conf.toolbox_auto_start ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        global_conf.toolbox_auto_start = !global_conf.toolbox_auto_start;
        reload_main_settings = true;
    }
    else if (id == "id_ps5debug") {
        if (atoi(value.c_str()) == sis_PS5Debug) {
            shellui_log("PS5Debug already %s", sis_PS5Debug ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
      
        if(!sis_PS5Debug){
           pthread_t thr;
           pthread_create(&thr, nullptr, load_ps5debug_thr, nullptr);
           pthread_detach(thr);
        }

        sis_PS5Debug = !sis_PS5Debug;
    }
    else if (id == "id_run_linux") {
        IPC_Client::getInstance(true).Launch_Linux();
    }
    else if (id == "id_rest_1") {
        const long seconds = atol(value.c_str());
        delay_secs = seconds < 0 ? 0 : seconds > hen::kRestToolboxDelayMaxSeconds ? hen::kRestToolboxDelayMaxSeconds : seconds;
        reload_main_settings = true;
    }
    else if (id == "id_fan_speed") {
        int &fan_speed = global_conf.fan_threshold;
        fan_speed = atoi(value.c_str());
        if(!global_conf.enable_fan_speed){
            notify("Manual Fan speed threshold is not enabled");
            return oOnPress(Instance, element, e);
        }
        shellui_log("Setting fan speed to %d%%", fan_speed);
        IPC_Client::getInstance(false).Set_Fan_Threshold(fan_speed, global_conf.enable_fan_speed);
    }
    else if (id == "id_rest_2") {
        if (atoi(value.c_str()) == util_rest_kill) {
            shellui_log("util_rest_kill already %s", util_rest_kill ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        util_rest_kill = !util_rest_kill;
    }
    else if (id == "id_rest_3") {
        if (atoi(value.c_str()) == game_rest_kill) {
            shellui_log("game_rest_kill already %s", game_rest_kill ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        game_rest_kill = !game_rest_kill; 
    }
    else if (id == "id_rest_4") {
      bool &disable_for_rest_mode = global_conf.disable_toolbox_auto_start_for_rest_mode ;
      if (atoi(value.c_str()) == disable_for_rest_mode) {
          shellui_log("game_rest_kill already %s", disable_for_rest_mode ? "Enabled" : "Disabled");
          return oOnPress(Instance, element, e);
      }
      disable_for_rest_mode = !disable_for_rest_mode;
      reload_main_settings = true;
    }
    else if (id == "id_pause_kstuff"){
        if (atoi(value.c_str()) == kstuff_pause_opt) {
            shellui_log("kstuff_pause_opt already %s", kstuff_pause_opt ? "Enabled" : "Disabled");
            return oOnPress(Instance, element, e);
        }
        kstuff_pause_opt = atoi(value.c_str());
        pause_resume_kstuff((KstuffPauseStatus)kstuff_pause_opt, true);
            
    }
    else if (id == "id_cheats_shortcut") {
      if (atoi(value.c_str()) == global_conf.cheats_shortcut_opt) {
          shellui_log("Cheats_shortcut already %i", global_conf.cheats_shortcut_opt);
          return oOnPress(Instance, element, e);
      }
      Cheats_Shortcut opt = (Cheats_Shortcut)atoi(value.c_str());
  
      if(opt == CHEATS_SINGLE_SHARE ){
         if(global_conf.kstuff_shortcut_opt == KSTUFF_SINGLE_SHARE){
              shellui_log("Kstuff and Cheats shortcuts cannot be the same, current selection will NOT be saved");
              notify("Kstuff and Cheats shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.toolbox_shortcut_opt == TOOLBOX_SINGLE_SHARE){
              shellui_log("Toolbox and Cheats shortcuts cannot be the same, current selection will NOT be saved");
              notify("Toolbox and Cheats shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.games_shortcut_opt == GAMES_SINGLE_SHARE){
              shellui_log("Games and Cheats shortcuts cannot be the same, current selection will NOT be saved");
              notify("Games and Cheats shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      else if(opt == CHEATS_LONG_SHARE ){
         if(global_conf.kstuff_shortcut_opt == KSTUFF_LONG_SHARE){
              shellui_log("Kstuff and Cheats long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Kstuff and Cheats long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.toolbox_shortcut_opt == TOOLBOX_LONG_SHARE){
              shellui_log("Toolbox and Cheats long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Toolbox and Cheats long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.games_shortcut_opt == GAMES_LONG_SHARE){
              shellui_log("Games and Cheats long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Games and Cheats long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      global_conf.cheats_shortcut_opt = opt;
  }
    else if (id == "id_kstuff_shortcut") {
      if (atoi(value.c_str()) == global_conf.kstuff_shortcut_opt) {
          shellui_log("kstuff_shortcut_opt already %i", global_conf.kstuff_shortcut_opt);
          return oOnPress(Instance, element, e);
      }
      Kstuff_Shortcut opt = (Kstuff_Shortcut)atoi(value.c_str());
  
      if(opt == KSTUFF_SINGLE_SHARE ){
         if(global_conf.cheats_shortcut_opt == CHEATS_SINGLE_SHARE){
              shellui_log("Cheats and Kstuff shortcuts cannot be the same, current selection will NOT be saved");
              notify("Cheats and Kstuff shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.toolbox_shortcut_opt == TOOLBOX_SINGLE_SHARE){
              shellui_log("Toolbox and Kstuff shortcuts cannot be the same, current selection will NOT be saved");
              notify("Toolbox and Kstuff shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.games_shortcut_opt == GAMES_SINGLE_SHARE){
              shellui_log("Games and Kstuff shortcuts cannot be the same, current selection will NOT be saved");
              notify("Games and Kstuff shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      else if(opt == KSTUFF_LONG_SHARE ){
         if(global_conf.cheats_shortcut_opt == CHEATS_LONG_SHARE){
              shellui_log("Cheats and Kstuff long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Cheats and Kstuff long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.toolbox_shortcut_opt == TOOLBOX_LONG_SHARE){
              shellui_log("Toolbox and Kstuff long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Toolbox and Kstuff long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.games_shortcut_opt == GAMES_LONG_SHARE){
              shellui_log("Games and Kstuff long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Games and Kstuff long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      global_conf.kstuff_shortcut_opt = opt;
  }
    else if (id == "id_toolbox_shortcut" ){
      if (atoi(value.c_str()) == global_conf.toolbox_shortcut_opt) {
          shellui_log("toolbox_shortcut_opt already %i", global_conf.toolbox_shortcut_opt);
          return oOnPress(Instance, element, e);
      }
      Toolbox_Shortcut opt = (Toolbox_Shortcut)atoi(value.c_str());
  
      if(opt == TOOLBOX_SINGLE_SHARE ){
         if(global_conf.cheats_shortcut_opt == CHEATS_SINGLE_SHARE){
              shellui_log("Cheats and Toolbox shortcuts cannot be the same, current selection will NOT be saved");
              notify("Cheats and Toolbox shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.kstuff_shortcut_opt == KSTUFF_SINGLE_SHARE){
              shellui_log("Kstuff and Toolbox shortcuts cannot be the same, current selection will NOT be saved");
              notify("Kstuff and Toolbox shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.games_shortcut_opt == GAMES_SINGLE_SHARE){
              shellui_log("Games and Toolbox shortcuts cannot be the same, current selection will NOT be saved");
              notify("Games and Toolbox shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      else if(opt == TOOLBOX_LONG_SHARE ){
         if(global_conf.cheats_shortcut_opt == CHEATS_LONG_SHARE){
              shellui_log("Cheats and Toolbox long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Cheats and Toolbox long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.kstuff_shortcut_opt == KSTUFF_LONG_SHARE){
              shellui_log("Kstuff and Toolbox long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Kstuff and Toolbox long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.games_shortcut_opt == GAMES_LONG_SHARE){
              shellui_log("Games and Toolbox long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Games and Toolbox long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      global_conf.toolbox_shortcut_opt = opt;
  }
    else if (id == "id_games_shortcut" ){
      if (atoi(value.c_str()) == global_conf.games_shortcut_opt) {
          shellui_log("games_shortcut_opt already %i", global_conf.games_shortcut_opt);
          return oOnPress(Instance, element, e);
      }
      Games_Shortcut opt = (Games_Shortcut)atoi(value.c_str());
  
      if(opt == GAMES_SINGLE_SHARE ){
         if(global_conf.cheats_shortcut_opt == CHEATS_SINGLE_SHARE){
              shellui_log("Cheats and Games shortcuts cannot be the same, current selection will NOT be saved");
              notify("Cheats and Games shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.kstuff_shortcut_opt == KSTUFF_SINGLE_SHARE){
              shellui_log("Kstuff and Games shortcuts cannot be the same, current selection will NOT be saved");
              notify("Kstuff and Games shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.toolbox_shortcut_opt == TOOLBOX_SINGLE_SHARE){
              shellui_log("Toolbox and Games shortcuts cannot be the same, current selection will NOT be saved");
              notify("Toolbox and Games shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      else if(opt == GAMES_LONG_SHARE ){
         if(global_conf.cheats_shortcut_opt == CHEATS_LONG_SHARE){
              shellui_log("Cheats and Games long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Cheats and Games long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.kstuff_shortcut_opt == KSTUFF_LONG_SHARE){
              shellui_log("Kstuff and Games long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Kstuff and Games long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
          else if(global_conf.toolbox_shortcut_opt == TOOLBOX_LONG_SHARE){
              shellui_log("Toolbox and Games long shortcuts cannot be the same, current selection will NOT be saved");
              notify("Toolbox and Games long shortcuts cannot be the same, current selection will NOT be saved");
              return oOnPress(Instance, element, e);
          }
      }
      global_conf.games_shortcut_opt = opt;
  }
    else if (id == "id_lite_mode") {
        pthread_t thr = 0;
        if (!lite_mode) {
            shellui_log("ACTIVATING LITE MODE");
            if (plugins_list.empty()) {
                std::string new_xml_string;
                generate_plugin_xml(new_xml_string, 0); // gen plugin list if its empty to be sure all the plugins are looked at
                if (plugins_list.empty()){
					         notify("No running plugins to kill");
			         	}
            }
        
            for (auto plugin : plugins_list) {
                int pid = running_payload_pid(plugin.tid);
                if (pid > 0) {
                    shellui_log("killing pid: 0x%X", pid);
                    IPC_Client::getInstance(false).ForceKillPID(pid);
                    notify("%s killed", plugin.tid.c_str());
                }
            }
            if(!Try_connect_to_host(9021) && !IPC_Client::getInstance(true).Launch_Elfldr()){
                notify("Failed to Launch Johns Elfldr, failed to enter lite mode");
                return oOnPress(Instance, element, e);
            }

            scePthreadCreate(&thr, NULL, switch_to_lite, NULL, "Switch to LITE thr");
            pthread_detach(thr);
        }
		else {
            if(!if_exists("/user/data/etaHEN/etaHEN.bin")){ // shouldnt we also check for *.elf ???
                notify("/data/etaHEN/etaHEN.bin payload not found, please install it first");
                return oOnPress(Instance, element, e);
            }

            scePthreadCreate(&thr, NULL, launch_thr, NULL, "Switch to Normal thr");
            pthread_detach(thr);
		}

        
	} else {
        shellui_log("Not a toolbox item!");
    }

    SaveSettings();
    if(reload_main_settings){
       IPC_Client::getInstance(false).Reload_Daemon_Settings();
    }
    if(reload_util_settings){
       IPC_Client::getInstance(true).Reload_Daemon_Settings();
    }

#if SHELL_DEBUG==1
shellui_log("[LM HOOK] OnPress_Hook: Id: %s, Value: %s", id.c_str(), value.c_str());
#endif

    return oOnPress(Instance, element, e);

}

extern std::string running_tid;
MonoString * CxmlUri_Hook(MonoObject * Instance, MonoString * uri) {

  if (!Instance || !uri) {
    #if SHELL_DEBUG==1 
    shellui_log("CxmlUri_Hook: args are null");
    #endif
    return CxmlUri(Instance, uri);
  }
  std::string uri_string = Mono_to_String(uri);
  #if SHELL_DEBUG==1 
  shellui_log("uri_string: %s", uri_string.c_str());
  #endif
  ///shellui_log("CxmlUri_Hook: %s", uri_string.c_str());
  if (uri_string.rfind("tex_store_icon") != std::string::npos) {
    //shellui_log("CxmlUri_Hook: Returning store icon");
    return mono_string_new(Root_Domain, "/user/data/etaHEN/assets/store.png");
  } else if (uri_string.rfind("tex_game_icon") != std::string::npos) {
    //shellui_log("CxmlUri_Hook: Returning store icon");
    std::string icon = "/user/appmeta/" + running_tid + "/icon0.png";
    if(!if_exists(icon.c_str())){
        icon = "/user/appmeta/external/" + running_tid + "/icon0.png";

        if(!if_exists(icon.c_str())){ // pirated PS5 Games
           std::string game_src = "/system_ex/app/" + running_tid + "/sce_sys/icon0.png"; // shellui cant access this path
           icon = "/user/appmeta/" + running_tid;
           mkdir(icon.c_str(), 0777);
           icon = "/user/appmeta/" + running_tid + "/icon0.png";
           IPC_Client::getInstance(false).CopyFile(game_src, icon);
        }
    }
   // shellui_log("CxmlUri_Hook: %s", icon.c_str());
    return mono_string_new(Root_Domain, icon.c_str());
  }
  else if (uri_string.rfind("//usb") != std::string::npos || uri_string.rfind("//data") != std::string::npos || uri_string.rfind("//user//data") != std::string::npos){
    //replace // with//
    std::string new_uri = uri_string;
    size_t pos = 0;
    while (( pos = new_uri.find("//", pos)) != std::string::npos) {
        new_uri.replace(pos, 2, "/");
    }
    #if SHELL_DEBUG==1 
    shellui_log("CxmlUri_Hook: %s", new_uri.c_str());
    #endif
    return mono_string_new(Root_Domain, new_uri.c_str());
  }
  return CxmlUri(Instance, uri);
}
MonoObject* MemoryStream_Instance = nullptr;


bool is_plugin_loaded(const char *pbuf, const char *titleID)
{
    pid_t pid = -1;
    int f = open(pbuf, O_RDONLY);
    if (f < 0)
        return false; // failed to open, plugin not loaded

    char t[32];
    int r = read(f, t, sizeof(t) - 1);
    close(f);

    if (r <= 0)
        return false;

    t[r] = '\0';
    pid = atoi(t);

    if (pid <= 0)
        return false;

    char name[32];
    if (sceKernelGetProcessName(pid, name) < 0)
    {
        unlink(pbuf);
        return false;
    }

    return true;
}

uint64_t GetManifestResourceStream_Hook(uint64_t inst, MonoString* FileName) {
    
    std::string new_xml_string;
    std::string resourceName = Mono_to_String(FileName);

#if SHELL_DEBUG==1 
    shellui_log("GetManifestResourceStream_Hook: %s", resourceName.c_str());
#endif

    is_plugin = (resourceName == plugin_xml);
    is_debug_settings = (resourceName == debug_settings_xml);
    is_cheats = (resourceName == cheats_xml);
    is_auto_plugin = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.auto_plugins.xml");
    is_app_plugin = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.app_plugins.xml");
  	is_tk_menu = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.testkit_menu.xml");
    is_hb_loader = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.hb_loader.xml");
    is_plapps = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.plapps.xml");
	is_custom_pkg = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.custompkginstaller.xml");
	is_su_menu = (resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.superuser.xml");
    
    is_remote_play = (resourceName == remote_play_xml);


    if(cheats_shortcut_activated || cheats_shortcut_activated_not_open){
        is_debug_settings = false;
        is_cheats = true;
    }
    else if(game_shortcut_activated){
        is_debug_settings = false;
        is_hb_loader = true;
    }

    // TEstKIt OG Debug Settings
    if((resourceName == "Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.og_debug.xml")){
       // shellui_log("Sce.Vsh.ShellUI.Legacy.src.Sce.Vsh.ShellUI.Settings.Plugins.og_debug.xml 111111111");
        return GetManifestResourceStream_Original(inst, mono_string_new(Root_Domain, debug_settings_xml.c_str()));
    }

    if (!is_plugin && !is_debug_settings && !is_cheats && !is_auto_plugin && !is_app_plugin && !is_tk_menu && !is_remote_play && !is_hb_loader && !is_plapps && !is_su_menu && !is_custom_pkg) {
        return GetManifestResourceStream_Original(inst, FileName);
    }


    // Don't try to open the class again if it's already open
    if (!MemoryStream_IO) {
        MonoAssembly* Assembly = mono_domain_assembly_open(Root_Domain, "/system_ex/common_ex/lib/mscorlib.dll");
        MonoImage* mscorelib_image = mono_assembly_get_image(Assembly);
        if (!mscorelib_image) {
            shellui_log("Failed to get mscorelib image");
            return GetManifestResourceStream_Original(inst, FileName);
        }

        MemoryStream_IO = mono_class_from_name(mscorelib_image, "System.IO", "MemoryStream");
        if (!MemoryStream_IO) {
            shellui_log("Failed to open class MemoryStream");
            return GetManifestResourceStream_Original(inst, FileName);
        }
    }

    if (is_debug_settings) {
        LoadSettings();
        new_xml_string = global_conf.lite_mode ? dec_list_xml_str : dec_xml_str;
       // shellui_log("Lite mode is %s", global_conf.lite_mode ? "enabled" : "disabled");
    }
    else if (is_hb_loader){
        if (!games_list.empty()) {
             games_list.clear();
           // shellui_log("games found");
        }
       
        //generate_games_xml(new_xml_string, game_shortcut_activated);
        IPC_Client::getInstance(true).GetGamesList(game_shortcut_activated, new_xml_string);
        game_shortcut_activated = false;
    }
	else if (is_tk_menu) {

        
	     	new_xml_string  = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n"
            "<system_settings version=\"1.0\" plugin=\"debug_settings_plugin\">\n" 
            "\n<setting_list id=\"id_testkit_menu\" title=\"TestKit Menu\">\n";

		    IPC_Client& main_ipc = IPC_Client::getInstance(false);

        if (main_ipc.IsTestKit()) {
            new_xml_string += R"(<list id="id_kit_panel" title="Console Info overlay" >)";
            new_xml_string += R"(<list_item id="id_kit_panel_1" title="On [Custom]" value="0" />)";
            new_xml_string += R"(<list_item id="id_kit_panel_2" title="On + APU Temp" value="1" />)";
            new_xml_string += R"(<list_item id="id_kit_panel_3" title="On + Service Ports + temps" value="2" />)";
            new_xml_string += R"(<list_item id="id_kit_panel_4" title="Off" value="3" />)";
            new_xml_string += R"( </list>)";

            new_xml_string += R"(<list id="id_trial_soft" title="Trial System Software Expiration overlay" >)";
            new_xml_string += R"(<list_item id="id_trial_soft_off" title="Off" value="0" />)";
            new_xml_string += R"(<list_item id="id_trial_soft_1" title="(ON) 1 Day" value="1" />)";
            new_xml_string += R"(<list_item id="id_trial_soft_2" title="(ON) 2 Days" value="2" />)";
            new_xml_string += R"(<list_item id="id_trial_soft_3" title="(ON) Expired" value="3" />)";
		      	new_xml_string += R"( </list>)";

            new_xml_string += R"( <list id="id_controller_pad_usable_ps4_device" title="Enable Controllers for PS4 in Native Games" key="/DEVENV/TOOL/pad_usable_ps4_device" confirm="You need to restart the system to reflect the setting.&#xa;The system will automatically restart when you leave from ★Debug Settings." confirm_phrase="OK,Cancel">)";
            new_xml_string += R"( <list_item id="id_controller_pad_usable_ps4_device_off" title="Off" value="0"/>)";
            new_xml_string += R"( <list_item id="id_controller_pad_usable_ps4_device_on" title="On" value="1"/>)";
            new_xml_string += R"( </list>)";
            new_xml_string += R"( <link id="id_og_debug" title="Orig. Debug Settings" file="og_debug.xml"/> )";
        }
        else {
			      new_xml_string += R"(<label id="id_testkit_494990" title="★ This Menu is not currently available on retail consoles" style="center"/>)";
        }

		    new_xml_string += "\n</setting_list>\n</system_settings>";
    }
    else if (is_custom_pkg) {

        if (!custom_pkg_list.empty()) {
            custom_pkg_list.clear();
            //shellui_log("Custom Pkg Installers found");
        }
        generate_custom_pkg_xml(new_xml_string);
       // shellui_log("Custom Pkg Installers XML: %s", new_xml_string.c_str());
	}
    else if (is_su_menu) {
#if 0
        if (!su_list.empty()) {
            su_list.clear();
            //shellui_log("Superuser apps found");
        }
        generate_su_xml(new_xml_string);
        // shellui_log("Superuser apps XML: %s", new_xml_string.c_str());
#endif
    }
    else if (is_cheats) {
        generate_cheats_xml(new_xml_string, current_menu_tid, (cheats_shortcut_activated || cheats_shortcut_activated_not_open), cheats_shortcut_activated_not_open);
        cheats_shortcut_activated_not_open = cheats_shortcut_activated = false;
    }
    else if (is_plugin) {
       // shellui_log("Plugins clicked");
        if (!plugins_list.empty()) {
            plugins_list.clear();
            //shellui_log("Plugins found");
        }
        generate_plugin_xml(new_xml_string, 0);
       // shellui_log("Plugins XML: %s", new_xml_string.c_str());
    }
	else if (is_auto_plugin) {
        if (!auto_list.empty()) {
            auto_list.clear();
           // shellui_log("Plugins found");
        }
		generate_plugin_xml(new_xml_string, 1);
	} 
    else if (is_app_plugin) {
        if (!app_list.empty()) {
            app_list.clear();
           // shellui_log("Plugins found");
        }
		generate_plugin_xml(new_xml_string, 2);
	} 
    else if (is_remote_play) {
        //shellui_log("Generate remote play XML\n");
        generate_remote_play_xml(new_xml_string);   
  }
	else if (is_plapps) {
        //shellui_log("Generate payloads XML\n");
        if (!payloads_apps_list.empty()) {
             payloads_apps_list.clear();
            //shellui_log("Payloads found");
        }
       generate_plapps_xml(new_xml_string);
  }

    MemoryStream_Instance = New_Mono_XML_From_String(new_xml_string);
    if (!MemoryStream_Instance) {
        return GetManifestResourceStream_Original(inst, FileName);
    }

    return (uint64_t)MemoryStream_Instance;
}

extern uint8_t store_png_start[];
extern const unsigned int store_png_size;

extern "C" int sceKernelGetPs4SystemSwVersion(OrbisKernelSwVersion *);

MonoMethod* set_value_method = nullptr;
int OnPreCreate_Hook(MonoObject* Instance, MonoObject* element) {
    bool& FTP = global_conf.FTP;
    bool& Klog = global_conf.Klog;
    bool& DPI = global_conf.DPI;
    bool& DPI_v2 = global_conf.DPI_v2;
    int & kstuff_pause_opt = global_conf.kstuff_pause_opt;
    MonoString* s_MonoText = nullptr;

    char tid[32] = { 0 };
    int cheat_id = 0;

    if (!Instance || !element)
    {
#if SHELL_DEBUG==1
        shellui_log("[LM HOOK] OnPreCreate_Hook: args are null");
#endif
        return oOnPreCreate(Instance, element);
    }

    std::string id = GetPropertyValue(element, "Id");
   // shellui_log("[LM HOOK] OnPreCreate_Hook: Id: %s", id.c_str());

    if (!set_value_method) {
        MonoAssembly* Legacy_assembly = mono_domain_assembly_open(Root_Domain, legacy_dec.c_str());
        if (!Legacy_assembly) {
            shellui_log("Failed to open assembly.");
            return -1;
        }

        // Get the image
        MonoImage* leg_img = mono_assembly_get_image(Legacy_assembly);
        if (!leg_img) {
            shellui_log("Failed to get image.");
            return -1;
        }

        MonoClass* klass = mono_class_from_name(leg_img, UI3_dec.c_str(), "SettingElement");
        if (!klass) {
            sceKernelDebugOutText(0, "Failed to find class\n");
            return -1;
        }

        MonoProperty* s_Property = mono_class_get_property_from_name(klass, "Value");
        if (s_Property == NULL) {
            shellui_log("Failed to find property");
            return -1;
        }

        set_value_method = mono_property_get_set_method(s_Property);
        if (set_value_method == NULL) {
            shellui_log("Failed to find set method");
            return -1;
        }
    }

    if (!plugins_list.empty()) {
        for (auto plugin : plugins_list) {
            if (plugin.id == id) {              
                const bool loaded = running_payload_pid(plugin.tid) > 0;
                s_MonoText = mono_string_new(Root_Domain, loaded ? "1" : "0");
            }
        }
    }

    if (!auto_list.empty()) {
        for (auto plugin : auto_list) {
            if (plugin.id == id) {
                std::string auto_path = plugin.shellui_path + ".auto_start";
                s_MonoText = mono_string_new(Root_Domain, if_exists(auto_path.c_str()) ? "1" : "0");
            }
        }
    }
    
    if (!app_list.empty()) {
        int bigAppId;
        Get_Running_App_TID(running_tid, bigAppId);
        int pid = find_pid(running_tid.c_str(), false, true, true);

        for (auto plugin : app_list) {
            if (plugin.id == id) {
                ensure_pluginldr_ini_exists();
                bool loaded = is_prx_loaded_remote(pid, plugin.shellui_path, nullptr);
                s_MonoText = mono_string_new(Root_Domain, loaded ? "1" : "0");
            }
        }
    }

    if (id == "id_lm_test") {
        s_MonoText = mono_string_new(Root_Domain, "0");
    }
    else if (id == "id_overlay_gpu") {
		s_MonoText = mono_string_new(Root_Domain, global_conf.overlay_gpu ? "1" : "0");
    }
    else if (id == "id_overlay_fps") {
		s_MonoText = mono_string_new(Root_Domain, global_conf.overlay_fps ? "1" : "0");
    }
	else if (id == "id_overlay_ip") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.overlay_ip ? "1" : "0");
	}
    else if (id == "id_overlay_kstuff") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.overlay_kstuff ? "1" : "0");
    }
    else if (id == "id_all_cpu_usage") {
		s_MonoText = mono_string_new(Root_Domain, global_conf.all_cpu_usage ? "1" : "0");
    }
	else if (id == "id_overlay_cpu") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.overlay_cpu ? "1" : "0");
	}
    else if (id == "id_overlay_ram") {
		s_MonoText = mono_string_new(Root_Domain, global_conf.overlay_ram ? "1" : "0");
    }
    else if (id == "id_kstuff_autoload") {
		s_MonoText = mono_string_new(Root_Domain, global_conf.kstuff_autoload ? "1" : "0");
    }
    else if (id == "id_enable_kstuff_on_close") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.enable_kstuff_on_close ? "1" : "0");
    }
    else if (id == "id_pause_kstuff_on_open"){
        s_MonoText = mono_string_new(Root_Domain, global_conf.pause_kstuff_on_open ? "1" : "0");
    }
    else if (id == "id_pause_kstuff_on_open_secs"){
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.pause_kstuff_on_open_secs).c_str());
    }
    else if (id == "id_disp_titleids"){
        s_MonoText = mono_string_new(Root_Domain, global_conf.display_tids ? "1" : "0");
    }
    else if (id == "id_enable_fan_speed"){
        s_MonoText = mono_string_new(Root_Domain, global_conf.enable_fan_speed ? "1" : "0");
    }
    else if (id == "id_ftp_service") {
        s_MonoText = mono_string_new(Root_Domain, FTP ? "1" : "0");
    }
    else if (id == "id_klog_service") {
        s_MonoText = mono_string_new(Root_Domain, Klog ?  "1" : "0");
    }
    else if (id == "id_dpi_service") {
        s_MonoText = mono_string_new(Root_Domain, DPI ?  "1" : "0");
    }
    else if (id == "id_DPI_v2_service") {
        s_MonoText = mono_string_new(Root_Domain, DPI_v2 ?  "1" : "0");
    }
    else if (id == "id_selected_cheats_repo") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.selected_cheats_repo ? "1" : "0");
    }
    else if (id == "id_start_opt") {
        int opt = global_conf.start_option;
        if (global_conf.launch_itemzflow && !global_conf.start_option) {
            opt = 4;
        }
        s_MonoText = mono_string_new(Root_Domain, std::to_string(opt).c_str());
    }
    else if (id == "id_trial_soft") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.trial_soft_expire_time).c_str());
    }
    else if (id == "id_kit_panel") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.kit_panel_info).c_str());
    }
    else if (id == "id_data_sb") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.allow_data_sandbox ? "1" : "0");
	  }
    else if (id == "id_ftp_dev_access") {
		    s_MonoText = mono_string_new(Root_Domain, global_conf.ftp_dev_access ? "1" : "0");
 	  }
    else if (id == "id_ps5debug") {
		    s_MonoText = mono_string_new(Root_Domain, global_conf.PS5Debug ? "1" : "0");
	  }
    else if (id == "id_rest_1") {
         s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.rest_delay_seconds).c_str());
    }
    else if (id == "id_fan_speed") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.fan_threshold).c_str());
    }
    else if (id == "id_rest_2") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.util_rest_kill ? "1" : "0");
    }
    else if (id == "id_rest_3") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.game_rest_kill ? "1" : "0");
    }
    else if (id == "id_rest_4") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.disable_toolbox_auto_start_for_rest_mode ? "1" : "0");
    }
    else if (id == "id_lite_mode") {
	      s_MonoText = mono_string_new(Root_Domain, global_conf.lite_mode ? "1" : "0");
	  } 
    else if (id == "id_pause_kstuff") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(kstuff_pause_opt).c_str());
    }
    else if (id.rfind("id_cheat_") != std::string::npos) {
        if(is_current_game_open){
           ParseCheatID(id.c_str(), tid, &cheat_id);
           bool enabled = cheatEnabledMap[cheat_id];
           s_MonoText = mono_string_new(Root_Domain, enabled ? "1" : "0");
        }
    }
    else if (id.rfind("id_toolbox_shortcut") != std::string::npos){
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.toolbox_shortcut_opt).c_str());
    }
    else if (id == "id_cheats_shortcut") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.cheats_shortcut_opt).c_str());
    }
    else if (id == "id_games_shortcut") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.games_shortcut_opt).c_str());
    }
    else if (id == "id_kstuff_shortcut") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.kstuff_shortcut_opt).c_str());
    }
    else if (id == "id_toolbox_auto_start") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.toolbox_auto_start ? "1" : "0");
    }
    else if (id == "id_debug_jb"){
       s_MonoText = mono_string_new(Root_Domain, global_conf.debug_app_jb_msg ? "1" : "0");
    }
    else if (id == "id_debug_legacy_cmd") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.debug_legacy_cmd_server ? "1" : "0");
    }
    else if (id == "id_custom_game_opts"){
       s_MonoText = mono_string_new(Root_Domain, global_conf.etaHEN_game_opts ? "1" : "0");
    }
    else if (id == "id_auto_eject") {
        s_MonoText = mono_string_new(Root_Domain, global_conf.auto_eject_disc ? "1" : "0");
    }
    else if (id == "id_overlay_change_pos") {
        s_MonoText = mono_string_new(Root_Domain, std::to_string(global_conf.overlay_pos).c_str());
	}

    if(s_MonoText)
       mono_runtime_invoke(set_value_method, element, (void**)&s_MonoText, NULL);

    return oOnPreCreate(Instance, element);
}

void CheckRunningOnMainThread() {
	//notify("Main thread check called!");
}
void Patch_Main_thread_Check(MonoImage * image_core) {

    uint64_t real_addr = Get_Address_of_Method(image_core, "Sce.PlayStation.Core.Runtime", "Diagnostics", "CheckRunningOnMainThread", 0);
    if (!real_addr) {
#if SHELL_DEBUG==1
        shellui_log("Failed to get method address");
#endif
        return;
    }
#if SHELL_DEBUG==1
    shellui_log("changing permissions on (%p).", real_addr);
#endif
    
	DetourFunction(real_addr, (void*)&CheckRunningOnMainThread);
#if SHELL_DEBUG==1
    shellui_log("Main thread check patched\n");
#endif

}
static constexpr const char kHomeTopNavUri[] = "etaHENMU?NavUI=1";
static constexpr const char kLegacyHomeTopNavUri[] = "etaHENMU?NavUI";

static bool is_home_top_nav_uri(const std::string &uri) {
  return uri == kHomeTopNavUri || uri == kLegacyHomeTopNavUri;
}

// Common logic function
bool handle_uri_boot_common(MonoString* uri, int opt, MonoString* titleIdForBootAction) {
    std::string uri_string = Mono_to_String(uri);
    std::string titleId = titleIdForBootAction ? Mono_to_String(titleIdForBootAction) : "";
    
#if SHELL_DEBUG==1
    shellui_log("Boot: %s (%s), OPT %i", 
                uri_string.c_str(), 
                !titleId.empty() ? titleId.c_str() : "NULL", 
                opt);
#endif
  
    if(uri_string == "etaHEN?webMAN_Games") {
#if SHELL_DEBUG==1
      shellui_log("webMAN Games URI detected");
#endif
      game_shortcut_activated = true;
      return true; // Signal to redirect
    }
    else if(uri_string == "etaHEN?webMAN_Games_media") {
#if SHELL_DEBUG==1
        shellui_log("webMAN Games URI detected");
#endif
        game_shortcut_activated_media = game_shortcut_activated = true;
        return true; // Signal to redirect
    }
    else if(uri_string == "etaHEN?Cheats") {
#if SHELL_DEBUG==1
      shellui_log("cheats_shortcut URI detected");
#endif
      cheats_shortcut_activated = true;
      return true; // Signal to redirect
    }
    else if(uri_string == "etaHEN?Cheats_not_open") {
#if SHELL_DEBUG==1
      shellui_log("cheats_shortcut (not open) URI detected");
#endif
      cheats_shortcut_activated_not_open = true;
      return true;
    }
    else if (uri_string == "etaHEN?Dump") {
#if SHELL_DEBUG==1
        shellui_log("Dump URI detected");
#endif
        IPC_Client::getInstance(false).Launch_Dumper();
        return true; // Signal to redirect
    }
    else if (uri_string == "etaHEN?DL_UPDATE") {
#if SHELL_DEBUG==1
        shellui_log("DL_UPDATE URI detected");
#endif
        
        return true; // Signal to redirect
    }
    else if (is_home_top_nav_uri(uri_string)) {
#if SHELL_DEBUG==1
      shellui_log("HomeUI top-nav etaHEN URI detected");
#endif
      return true;
    }

    return false; // No redirect needed
  }
  
  bool uri_boot_hook(MonoString* uri, int opt, MonoString* titleIdForBootAction) {

    if(handle_uri_boot_common(uri, opt, titleIdForBootAction)) {
      return boot_orig(
          mono_string_new(Root_Domain, shellui_debug_settings_toolbox_uri()), opt,
          titleIdForBootAction);
    }

    // On 11.6+, appdb Debug Settings and other deeplinks must avoid the RN screen.
    const std::string original_uri = Mono_to_String(uri);
    const std::string rewritten = shellui_rewrite_debug_settings_route(original_uri);
    if (rewritten != original_uri) {
#if SHELL_DEBUG == 1
      shellui_log("Boot: rewrite debug_settings → old: %s", rewritten.c_str());
#endif
      return boot_orig(mono_string_new(Root_Domain, rewritten.c_str()), opt,
                       titleIdForBootAction);
    }

    return boot_orig(uri, opt, titleIdForBootAction);
  }
  
  bool uri_boot_hook_2(MonoString* uri, int opt) {

    const std::string original_uri = Mono_to_String(uri);
  #if SHELL_DEBUG==1
    shellui_log("uri_boot_hook_2: %s, opt: %i", original_uri.c_str(), opt);
  #endif
    if(handle_uri_boot_common(uri, opt, nullptr)) {
      // Redirect to debug settings (no titleId parameter for older fw).
      return boot_orig_2(
          mono_string_new(Root_Domain,
                          shellui_debug_settings_toolbox_uri_simple()),
          opt);
    }

    const std::string rewritten = shellui_rewrite_debug_settings_route(original_uri);
    if (rewritten != original_uri) {
#if SHELL_DEBUG == 1
      shellui_log("Boot2: rewrite debug_settings → old: %s", rewritten.c_str());
#endif
      return boot_orig_2(mono_string_new(Root_Domain, rewritten.c_str()), opt);
    }

    return boot_orig_2(uri, opt);
  }

  GamePadData GetData_hook(int deviceIndex) {
    GamePadData result;
    bool cheas_sc_activated = false;
    bool game_sc_activated = false;
    bool kstuff_sc_activated = false;
    bool toolbox_sc_activated = false;
  
    const std::chrono::milliseconds LONG_PRESS_DURATION(1000); // 1 second
  
    // Static variables for Cheats shortcut hold detection
    static bool cheats_pressed = false;
    static std::chrono::steady_clock::time_point cheats_press_start;
    static bool cheats_long_press_triggered = false;
  
    // Static variables for Games shortcut hold detection
    static bool games_pressed = false;
    static std::chrono::steady_clock::time_point games_press_start;
    static bool games_long_press_triggered = false;
  
    // Static variables for Kstuff shortcut hold detection
    static bool kstuff_pressed = false;
    static std::chrono::steady_clock::time_point kstuff_press_start;
    static bool kstuff_long_press_triggered = false;
  
    // Static variables for Toolbox shortcut hold detection
    static bool toolbox_pressed = false;
    static std::chrono::steady_clock::time_point toolbox_press_start;
    static bool toolbox_long_press_triggered = false;

  
    result = GetData(deviceIndex);

    // Cheats Shortcut
    if (global_conf.cheats_shortcut_opt != CHEATS_SC_OFF) {
      bool cheats_buttons_held = false;
  
      switch (global_conf.cheats_shortcut_opt) {
      case R3_L3:
        cheats_buttons_held = (result.Buttons & R3) && (result.Buttons & L3);
        break;
      case L2_TRIANGLE:
        cheats_buttons_held = (result.Buttons & L2) && (result.Buttons & Triangle);
        break;
      case LONG_OPTIONS:
        cheats_buttons_held = (result.Buttons & Option);
        break;
      default:
        break;
      }
  
      if (cheats_buttons_held) {
        if (!cheats_pressed) {
          cheats_pressed = true;
          cheats_press_start = std::chrono::steady_clock::now();
          cheats_long_press_triggered = false;
          #if SHELL_DEBUG == 1
          shellui_log("Cheats buttons pressed - starting timer");
          #endif
        } else {
          auto current_time = std::chrono::steady_clock::now();
          auto hold_duration = std::chrono::duration_cast < std::chrono::milliseconds > (
            current_time - cheats_press_start
          );
  
          // Log every 500ms to track progress
          static auto last_log_time = std::chrono::steady_clock::now();
          if (std::chrono::duration_cast < std::chrono::milliseconds > (
              current_time - last_log_time) >= std::chrono::milliseconds(500)) {
              #if SHELL_DEBUG == 1
              shellui_log("Cheats buttons held for %lld ms (need %lld ms)",
              hold_duration.count(),
              LONG_PRESS_DURATION.count());
              #endif
            last_log_time = current_time;
          }
  
          if (hold_duration >= LONG_PRESS_DURATION && !cheats_long_press_triggered) {
            #if SHELL_DEBUG == 1
            shellui_log("Cheats long press threshold reached! Duration: %lld ms",
              hold_duration.count());
            #endif
            cheas_sc_activated = true;
            cheats_long_press_triggered = true;
          }
        }
      } else {
        if (cheats_pressed) {
          #if SHELL_DEBUG == 1
          auto current_time = std::chrono::steady_clock::now();
          auto hold_duration = std::chrono::duration_cast < std::chrono::milliseconds > (
            current_time - cheats_press_start
          );
          shellui_log("Cheats buttons released after %lld ms (needed %lld ms)",
            hold_duration.count(),
            LONG_PRESS_DURATION.count());
          #endif
        }
        cheats_pressed = false;
        cheats_long_press_triggered = false;
      }
  
      if (cheas_sc_activated) {
#if SHELL_DEBUG == 1
        shellui_log("Cheats Shortcut Activated");
#endif
        GoToURI("etaHEN?Cheats");
        result.Buttons = None; // Clear the Select button to prevent triggering other actions
        cheas_sc_activated = false; // Reset the flag
      }
    }
  
    // Games Shortcut
    if (global_conf.games_shortcut_opt != GAMES_SC_OFF) {
      bool games_buttons_held = false;
  
      switch (global_conf.games_shortcut_opt) {
      case R1_L1:
        games_buttons_held = (result.Buttons & R1) && (result.Buttons & L1);
        break;
      case L2_O:
        games_buttons_held = (result.Buttons & L2) && (result.Buttons & Circle);
        break;
      default:
        break;
      }
  
      if (games_buttons_held) {
        if (!games_pressed) {
          games_pressed = true;
          games_press_start = std::chrono::steady_clock::now();
          games_long_press_triggered = false;
        } else {
          auto current_time = std::chrono::steady_clock::now();
          auto hold_duration = std::chrono::duration_cast < std::chrono::milliseconds > (
            current_time - games_press_start
          );
  
          if (hold_duration >= LONG_PRESS_DURATION && !games_long_press_triggered) {
            game_sc_activated = true;
            games_long_press_triggered = true;
          }
        }
      } else {
        games_pressed = false;
        games_long_press_triggered = false;
      }
  
      if (game_sc_activated) {
#if SHELL_DEBUG == 1
        shellui_log("Games Shortcut Activated");
#endif
        GoToURI("etaHEN?webMAN_Games");
        result.Buttons = None; // Clear the Select button to prevent triggering other actions
      }
    }
  
    // Kstuff Shortcut
    if (global_conf.kstuff_shortcut_opt != KSTUFF_SC_OFF) {
      bool kstuff_buttons_held = false;
  
      switch (global_conf.kstuff_shortcut_opt) {
      case R2_L2:
        kstuff_buttons_held = (result.Buttons & R2) && (result.Buttons & L2);
        break;
      case L2_SQUARE:
        kstuff_buttons_held = (result.Buttons & L2) && (result.Buttons & Square);
        break;
      default:
        break;
      }
  
      if (kstuff_buttons_held) {
        if (!kstuff_pressed) {
          kstuff_pressed = true;
          kstuff_press_start = std::chrono::steady_clock::now();
          kstuff_long_press_triggered = false;
        } else {
          auto current_time = std::chrono::steady_clock::now();
          auto hold_duration = std::chrono::duration_cast < std::chrono::milliseconds > (
            current_time - kstuff_press_start
          );
  
          if (hold_duration >= LONG_PRESS_DURATION && !kstuff_long_press_triggered) {
            kstuff_sc_activated = true;
            kstuff_long_press_triggered = true;
          }
        }
      } else {
        kstuff_pressed = false;
        kstuff_long_press_triggered = false;
      }
  
      if (kstuff_sc_activated) {
        //  shellui_log("Kstuff Shortcut Activated");
        if(!global_conf.kstuff_autoload || if_exists("/usb0/etaHEN/no_kstuff")){
            notify("Kstuff auto-start is disabled, shortcut unable to continue...");
            return result;
		}
        pause_resume_kstuff(((global_conf.kstuff_pause_opt != NOT_PAUSED) ? NOT_PAUSED : BOTH_PAUSED), true);
        result.Buttons = None; // Clear the Select button to prevent triggering other actions
        //shellui_log("kstuff_pause_opt %d, %s", global_conf.kstuff_pause_opt, global_conf.kstuff_pause_opt != NOT_PAUSED ? "Resuming kstuff" : "Pausing kstuff");
      }
    }
  
    // Toolbox Shortcut
    if (global_conf.toolbox_shortcut_opt != TOOLBOX_SC_OFF) {
      bool toolbox_buttons_held = false;
  
      switch (global_conf.toolbox_shortcut_opt) {
      case L2_R3:
        toolbox_buttons_held = (result.Buttons & L2) && (result.Buttons & R3);
        break;
      default:
        break;
      }
  
      if (toolbox_buttons_held) {
        if (!toolbox_pressed) {
          toolbox_pressed = true;
          toolbox_press_start = std::chrono::steady_clock::now();
          toolbox_long_press_triggered = false;
        } else {
          auto current_time = std::chrono::steady_clock::now();
          auto hold_duration = std::chrono::duration_cast < std::chrono::milliseconds > (
            current_time - toolbox_press_start
          );
  
          if (hold_duration >= LONG_PRESS_DURATION && !toolbox_long_press_triggered) {
            toolbox_sc_activated = true;
            toolbox_long_press_triggered = true;
          }
        }
      } else {
        toolbox_pressed = false;
        toolbox_long_press_triggered = false;
      }
  
      if (toolbox_sc_activated) {
#if SHELL_DEBUG == 1
        shellui_log("Toolbox Shortcut Activated");
#endif
        GoToURI("pssettings:play?mode=settings&function=debug_settings");
        result.Buttons = None; // Clear the Select button to prevent triggering other actions
      }
    }
  
#if SHELL_DEBUG==1
    if (result.Buttons & Option) {
      shellui_log("Option button pressed");
    }
#endif
  
    return result;
  }

bool CaptureScreen(){
   
  if (global_conf.lite_mode) {
    return false;
  }

  if(global_conf.cheats_shortcut_opt == CHEATS_LONG_SHARE){
    //shellui_log("CaptureScreen: Long Share Shortcut activated");
    GoToURI("etaHEN?Cheats");
    return true;
  }
  else if (global_conf.games_shortcut_opt == GAMES_LONG_SHARE){
    //shellui_log("CaptureScreen: Long Share Shortcut activated");
    GoToURI("etaHEN?webMAN_Games");
    return true;
  }
  else if (global_conf.kstuff_shortcut_opt == KSTUFF_LONG_SHARE){
    //shellui_log("CaptureScreen: Long Share Shortcut activated");
    pause_resume_kstuff(((global_conf.kstuff_pause_opt != NOT_PAUSED) ? NOT_PAUSED : BOTH_PAUSED), true);
    return true;
  }
  else if (global_conf.toolbox_shortcut_opt == TOOLBOX_LONG_SHARE){
    //shellui_log("CaptureScreen: Long Share Shortcut activated");
    GoToURI("pssettings:play?mode=settings&function=debug_settings");
    return true;
  }

  return false;
}
void CaptureScreen_old(MonoObject *inst, int userId, long deviceId, int capType, MonoObject* capInfo){
#if SHELL_DEBUG == 1
  shellui_log("CaptureScreen: userId: %d, deviceId: %ld, capType: %d", userId, deviceId, capType);
#endif

  if(CaptureScreen()){
#if SHELL_DEBUG == 1
    shellui_log("CaptureScreen: Shortcut activated, redirecting");
#endif
    return;
  }
  CaptureScreen_orig_old(inst, userId, deviceId, capType, capInfo);

}

void CaptureScreen_new(MonoObject * inst, int userId, long deviceId, int capType, MonoString* format, MonoObject* capInfo) {
#if SHELL_DEBUG == 1
  shellui_log("CaptureScreen_new: userId: %d, deviceId: %ld, capType: %d", userId, deviceId, capType);
#endif
  if(CaptureScreen()){
#if SHELL_DEBUG == 1
    shellui_log("CaptureScreen_new: Shortcut activated, redirecting");
#endif
    return;
  }
  CaptureScreen_orig_new(inst, userId, deviceId, capType, format, capInfo);
}

void OnShareButton(MonoObject * data) {
#if SHELL_DEBUG == 1
  shellui_log("OnShareButton: data: %p", data);
#endif

  if (global_conf.lite_mode) {
    OnShareButton_orig(data);
    return;
  }

  if( global_conf.cheats_shortcut_opt == CHEATS_SINGLE_SHARE) {
    // shellui_log("Share Shortcut: Redirecting to Cheats");
    GoToURI("etaHEN?Cheats");
    return;
  }
  else if (global_conf.games_shortcut_opt == GAMES_SINGLE_SHARE) {
    // shellui_log("Share Shortcut: Redirecting to Games");
    GoToURI("etaHEN?webMAN_Games");
    return;
  }
  else if (global_conf.kstuff_shortcut_opt == KSTUFF_SINGLE_SHARE) {
    // shellui_log("Share Shortcut: Pausing Kstuff");
    pause_resume_kstuff(((global_conf.kstuff_pause_opt != NOT_PAUSED) ? NOT_PAUSED : BOTH_PAUSED), true);
    //shellui_log("kstuff_pause_opt %d, %s", global_conf.kstuff_pause_opt, global_conf.kstuff_pause_opt != NOT_PAUSED ? "Resuming kstuff" : "Pausing kstuff");
    return;
  }
  else if (global_conf.toolbox_shortcut_opt == TOOLBOX_SINGLE_SHARE) {
    // shellui_log("Share Shortcut: Redirecting to Toolbox");
    GoToURI("pssettings:play?mode=settings&function=debug_settings");
    return;
  }

  OnShareButton_orig(data);
}

void save_appid(int value, const char* filename) {
    std::ofstream file(filename);
    file << value;
}
bool app_launched = false;
int LaunchApp(MonoString* titleId, uint64_t* args, int argsSize, LaunchAppParam *param){
#if 1
   if(!if_exists("/system_tmp/patch_plugin")) {
      #if SHELL_DEBUG == 1
      shellui_log("patch plugin not running .. returning with orig");
      #endif
	  int ret = LaunchApp_orig(titleId, args, argsSize, param);
      if (ret < 0) {
         shellui_log("LaunchApp %s failed: 0x%X", Mono_to_String(titleId).c_str(), ret);
         #if SHELL_DEBUG == 1
         notify("LaunchApp failed with error code: %d", ret);
         #endif
         return ret;
      }

      app_launched = true;
      if(global_conf.pause_kstuff_on_open && Mono_to_String(titleId) != "ITEM00001" && Mono_to_String(titleId).rfind("NPXS") == std::string::npos){
         pthread_t thread;
         shellui_log("Pausing Kstuff on app launch for %s in %d seconds", mono_string_to_utf8(titleId), global_conf.pause_kstuff_on_open_secs);
         pthread_create(&thread, nullptr, kstuff_pause_thread, nullptr);
      }

      return ret;

   }
#endif
#if SHELL_DEBUG == 1
  shellui_log("LaunchApp called with titleId: %s, argsSize: %d, param->size: %d", mono_string_to_utf8(titleId), argsSize, param->size);
#endif
  notify("Launching app: %s checking for patches ...", mono_string_to_utf8(titleId));

  int ret = LaunchApp_orig(titleId, args, argsSize, param);
  if (ret < 0) {
    shellui_log("LaunchApp %s failed: 0x%X", Mono_to_String(titleId).c_str(), ret);
    #if SHELL_DEBUG == 1
    notify("LaunchApp failed with error code: %d", ret);
    #endif
    return ret;
  }

  app_launched = true;
  if(global_conf.pause_kstuff_on_open && Mono_to_String(titleId) != "ITEM00001" && Mono_to_String(titleId).rfind("NPXS") == std::string::npos){
    pthread_t thread;
     shellui_log("Pausing Kstuff on app launch for %s in %d seconds", mono_string_to_utf8(titleId), global_conf.pause_kstuff_on_open_secs);
    pthread_create(&thread, nullptr, kstuff_pause_thread, nullptr);
  }

 #if SHELL_DEBUG == 1
  notify("LaunchApp returned: %d", ret);
  #endif

  save_appid(ret, "/system_tmp/app_launched");
  return ret;

}

int sceRegMgrGetInt_hook(long regid, int* out_val){
  bool dis_tids = global_conf.display_tids;

  if(dis_tids && regid == SCE_REGMGR_ENT_KEY_DEVENV_TOOL_SHELLUI_disp_titleid){
    if (out_val) {
       *out_val = 1;
    }
#if SHELL_DEBUG==1
    shellui_log("RegMGR lookup called for SHELLUI_disp_titleid, spoofing out_var to 1");
#endif
    return 0;
  }

  #define visualize_fps_range 2013460994
  #define visualize_fps_en 2013460993
  #define visualize_fps_pos 2013460995
  #define visualize_fps_port 2013460996
  static int (*crash)() = nullptr;

  if(regid == visualize_fps_range) {
      crash();
    shellui_log("visualize_fps_range regid %lx", regid);
    if (out_val) {
      *out_val = 2;
    }
    return 0;
  }
  else if(regid == visualize_fps_en) {

	  crash();
    shellui_log("visualize_fps_en regid %lx", regid); 
    if (out_val) {
      *out_val = 3;
    }
    return 0;
  }
  else if(regid == visualize_fps_pos) {
      crash();
    shellui_log("visualize_fps_pos regid %lx", regid);
    if (out_val) {
      *out_val = 1;
    }
    return 0;
  }
  else if(regid == visualize_fps_port) {
      crash();
    shellui_log("visualize_fps_port regid %lx", regid);
    if (out_val) {
      *out_val = 0;
    }

    return 0;
  }

  //shellui_log("sceRegMgrGetInt_hook: regid %lx", regid);

  int ret = 0;
  if(__sys_regmgr_call(2, regid, &ret, out_val, SCE_REGMGR_INT_SIZE)){
#if SHELL_DEBUG==1
    shellui_log("sceRegMgrGetInt_hook: Failed to get regid 0x%lx, ret %d", regid, ret);
#endif
    ret = SCE_REGMGR_ERROR_PRM_REGID;
  }

  return ret;
}
static std::string extractTIDFromURI(const std::string& url) {
    const std::string prefix = "titleId=";
    size_t pos = url.find(prefix);
    
    if (pos != std::string::npos) {
        pos += prefix.length();
        size_t end = url.find('&', pos);
        if (end == std::string::npos) {
            return url.substr(pos);
        } else {
            return url.substr(pos, end - pos);
        }
    }
    return std::string(); // Not found
}

/*
 * 11.6+ navigation notes (NPXS40008 + Legacy UI3):
 *
 *   function=debug_settings     → RN DebugSettingsScreen  (no toolbox XML)
 *   function=debug_settings_old → DebugSettingsOldScreen → Legacy SettingPage
 *                                 (GetManifestResourceStream → toolbox XML)
 *
 * DO NOT use GoToURI / ItemzLaunchByUri for in-Settings redirects — it relaunches
 * the RN settings app and drops ps5:settings:main (Back cannot return home).
 *
 * Use BootHelper.Boot for in-session navigation:
 *   main → debug settings old → SettingPage
 *
 * Debounce only (short window). A sticky "pending" flag is wrong: UpdateNavigationState
 * often never reports "DebugSettingsOldScreen" in ToString after a successful open, so
 * the flag stayed true forever → 2nd GetModel no-ops + skips orig → blank RN page.
 */


/** Ignore duplicate GetModel + UpdateNavigationState within this window. */

/** In-app navigate to legacy DebugSettingsOldScreen (not a full ShellUI re-launch). */
static void navigate_legacy_debug_settings(const char *reason) {
  if (within_legacy_nav_debounce()) {
    shellui_log("[DBG-NAV] debounce skip (%s)", reason);
    return;
  }

  MonoDomain *dom = (mono_domain_get ? mono_domain_get() : nullptr);
  if (!dom)
    dom = Root_Domain;
  if (!dom || !mono_string_new) {
    shellui_log("[DBG-NAV] no domain; fallback GoToURI (%s)", reason);
    GoToURI(shellui_debug_settings_toolbox_uri_simple());
    return;
  }

  MonoString *uri =
      mono_string_new(dom, shellui_debug_settings_toolbox_uri_simple());
  if (!uri) {
    shellui_log("[DBG-NAV] mono_string_new failed; fallback GoToURI (%s)", reason);
    GoToURI(shellui_debug_settings_toolbox_uri_simple());
    return;
  }

  if (boot_orig) {
    const bool ok = boot_orig(uri, 0, nullptr);
    shellui_log("[DBG-NAV] BootHelper.Boot(3) → legacy (%s) ret=%d", reason, ok ? 1 : 0);
    // If BootHelper failed, allow an immediate retry on next GetModel/nav tick.
    if (!ok)
      clear_legacy_nav_debounce("Boot(3) failed");
    return;
  }
  if (boot_orig_2) {
    const bool ok = boot_orig_2(uri, 0);
    shellui_log("[DBG-NAV] BootHelper.Boot(2) → legacy (%s) ret=%d", reason, ok ? 1 : 0);
    if (!ok)
      clear_legacy_nav_debounce("Boot(2) failed");
    return;
  }

  shellui_log("[DBG-NAV] BootHelper missing; fallback GoToURI (%s)", reason);
  GoToURI(shellui_debug_settings_toolbox_uri_simple());
}


void DebugSettings_GetModel_Hook(MonoObject *instance, MonoObject *param,
                                 MonoObject *promise) {

                                    shellui_log("[DBG-GETMODEL] DebugSettings_GetModel_Hook called %d", shellui_debug_settings_uses_old_route());
  if (!shellui_debug_settings_uses_old_route()) {
    if (DebugSettings_GetModel_Orig)
      DebugSettings_GetModel_Orig(instance, param, promise);
    return;
  }

  std::string param_text;
  std::string page_id;

  if (param && mono_object_get_class) {
    MonoClass *param_class = mono_object_get_class(param);
    if (param_class) {
      MonoDomain *dom = (mono_domain_get ? mono_domain_get() : nullptr);
      if (!dom)
        dom = Root_Domain;
      MonoString *page_key =
          (dom && mono_string_new) ? mono_string_new(dom, "pageId") : nullptr;

      if (page_key) {
        MonoObject *page_token = Invoke<MonoObject *>(
            nullptr, param_class, param, "GetValue", page_key);
        if (page_token) {
          MonoClass *token_class = mono_object_get_class(page_token);
          if (token_class) {
            MonoString *page_string =
                Invoke<MonoString *>(nullptr, token_class, page_token, "ToString");
            if (page_string)
              page_id = Mono_to_String(page_string);
          }
        }
      }

      MonoString *param_string =
          Invoke<MonoString *>(nullptr, param_class, param, "ToString");
      if (param_string)
        param_text = Mono_to_String(param_string);
    }
  }

  if (!page_id.empty())
    shellui_log("[DBG-GETMODEL] pageId=%s", page_id.c_str());
  else
    shellui_log("[DBG-GETMODEL] pageId=<empty>");

  if (!param_text.empty())
    shellui_log("[DBG-GETMODEL] param=%s", param_text.c_str());
  else
    shellui_log("[DBG-GETMODEL] param=<empty>");

  // RN Debug Settings root — open legacy host; skip RN model (blank without data is OK
  // only if BootHelper actually runs). Never leave a sticky "pending" that blocks later
  // entries after the user has returned to main.
  if (page_id == "id_debug_settings" ||
      param_text.find("id_debug_settings") != std::string::npos) {
    shellui_log("[DBG-GETMODEL] id_debug_settings → BootHelper legacy");
    navigate_legacy_debug_settings("GetModel");
    return;
  }

  if (DebugSettings_GetModel_Orig)
    DebugSettings_GetModel_Orig(instance, param, promise);
}

void createJson_hook(MonoObject* inst, MonoObject* array, MonoString* id, MonoString* label, MonoString* actionUrl, MonoString* actionId, MonoString* messageId, MonoObject* subMenu, bool enable) {

    std::string id_str = Mono_to_String(id);

#if SHELL_DEBUG==1
    shellui_log("createJson_hook: %lx id: %s, label: %s, actionUrl: %s, actionId: %s, messageId: %s", 
               inst, id_str.c_str(), 
               Mono_to_String(label).c_str(), 
               Mono_to_String(actionUrl).c_str(), 
               Mono_to_String(actionId).c_str(), 
               Mono_to_String(messageId).c_str());
#endif

    if(global_conf.lite_mode || !global_conf.etaHEN_game_opts) {
        createJson(inst, array, id, label, actionUrl, actionId, messageId, subMenu, enable);
        return;
    }

    // Only extract and update titleId if one is found in the current URL
    std::string extracted_tid = extractTIDFromURI(Mono_to_String(actionUrl));
    if (!extracted_tid.empty() && extracted_tid != current_menu_tid) {
        current_menu_tid = extracted_tid;
#if SHELL_DEBUG==1
        //notify("Current menu titleId: %s", current_menu_tid.c_str());
        shellui_log("Updated menu titleId: %s", current_menu_tid.c_str());
#endif
    }
    if(id_str == "MENU_ID_CHECK_PATCH"){  
      //createJson_hook: 8815fec90 id: MENU_ID_CHECK_PATCH, label: , actionUrl: pspatchcheck:check-for-update?titleid=CUSA01127, actionId: , messageId: msgid_check_update
        createJson(inst, array, mono_string_new(Root_Domain, "MENU_ID_CHEATS"), mono_string_new(Root_Domain, "★ etaHEN Cheats"), mono_string_new(Root_Domain, "etaHEN?Cheats_not_open"), actionId, nullptr, subMenu, enable);
        return;
    }

    if(id_str == "MENU_ID_INTELLECTUAL_PROPERTY_NOTICES"){
        std::string uri = "psappinst:pat-uninstall?titleid=" + current_menu_tid;
        createJson(inst, array, mono_string_new(Root_Domain, "MENU_ID_REMOVE_UPDATE"), mono_string_new(Root_Domain, "★ Delete"), mono_string_new(Root_Domain, uri.c_str()), actionId, nullptr, subMenu, enable);
        return;
    }

    createJson(inst, array, id, label, actionUrl, actionId, messageId, subMenu, enable);
}

std::atomic<bool> g_home_screen_exiting{false};
static std::atomic<int> g_hooks_removed{0};
static std::atomic<int> g_hooks_installed{0};
static std::atomic<bool> g_exit_kills_done{false};

static void* exit_kills_thread(void*) {
    if (global_conf.game_rest_kill) {
        shellui_log("Killing Game");
        int pid = find_pid("NA", false, true);
        if (pid > 0)
            IPC_Client::getInstance(false).ForceKillPID(pid);
    }
    if (global_conf.util_rest_kill) {
        shellui_log("Killing Util");
        KillAllWithName("Utility", SIGKILL);
    }
    g_exit_kills_done = true;
    return nullptr;
}

static std::atomic<bool> g_exit_recorded{false};

/* A line in this file survives a failed power-off, unlike klog. */
static void record_exit_step(const char* step, int ms) {
    const int fd = open("/user/data/etaHEN/etaHEN_poweroff.log",
                        O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0)
        return;
    struct timespec now {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    char line[128];
    const int n = snprintf(line, sizeof(line), "[%lld] home screen: %s (+%d ms)\n",
                           static_cast<long long>(now.tv_sec), step, ms);
    (void)write(fd, line, n);
    (void)fsync(fd);
    close(fd);
}

/* One line a second until the process is gone, so the log shows when that was. */
static void* exit_watch_thread(void*) {
    char first[64];
    snprintf(first, sizeof(first), "closing, %d of %d hooks removed",
             g_hooks_removed.load(), g_hooks_installed.load());
    record_exit_step(first, 0);
    g_exit_recorded = true;
    for (int second = 1; second <= 15; ++second) {
        const time_t before = time(nullptr);
        sleep(1);
        /* The console slept in between: this was rest mode, leave it alone. */
        if (time(nullptr) - before > 5)
            return nullptr;
        record_exit_step("still running", second * 1000);
    }
    return nullptr;
}

void record_home_screen_note(const char* note) { record_exit_step(note, 0); }

/*
 * Called when the daemon reports that the home screen is about to close, some
 * seconds before it does. Must not depend on the daemons: they are stopping, and
 * one reply can take 25 seconds.
 *
 * All hooks come out, so the home screen closes with its own code only.
 *
 * PowerManager.Terminate is not hooked for this: it runs too late, when the
 * daemons are already gone.
 */
void prepare_home_screen_exit() {
    if (g_home_screen_exiting.exchange(true, std::memory_order_acq_rel))
        return;
    size_t installed = 0;
    g_hooks_removed = static_cast<int>(RemoveAllDetours(&installed));
    g_hooks_installed = static_cast<int>(installed);
    shellui_log("ShellUI is exiting");
    pthread_t watch;
    if (pthread_create(&watch, nullptr, exit_watch_thread, nullptr) == 0) {
        pthread_detach(watch);
        /* Give the first line time to reach the disk, but never wait for it. */
        for (int i = 0; i < 10 && !g_exit_recorded; ++i)
            usleep(50 * 1000);
    }
    if (global_conf.game_rest_kill || global_conf.util_rest_kill) {
        pthread_t thread;
        g_exit_kills_done = false;
        if (pthread_create(&thread, nullptr, exit_kills_thread, nullptr) == 0) {
            pthread_detach(thread);
            for (int i = 0; i < 20 && !g_exit_kills_done; ++i)
                usleep(50 * 1000);
        }
    }
    // No message: drawing one would use an interface that is shutting down.
    pause_resume_kstuff(NOT_PAUSED, false);
    record_exit_step("kstuff left as it is, ready to close", 0);
    shellui_log("ShellUI is ready to exit");
}

