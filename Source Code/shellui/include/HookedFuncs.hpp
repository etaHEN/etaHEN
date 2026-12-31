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

#pragma once
#include "external_symbols.hpp"
#include <string>
#include <vector>
#include <iostream>
#include "defs.h"
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

extern "C" uint8_t toolbox_start[];
extern "C" int32_t toolbox_end;

extern "C" uint8_t toolbox_lite_start[];
extern "C" int32_t toolbox_lite_end;

#define MAX_LINE 256
#define MAX_PAIRS 100


#define SCE_LNC_UTIL_ERROR_ALREADY_RUNNING 0x8094000c
#define SCE_LNC_UTIL_ERROR_ALREADY_RUNNING_KILL_NEEDED 0x80940010
#define SCE_LNC_UTIL_ERROR_ALREADY_RUNNING_SUSPEND_NEEDED 0x80940011

#define SCE_REGMGR_ENT_KEY_DEVENV_TOOL_SHELLUI_disp_titleid 2013448470
#define SCE_REGMGR_INT_SIZE 4
#define SCE_REGMGR_ERROR_PRM_REGID 0x800D0203

typedef struct {
    char key[MAX_LINE];
    char value[MAX_LINE];
} KeyValue;

// Base64 decoding table
static const std::string base64_chars =
"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
"abcdefghijklmnopqrstuvwxyz"
"0123456789+/";

typedef struct IniParser_t {
    KeyValue pairs[MAX_PAIRS];
    int count = 0;
} IniParser;

enum PupStatus {
    PUP_EXPIRATION_STATUS_OK = 0,
    PUP_EXPIRATION_STATUS_EXPIRED = 1,
    PUP_EXPIRATION_STATUS_EXPIRING = 2,

    PUP_EXPIRATION_MAX_EXPIRING_TIME = 259199, // 3 days
    PUP_EXPIRATION_1_DAY = 159199
};

enum TrailExpireOpt {
    TRIAL_EXPIREING_OFF = 0,
    TRIAL_EXPIREING_1_DAY = 1,
    TRIAL_EXPIREING_2_DAYS = 2,
    TRIAL_EXPIRED,
};

enum RemoveWidget {
    REMOVE_GPU_OVERLAY,
    REMOVE_CPU_OVERLAY,
    REMOVE_RAM_OVERLAY,
    REMOVE_FPS_OVERLAY,
    REMOVE_IP_OVERLAY,
    REMOVE_ALL_OVERLAYS,
	REMOVE_KSTUFF_DISABLED
};

enum CreateWidget {
    CREATE_GPU_OVERLAY,
    CREATE_CPU_OVERLAY,
    CREATE_RAM_OVERLAY,
    CREATE_FPS_OVERLAY,
    CREATE_IP_OVERLAY,
    CREATE_ALL_OVERLAYS,
    CREATE_KSTUFF_DISABLED
};

struct WidgetConfig {
    const char* id;
    float x, y;
    const char* text;
    int bold;
    float r, g, b, a;
};

void RemoveGameWidget(RemoveWidget widget);
void CreateGameWidget(CreateWidget widget);

struct LaunchAppParam
{
  // Token: 0x04000024 RID: 36
  unsigned int size;

  // Token: 0x04000025 RID: 37
  int userId;

  // Token: 0x04000026 RID: 38
  int appAttr;

  // Token: 0x04000027 RID: 39
  int enableCrashReport;

  // Token: 0x04000028 RID: 40
  int checkFlag;

  // Token: 0x04000029 RID: 41
  unsigned long contextId;

  bool isSpeculativeLaunch;
};

typedef struct {
    std::string path;
    std::string shellui_path;
    std::string tid;
    std::string id;
    std::string name; // filename
    std::string version;
} Plugins;

typedef struct {
    std::string path;
    std::string shellui_path;
    std::string id;
    std::string name; 
    std::string version;
} Payloads_Apps;

// Game Entry structure definition
struct GameEntry {
    std::string tid;         // Title ID
    std::string title;       // Game title
    std::string version;     // Game version
    std::string path;        // Displayed path
    std::string dir_name;    // Directory name
    std::string icon_path;   // Path to icon
    std::string id;          // Button ID
  };

extern std::string running_tid;

namespace hen::debug_settings_route {

enum class UriKind {
  WithMode,
  Simple,
};

enum class RouteVariant {
  Standard,
  Old,
};

inline constexpr uint32_t kVersionMin = 0x00000000;
inline constexpr uint32_t kVersionMax = 0xffffffff;
inline constexpr size_t kSourceHashLength = 20;

struct RouteDefinition {
  RouteVariant variant;
  const char *with_mode_uri;
  const char *simple_uri;
};

struct SettingsBundleFingerprint {
  uint32_t hbc_file_length;
  uint8_t source_hash[kSourceHashLength];
};

struct CompatibilityProfile {
  const char *name;
  uint32_t min_version;
  uint32_t max_version;
  RouteVariant variant;
  const SettingsBundleFingerprint *settings_bundles;
  size_t settings_bundle_count;
};

inline constexpr RouteDefinition kStandardRoute{
    RouteVariant::Standard,
    "pssettings:play?mode=settings&function=debug_settings",
    "pssettings:play?function=debug_settings",
};

inline constexpr RouteDefinition kOldRoute{
    RouteVariant::Old,
    "pssettings:play?mode=settings&function=debug_settings_old",
    "pssettings:play?function=debug_settings_old",
};

inline constexpr SettingsBundleFingerprint kStandardSettingsBundles[] = {
    {
        0x4b1934, // 9.00 NPXS40008
        {0x72, 0x18, 0x8b, 0x52, 0xb1, 0x2b, 0xad, 0x6a, 0xf9, 0x0c,
         0x90, 0xa8, 0x48, 0xb7, 0xfd, 0x76, 0xe5, 0xaf, 0x10, 0x2d},
    },
    {
        0x4ba2c0, // 9.40 NPXS40008
        {0x4f, 0x1a, 0xe4, 0xb6, 0x78, 0x6c, 0xc9, 0x66, 0x46, 0xe1,
         0x4e, 0xec, 0x92, 0x3d, 0x09, 0xc3, 0xc0, 0x31, 0xe9, 0x80},
    },
    {
        0x4ba1f0, // 9.60 NPXS40008
        {0x59, 0x50, 0x6d, 0x7b, 0x5c, 0x59, 0x51, 0x96, 0xb2, 0x16,
         0x61, 0x26, 0x4b, 0xc9, 0xc1, 0xb4, 0x87, 0xd2, 0x1b, 0x51},
    },
    {
        0x4dda8c, // 10.01 NPXS40008
        {0xad, 0x6c, 0xf2, 0xd6, 0xf8, 0x97, 0x4c, 0xcd, 0x34, 0xb1,
         0x4e, 0x69, 0xbb, 0x6e, 0x34, 0x0e, 0x8d, 0xec, 0x5d, 0xc5},
    },
    {
        0x4e0954, // 10.6 NPXS40008
        {0x31, 0x65, 0x1a, 0x18, 0x8d, 0x49, 0xb2, 0x3b, 0x76, 0x35,
         0xaf, 0xa4, 0x49, 0x39, 0x5e, 0x0f, 0xbd, 0x9f, 0x68, 0x2a},
    },
    {
        // 10.2 and 10.4 NPXS40008 dumps are byte-identical.
        0x4e089c, // 10.2/10.4 NPXS40008
        {0xab, 0xb8, 0xfd, 0xf5, 0xa8, 0x94, 0xce, 0x6f, 0xd1, 0xe9,
         0x93, 0x81, 0xd0, 0x86, 0x6b, 0x33, 0xf2, 0x79, 0xc7, 0xb9},
    },
};

inline constexpr SettingsBundleFingerprint kOldRouteSettingsBundles[] = {
    {
        0x4fa540, // 11.0 NPXS40008
        {0x18, 0x24, 0xc9, 0xfb, 0x56, 0x2e, 0x31, 0xee, 0xf6, 0x51,
         0xbb, 0x38, 0x74, 0xc1, 0xc7, 0x3f, 0x7f, 0x6e, 0x24, 0xb0},
    },
    {
        0x4f45b8, // 11.2 NPXS40008
        {0xd0, 0x34, 0x62, 0xa9, 0x12, 0xc4, 0xb5, 0xb8, 0xdb, 0x4a,
         0x98, 0xd0, 0x44, 0xb9, 0xd4, 0x88, 0xa2, 0xdf, 0xfc, 0x7a},
    },
    {
        0x4f45c4, // 11.4 NPXS40008
        {0xa7, 0xb7, 0x31, 0x57, 0x1f, 0x84, 0xb6, 0xcd, 0xaf, 0x7c,
         0x42, 0x27, 0xa9, 0x80, 0xba, 0x5e, 0xe2, 0x00, 0x04, 0xa8},
    },
    {
        0x4f4bfc, // 11.6 NPXS40008
        {0x92, 0x56, 0x61, 0x24, 0xb6, 0xcf, 0xe0, 0xb0, 0xa7, 0xc8,
         0x12, 0xfc, 0x8a, 0x3b, 0xbf, 0xcf, 0x32, 0xac, 0x46, 0x83},
    },
    {
        // 12.0 and 12.02 NPXS40008 dumps are byte-identical.
        0x4e7bec, // 12.0/12.02 NPXS40008
        {0xfc, 0x7c, 0x4f, 0x15, 0xaf, 0x42, 0x92, 0x9e, 0x1d, 0x52,
         0x42, 0x0c, 0x2d, 0x17, 0x49, 0x44, 0xb4, 0xa8, 0x80, 0x43},
    },
    {
        0x4e9028, // 12.6 NPXS40008
        {0x75, 0x74, 0x7b, 0xb5, 0xfa, 0x7e, 0x3a, 0x4e, 0x22, 0xd5,
         0x57, 0x88, 0x2f, 0x52, 0x81, 0xe4, 0xd1, 0xf1, 0x29, 0x59},
    },
    {
        0x4e9048, // 12.7 NPXS40008
        {0x44, 0x5d, 0xa8, 0xbc, 0xba, 0x93, 0xda, 0x16, 0x54, 0x73,
         0xd3, 0xda, 0x49, 0x1d, 0x9b, 0x13, 0xf9, 0x63, 0x16, 0xcd},
    },
    {
        // 12.4 and 12.20 NPXS40008 dumps are byte-identical.
        0x4e8e54, // 12.4/12.20 NPXS40008
        {0x5d, 0x44, 0x61, 0x85, 0x8b, 0x0a, 0x38, 0xfc, 0x6e, 0x7b,
         0x08, 0x6d, 0xbf, 0xda, 0xb6, 0x19, 0x51, 0x59, 0x08, 0x0e},
    },
};

inline constexpr CompatibilityProfile kCompatibilityProfiles[] = {
    {
        "standard-through-10.6",
        kVersionMin,
        0x1006ffff,
        RouteVariant::Standard,
        kStandardSettingsBundles,
        sizeof(kStandardSettingsBundles) / sizeof(kStandardSettingsBundles[0]),
    },
    {
        "old-route-11.x-plus",
        0x11000000,
        kVersionMax,
        RouteVariant::Old,
        kOldRouteSettingsBundles,
        sizeof(kOldRouteSettingsBundles) / sizeof(kOldRouteSettingsBundles[0]),
    },
};

class DebugSettingsRoutePolicy {
public:
  constexpr DebugSettingsRoutePolicy()
      : variant_(RouteVariant::Standard) {}

  constexpr explicit DebugSettingsRoutePolicy(RouteVariant variant)
      : variant_(variant) {}

  static constexpr DebugSettingsRoutePolicy for_system_version(
      uint32_t system_version) {
    return DebugSettingsRoutePolicy(resolve_variant(system_version));
  }

  constexpr RouteVariant variant() const {
    return variant_;
  }

  constexpr bool uses_old_route() const {
    return variant_ == RouteVariant::Old;
  }

  constexpr const char *toolbox_uri(UriKind kind) const {
    const RouteDefinition &definition = route_definition();
    return kind == UriKind::WithMode ? definition.with_mode_uri
                                     : definition.simple_uri;
  }

  std::string rewrite(std::string_view uri) const {
    if (!uses_old_route())
      return std::string(uri);
    return rewrite_function_param(std::string(uri), "debug_settings_old");
  }

private:
  static constexpr RouteVariant resolve_variant(uint32_t system_version) {
    for (const CompatibilityProfile &profile : kCompatibilityProfiles) {
      if (system_version >= profile.min_version &&
          system_version <= profile.max_version) {
        return profile.variant;
      }
    }
    return RouteVariant::Standard;
  }

  constexpr const RouteDefinition &route_definition() const {
    return uses_old_route() ? kOldRoute : kStandardRoute;
  }

  static std::string rewrite_function_param(std::string uri,
                                            std::string_view new_value) {
    const size_t query_begin = uri.find('?');
    if (query_begin == std::string::npos)
      return uri;

    const size_t fragment_begin = uri.find('#', query_begin + 1);
    const size_t query_end =
        fragment_begin == std::string::npos ? uri.size() : fragment_begin;

    size_t part_begin = query_begin + 1;
    while (part_begin <= query_end) {
      size_t part_end = uri.find('&', part_begin);
      if (part_end == std::string::npos || part_end > query_end)
        part_end = query_end;

      const size_t equals = uri.find('=', part_begin);
      if (equals != std::string::npos && equals < part_end) {
        const std::string_view key(uri.data() + part_begin,
                                   equals - part_begin);
        const size_t value_begin = equals + 1;
        const std::string_view value(uri.data() + value_begin,
                                     part_end - value_begin);
        if (key == "function" && value == "debug_settings") {
          uri.replace(value_begin, value.size(), new_value.data(),
                      new_value.size());
          return uri;
        }
      }

      if (part_end == query_end)
        break;
      part_begin = part_end + 1;
    }
    return uri;
  }

  RouteVariant variant_;
};

inline bool source_hash_equals(
    const uint8_t *source_hash,
    const SettingsBundleFingerprint &fingerprint) {
  if (!source_hash)
    return false;
  for (size_t i = 0; i < kSourceHashLength; ++i) {
    if (source_hash[i] != fingerprint.source_hash[i])
      return false;
  }
  return true;
}

inline bool settings_bundle_is_supported(uint32_t hbc_file_length,
                                         const uint8_t *source_hash) {
  for (const CompatibilityProfile &profile : kCompatibilityProfiles) {
    for (size_t i = 0; i < profile.settings_bundle_count; ++i) {
      const SettingsBundleFingerprint &fingerprint = profile.settings_bundles[i];
      if (hbc_file_length == fingerprint.hbc_file_length &&
          source_hash_equals(source_hash, fingerprint)) {
        return true;
      }
    }
  }
  return false;
}

} // namespace hen::debug_settings_route

#pragma region ITSJOKERZZ PLUGIN LOADER CODE 

struct proc_entry_t {
    std::vector<std::string> proc_names;
    std::vector<std::string> prx_paths;
    bool autoload = false; // Added flag
};

struct proc_list_t {
    std::vector<proc_entry_t> entries;

    proc_entry_t* get_or_create_for_path(const std::string& name, const std::string* path = nullptr, bool autoload = false) {
        if (!path) {
            for (auto &e : entries) {
                if (std::find(e.proc_names.begin(), e.proc_names.end(), name) != e.proc_names.end()) {
                    if (autoload) e.autoload = true; 
                    return &e;
                }
            }
        } else {
            for (auto &e : entries) {
                if (std::find(e.prx_paths.begin(), e.prx_paths.end(), *path) != e.prx_paths.end()) {
                    if (std::find(e.proc_names.begin(), e.proc_names.end(), name) == e.proc_names.end())
                        e.proc_names.push_back(name);
                    
                    if (autoload) e.autoload = true; // Set flag if found
                    return &e;
                }
            }
        }

        entries.emplace_back();
        entries.back().proc_names.push_back(name);
        if (path) entries.back().prx_paths.push_back(*path);
        entries.back().autoload = autoload; // Set flag for new entry
        return &entries.back();
    }
};

int parse_pluginldr_ini_file(proc_list_t &plist);

bool is_prx_loaded_remote(pid_t pid, const std::string &full_path, uint64_t *out_handle = nullptr);
bool loadStart_plugin_remote(pid_t pid, const char* prx_path);
bool unloadStop_plugin_remote(pid_t pid, const char* prx_path);

#pragma endregion

extern std::vector<GameEntry> games_list;
enum Cheats_Shortcut{
    CHEATS_SC_OFF = 0,
    R3_L3,
    L2_TRIANGLE,
    LONG_OPTIONS,
    CHEATS_LONG_SHARE,
    CHEATS_SINGLE_SHARE,
 };
 
 enum Toolbox_Shortcut{
    TOOLBOX_SC_OFF = 0,
    L2_R3,
    TOOLBOX_LONG_SHARE,
    TOOLBOX_SINGLE_SHARE,
 };
 
 enum Games_Shortcut{
    GAMES_SC_OFF = 0,
    R1_L1,
    L2_O,
    GAMES_LONG_SHARE,
    GAMES_SINGLE_SHARE,
 };
 
 enum Kstuff_Shortcut{
    KSTUFF_SC_OFF = 0,
    R2_L2,
    L2_SQUARE,
    KSTUFF_LONG_SHARE,
    KSTUFF_SINGLE_SHARE,
 };

 enum overlay_positions{
    OVERLAY_POS_TOP_LEFT = 0,
    OVERLAY_POS_TOP_RIGHT,
    OVERLAY_POS_BOTTOM_LEFT,
    OVERLAY_POS_BOTTOM_RIGHT
 };

 enum cheats_repo_source{
    CHEATS_REPO_ETAHEN = 0,
    CHEATS_REPO_GOLDHEN
 };

typedef struct etaHENSettings_t
{
    bool FTP = true;
    bool Klog = true;
    bool DPI = true;
    bool DPI_v2 = false;
    bool libhijacker_cheats = false;
    bool PS5Debug = false;
    bool launch_itemzflow = false;
    bool discord_rpc = false;
    bool testkit = false;
    bool allow_data_sandbox = false;
    bool ftp_dev_access = false;
    bool util_rest_kill = false;
    bool game_rest_kill = false;
    bool lite_mode = false;
    bool toolbox_auto_start = false;
    bool disable_toolbox_auto_start_for_rest_mode = false;
    bool display_tids = false;
    bool debug_app_jb_msg = false;
    bool debug_legacy_cmd_server = false;
    bool etaHEN_game_opts = true;
    bool auto_eject_disc = false;
    bool kstuff_autoload = true;
    bool overlay_gpu = true;
    bool overlay_cpu = true;
	bool overlay_ram = true;
    bool overlay_fps = false;
    bool overlay_ip = false;
    bool overlay_kstuff = false;
    bool overlay_kstuff_active = false;
    bool enable_kstuff_on_close = false;
    bool pause_kstuff_on_open = false;
    bool all_cpu_usage = false;
    int start_option = 0;
    int trial_soft_expire_time = 0;
    int kit_panel_info = 0;
    int kstuff_pause_opt = NOT_PAUSED;
    uint64_t rest_delay_seconds = 0;
    bool enable_fan_speed = false;
    int fan_threshold = 77;
    int pause_kstuff_on_open_secs = 0;
    
    // Shortcuts
    Cheats_Shortcut cheats_shortcut_opt = CHEATS_SC_OFF;
    Toolbox_Shortcut toolbox_shortcut_opt = TOOLBOX_SC_OFF;
    Games_Shortcut games_shortcut_opt = GAMES_SC_OFF;
    Kstuff_Shortcut kstuff_shortcut_opt = KSTUFF_SC_OFF;

	//floats for overlays
    float overlay_gpu_x = 10.0f;
    float overlay_gpu_y = 10.0f;

    float overlay_cpu_x = 10.0f;
    float overlay_cpu_y = 35.0f;

    float overlay_ram_x = 10.0f;
    float overlay_ram_y = 60.0f;

    float overlay_fps_x = 10.0f;
    float overlay_fps_y = 85.0f;

	float overlay_ip_x = 10.0f;
	float overlay_ip_y = 110.0f;

    overlay_positions overlay_pos = OVERLAY_POS_TOP_LEFT; //0=top left, 1=top right, 2=bottom left, 3=bottom right
    cheats_repo_source selected_cheats_repo = CHEATS_REPO_ETAHEN;

} etaHENSettings;


extern etaHENSettings global_conf;
typedef struct
{
    char prefix[14];  // "etaHEN_PLUGIN" + null terminator
    char titleID[10]; // 4 uppercase letters, 5 numbers, and a null terminator
    char plugin_version[5];
} CustomPluginHeader;

typedef struct _dirdesc {
    int	dd_fd;		/* file descriptor associated with directory */
    long	dd_loc;		/* offset in current buffer */
    long	dd_size;	/* amount of data returned by getdirentries */
    char* dd_buf;	/* data buffer */
    int	dd_len;		/* size of data buffer */
    long	dd_seek;	/* magic cookie returned by getdirentries */
    long	dd_rewind;	/* magic cookie for rewinding */
    int	dd_flags;	/* flags for readdir */
    struct pthread_mutex* dd_lock;	/* lock */
    struct _telldir* dd_td;
} DIR;

enum Plugin_Options {
    KILL_OR_START,
    ENABLE_OR_DISABLE_AUTO
};

enum GamePadButtons
	{
        None = 0,
		// Token: 0x040000D0 RID: 208
		Left = 1U,
		// Token: 0x040000D1 RID: 209
		Up = 2U,
		// Token: 0x040000D2 RID: 210
		Right = 4U,
		// Token: 0x040000D3 RID: 211
		Down = 8U,
		// Token: 0x040000D4 RID: 212
		Square = 16U,
		// Token: 0x040000D5 RID: 213
		Triangle = 32U,
		// Token: 0x040000D6 RID: 214
		Circle = 64U,
		// Token: 0x040000D7 RID: 215
		Cross = 128U,
		// Token: 0x040000D8 RID: 216
		Start = 256U,
		// Token: 0x040000D9 RID: 217
		Select = 512U,
		// Token: 0x040000DA RID: 218
		Option = 256U,
		// Token: 0x040000DB RID: 219
		L1 = 1024U,
		// Token: 0x040000DC RID: 220
		R1 = 2048U,
		// Token: 0x040000DD RID: 221
		L2 = 4096U,
		// Token: 0x040000DE RID: 222
		R2 = 8192U,
		// Token: 0x040000DF RID: 223
		L3 = 16384U,
		// Token: 0x040000E0 RID: 224
		R3 = 32768U,
		// Token: 0x040000E1 RID: 225
		Enter = 65536U,
		// Token: 0x040000E2 RID: 226
		Back = 131072U,
		// Token: 0x040000E3 RID: 227
		TouchPad = 262144U,
		// Token: 0x040000E4 RID: 228
		Move = 524288U,
		// Token: 0x040000E5 RID: 229
		Intercepted = 2147483648U
    };

struct GamePadData
{
  // Token: 0x040000E6 RID: 230
   bool Skip = false;

  // Token: 0x040000E7 RID: 231
   GamePadButtons Buttons = GamePadButtons(0);

  // Token: 0x040000E8 RID: 232
   GamePadButtons ButtonsPrev = GamePadButtons(0);

  // Token: 0x040000E9 RID: 233
   GamePadButtons ButtonsDown = GamePadButtons(0);

  // Token: 0x040000EA RID: 234
   GamePadButtons ButtonsUp = GamePadButtons(0);

  // Token: 0x040000EB RID: 235
   float AnalogLeftX = 0.0f;

  // Token: 0x040000EC RID: 236
   float AnalogLeftY = 0.0f;

  // Token: 0x040000ED RID: 237
   float AnalogRightX = 0.0f;
  // Token: 0x040000EE RID: 238
   float AnalogRightY = 0.0f;
};

struct ioctl_C0105203_args
{
  void* buffer;
  int size;
  int error;
};

void __syscall();
extern bool is_patches_plugin_running;
// Original function pointer type
typedef int (*DecryptRnpsBundle_t)(uint8_t* data, int offset, int size);

extern "C" DIR * opendir(const char*);
// extern "C" struct dirent* readdir(DIR*);
extern "C" int closedir(DIR*);

void notify(const char* text, ...);

extern uint64_t(*GetManifestResourceStream_Original)(uint64_t inst, MonoString* FileName);
extern uint64_t(*GetManifestResourceInternal_Orig)(MonoObject* instance, MonoString* name, int* size, MonoObject& module);
extern  void (*OnShareButton_orig)(MonoObject* data);
extern void (*CaptureScreen_orig_old)(MonoObject * inst, int userId, long deviceId, int capType, MonoObject* capacityInfo);
extern void (*CaptureScreen_orig_new)(MonoObject* inst, int userId, long deviceId, int capType,  MonoString* format, MonoObject* capInfo);
extern int (*LaunchApp_orig)(MonoString* titleId, uint64_t* args, int argsSize, LaunchAppParam *param);
extern MonoImage * react_common_img;

/* =============================== mono utils =============================================================================*/
std::string Mono_to_String(MonoString* str);
std::string GetPropertyValue(MonoObject* element, const char* propertyName);
std::string base64_decode(const std::string &encoded_string);
std::vector<unsigned char> encrypt_decrypt(const unsigned char *data, size_t size, const std::string &key);
void ReloadRNPSApp(const char* title_id);

bool is_valid_plugin(CustomPluginHeader& header);
void generate_plugin_xml(std::string &xml_buffer, int plugin_type);
void generate_remote_play_xml(std::string& xml_buffer);
void Patch_Main_thread_Check(MonoImage * image_core);
uint64_t Get_Address_of_Method(MonoImage* Assembly_Image, const char* Name_Space, const char* Class_Name, const char* Method_Name, int Param_Count);
uint64_t Get_Address_of_Method(MonoImage* Assembly_Image, MonoClass* klass, const char* Method_Name, int Param_Count);
uint64_t GetManifestResourceStream_Hook(uint64_t inst, MonoString* FileName);
uint64_t GetManifestResourceInternal_Hook(MonoObject* instance, MonoString* name, int* size, MonoObject& module);
MonoObject* New_Mono_XML_From_String(std::string xml_doc);
bool write_asset(const char* path, const void* start, uint32_t size);
int ini_parser_load(IniParser* parser, const char* filename);
const char* ini_parser_get(IniParser* parser, const char* key, const char* default_value);
bool LoadSettings();
bool SaveSettings();
bool SetVersionString(const char* str);
int SendShelluiNotify();
void prepare_home_screen_exit();
void record_home_screen_note(const char* note);
bool Start_Kit_Hooks();
extern int (*Orig_AppInstUtilInstallByPackage)(MonoString* uri, MonoString* ex_uri, MonoString* playgo_scenario_id, MonoString* content_id, MonoString* content_name, MonoString* icon_url, uint32_t slot, bool is_playgo_enabled, MonoObject* pkg_info, MonoArray* languages, MonoArray* playgo_scenario_ids, MonoArray* content_ids);

template <typename result>
result Get_Property(MonoClass* Klass, MonoObject* Instance, const char* Property_Name)
{
    if (Klass == 0)
    {
        return (result)0;
    }

    MonoProperty* Prop = mono_class_get_property_from_name(Klass, Property_Name);

    if (Prop == 0)
    {
        return (result)0;
    }

    MonoMethod* Get_Method = mono_property_get_get_method(Prop);

    if (Get_Method == 0)
    {
        return (result)0;
    }

    uint64_t Get_Method_Thunk = (uint64_t)mono_compile_method(Get_Method);

    if (Get_Method_Thunk == 0)
    {
        return (result)0;
    }

    if (Instance != 0)
    {
        result(*Method)(MonoObject* Instance) = decltype(Method)(Get_Method_Thunk);
        return Method(Instance);
    }
    else
    {
        result(*Method)() = decltype(Method)(Get_Method_Thunk);
        return Method();
    }
}

template <typename result>
result Get_Property(MonoImage* Assembly_Image, const char* Namespace, const char* Class_Name, MonoObject* Instance, const char* Property_Name)
{
    return Get_Property<result>(mono_class_from_name(Assembly_Image, Namespace, Class_Name), Instance, Property_Name);
}

template <typename Param>
void Set_Property(MonoClass* Klass, MonoObject* Instance, const char* Property_Name, Param Value)
{
    if (Klass == nullptr)
    {
        return;
    }

    if (Instance == nullptr)
    {
        return;
    }

    MonoProperty* Prop = mono_class_get_property_from_name(Klass, Property_Name);

    if (Prop == nullptr)
    {
        return;
    }

    MonoMethod* Set_Method = mono_property_get_set_method(Prop);

    if (Set_Method == nullptr)
    {
        return;
    }

    uint64_t Set_Method_Thunk = (uint64_t)mono_compile_method(Set_Method);

    if (Set_Method_Thunk == 0)
    {
        return;
    }

    void(*Method)(MonoObject* Instance, Param Value) = decltype(Method)(Set_Method_Thunk);
    Method(Instance, Value);
}

template <typename Param>
void Set_Property_Invoke(MonoClass* Klass, MonoObject* Instance, const char* Property_Name, Param Value)
{
    if (Klass == nullptr)
    {
        return;
    }

    if (Instance == nullptr)
    {
        return;
    }

    MonoProperty* Prop = mono_class_get_property_from_name(Klass, Property_Name);

    if (Prop == nullptr)
    {
        return;
    }

    MonoMethod* Set_Method = mono_property_get_set_method(Prop);

    if (Set_Method == nullptr)
    {
        return;
    }

    mono_runtime_invoke(Set_Method, Instance, (void**)&Value, 0);
}

#define ARRAY_COUNT(arry) sizeof(arry) / sizeof(arry[0])

template <typename result, typename... Args>
result Invoke(MonoImage* Assembly_Image, MonoClass* klass, MonoObject* Instance, const char* Method_Name, Args... args)
{
    void* Argsv[] = { &args... };
    uint64_t ThunkAddress = Get_Address_of_Method(Assembly_Image, klass, Method_Name, ARRAY_COUNT(Argsv));

    if (!ThunkAddress)
    {
        return (result)0;
    }

    if (Instance)
    {
        result(*Method)(MonoObject* Instance, Args... args) = decltype(Method)(ThunkAddress);
        return Method(Instance, args...);
    }
    else //Static Call.
    {
        result(*Method)(Args... args) = decltype(Method)(ThunkAddress);
        return Method(args...);
    }
}


/* ================================= ORIG HOOKED MONO FUNCS ============================================= */
extern int (*oOnPress)(MonoObject* Instance, MonoObject* element, MonoObject* e);
extern int (*oOnPreCreate)(MonoObject* Instance, MonoObject* element);
extern MonoString* (*CxmlUri)(MonoObject* obj,MonoString* uri);
extern bool (*CheckRemotePlayRestriction_Orig)(MonoObject* instance);
extern void (*UpdateImposeStatusFlag_Orig)(MonoObject* scene, MonoObject* frontActiveScene);

extern int (*GetHwSerialNumber)(MonoArray* serial);
extern int (*GetHwModelName)(MonoArray* serial);
extern int (*PupExpirationGetStatus)(PupStatus& status, uint32_t& time);
extern bool (*boot_orig)(MonoString* uri, int opt, MonoString* titleIdForBootAction);
extern bool (*boot_orig_2)(MonoString* uri, int opt);
extern GamePadData (*GetData)(int deviceIndex);
extern void(*CallDecrypt_orig)(unsigned char* bundleData, int bundleOffset, int bundleSize, int* payloadOffset, int* realPayloadSize);
extern MonoString *(*oGetString)(MonoObject *Instance, MonoString *str);
extern void (*createJson)(MonoObject*, MonoObject* array, MonoString* id, MonoString* label, MonoString* actionUrl, MonoString* actionId, MonoString* messageId, MonoObject* subMenu, bool enable);
extern DecryptRnpsBundle_t DecryptRnpsBundle;

extern int (*__sys_regmgr_call)(long, long, int*, int*, long);

/* ================================= HOOKED MONO FUNCS ============================================= */
extern  std::vector<Plugins> plugins_list, auto_list, app_list;
extern  std::vector<Payloads_Apps> payloads_apps_list, custom_pkg_list;
extern  std::string dec_xml_str;
extern  std::string dec_list_xml_str;
extern  std::string cheats_xml;
extern  std::string UI3_dec;
extern  std::string legacy_dec;
extern  std::string appsystem_dll;
extern  std::string uilib;
extern  std::string Sysinfo;
extern  std::string display_info;
extern  std::string uilib_dll;
extern Payloads_Apps custom_pkg_path;

extern  std::string plugin_xml;
extern  std::string debug_settings_xml;
extern  std::string remote_play_xml;
extern  bool is_game_open;
extern  bool is_current_game_open;
extern MonoImage* pui_img;
extern MonoImage* AppSystem_img;
extern MonoObject* Game;

int get_ip_address(char *ip_address, size_t size);


MonoObject* CreateUIColor(float r, float g, float b, float a);
MonoObject* CreateUIFont(int size, int style, int weight);
MonoObject* CreateLabel(const char* name, float x, float y, const char* text, MonoObject* font, int horzAlign, int vertAlign, float r, float g, float b, float a);
void Widget_Append_Child(MonoObject* widget, MonoObject* child);
MonoObject* New_Object(MonoClass* Klass);
MonoString *GetString_Hook(MonoObject *Instance, MonoString *str);
void UpdateImposeStatusFlag_hook(MonoObject* scene, MonoObject* frontActiveScene);
int OnPress_Hook(MonoObject* Instance, MonoObject* element, MonoObject* e);
int OnPreCreate_Hook(MonoObject* Instance, MonoObject* element);
MonoImage * getDLLimage(const char* dll_file);
MonoString* CxmlUri_Hook(MonoObject* obj, MonoString* uri);
MonoObject* InvokeByDesc(MonoClass* p_Class, const char* p_MethodDesc, void* p_Instance, void* p_Args);
void generate_plapps_xml(std::string& new_xml);
bool RemotePlayRestriction_Hook(MonoObject* instance);
MonoString* GetString(MonoString* str);
int ItemzLaunchByUri(const char* uri);
void GoToHome();
void GoToURI(const char* uri);
bool Get_Running_App_TID(std::string& title_id, int& BigAppid);
void generate_cheats_xml(std::string &new_xml, std::string& not_open_tid, bool running_as_debug_settings, bool show_while_not_open);
bool if_exists(const char* path);
extern "C" int sceUserServiceGetInitialUser(int* uid);
bool touch_file(const char *destfile);
void ParseCheatID(const char* tid, int* cheat_id);
void generate_games_xml(std::string &xml_buffer, bool game_shortcut_activated);
int Launch_FG_Game(const char *path, const char* title_id, const char* title);
void CallDecrypt(unsigned char* bundleData, int bundleOffset, int bundleSize,  int* payloadOffset, int* realPayloadSize);
bool uri_boot_hook(MonoString* uri, int opt, MonoString* titleIdForBootAction);
bool uri_boot_hook_2(MonoString* uri, int opt);
GamePadData GetData_hook(int deviceIndex);
extern void (*ReactNavigatorManager_UpdateNavigationState_Orig)(MonoObject* instance, MonoObject* state);
void OnShareButton(MonoObject * data);
void CaptureScreen_old(MonoObject*  inst, int userId, long deviceId, int capType, MonoObject* capInfo);
void CaptureScreen_new(MonoObject*  inst, int userId, long deviceId, int capType,  MonoString* format, MonoObject* capInfo);
int DecryptRnpsBundle_Hook(uint8_t* data, int offset, int size);
int rnps_decrypt_block(void* buffer, int size);
int ioctl_hook (int fd, unsigned long request, void *argp);
int LaunchApp(MonoString* titleId, uint64_t* args, int argsSize, LaunchAppParam *param);
int sceRegMgrGetInt_hook(long regid, int* out_val);
void generate_custom_pkg_xml(std::string& xml_buffer);
void ReactNavigatorManager_UpdateNavigationState_Hook(MonoObject *instance,
                                                      MonoObject *state);
void shellui_configure_debug_settings_route(uint32_t system_version);
extern void (*DebugSettings_GetModel_Orig)(MonoObject* instance, MonoObject* param, MonoObject* promise);

void DebugSettings_GetModel_Hook(MonoObject *instance, MonoObject *param,
                                 MonoObject *promise);
void patch_homeui_top_nav(unsigned char *buffer, int *size_ptr,
                          int buffer_capacity);
void install_homeui_top_nav_hooks(MonoImage *react_pui);
void shellui_request_homeui_top_nav_reload(void);
void shellui_poll_homeui_top_nav_reload(void);
void patch_settings_bundle(unsigned char *buffer, int size);
void createJson_hook(MonoObject* inst, MonoObject* array, MonoString* id, MonoString* label = nullptr, MonoString* actionUrl = nullptr, MonoString* actionId = nullptr, MonoString* messageId = nullptr, MonoObject* subMenu = nullptr, bool enable = true);
/* ================================= HOOKED MONO FUNCS ============================================= */

