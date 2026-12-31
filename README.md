# etaHEN - AIO Homebrew enabler

**Current version: 3.0 Beta**

![etaHEN](https://github.com/LightningMods/etaHEN/blob/main/etaHEN-Icon.jpg)

> ⚠️ **3.0 is a beta. Back up your save data first, and do not use Rest Mode.** On firmware 14.42 the console can crash and restart when waking up, and similar reports on 14.xx mention storage repairs and data loss. Turn off automatic Rest Mode and use a full shutdown instead.

## Supported firmware
- The built-in kstuff is for firmware **14.00 to 14.42** only
- 3.0 Beta has been tested on one console running **14.42**; other versions are untested
- On firmware 13.60 and below, the built-in kstuff is skipped. Stay on 2.5B, or place a compatible kstuff at `/data/etaHEN/kstuff.elf`

## How to load
1. Restart the console and run your exploit with [John Tornblom's elfldr](https://github.com/ps5-payload-dev/elfldr) on port 9021 (required)
2. Send the etaHEN payload to port 9021 once. It loads the built-in kstuff by itself, or skips it if kstuff is already running
3. Wait for the etaHEN welcome message before opening the toolbox

If a kstuff file stops etaHEN from loading, put an empty file named `no_kstuff` in the root of a USB drive, plug it in and load etaHEN again to skip kstuff.

## Reporting problems
Use "Submit a Problem or Feedback" on the main page of the toolbox. It sends your message to the etaHEN team on PKG-Zone, with the etaHEN logs, your etaHEN settings (`config.ini` and `shellui.ini`) and your firmware version.

If the toolbox does not open, use [GitHub issues](https://github.com/etaHEN/etaHEN/issues) and attach `etaHEN.log`, `etaHEN_util_daemon.log` and `etaHEN_poweroff.log` from `/data/etaHEN`.

## 🚀 **Support the Project**

If you find this project useful and would like to support its continued development, consider buying me a coffee!
[![GitHub Sponsers](https://ko-fi.com/img/githubbutton_sm.svg)](https://github.com/sponsors/LightningMods)

## Building from Source

The source code is in the `Source Code` folder under GPLv3, with the files needed to build it as required under GPLv3.

You need Linux (or WSL), clang, CMake, Ninja, Python 3, `lzma` or `xz`, and a [PS5 payload SDK](https://github.com/ps5-payload-dev/sdk) that supports your firmware. Older SDK builds crash on 14.42.

```bash
cd "Source Code"
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
bash scripts/build.sh --release
```

The script downloads kstuff-ng-p2k 1.06.4 and checks it. The finished payload is `build/bin/etaHEN.elf`.

## Official PS5 exploit website 
- https://tinyurl.com/PS5IPV6 (requires you to manually send the payload but has the best stability)
- https://ps5jb.pages.dev/ (auto loads the payload for you, id recommend the IPV6 exploit over UMTX)

## Recommended self-host exploits
- [Modified IPV6 exploit for etaHEN support](https://github.com/LightningMods/PS5-IPV6-Kernel-Exploit)

## Payload PowerShell Script usage for Windows (send_payload.ps1)

if you haven't already, you will need to either enable script execution globally via 

```
Set-ExecutionPolicy Bypass
```
in an admin PowerShell window or run the script with this command after replacing the script path

```
powershell.exe -ExecutionPolicy Bypass -File C:\Path\To\send_payload.ps1
```
**Script Usage**

```
.\send_payload.ps1 -Payload "C:\path\to\example.elf" -IP "192.168.xxx.xxx" -Port XXXX
```

**OR**

```
.\send_payload.ps1

cmdlet send_payload.ps1 at command pipeline position 1
Supply values for the following parameters:
(Type !? for Help.)
Payload: C:\path\to\example.elf
IP: 192.168.xxx.xxx
Port: XXXX
```
- Send etaHEN to port 9021. Port 9020 is used by etaHEN's own elfldr once it is running

## Features
 - ★ etaHEN toolbox (debug settings replacement)
 - etaHEN button on the home screen
 - Notifications in 14 languages, following the console's language
 - Built-in [kstuff-ng-p2k 1.06.4](https://github.com/Pharaoh2k/kstuff-ng-p2k), a community build of [Kstuff-NG](https://github.com/EchoStretch/kstuff-ng), for fself and fpkg support, including encrypted PS5 packages
 - [Toolbox] Install the Homebrew Store on the console
 - [Toolbox] Submit a Problem or Feedback: sends your message, the etaHEN logs and your etaHEN settings to the etaHEN team on PKG-Zone
 - [Toolbox] Payloads and Plugins menu: start and stop payload ELFs, with auto start options
 - [Toolbox] Custom Background Package Installer (needs Direct PKG installer V2 turned on for firmware 6.00 and up)
 - [Toolbox] Kstuff menu: pause kstuff (not supported by the built-in kstuff on 14.xx), or download the latest official Kstuff-NG for your firmware
 - [Toolbox] Game Overlay menu: CPU, GPU, RAM, IP address and experimental FPS
 - [Toolbox] Cheats menu (WIP)
 - [Toolbox] Controller shortcuts for the Cheats menu, the toolbox and kstuff
 - [Toolbox] Remote Play menu
 - [Toolbox] External HDD menu
 - [Toolbox] TestKit menu (untested in 3.0 Beta)
 - [Toolbox] Custom game options menu
 - [Toolbox] Manual fan speed threshold
 - [Toolbox] Display Title IDs on the Home menu
 - [Toolbox] Blu-Ray license activation
 - [Toolbox] Lite Mode
 - [Toolbox] etaHEN credits, supporters and donation QR codes
 - Debug Settings
 - 2 separate daemons for improved stability and reliability. The main daemon restarts the util daemon if it stops
 - Automatic jailbreak for allowed homebrew apps
 - Update blocker (unmounts the update partition)
 - HEN config file for settings
 - etaHEN logs in `/data/etaHEN`
 - *Optional* FTP server on port 1337
 - *Optional* Klog server on port 9081
 - *Optional* Direct PKG installer service on port 9090
 - *Optional* Direct PKG installer V2 service with WebUI on http://PS5_IP:12800

The optional services are off by default. Turn them on in the toolbox under Services.

> ⚠️ Direct PKG installer V2 has no password. While it is on, anyone on your network can install packages and read files from the console.

### Not available in 3.0 Beta
 - PS5Debug
 - Game Dumper
 - PS5 webMAN Games menu and its controller shortcut
 - `.plugin` files, including the Illusion cheats plugin (payload ELFs work)
 - Discord RPC server
 - Run Linux
 - Allow /data in App sandboxes
 - Allow FTP access to the /dev directory
 - Opening Itemzflow after etaHEN loads
 - Rest Mode options for the toolbox delay and toolbox auto start

If you turn off "etaHEN Toolbox on Startup", you can bring the toolbox back by loading etaHEN with an empty file named `enable_toolbox` on a USB drive, or by setting `load_toolbox=true` in the config file.

## etaHEN SDK
> `.plugin` files made with the SDK do not load in 3.0 Beta. They still work in 2.5B.

make your own custom plugins via the [etaHEN SDK](https://github.com/etaHEN/etaHEN-Plugins)
More info [Here](https://github.com/etaHEN/etaHEN-Plugins/blob/main/README.md)

## Upcoming features
 - More userland patches
 - Improved PS5 Game support (itemzflow)
 - More (consider donating)

## etaHEN INI Configuration file
etaHEN's settings are in `/data/etaHEN/config.ini`, which is created the first time you run etaHEN. You can edit it with the built-in FTP server. Changes to services, kstuff and startup apply the next time etaHEN loads.

3.0 uses a new format with sections. Settings from an older config file that 3.0 still supports are carried over automatically.

Where no values are listed, use `true` or `false`.

| Section | Key | Description | Default |
|---------|-----|-------------|---------|
| `[toolbox]` | `language` | `system`, `en`, `ar`, `de`, `es`, `fr`, `it`, `ja`, `ko`, `pl`, `pt-BR`, `ru`, `th`, `zh-Hans`, `zh-Hant` | `system` |
| `[startup]` | `open_after_load` | Page to open after etaHEN loads: `none`, `home_menu`, `settings`, `toolbox` | `none` |
|  | `load_toolbox` | Add the etaHEN Toolbox to Settings when etaHEN loads | `true` |
|  | `eject_disc` | Eject the inserted disc after etaHEN loads | `false` |
| `[logging]` | `level` | `off`, `error`, `warn`, `info`, `debug`, `trace` | `info` |
| `[home_screen]` | `show_title_ids` | Show Title IDs on the Home menu | `false` |
| `[game_menu]` | `show_etaHEN_options` | Add etaHEN entries to the game options menu | `true` |
| `[cheats]` | `memory_backend` | `default`, `libhijacker` | `default` |
|  | `mirror` | Where online cheats come from: `auto`, `github`, `cnb` | `auto` |
| `[app_jailbreak]` | `enabled` | Jailbreak allowed apps automatically | `true` |
|  | `debug_notifications` | Show a notification when an app is jailbroken | `false` |
|  | `legacy_cmd_server` | Let apps jailbreak themselves through 127.0.0.1:9028, see [below](#jailbreaking-an-app-fpkg-using-etahen) | `false` |
|  | `exact_title_ids` | Allowed Title IDs, separated by commas (up to 20), or `none` | `ITEM00001,NPXS39041,PKGI13337,PKGI12345,TOOL00001` |
|  | `title_id_prefixes` | Allowed Title ID prefixes, separated by commas (up to 20), or `none` | `LAPY` |
| `[cooling]` | `fan_control` | `automatic`, `temperature_threshold` | `automatic` |
|  | `temperature_threshold_celsius` | 0 to 100, used with `temperature_threshold` | `77` |
| `[overlay]` | `edge` | Screen edge for the overlay: `top`, `bottom` | `top` |
|  | `show_cpu` | CPU temperature and usage | `true` |
|  | `cpu_usage_mode` | `average`, `per_core` | `average` |
|  | `show_gpu` | GPU temperature and usage | `true` |
|  | `show_fps` | Experimental FPS counter | `true` |
|  | `show_memory` | Memory usage | `true` |
|  | `show_ip_address` | Console IP address | `false` |
| `[shortcuts]` | `cheats_menu` | `off`, `r3_l3`, `l2_triangle`, `long_options`, `long_share`, `share` | `off` |
|  | `toolbox` | `off`, `l2_r3`, `long_share`, `share` | `off` |
| `[kstuff]` | `autoload` | Load kstuff when etaHEN starts | `true` |
| `[ftp]` | `autoload` | Start the FTP server when etaHEN loads | `false` |
|  | `port` | FTP port, 1 to 65535 | `1337` |
| `[services]` | `klog_autoload` | Start the Klog server when etaHEN loads | `false` |
|  | `package_installer_autoload` | Start the Direct PKG installer (port 9090) when etaHEN loads | `false` |
|  | `package_installer_v2_autoload` | Start the Direct PKG installer V2 (port 12800) when etaHEN loads | `false` |

Do not edit `schema_version` under `[meta]`. Other toolbox options are kept in `/data/etaHEN/shellui.ini`; change those in the toolbox.

## DPI API details for tool creators 
etaHEN's Direct PKG Installer currently is very simple and is considered a WIP
the service flow is as follows

1. Connect to etaHEN's TCP server via port 9090 (using the PS5s IP)
2. Send a URL to etaHEN in the following json format
```
{ "url" : "http://xxxx" }
```
   You can also add any of these optional text fields: `content_name`, `content_id`, `playgo_scenario_id`, `ex_uri` and `icon_url`. The whole request must be under 4096 bytes
3. etaHEN will then send back the return value (0 on success)
```
{ "res" : "0" }
```
4. etaHEN will close the client socket after the return json is sent

## Jailbreaking an app (FPKG) using etaHEN

This is the non-whitelist method and needs networking. First turn on `[Debug] Legacy Jailbreak CMD Server` in the toolbox settings, or set `legacy_cmd_server=true` under `[app_jailbreak]` in the config file. It is off by default because any running app can use it. It only accepts connections from the console itself, and `JAILBREAK_CMD` is the only command it supports.

```
enum Commands : int {
  INVALID_CMD = -1,
  ACTIVE_CMD = 0,
  LAUNCH_CMD,
  PROCLIST_CMD,
  KILL_CMD,
  KILL_APP_CMD,
  JAILBREAK_CMD
};

struct HijackerCommand
{
  int magic = 0xDEADBEEF;
  Commands cmd = INVALID_CMD;
  int PID = -1;
  int ret = -1337;
  char msg1[0x500];
  char msg2[0x500];
};

int HJOpenConnectionforBC() {

  SceNetSockaddrIn address;
  address.sin_len = sizeof(address);
  address.sin_family = AF_INET;
  address.sin_port = sceNetHtons(9028); //command serve port
  memset(address.sin_zero, 0, sizeof(address.sin_zero));
  sceNetInetPton(AF_INET, "127.0.0.1", &address.sin_addr.s_addr);

  int socket = sceNetSocket("IPC_CMD_SERVER", AF_INET, SOCK_STREAM, 0);
  if (sceNetConnect(socket, (SceNetSockaddr*)&address, sizeof(address)) < 0) {
    close(socket), socket = -1;
  }

  return socket;
}

bool HJJailbreakforBC(int& sock) {

  // send jailbreak IPC command
  HijackerCommand cmd;
  cmd.PID = getpid();
  cmd.cmd = JAILBREAK_CMD;

  if (send(sock, (void*)&cmd, sizeof(cmd), MSG_NOSIGNAL) == -1) {
      puts("failed to send command");
      return false;
  }
  else {
    // get ret val from daemon
    recv(sock, reinterpret_cast<void*>(&cmd), sizeof(cmd), MSG_NOSIGNAL);
    close(sock), sock = -1;
    if (cmd.ret != 0 && cmd.ret != -1337) {
      puts("Jailbreak has failed");
      return false;
    }
    return true;
  }

  return false;
}

int main()
{

     int ret = HJOpenConnectionforBC();
     if (ret < 0) {
         puts("Failed to connect to daemon");
         return -1;
     }
     if (!HJJailbreakforBC(ret))
     {
          puts("Jailbreak failed");
          return -1;
     }

     return 0;
}
```

## Contributors
- [John Tornblom / PS5-Payload-dev](https://github.com/john-tornblom)
- [Buzzer](https://github.com/buzzer-re)
- [sleirsgoevy](https://github.com/sleirsgoevy) (kstuff)
- [EchoStretch](https://github.com/EchoStretch), [Pharaoh2k](https://github.com/Pharaoh2k) and the Kstuff-NG contributors
- [ChendoChap](https://github.com/ChendoChap)
- [astrelsky](https://github.com/astrelsky)
- [SkidGFX](https://github.com/skidgfx)
- [illusion](https://github.com/illusion0001)
- [YassineElbouchaibi](https://github.com/YassineElbouchaibi) (Direct PKG installer advanced options)
- CTN & [SiSTR0](https://github.com/SiSTR0) for PS5Debug
- [Nomadic](https://github.com/jeroendev-one) (Discord RPC feature)

## Testers
- [Echo Stretch](https://twitter.com/StretchEcho)
- [idlesauce](https://github.com/idlesauce)
- [Dizz](https://github.com/DizzRL)
- [BedroZen](https://twitter.com/BedroZen)
- [MODDED WARFARE](https://twitter.com/MODDED_WARFARE)

## Join us on the Support Discord
- https://discord.gg/xs2F46tKzK
