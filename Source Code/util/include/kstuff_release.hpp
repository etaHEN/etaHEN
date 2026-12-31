#pragma once

/* Picks the right kstuff file out of a GitHub "latest release" answer. */

#include "hen_cjson.hpp"

#include <cstdint>
#include <cstring>
#include <string>

namespace hen::kstuff {

struct Release {
  std::string version;
  std::string url;
  std::string sha256; // 64 lowercase hex digits
};

/** The two builds are not interchangeable and do not check the firmware.
 *  @param firmware packed version, e.g. 0x14420000. Null when unsupported. */
inline const char *asset_name(uint32_t firmware) {
  const uint32_t major = firmware >> 24;
  if (major == 0x14)
    return "kstuff-14xx.elf";
  if (major >= 0x03 && major <= 0x13)
    return "kstuff.elf";
  return nullptr;
}

/** False unless the release has that file, with a checksum, on GitHub. */
inline bool parse_release(const std::string &json, const char *asset,
                          Release *out) {
  static constexpr char kDownloads[] =
      "https://github.com/EchoStretch/kstuff-ng/releases/download/";
  hen_cjson::Root root(json);
  if (!root || !asset || !out)
    return false;
  const cJSON *assets = cJSON_GetObjectItemCaseSensitive(root.get(), "assets");
  const cJSON *item = nullptr;
  cJSON_ArrayForEach(item, assets) {
    const char *name = hen_cjson::string_item(item, "name", "");
    if (std::strcmp(name, asset) != 0)
      continue;
    const std::string digest = hen_cjson::string_item(item, "digest", "");
    const std::string url =
        hen_cjson::string_item(item, "browser_download_url", "");
    if (digest.size() != 7 + 64 || digest.compare(0, 7, "sha256:") != 0 ||
        digest.find_first_not_of("0123456789abcdef", 7) != std::string::npos ||
        url.compare(0, sizeof(kDownloads) - 1, kDownloads) != 0)
      return false;
    out->version = hen_cjson::string_item(root.get(), "tag_name", "");
    out->url = url;
    out->sha256 = digest.substr(7);
    return true;
  }
  return false;
}

} // namespace hen::kstuff
