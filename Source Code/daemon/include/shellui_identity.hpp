#pragma once

#include <cstring>

namespace hen {

/*
 * The home screen starts web helpers (NKWebProcess.self, NKNetworkProcess.self,
 * NKUIProcess.self; later renamed SceNK...) that carry its own title id. Taking
 * one for a restarted home screen drops the state needed for a clean shutdown.
 */
inline bool is_shellui_process(const char *name, const char *title_id) {
  name = name ? name : "";
  if (std::strcmp(name, "SceShellUI") == 0) {
    return true;
  }
  if (std::strncmp(name, "NK", 2) == 0 || std::strncmp(name, "SceNK", 5) == 0) {
    return false;
  }
  return title_id && std::strcmp(title_id, "NPXS40087") == 0;
}

} // namespace hen
