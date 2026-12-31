#pragma once

#include <string>

/** Zip the etaHEN logs with the user's description and send them to the
 *  PKG-Zone crash inbox in the background; shows its own result.
 *  @return false only when the background thread cannot start. */
bool problem_report_start(const std::string &message);
