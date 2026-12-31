/* Host tests for toolbox_helpers (display path + payload name filter). */
#include "test_harness.h"

#include "toolbox_helpers.hpp"

#include <string>

using namespace toolbox;

static int test_display_strip_user(void) {
  std::string a = display_path_for_ui("/user/data/etaHEN/payloads/x.elf");
  std::string b = display_path_for_ui("/user");
  TEST_ASSERT_STREQ("/data/etaHEN/payloads/x.elf", a.c_str());
  TEST_ASSERT_STREQ("", b.c_str());
  return 0;
}

static int test_display_map_usb(void) {
  std::string a = display_path_for_ui("/usb0/etaHEN/payloads/a.elf");
  std::string b = display_path_for_ui("/usb3/x");
  TEST_ASSERT_STREQ("/mnt/usb0/etaHEN/payloads/a.elf", a.c_str());
  TEST_ASSERT_STREQ("/mnt/usb3/x", b.c_str());
  return 0;
}

static int test_display_passthrough(void) {
  std::string a = display_path_for_ui("/data/etaHEN/x");
  std::string b = display_path_for_ui("relative/path");
  std::string c = display_path_for_ui("");
  std::string d = display_path_for_ui("/userdata/x");
  TEST_ASSERT_STREQ("/data/etaHEN/x", a.c_str());
  TEST_ASSERT_STREQ("relative/path", b.c_str());
  TEST_ASSERT_STREQ("", c.c_str());
  TEST_ASSERT_STREQ("/userdata/x", d.c_str());
  return 0;
}

static int test_payload_name_accept(void) {
  TEST_ASSERT_TRUE(is_payload_elf_name("bar.elf"));
  TEST_ASSERT_TRUE(is_payload_elf_name("CUSA12345.elf"));
  TEST_ASSERT_TRUE(is_payload_elf_name("x.elf"));
  TEST_ASSERT_TRUE(is_payload_elf_name("ftpsrv.elf"));
  TEST_ASSERT_TRUE(is_payload_elf_name("FTPSRV-PS5.elf"));
  return 0;
}

static int test_payload_name_reject(void) {
  TEST_ASSERT_TRUE(!is_payload_elf_name(nullptr));
  TEST_ASSERT_TRUE(!is_payload_elf_name(""));
  TEST_ASSERT_TRUE(!is_payload_elf_name("readme.txt"));
  TEST_ASSERT_TRUE(!is_payload_elf_name("foo.plugin"));
  TEST_ASSERT_TRUE(!is_payload_elf_name("bar.elf.auto_start"));
  TEST_ASSERT_TRUE(!is_payload_elf_name(".elf"));
  TEST_ASSERT_TRUE(!is_payload_elf_name("."));
  TEST_ASSERT_TRUE(!is_payload_elf_name(".."));
  TEST_ASSERT_TRUE(!is_payload_elf_name("note.elf.txt"));
  return 0;
}

static int test_elf_key_from_name(void) {
  char key[64];
  TEST_ASSERT_TRUE(elf_key_from_name("payload.elf", key, sizeof(key)));
  TEST_ASSERT_STREQ("payload", key);
  TEST_ASSERT_TRUE(
      elf_key_from_name("/user/data/etaHEN/payloads/x.elf", key, sizeof(key)));
  TEST_ASSERT_STREQ("x", key);
  TEST_ASSERT_TRUE(!elf_key_from_name(".elf", key, sizeof(key)));
  return 0;
}

extern "C" int test_toolbox_helpers_suite(void) {
  int fails = 0;
  fails += hen_test_run("toolbox.display_strip_user", test_display_strip_user);
  fails += hen_test_run("toolbox.display_map_usb", test_display_map_usb);
  fails += hen_test_run("toolbox.display_passthrough", test_display_passthrough);
  fails += hen_test_run("toolbox.payload_name_accept", test_payload_name_accept);
  fails += hen_test_run("toolbox.payload_name_reject", test_payload_name_reject);
  fails += hen_test_run("toolbox.elf_key_from_name", test_elf_key_from_name);
  return fails;
}
