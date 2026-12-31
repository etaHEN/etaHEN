/* Host tests for hen_notify_format (pure string path). */
#include "test_harness.h"
#include "cJSON.hpp"

#include <hen/notify.h>

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static void format_msg(char *out, size_t out_sz, int wm, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  hen_notify_format(out, out_sz, wm, fmt, ap);
  va_end(ap);
}

static int test_notify_format_prefix(void) {
  char out[128];
  format_msg(out, sizeof(out), 1, "hello %s", "world");
  TEST_ASSERT_STREQ("[etaHEN] hello world", out);
  return 0;
}

static int test_notify_format_truncates(void) {
  char out[16];
  format_msg(out, sizeof(out), 1, "0123456789ABCDEFGHIJ");
  /* must be NUL-terminated and start with watermark prefix */
  TEST_ASSERT_TRUE(out[sizeof(out) - 1] == '\0' || strlen(out) < sizeof(out));
  TEST_ASSERT_TRUE(strncmp(out, "[etaHEN]", 10) == 0);
  return 0;
}

static int test_notify_format_no_watermark(void) {
  char out[128];
  format_msg(out, sizeof(out), 0, "hello %s", "world");
  TEST_ASSERT_STREQ("hello world", out);
  return 0;
}

static int test_notify_send_noop(void) {
  /* hits sceKernelSendNotificationRequest stub — must not crash */
  hen_notify(1, "host test notify %d", 7);
  hen_notify_debug("host test debug notify %d", 7);
  return 0;
}

static unsigned char g_debug_notify_request[0xC30];
static size_t g_debug_notify_request_size;

static int32_t capture_debug_notify(int32_t device, void *request, size_t size,
                                    int32_t blocking) {
  (void)device;
  (void)blocking;
  g_debug_notify_request_size = size;
  if (request && size <= sizeof(g_debug_notify_request))
    memcpy(g_debug_notify_request, request, size);
  return 0;
}

static int test_notify_debug_localized(void) {
  memset(g_debug_notify_request, 0xff, sizeof(g_debug_notify_request));
  g_debug_notify_request_size = 0;
  hen_notify_set_send(capture_debug_notify);
  hen_notify_set_language(HEN_NOTIFY_LANG_ZH_HANS);

  hen_notify_debug("notify.remote_play.pairing_cancelled");

  TEST_ASSERT_TRUE(g_debug_notify_request_size ==
                   sizeof(g_debug_notify_request));
  TEST_ASSERT_TRUE(g_debug_notify_request[0x2C] == 0);
  TEST_ASSERT_STREQ("远程游玩配对已中止。",
                    (const char *)&g_debug_notify_request[0x2D]);
  TEST_ASSERT_TRUE(g_debug_notify_request[0x42D] == '\0');

  hen_notify_set_language(HEN_NOTIFY_LANG_EN);
  hen_notify_debug("notify.remote_play.paired");
  TEST_ASSERT_TRUE(g_debug_notify_request[0x2C] == 0);
  TEST_ASSERT_STREQ("Remote Play device paired.",
                    (const char *)&g_debug_notify_request[0x2D]);

  hen_notify_set_send(NULL);
  return 0;
}

static int test_notify_language_resolution(void) {
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ZH_HANS,
                     hen_notify_resolve_language(0, 11));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ZH_HANS,
                     hen_notify_resolve_language(1, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_EN,
                     hen_notify_resolve_language(2, 11));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_AR,
                     hen_notify_resolve_language(3, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ZH_HANT,
                     hen_notify_resolve_language(4, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_JA,
                     hen_notify_resolve_language(5, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_FR,
                     hen_notify_resolve_language(6, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_DE,
                     hen_notify_resolve_language(7, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_KO,
                     hen_notify_resolve_language(8, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ES,
                     hen_notify_resolve_language(9, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_PT_BR,
                     hen_notify_resolve_language(10, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_IT,
                     hen_notify_resolve_language(11, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_RU,
                     hen_notify_resolve_language(12, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_PL,
                     hen_notify_resolve_language(13, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_TH,
                     hen_notify_resolve_language(14, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_AR,
                     hen_notify_resolve_language(0, 21));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_JA,
                     hen_notify_resolve_language(0, 0));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_FR,
                     hen_notify_resolve_language(0, 2));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_FR,
                     hen_notify_resolve_language(0, 22));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_DE,
                     hen_notify_resolve_language(0, 4));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ZH_HANT,
                     hen_notify_resolve_language(0, 10));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ZH_HANS,
                     hen_notify_resolve_language(0, 11));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_EN,
                     hen_notify_resolve_language(0, 1));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_KO,
                     hen_notify_resolve_language(0, 9));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ES,
                     hen_notify_resolve_language(0, 3));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_ES,
                     hen_notify_resolve_language(0, 20));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_PT_BR,
                     hen_notify_resolve_language(0, 17));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_PT_BR,
                     hen_notify_resolve_language(0, 7));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_IT,
                     hen_notify_resolve_language(0, 5));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_RU,
                     hen_notify_resolve_language(0, 8));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_PL,
                     hen_notify_resolve_language(0, 16));
  TEST_ASSERT_EQ_INT(HEN_NOTIFY_LANG_TH,
                     hen_notify_resolve_language(0, 27));
  return 0;
}

static int test_notify_format_localized(void) {
  char out[128];
  hen_notify_set_language(HEN_NOTIFY_LANG_ZH_HANS);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] 无法提升权限", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_EN);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Unable to raise privileges", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_AR);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] تعذّر رفع الامتيازات", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_ZH_HANT);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] 無法提升權限", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_JA);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] 権限を昇格できません", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_FR);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Impossible d’élever les privilèges", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_DE);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Berechtigungen konnten nicht erhöht werden",
                    out);
  hen_notify_set_language(HEN_NOTIFY_LANG_KO);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] 권한을 올릴 수 없습니다", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_ES);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] No se pudieron elevar los privilegios", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_PT_BR);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Não foi possível elevar os privilégios", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_IT);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Impossibile elevare i privilegi", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_RU);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Не удалось повысить привилегии", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_PL);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] Nie udało się podnieść uprawnień", out);
  hen_notify_set_language(HEN_NOTIFY_LANG_TH);
  format_msg(out, sizeof(out), 1, "notify.priv.unable");
  TEST_ASSERT_STREQ("[etaHEN] ไม่สามารถยกระดับสิทธิ์ได้", out);
  return 0;
}

static int test_notify_payload_localized(void) {
  char out[256];
  hen_notify_set_language(HEN_NOTIFY_LANG_ZH_HANS);

  format_msg(out, sizeof(out), 1, "notify.payload.loading", "demo.elf");
  TEST_ASSERT_STREQ("[etaHEN] 正在加载 Payload demo.elf...", out);

  format_msg(out, sizeof(out), 1,
             "notify.payload.launched", "/data/demo.elf",
             "demo");
  TEST_ASSERT_STREQ(
      "[etaHEN] Payload 已启动\n路径：/data/demo.elf\n标识：demo", out);

  hen_notify_set_language(HEN_NOTIFY_LANG_EN);
  return 0;
}

static char g_rich_payload[4096];

static int32_t capture_rich_notify(int32_t user_id, bool is_logged,
                                   const char *payload) {
  TEST_ASSERT_TRUE(user_id == 0xFE);
  TEST_ASSERT_TRUE(is_logged);
  snprintf(g_rich_payload, sizeof(g_rich_payload), "%s",
           payload ? payload : "");
  return 0;
}

static int test_notify_rich_formats_payload(void) {
  g_rich_payload[0] = '\0';
  hen_notify_set_rich_send(capture_rich_notify);
  hen_notify_rich("Title", "Sub \"quoted\"", "/icon\"quoted.png",
                    "download", "42");
  cJSON *root = cJSON_Parse(g_rich_payload);
  cJSON *raw = cJSON_GetObjectItemCaseSensitive(root, "rawData");
  cJSON *view = cJSON_GetObjectItemCaseSensitive(raw, "viewData");
  cJSON *message = cJSON_GetObjectItemCaseSensitive(view, "message");
  cJSON *sub_message = cJSON_GetObjectItemCaseSensitive(view, "subMessage");
  cJSON *icon = cJSON_GetObjectItemCaseSensitive(view, "icon");
  cJSON *icon_params = cJSON_GetObjectItemCaseSensitive(icon, "parameters");
  TEST_ASSERT_TRUE(cJSON_IsObject(root));
  TEST_ASSERT_STREQ("InteractiveToastTemplateB",
                    cJSON_GetObjectItemCaseSensitive(raw, "viewTemplateType")
                        ->valuestring);
  TEST_ASSERT_STREQ(
      "Title", cJSON_GetObjectItemCaseSensitive(message, "body")->valuestring);
  TEST_ASSERT_STREQ("Sub \"quoted\"",
                    cJSON_GetObjectItemCaseSensitive(sub_message, "body")
                        ->valuestring);
  TEST_ASSERT_STREQ("/icon\"quoted.png",
                    cJSON_GetObjectItemCaseSensitive(icon_params, "url")
                        ->valuestring);
  TEST_ASSERT_STREQ("42",
                    cJSON_GetObjectItemCaseSensitive(root,
                                                     "localNotificationId")
                        ->valuestring);
  cJSON_Delete(root);
  return 0;
}

static int test_notify_rich_localizes_both_text_fields(void) {
  g_rich_payload[0] = '\0';
  hen_notify_set_language(HEN_NOTIFY_LANG_ZH_HANS);
  hen_notify_set_rich_send(capture_rich_notify);
  hen_notify_rich("notify.brand", "notify.boot.starting", "/icon.png",
                    "download", "43");
  TEST_ASSERT_TRUE(strstr(g_rich_payload, "etaHEN 正在启动...") != NULL);
  hen_notify_set_language(HEN_NOTIFY_LANG_EN);
  return 0;
}

int test_platform_notify_suite(void) {
  int failures = 0;
  failures += hen_test_run("notify_format_prefix", test_notify_format_prefix);
  failures += hen_test_run("notify_format_truncates", test_notify_format_truncates);
  failures +=
      hen_test_run("notify_format_no_watermark", test_notify_format_no_watermark);
  failures += hen_test_run("notify_send_noop", test_notify_send_noop);
  failures += hen_test_run("notify_debug_localized",
                             test_notify_debug_localized);
  failures += hen_test_run("notify_language_resolution",
                             test_notify_language_resolution);
  failures += hen_test_run("notify_format_localized",
                             test_notify_format_localized);
  failures += hen_test_run("notify_payload_localized",
                             test_notify_payload_localized);
  failures +=
      hen_test_run("notify_rich_formats_payload", test_notify_rich_formats_payload);
  failures += hen_test_run("notify_rich_localizes_both_text_fields",
                             test_notify_rich_localizes_both_text_fields);
  return failures;
}
