/* Copyright (C) 2025 OnionHEN / etaHEN / LightningMods
 *
 * Process-local localization for user-facing notification text.
 */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef enum hen_notify_language {
  HEN_NOTIFY_LANG_ZH_HANS = 0,
  HEN_NOTIFY_LANG_EN = 1,
  HEN_NOTIFY_LANG_AR = 2,
  HEN_NOTIFY_LANG_ZH_HANT = 3,
  HEN_NOTIFY_LANG_JA = 4,
  HEN_NOTIFY_LANG_FR = 5,
  HEN_NOTIFY_LANG_DE = 6,
  HEN_NOTIFY_LANG_KO = 7,
  HEN_NOTIFY_LANG_ES = 8,
  HEN_NOTIFY_LANG_PT_BR = 9,
  HEN_NOTIFY_LANG_IT = 10,
  HEN_NOTIFY_LANG_RU = 11,
  HEN_NOTIFY_LANG_PL = 12,
  HEN_NOTIFY_LANG_TH = 13,
} hen_notify_language_t;

/** Select the resolved language used by plain and rich notifications. */
void hen_notify_set_language(hen_notify_language_t language);

/** Return the currently selected notification language. */
hen_notify_language_t hen_notify_get_language(void);

/**
 * Resolve the shared toolbox language setting.
 * ui_language: 0=system, 1=zh-Hans, 2=en, 3=ar, 4=zh-Hant, 5=ja, 6=fr,
 * 7=de, 8=ko, 9=es, 10=pt-BR, 11=it, 12=ru, 13=pl, 14=th.
 * system_language is the value returned for SCE_SYSTEM_SERVICE_PARAM_ID_LANG
 * (0=Japanese, 2/22=French, 3/20=Spanish, 4=German, 5=Italian,
 * 7/17=Portuguese, 8=Russian, 9=Korean, 10=zh-Hant, 11=zh-Hans,
 * 16=Polish, 21=Arabic, 27=Thai; anything else follows English).
 */
hen_notify_language_t hen_notify_resolve_language(int ui_language,
                                                       int system_language);

/** Select a language from the shared setting and PS5 system language. */
void hen_notify_apply_ui_language(int ui_language, int system_language);

/** Translate a stable notification key; unknown keys are returned unchanged. */
const char *hen_notify_tr(const char *key);

#ifdef __cplusplus
}
#endif
