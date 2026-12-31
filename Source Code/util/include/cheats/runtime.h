#pragma once

#include <stddef.h>

/* Flat cheat directory only. */
#ifndef HEN_DATA_ROOT
#define HEN_DATA_ROOT "/data/etaHEN"
#endif
#ifndef HEN_CHEATS_DIR
#define HEN_CHEATS_DIR HEN_DATA_ROOT "/cheats"
#endif

#ifndef HEN_CHEAT_TITLE_ID_LEN
#define HEN_CHEAT_TITLE_ID_LEN 32
#endif
#ifndef HEN_CHEAT_VERSION_LEN
#define HEN_CHEAT_VERSION_LEN 64
#endif
#ifndef HEN_CHEAT_PROCESS_LEN
#define HEN_CHEAT_PROCESS_LEN 128
#endif
#ifndef HEN_CHEAT_HASH_LEN
#define HEN_CHEAT_HASH_LEN 16
#endif
#ifndef HEN_CHEAT_SUFFIX_LEN
#define HEN_CHEAT_SUFFIX_LEN 128
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Pieces of a recognized cheat filename.
 *
 * Online dumps use TITLEID_VERSION[_PROCESS][_HASH].ext. process and hash
 * are empty when that segment is omitted. suffix is the raw remainder after
 * the version (author, process, hash, or a combination).
 */
typedef struct hen_cheat_filename {
  char title_id[HEN_CHEAT_TITLE_ID_LEN];
  char version[HEN_CHEAT_VERSION_LEN];
  char process[HEN_CHEAT_PROCESS_LEN];
  char hash[HEN_CHEAT_HASH_LEN];
  char suffix[HEN_CHEAT_SUFFIX_LEN];
  int extension_rank;
} hen_cheat_filename_t;

/** Canonical cheat extension for a load-priority rank; NULL if out of range. */
const char *hen_cheat_extension_for_rank(int rank);

/**
 * Return the load-priority rank for a recognized filename extension.
 * Writes the extension's leading-dot offset when @p extension_start is set.
 * Returns -1 when the filename has no supported extension.
 */
int hen_cheat_extension_rank(const char *name, size_t *extension_start);

/**
 * If @p name ends with a known cheat extension (.json/.shn/.mc4/.ShnExt),
 * write the format tag ("json", "shn", "mc4", "ShnExt") to @p ext_out and
 * return 1. Otherwise return 0.
 */
int hen_cheat_match_ext(const char *name, char *ext_out, size_t ext_out_size);

/**
 * Split a cheat filename into title, version, optional process, optional
 * 8-hex hash, raw suffix, and extension rank. Title id is uppercased; hash
 * is lowercased. Accepts an optional game-name prefix before the title id.
 * Returns 0 on success.
 */
int hen_cheat_parse_filename(const char *filename,
                               hen_cheat_filename_t *out);

/** True when @p value is an 8-digit hexadecimal process/eboot hash. */
int hen_cheat_is_hex_hash(const char *value);

/** True when @p process is the default eboot / eboot.bin process. */
int hen_cheat_is_eboot_process(const char *process);

/**
 * True when @p suffix is a website/legacy eboot alias (hash, author, eboot)
 * rather than a real non-eboot process scope such as worker.bin or
 * default.elf.
 */
int hen_cheat_is_legacy_eboot_alias(const char *suffix);

/**
 * True when @p parts is a legal match for the running process and optional
 * process hash. Unknown hash does not reject a hashed filename.
 */
int hen_cheat_filename_compatible(const hen_cheat_filename_t *parts,
                                    const char *process, const char *hash);

/**
 * Rank two compatible filenames. Negative if @p lhs is a better match.
 * Order: process-scoped, generic TITLE_VER, hashed/author eboot alias;
 * then exact hash, no hash, unknown hash; then extension rank; then name.
 */
int hen_cheat_filename_compare(const hen_cheat_filename_t *lhs,
                                 const char *lhs_name,
                                 const hen_cheat_filename_t *rhs,
                                 const char *rhs_name, const char *process,
                                 const char *hash);

/**
 * Build a flat install name from GoldHEN/collection-style filenames.
 * Keeps a non-eboot PROCESS and an 8-hex HASH; drops eboot.bin and author
 * aliases (e.g. CUSA05786_01.04_eboot.bin.json → CUSA05786_01.04.json,
 * PPSA17168_01.004.000_97905f51.json stays hashed).
 * Returns 0 on success, -1 if the name is not a recognized cheat file.
 */
int hen_cheat_build_flat_name(const char *filename, char *out, size_t out_size);

/**
 * Sanitize a filename token: keep ASCII alnum . _ -;
 * replace other characters with '_'. Empty/NULL → empty string.
 */
void hen_cheat_normalize_filename_token(const char *value, char *out,
                                          size_t out_size);

/** Backward-compatible version-token wrapper. */
void hen_cheat_normalize_version(const char *version, char *out,
                                   size_t out_size);

typedef void (*hen_cheat_progress_fn)(size_t completed, size_t total,
                                        void *user);
typedef int (*hen_cheat_cancel_fn)(void *user);

enum hen_cheat_flatten_result {
  HEN_CHEAT_FLATTEN_OK = 0,
  HEN_CHEAT_FLATTEN_ERROR = -1,
  HEN_CHEAT_FLATTEN_CANCELLED = 1,
};

/** Flatten a tree with cooperative cancellation between complete files. */
int hen_cheat_flatten_install_tree_cancellable(
    const char *root, hen_cheat_progress_fn progress, void *progress_user,
    hen_cheat_cancel_fn should_cancel, void *cancel_user);

#ifdef __cplusplus
}
#endif
