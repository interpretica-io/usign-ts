/** @file
 * @brief usign-ts: signify files and Ed25519 reference, engine side
 *
 * Pure engine-side computation on files the test fetched from the agent
 * or is about to put there: parsing and writing the signify format
 * ("untrusted comment:" line, base64 line), editing the decoded bytes,
 * and the RFC 8032 Ed25519 reference (OpenSSL) usign's output is
 * compared with.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_SIGFILE_H__
#define __TSAPI_SIGFILE_H__

#include <stdint.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @name Offsets in the decoded usign structures (main.c). */
/**@{*/
#define TSAPI_SIG_FP        2   /**< struct sig: key ID */
#define TSAPI_SIG_R         10  /**< struct sig: R */
#define TSAPI_SIG_S         42  /**< struct sig: S */
#define TSAPI_SIG_LEN       74  /**< sizeof(struct sig) */
#define TSAPI_PUB_FP        2   /**< struct pubkey: key ID */
#define TSAPI_PUB_KEY       10  /**< struct pubkey: A */
#define TSAPI_PUB_LEN       42  /**< sizeof(struct pubkey) */
#define TSAPI_SEC_SEED      40  /**< struct seckey: secret seed */
#define TSAPI_SEC_LEN       104 /**< sizeof(struct seckey) */
/**@}*/

/** A signify file: a comment line and a base64 blob. */
typedef struct tsapi_sigfile {
    /** First line, as it was. */
    te_string header;
    /** Decoded blob. */
    uint8_t bytes[256];
    /** Its length. */
    size_t len;
} tsapi_sigfile;

/** Static initializer for #tsapi_sigfile. */
#define TSAPI_SIGFILE_INIT { .header = TE_STRING_INIT }

/**
 * Parse a signify file.
 *
 * @param[in]  text     Contents.
 * @param[out] file     Parsed file.
 *
 * @return Status code; @c TE_EINVAL for a file that is not one.
 */
extern te_errno tsapi_sigfile_parse(const char *text, tsapi_sigfile *file);

/**
 * Write a signify file.
 *
 * @param[in]  file     File.
 * @param[out] dest     String to append the text to.
 */
extern void tsapi_sigfile_format(const tsapi_sigfile *file, te_string *dest);

/**
 * Release a file.
 *
 * @param file          File.
 */
extern void tsapi_sigfile_free(tsapi_sigfile *file);

/**
 * Add the Ed25519 group order L to a 32-byte little-endian scalar
 * (the S of a signature): same point multiple, different bytes.
 *
 * @param s             Scalar, changed in place.
 */
extern void tsapi_scalar_add_order(uint8_t *s);

/**
 * RFC 8032 Ed25519 public key of a secret seed (OpenSSL).
 *
 * @param[in]  seed     32-byte seed.
 * @param[out] pub      32-byte public key.
 *
 * @return Status code.
 */
extern te_errno tsapi_ed25519_public(const uint8_t *seed, uint8_t *pub);

/**
 * RFC 8032 Ed25519 signature (OpenSSL).
 *
 * @param[in]  seed     32-byte seed.
 * @param[in]  msg      Message.
 * @param[in]  len      Its length.
 * @param[out] sig      64-byte signature, R || S.
 *
 * @return Status code.
 */
extern te_errno tsapi_ed25519_sign(const uint8_t *seed, const void *msg,
                                   size_t len, uint8_t *sig);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_SIGFILE_H__ */
