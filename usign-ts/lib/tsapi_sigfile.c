/** @file
 * @brief usign-ts: signify files and Ed25519 reference, engine side
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "tsapi_sigfile"

#include "te_config.h"

#include <string.h>

#include <openssl/evp.h>

#include "logger_api.h"

#include "tsapi_sigfile.h"

/** Ed25519 group order L, little-endian (usign edsign.c). */
static const uint8_t ed25519_order[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

te_errno
tsapi_sigfile_parse(const char *text, tsapi_sigfile *file)
{
    const char *nl = strchr(text, '\n');
    const char *b64;
    size_t      n;
    char        buf[512];
    uint8_t     out[384];
    int         len;

    if (nl == NULL)
        return TE_RC(TE_TAPI, TE_EINVAL);

    te_string_reset(&file->header);
    te_string_append(&file->header, "%.*s", (int)(nl - text), text);

    b64 = nl + 1;
    n = strcspn(b64, "\r\n");
    if (n == 0 || n >= sizeof(buf) || n % 4 != 0)
        return TE_RC(TE_TAPI, TE_EINVAL);
    memcpy(buf, b64, n);
    buf[n] = '\0';

    len = EVP_DecodeBlock(out, (const unsigned char *)buf, (int)n);
    if (len < 0)
        return TE_RC(TE_TAPI, TE_EINVAL);
    /* EVP_DecodeBlock counts the padding as zero bytes. */
    while (n > 0 && buf[n - 1] == '=')
    {
        len--;
        n--;
    }
    if ((size_t)len > sizeof(file->bytes))
        return TE_RC(TE_TAPI, TE_E2BIG);

    memcpy(file->bytes, out, len);
    file->len = len;
    return 0;
}

void
tsapi_sigfile_format(const tsapi_sigfile *file, te_string *dest)
{
    unsigned char b64[512];

    EVP_EncodeBlock(b64, file->bytes, (int)file->len);
    te_string_append(dest, "%s\n%s\n", te_string_value(&file->header), b64);
}

void
tsapi_sigfile_free(tsapi_sigfile *file)
{
    te_string_free(&file->header);
}

void
tsapi_scalar_add_order(uint8_t *s)
{
    unsigned int carry = 0;
    size_t       i;

    for (i = 0; i < 32; i++)
    {
        unsigned int v = s[i] + ed25519_order[i] + carry;

        s[i] = v & 0xff;
        carry = v >> 8;
    }
}

static EVP_PKEY *
seed2key(const uint8_t *seed)
{
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
}

te_errno
tsapi_ed25519_public(const uint8_t *seed, uint8_t *pub)
{
    EVP_PKEY *key = seed2key(seed);
    size_t    len = 32;
    te_errno  rc = 0;

    if (key == NULL || EVP_PKEY_get_raw_public_key(key, pub, &len) != 1 ||
        len != 32)
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    EVP_PKEY_free(key);
    return rc;
}

te_errno
tsapi_ed25519_sign(const uint8_t *seed, const void *msg, size_t len,
                   uint8_t *sig)
{
    EVP_PKEY   *key = seed2key(seed);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t      siglen = 64;
    te_errno    rc = 0;

    if (key == NULL || md == NULL ||
        EVP_DigestSignInit(md, NULL, NULL, NULL, key) != 1 ||
        EVP_DigestSign(md, sig, &siglen, msg, len) != 1 || siglen != 64)
        rc = TE_RC(TE_TAPI, TE_EFAIL);

    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return rc;
}
