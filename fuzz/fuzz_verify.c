/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/** @file
 * @brief libFuzzer harness: usign's signature and key parsing and verify
 *
 * Mirrors verify() of usign main.c: the base64 line of a signature file
 * and of a public key file are decoded into usign's own structures with
 * libubox's b64_decode (as get_base64_file() does, into the same 512-byte
 * buffer limit), checked for the "Ed" algorithm, and the message is
 * verified with usign's edsign. The input is three parts separated by a
 * 0x01 byte: signature text, public key text, message.
 *
 * main.c itself is not linked: its parsing helpers call exit().
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <libubox/utils.h>

#include "edsign.h"

struct pubkey {
    char pkalg[2];
    uint8_t fingerprint[8];
    uint8_t pubkey[EDSIGN_PUBLIC_KEY_SIZE];
};

struct sig {
    char pkalg[2];
    uint8_t fingerprint[8];
    uint8_t sig[EDSIGN_SIGNATURE_SIZE];
};

/** Next part of the input, NUL terminated into @p buf (512 like main.c). */
static const uint8_t *
part(const uint8_t *p, const uint8_t *end, char *buf, size_t buflen)
{
    const uint8_t *e = memchr(p, 0x01, end - p);
    size_t         n;

    if (e == NULL)
        e = end;
    n = (size_t)(e - p);
    if (n >= buflen)
        n = buflen - 1;
    memcpy(buf, p, n);
    buf[n] = '\0';
    return e < end ? e + 1 : end;
}

/** The base64 part of a signify file: what follows the first line. */
static const char *
body(const char *text)
{
    const char *nl = strchr(text, '\n');

    return nl != NULL ? nl + 1 : text;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t             *end = data + size;
    const uint8_t             *p = data;
    char                       sigtext[512];
    char                       pubtext[512];
    struct sig                 sig;
    struct pubkey              pkey;
    struct edsign_verify_state vst;

    p = part(p, end, sigtext, sizeof(sigtext));
    p = part(p, end, pubtext, sizeof(pubtext));

    if (b64_decode(body(sigtext), &sig, sizeof(sig)) != sizeof(sig) ||
        memcmp(sig.pkalg, "Ed", 2) != 0)
        return 0;
    if (b64_decode(body(pubtext), &pkey, sizeof(pkey)) != sizeof(pkey) ||
        memcmp(pkey.pkalg, "Ed", 2) != 0)
        return 0;

    edsign_verify_init(&vst, sig.sig, pkey.pubkey);
    edsign_verify_add(&vst, p, end - p);
    (void)edsign_verify(&vst, sig.sig, pkey.pubkey);
    return 0;
}
