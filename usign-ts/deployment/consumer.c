/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * A minimal consumer of usign's verification primitives, the way usign's own
 * verify command uses them: decode an ed25519 signature file and a public-key
 * file from their signify base64 form, then verify the signature over a
 * message. It is built and linked by the deployment group (decision D1) from
 * the DUT translation units (edsign.c and the rest, with the in-tree base64
 * decoder) to prove they build, link and verify a genuine signature. It is not
 * a test on its own.
 *
 * usage: consumer <message> <public-key file> <signature file>
 * Exit 0 when the signature verifies against the key over the message, 1 when
 * it does not or a file will not decode, 2 on a usage error.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "base64.h"
#include "edsign.h"

/* The signify-compatible on-disk layouts usign packs (see usign main.c). */
struct pubkey {
    char    pkalg[2];
    uint8_t fingerprint[8];
    uint8_t pubkey[EDSIGN_PUBLIC_KEY_SIZE];
};

struct sig {
    char    pkalg[2];
    uint8_t fingerprint[8];
    uint8_t sig[EDSIGN_SIGNATURE_SIZE];
};

/* Read a signify base64 file into a fixed-size struct, as usign does: the
 * first line is the untrusted comment, the second line is the base64 body. */
static int
read_b64_struct(const char *path, void *dest, int size)
{
    char  buf[512];
    FILE *f = fopen(path, "r");
    int   len;

    if (f == NULL)
        return 0;

    while (1)
    {
        if (fgets(buf, sizeof(buf), f) == NULL)
        {
            fclose(f);
            return 0;
        }
        if (strchr(buf, '\n') != NULL)
            break;
    }

    len = fread(buf, 1, sizeof(buf) - 1, f);
    buf[len < 0 ? 0 : len] = 0;
    fclose(f);

    return b64_decode(buf, dest, size) == size;
}

int
main(int argc, char **argv)
{
    struct pubkey pkey;
    struct sig    sig;
    struct edsign_verify_state vst;
    char          buf[512];
    FILE         *f;

    if (argc < 4)
    {
        fprintf(stderr, "usage: %s <message> <pubkey> <signature>\n", argv[0]);
        return 2;
    }

    if (!read_b64_struct(argv[3], &sig, sizeof(sig)) ||
        memcmp(sig.pkalg, "Ed", 2) != 0)
    {
        fprintf(stderr, "consumer: cannot decode the signature (%s)\n",
                argv[3]);
        return 1;
    }
    if (!read_b64_struct(argv[2], &pkey, sizeof(pkey)) ||
        memcmp(pkey.pkalg, "Ed", 2) != 0)
    {
        fprintf(stderr, "consumer: cannot decode the public key (%s)\n",
                argv[2]);
        return 1;
    }

    f = fopen(argv[1], "r");
    if (f == NULL)
    {
        fprintf(stderr, "consumer: cannot open the message (%s)\n", argv[1]);
        return 1;
    }
    edsign_verify_init(&vst, sig.sig, pkey.pubkey);
    while (!feof(f))
    {
        int n = fread(buf, 1, sizeof(buf), f);
        if (n > 0)
            edsign_verify_add(&vst, buf, n);
    }
    fclose(f);

    if (!edsign_verify(&vst, sig.sig, pkey.pubkey))
    {
        fprintf(stderr, "consumer: the genuine signature did not verify\n");
        return 1;
    }

    printf("consumer: verified a genuine ed25519 signature\n");
    return 0;
}
