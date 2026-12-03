/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * The ed25519 signature-verification checker. It decodes a signature file and
 * a public-key file from their signify base64 form with usign's own decoder,
 * then verifies the signature against the key over a message, exactly as
 * usign's verify command does. The security-relevant outcome is the
 * accept/reject verdict: a genuine (message, key, signature) triple must be
 * accepted, and a tampered signature, a wrong key or a malformed file must be
 * rejected.
 *
 * The expected verdict is passed on the command line, so the assertion lives
 * in this binary and the TE test reads only the exit code (no key-value output
 * is parsed, the hard rule). A signature or key that will not decode is a
 * reject: the tool never reaches a verify, so it accepts nothing. Exit 0 when
 * the verdict matches the expectation, 1 when it does not, 2 on a usage error.
 *
 * usage: sig_check <message> <pubkey> <signature> <accept|reject>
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
    int           expect_accept;
    int           accepted = 0;

    if (argc < 5)
    {
        fprintf(stderr,
                "usage: %s <message> <pubkey> <signature> <accept|reject>\n",
                argv[0]);
        return 2;
    }
    expect_accept = (strcmp(argv[4], "accept") == 0);

    /* A signature or key that does not decode, or carries the wrong algorithm
     * tag, is a reject: the tool never reaches a verify. */
    if (read_b64_struct(argv[3], &sig, sizeof(sig)) &&
        memcmp(sig.pkalg, "Ed", 2) == 0 &&
        read_b64_struct(argv[2], &pkey, sizeof(pkey)) &&
        memcmp(pkey.pkalg, "Ed", 2) == 0)
    {
        f = fopen(argv[1], "r");
        if (f != NULL)
        {
            edsign_verify_init(&vst, sig.sig, pkey.pubkey);
            while (!feof(f))
            {
                int n = fread(buf, 1, sizeof(buf), f);
                if (n > 0)
                    edsign_verify_add(&vst, buf, n);
            }
            fclose(f);
            accepted = edsign_verify(&vst, sig.sig, pkey.pubkey) ? 1 : 0;
        }
    }

    fprintf(stderr, "sig_check: accepted=%d expect_accept=%d\n", accepted,
            expect_accept);

    return (accepted == expect_accept) ? 0 : 1;
}
