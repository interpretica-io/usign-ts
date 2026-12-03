/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * libFuzzer target over usign's signature / public-key file parser. usign's
 * verify path reads an attacker-controlled signature file (and public-key
 * file) in the signify format: an untrusted comment line, then a base64 body
 * that b64_decode writes into a fixed-size struct. b64_decode (usign's in-tree
 * base64.c) is the untrusted-input entry on the trust-decision path; this
 * target drives it with mutated file bytes, with no file and no process of
 * usign.
 *
 * The harness reproduces usign's get_file handling: the first line is the
 * comment, the remainder is the base64 body, bounded to the 512-byte buffer
 * usign uses, and decoded into the signature-sized and public-key-sized
 * structs. The return value is ignored on purpose: the property under test is
 * that no input crashes or trips AddressSanitizer.
 *
 * This file is not a TE test. The parse-safety prologue compiles it with
 * -fsanitize=fuzzer,address against usign's base64.c into the target tapi_fuzz
 * drives. A libFuzzer binary also replays one input file given as an argument,
 * which the boundary driver (parse_drive) uses.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "base64.h"

/* usign reads the body into a 512-byte stack buffer (see main.c get_file). */
#define USIGN_BUF   512

/* The signify-compatible on-disk layouts usign packs (see usign main.c). */
struct pubkey {
    char    pkalg[2];
    uint8_t fingerprint[8];
    uint8_t pubkey[32];
};

struct sig {
    char    pkalg[2];
    uint8_t fingerprint[8];
    uint8_t sig[64];
};

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char          buf[USIGN_BUF + 1];
    const char   *body;
    struct sig    s;
    struct pubkey p;
    size_t        n = size < USIGN_BUF ? size : USIGN_BUF;

    memcpy(buf, data, n);
    buf[n] = '\0';

    /* The first line is the untrusted comment; the body follows it. */
    body = strchr(buf, '\n');
    body = (body != NULL) ? body + 1 : buf;

    /* Decode into both fixed-size destinations, bounded by dest_len. */
    (void)b64_decode(body, &s, sizeof(s));
    (void)b64_decode(body, &p, sizeof(p));

    return 0;
}
