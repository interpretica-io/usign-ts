/** @file
 * @brief Sig-verify group: checker and fixture paths
 *
 * The shared build area and pin live in lib/tsapi_build.h. This header adds
 * the checker binary the group builds and the signature fixtures it runs it
 * against. The fixtures live under the suite source and are reachable on the
 * localhost IUT agent through TS_TOPDIR (decision D6).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __USIGN_SIGVER_H__
#define __USIGN_SIGVER_H__

#include "tsapi_build.h"

/* The checker the group builds from the DUT verify primitives. */
#define SIGVER_CHECK            TSAPI_BUILD_OUT "/sig_check"

/* Signature fixtures, relative to TS_TOPDIR. */
#define SIGVER_FIXTURES_REL     "usign-ts/sig-verify/fixtures"
#define SIGVER_MSG_REL          SIGVER_FIXTURES_REL "/message.txt"
#define SIGVER_GENUINE_PUB_REL  SIGVER_FIXTURES_REL "/genuine.pub"
#define SIGVER_GENUINE_SIG_REL  SIGVER_FIXTURES_REL "/genuine.sig"
#define SIGVER_WRONG_PUB_REL    SIGVER_FIXTURES_REL "/wrong.pub"
#define SIGVER_TAMPERED_SIG_REL SIGVER_FIXTURES_REL "/tampered.sig"
#define SIGVER_MALFORMED_SIG_REL SIGVER_FIXTURES_REL "/malformed.sig"

#endif /* !__USIGN_SIGVER_H__ */
