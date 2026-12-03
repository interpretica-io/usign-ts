/** @file
 * @brief Parse-safety group: fuzz target and corpus paths
 *
 * The shared build area, pin and fetch are in lib/tsapi_build.h. This header
 * adds the fuzz target the group builds and the directories the campaign
 * uses, all under the shared build area on the IUT agent.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __USIGN_PSAFETY_H__
#define __USIGN_PSAFETY_H__

#include "tsapi_build.h"

/* The libFuzzer target over usign's signature / public-key parser. */
#define PSAFETY_TARGET      TSAPI_ASAN_TARGET
/* The campaign's input corpus and artifact (crash) directories. */
#define PSAFETY_CORPUS      TSAPI_BUILD_OUT "/corpus"
#define PSAFETY_ARTIFACTS   TSAPI_BUILD_OUT "/artifacts"
/* One input file the boundary driver writes and replays. */
#define PSAFETY_INPUT       TSAPI_BUILD_OUT "/one-input.bin"
/* A genuine signature file fixture, for the valid boundary scenario. */
#define PSAFETY_GENUINE_SIG_REL \
    "usign-ts/sig-verify/fixtures/genuine.sig"

#endif /* !__USIGN_PSAFETY_H__ */
