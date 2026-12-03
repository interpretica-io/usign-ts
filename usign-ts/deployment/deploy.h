/** @file
 * @brief Deployment group: artifact and fixture paths (decision D1)
 *
 * The shared build area, the pin and the source fetch live in
 * lib/tsapi_build.h. This header adds only the artifacts the deployment
 * group produces and the fixtures it reads.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __USIGN_DEPLOY_H__
#define __USIGN_DEPLOY_H__

#include "tsapi_build.h"

/* The real usign executable the group builds and smoke-runs (QSDK way). */
#define DEPLOY_USIGN_BIN    TSAPI_USIGN_BIN
/* The minimal consumer the group builds from the DUT verify primitives. */
#define DEPLOY_CONSUMER     TSAPI_BUILD_OUT "/consumer"

/* Genuine signature fixtures, under the suite source (reachable through
 * TS_TOPDIR on the localhost agent, D6). Shared with sig-verify. */
#define DEPLOY_FIXTURES_REL "usign-ts/sig-verify/fixtures"
#define DEPLOY_MSG_REL      DEPLOY_FIXTURES_REL "/message.txt"
#define DEPLOY_PUB_REL      DEPLOY_FIXTURES_REL "/genuine.pub"
#define DEPLOY_SIG_REL      DEPLOY_FIXTURES_REL "/genuine.sig"

#endif /* !__USIGN_DEPLOY_H__ */
