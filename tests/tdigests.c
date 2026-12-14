/* Copyright (C) 2022 Simo Sorce <simo@redhat.com>
   SPDX-License-Identifier: Apache-2.0 */

#include "../src/provider.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#define EXIT_TEST_SKIPPED 77

/* Enough to run out of sessions if each reuse leaks one */
#define REUSE_COUNT (MAX_CONCURRENT_SESSIONS + 1)

/* A context freed before the digest is finalized must not leave a session
 * with an active operation behind, or the following digests will fail. */
static void test_abandoned_digest(const char *digest, EVP_MD *md,
                                  const unsigned char *expect,
                                  unsigned int explen, const void *data,
                                  size_t datalen)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int outlen;
    EVP_MD_CTX *ctx;

    ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, md, NULL) != 1
        || EVP_DigestUpdate(ctx, data, datalen) != 1) {
        fprintf(stderr, "%s: Failed to start digest to abandon\n", digest);
        exit(EXIT_FAILURE);
    }
    EVP_MD_CTX_free(ctx);

    if (EVP_Digest(data, datalen, out, &outlen, md, NULL) != 1) {
        fprintf(stderr, "%s: Digest failed after an abandoned one\n", digest);
        exit(EXIT_FAILURE);
    }
    if (outlen != explen || memcmp(out, expect, explen) != 0) {
        fprintf(stderr, "%s: Wrong digest after an abandoned one\n", digest);
        exit(EXIT_FAILURE);
    }
}

/* Initializing a context again must release the session it holds, whether
 * the previous digest was finalized or not. */
static void test_context_reuse(const char *digest, EVP_MD *md,
                               const unsigned char *expect, unsigned int explen,
                               const void *data, size_t datalen)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int outlen;
    EVP_MD_CTX *ctx;

    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fprintf(stderr, "%s: Failed to allocate context\n", digest);
        exit(EXIT_FAILURE);
    }

    for (int i = 0; i < REUSE_COUNT; i++) {
        if (EVP_DigestInit_ex(ctx, md, NULL) != 1
            || EVP_DigestUpdate(ctx, data, datalen) != 1
            || EVP_DigestFinal_ex(ctx, out, &outlen) != 1) {
            fprintf(stderr, "%s: Failed to reuse context (%d)\n", digest, i);
            exit(EXIT_FAILURE);
        }
        if (outlen != explen || memcmp(out, expect, explen) != 0) {
            fprintf(stderr, "%s: Wrong digest on reuse (%d)\n", digest, i);
            exit(EXIT_FAILURE);
        }
    }

    /* now restart while a digest is in progress */
    if (EVP_DigestInit_ex(ctx, md, NULL) != 1
        || EVP_DigestUpdate(ctx, "discarded", 9) != 1
        || EVP_DigestInit_ex(ctx, md, NULL) != 1
        || EVP_DigestUpdate(ctx, data, datalen) != 1
        || EVP_DigestFinal_ex(ctx, out, &outlen) != 1) {
        fprintf(stderr, "%s: Failed to restart digest\n", digest);
        exit(EXIT_FAILURE);
    }
    if (outlen != explen || memcmp(out, expect, explen) != 0) {
        fprintf(stderr, "%s: Wrong digest after restart\n", digest);
        exit(EXIT_FAILURE);
    }

    EVP_MD_CTX_free(ctx);
}

int main(int argc, char *argv[])
{
    unsigned char osslout[EVP_MAX_MD_SIZE];
    unsigned char pk11out[EVP_MAX_MD_SIZE];
    unsigned int ossllen;
    unsigned int pk11len;
    bool pk11_tested = false;
    const char *propq = "provider=pkcs11";
    const char *digests[] = { "sha1",       "sha224",   "sha256",
                              "sha384",     "sha512",   "sha512-224",
                              "sha512-256", "sha3-224", "sha3-256",
                              "sha3-384",   "sha3-512", NULL };
    const char *data = "Digest This!";
    const char *driver = getenv("TOKEN_DRIVER");
    /* SoftHSM 2.7.0 crashes when an unfinished digest is canceled:
     * https://github.com/softhsm/SoftHSMv2/issues/852 */
    bool skip_cancel = driver && strcmp(driver, "softhsm") == 0;
    int ret;

    if (skip_cancel) {
        fprintf(stderr, "Skipping digest cancel tests on softhsm\n");
    }

    for (int i = 0; digests[i] != NULL; i++) {
        const char *digest = digests[i];
        const OSSL_PROVIDER *pk11prov;
        const char *provname;
        EVP_MD *osslmd;
        EVP_MD *pk11md;

        osslmd = EVP_MD_fetch(NULL, digest, NULL);
        if (!osslmd) {
            fprintf(stderr, "%s: Failed to fetch openssl EVP_MD\n", digest);
            exit(EXIT_FAILURE);
        }
        pk11md = EVP_MD_fetch(NULL, digest, propq);
        if (!pk11md) {
            fprintf(stderr, "%s: Unsupported by pkcs11 token\n", digest);
            EVP_MD_free(osslmd);
            continue;
        }
        pk11prov = EVP_MD_get0_provider(pk11md);
        provname = OSSL_PROVIDER_get0_name(pk11prov);

        if (strcmp(provname, "pkcs11") != 0) {
            fprintf(stderr, "%s: Not a pkcs11 method, provider=%s\n", digest,
                    provname);
            EVP_MD_free(osslmd);
            EVP_MD_free(pk11md);
            continue;
        }

        ret = EVP_Digest(data, sizeof(data), osslout, &ossllen, osslmd, NULL);
        if (ret != 1) {
            fprintf(stderr, "%s: Failed to generate openssl digest\n", digest);
            exit(EXIT_FAILURE);
        }

        ret = EVP_Digest(data, sizeof(data), pk11out, &pk11len, pk11md, NULL);
        if (ret != 1) {
            fprintf(stderr, "%s: Failed to generate pkcs11 digest\n", digest);
            exit(EXIT_FAILURE);
        }

        if (ossllen != pk11len || memcmp(osslout, pk11out, ossllen) != 0) {
            fprintf(stderr, "%s: Digests do not match!\n", digest);
            exit(EXIT_FAILURE);
        }

        if (!skip_cancel) {
            test_abandoned_digest(digest, pk11md, osslout, ossllen, data,
                                  sizeof(data));
        }
        if (!skip_cancel && !pk11_tested) {
            /* the session handling is common code, one digest is enough */
            test_context_reuse(digest, pk11md, osslout, ossllen, data,
                               sizeof(data));
        }

        pk11_tested = true;

        EVP_MD_free(osslmd);
        EVP_MD_free(pk11md);
    }

    if (!pk11_tested) {
        fprintf(stderr, "No digest available for testing pkcs11 provider\n");
        exit(EXIT_TEST_SKIPPED);
    }

    exit(EXIT_SUCCESS);
}
