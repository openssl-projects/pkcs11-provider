/* Copyright (C) 2026 Afchine Madjlessi
   SPDX-License-Identifier: Apache-2.0 */

/* Key pairs generated as session or token objects (#850).
 *
 * A key pair generated without pkcs11_uri, as libssl generates its TLS key
 * shares, must be a session object that is destroyed when the key is freed;
 * pkcs11_ephemeral overrides that either way, and so does a pkcs11_uri, which
 * marks a key the caller means to find again. The
 * pkcs11-module-generate-ephemeral-keys setting restores token objects as the
 * default. A PEM file holding a PKCS#11 URI is never written for a session
 * object, which would be gone by the time the file is read.
 *
 * Keys are counted with OSSL_STORE, which finds this process's session
 * objects as well as token objects. None of the keys is used for an
 * operation, so the provider makes no cached session copy that would change
 * the count. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/encoder.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/store.h>
#include "util.h"

static int count_keys(OSSL_LIB_CTX *libctx, const char *uri)
{
    OSSL_STORE_CTX *store;
    OSSL_STORE_INFO *info;
    int count = 0;

    store = OSSL_STORE_open_ex(uri, libctx, NULL, NULL, NULL, NULL, NULL, NULL);
    if (store == NULL) {
        PRINTERROSSL("Failed to open store: %s\n", uri);
        exit(EXIT_FAILURE);
    }
    if (OSSL_STORE_expect(store, OSSL_STORE_INFO_PKEY) != 1) {
        PRINTERROSSL("Failed to expect private keys\n");
        exit(EXIT_FAILURE);
    }
    for (info = OSSL_STORE_load(store); info != NULL;
         info = OSSL_STORE_load(store)) {
        if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY) {
            count++;
        }
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(store);
    return count;
}

/* An EC P-256 key pair; ephemeral is -1 to leave pkcs11_ephemeral out, uri
 * NULL to leave pkcs11_uri out. */
static EVP_PKEY *gen_key(OSSL_LIB_CTX *libctx, int ephemeral, const char *uri)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[4];
    int p = 0;

    params[p++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                   (char *)"P-256", 0);
    if (ephemeral != -1) {
        params[p++] = OSSL_PARAM_construct_int("pkcs11_ephemeral", &ephemeral);
    }
    if (uri) {
        params[p++] =
            OSSL_PARAM_construct_utf8_string("pkcs11_uri", (char *)uri, 0);
    }
    params[p] = OSSL_PARAM_construct_end();

    ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", "provider=pkcs11");
    if (ctx == NULL) {
        PRINTERROSSL("Failed to init PKEY context\n");
        exit(EXIT_FAILURE);
    }
    if (EVP_PKEY_keygen_init(ctx) != 1) {
        PRINTERROSSL("Failed to init keygen\n");
        exit(EXIT_FAILURE);
    }
    if (EVP_PKEY_CTX_set_params(ctx, params) != 1) {
        PRINTERROSSL("Failed to set keygen params\n");
        exit(EXIT_FAILURE);
    }
    if (EVP_PKEY_generate(ctx, &key) != 1) {
        PRINTERROSSL("Failed to generate key\n");
        exit(EXIT_FAILURE);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void expect(const char *what, int got, int want)
{
    if (got != want) {
        PRINTERR("%s: %d private keys, expected %d\n", what, got, want);
        exit(EXIT_FAILURE);
    }
    PRINTERR("%s: %d, OK\n", what, got);
}

/* A pkcs11_uri with a fresh random id, and the URI that finds the private key
 * by that id. */
static void fresh_uri(char *gen_uri, char *find_uri, size_t len,
                      const char *label)
{
    unsigned char id[16];
    char idhex[16 * 3 + 1];

    if (RAND_bytes(id, sizeof(id)) != 1) {
        PRINTERROSSL("Failed to generate a key id\n");
        exit(EXIT_FAILURE);
    }
    hexify(idhex, id, sizeof(id));
    snprintf(gen_uri, len, "pkcs11:object=%s;id=%s", label, idhex);
    snprintf(find_uri, len, "pkcs11:id=%s;type=private", idhex);
}

/* Write the private key as PEM through the provider's PKCS#11 URI encoder. */
static int encode_uri_pem(EVP_PKEY *key)
{
    OSSL_ENCODER_CTX *ectx;
    unsigned char *data = NULL;
    size_t datalen = 0;
    int ret;

    ectx = OSSL_ENCODER_CTX_new_for_pkey(key, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                         "PEM", NULL, "provider=pkcs11");
    if (ectx == NULL) {
        PRINTERROSSL("Failed to create encoder context\n");
        exit(EXIT_FAILURE);
    }
    ret = OSSL_ENCODER_to_data(ectx, &data, &datalen);
    if (ret == 1
        && (datalen == 0
            || strstr((char *)data, "PKCS#11 PROVIDER URI") == NULL)) {
        PRINTERR("Encoded, but not as a PKCS#11 URI\n");
        exit(EXIT_FAILURE);
    }
    OPENSSL_free(data);
    OSSL_ENCODER_CTX_free(ectx);
    return ret;
}

int main(void)
{
    const char *all = "pkcs11:type=private";
    char gen_uri[128];
    char find_uri[128];
    EVP_PKEY *key;
    int n;

    /* Default configuration */
    n = count_keys(NULL, all);

    key = gen_key(NULL, -1, NULL);
    expect("no parameter, while the key lives", count_keys(NULL, all), n + 1);
    EVP_PKEY_free(key);
    expect("no parameter, after free", count_keys(NULL, all), n);

    key = gen_key(NULL, 0, NULL);
    EVP_PKEY_free(key);
    expect("pkcs11_ephemeral=0, after free", count_keys(NULL, all), n + 1);
    n++;

    fresh_uri(gen_uri, find_uri, sizeof(gen_uri), "tephemeral-uri");
    key = gen_key(NULL, -1, gen_uri);
    EVP_PKEY_free(key);
    expect("pkcs11_uri, after free", count_keys(NULL, find_uri), 1);

    fresh_uri(gen_uri, find_uri, sizeof(gen_uri), "tephemeral-uri-eph");
    key = gen_key(NULL, 1, gen_uri);
    expect("pkcs11_uri and pkcs11_ephemeral=1, while the key lives",
           count_keys(NULL, find_uri), 1);
    EVP_PKEY_free(key);
    expect("pkcs11_uri and pkcs11_ephemeral=1, after free",
           count_keys(NULL, find_uri), 0);

#if CAN_LOAD_PKCS11_PROVIDER
    {
        OSSL_LIB_CTX *libctx;
        OSSL_PROVIDER *def_prov = NULL;
        OSSL_PROVIDER *p11_prov = NULL;
        OSSL_PARAM params[3];

        params[0] = OSSL_PARAM_construct_utf8_string(
            "pkcs11-module-generate-ephemeral-keys", (char *)"false", 0);
        params[1] = OSSL_PARAM_construct_utf8_string(
            "pkcs11-module-encode-provider-uri-to-pem", (char *)"true", 0);
        params[2] = OSSL_PARAM_construct_end();
        libctx = util_load_pkcs11_libctx(&def_prov, &p11_prov, params);

        n = count_keys(libctx, all);

        key = gen_key(libctx, -1, NULL);
        if (encode_uri_pem(key) != 1) {
            PRINTERROSSL("A token key was not written as a PKCS#11 URI\n");
            exit(EXIT_FAILURE);
        }
        PRINTERR("token key written as a PKCS#11 URI, OK\n");
        EVP_PKEY_free(key);
        expect("generate-ephemeral-keys=false, after free",
               count_keys(libctx, all), n + 1);
        n++;

        key = gen_key(libctx, 1, NULL);
        if (encode_uri_pem(key) == 1) {
            PRINTERR("A session key was written as a PKCS#11 URI\n");
            exit(EXIT_FAILURE);
        }
        ERR_clear_error();
        PRINTERR("session key not written as a PKCS#11 URI, OK\n");
        EVP_PKEY_free(key);
        expect("generate-ephemeral-keys=false, pkcs11_ephemeral=1, after free",
               count_keys(libctx, all), n);

        OSSL_PROVIDER_unload(p11_prov);
        OSSL_PROVIDER_unload(def_prov);
        OSSL_LIB_CTX_free(libctx);
    }
#endif

    PRINTERR("ALL A-OK!\n");
    exit(EXIT_SUCCESS);
}
