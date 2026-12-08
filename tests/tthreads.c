/* Copyright (C) 2026 Jakub Zelenka <jakub.openssl@gmail.com>
   SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/store.h>
#include "util.h"

#define NUM_THREADS 8
#define NUM_KEYS 2
#define NUM_OPS 50

static const unsigned char data[] = "Sign Me!";

static pthread_mutex_t start_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t start_cond = PTHREAD_COND_INITIALIZER;
static bool started;

struct thread_data {
    pthread_t thread;
    int num;
    OSSL_LIB_CTX *libctx;
    EVP_PKEY *key;
    EVP_PKEY *pub;
    bool ok;
};

static void wait_for_start(void)
{
    pthread_mutex_lock(&start_lock);
    while (!started) {
        pthread_cond_wait(&start_cond, &start_lock);
    }
    pthread_mutex_unlock(&start_lock);
}

static void set_started(bool value)
{
    pthread_mutex_lock(&start_lock);
    started = value;
    pthread_cond_broadcast(&start_cond);
    pthread_mutex_unlock(&start_lock);
}

static EVP_PKEY *export_pubkey(EVP_PKEY *key)
{
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pub = NULL;

    if (EVP_PKEY_todata(key, EVP_PKEY_PUBLIC_KEY, &params) != 1) {
        PRINTERROSSL("Failed to export public key\n");
        return NULL;
    }
    ctx = EVP_PKEY_CTX_new_from_name(NULL, EVP_PKEY_get0_type_name(key),
                                     "provider=default");
    if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1
        || EVP_PKEY_fromdata(ctx, &pub, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        PRINTERROSSL("Failed to import public key\n");
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);

    return pub;
}

static bool sign_verify_op(struct thread_data *td)
{
    size_t siglen = EVP_PKEY_get_size(td->key);
    unsigned char sig[siglen];
    EVP_MD_CTX *ctx;
    bool ok = false;
    int ret;

    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        PRINTERR("Failed to allocate EVP_MD_CTX (thread %d)\n", td->num);
        return false;
    }
    ret = EVP_DigestSignInit_ex(ctx, NULL, "SHA256", td->libctx, NULL, td->key,
                                NULL);
    if (ret != 1) {
        PRINTERROSSL("Failed to init EVP_DigestSign (thread %d)\n", td->num);
        goto done;
    }
    ret = EVP_DigestSign(ctx, sig, &siglen, data, sizeof(data));
    if (ret != 1) {
        PRINTERROSSL("Failed to EVP_DigestSign (thread %d)\n", td->num);
        goto done;
    }
    EVP_MD_CTX_free(ctx);

    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        PRINTERR("Failed to allocate EVP_MD_CTX (thread %d)\n", td->num);
        return false;
    }
    ret =
        EVP_DigestVerifyInit_ex(ctx, NULL, "SHA256", NULL, NULL, td->pub, NULL);
    if (ret != 1) {
        PRINTERROSSL("Failed to init EVP_DigestVerify (thread %d)\n", td->num);
        goto done;
    }
    ret = EVP_DigestVerify(ctx, sig, siglen, data, sizeof(data));
    if (ret != 1) {
        PRINTERROSSL("Failed to verify signature (thread %d)\n", td->num);
        goto done;
    }
    ok = true;

done:
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* all threads hit the uninitialized provider at the same time */
static void *first_use_thread(void *arg)
{
    struct thread_data *td = arg;

    wait_for_start();

    /* util_gen_key() exits on failure */
    td->key = EVP_PKEY_Q_keygen(NULL, "provider=pkcs11", "EC", "P-256");
    if (!td->key) {
        PRINTERROSSL("Failed to generate key (thread %d)\n", td->num);
        return NULL;
    }
    td->pub = export_pubkey(td->key);
    if (td->pub) {
        td->ok = sign_verify_op(td);
    }

    EVP_PKEY_free(td->pub);
    EVP_PKEY_free(td->key);
    return NULL;
}

/* threads share the keys */
static void *shared_keys_thread(void *arg)
{
    struct thread_data *td = arg;

    wait_for_start();

    for (int i = 0; i < NUM_OPS; i++) {
        if (!sign_verify_op(td)) {
            return NULL;
        }
    }
    td->ok = true;
    return NULL;
}

static void run_threads(struct thread_data *td, void *(*fn)(void *))
{
    set_started(false);
    for (int i = 0; i < NUM_THREADS; i++) {
        td[i].num = i;
        td[i].ok = false;
        if (pthread_create(&td[i].thread, NULL, fn, &td[i]) != 0) {
            PRINTERR("Failed to create thread %d\n", i);
            exit(EXIT_FAILURE);
        }
    }
    set_started(true);
    for (int i = 0; i < NUM_THREADS; i++) {
        if (pthread_join(td[i].thread, NULL) != 0) {
            PRINTERR("Failed to join thread %d\n", i);
            exit(EXIT_FAILURE);
        }
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        if (!td[i].ok) {
            PRINTERR("Thread %d failed\n", i);
            exit(EXIT_FAILURE);
        }
    }
}

#if CAN_LOAD_PKCS11_PROVIDER
#define CACHED_URI "pkcs11:object=Internal%20Session%20Only%20Copy;type=private"

/* returns the number of matching private keys and the first one */
static int load_keys(OSSL_LIB_CTX *libctx, const char *uri, EVP_PKEY **key)
{
    OSSL_STORE_CTX *store;
    OSSL_STORE_INFO *info;
    int count = 0;

    store = OSSL_STORE_open_ex(uri, libctx, "provider=pkcs11", NULL, NULL, NULL,
                               NULL, NULL);
    if (!store) {
        PRINTERROSSL("Failed to open store: %s\n", uri);
        exit(EXIT_FAILURE);
    }
    for (info = OSSL_STORE_load(store); info != NULL;
         info = OSSL_STORE_load(store)) {
        if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY) {
            if (key && count == 0) {
                *key = OSSL_STORE_INFO_get1_PKEY(info);
            }
            count++;
        }
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(store);

    return count;
}

/* the token is already logged in by the first provider context */
static void second_context(struct thread_data *td)
{
    OSSL_PROVIDER *def_prov;
    OSSL_PROVIDER *p11_prov;
    OSSL_LIB_CTX *libctx;
    EVP_PKEY *key = NULL;
    EVP_PKEY *first;
    EVP_PKEY *gen;
    EVP_PKEY *pub;
    unsigned int rnd;
    char label[64];
    char uri[128];
    bool caching;
    int cached;

    if (RAND_bytes((unsigned char *)&rnd, sizeof(rnd)) != 1) {
        PRINTERROSSL("Failed to generate label\n");
        exit(EXIT_FAILURE);
    }
    snprintf(label, sizeof(label), "Threads-Second-Ctx-%08x", rnd);
    snprintf(uri, sizeof(uri), "pkcs11:object=%s;type=private", label);

    first = util_gen_key("P-256", label);
    pub = export_pubkey(first);
    if (!pub) {
        exit(EXIT_FAILURE);
    }

    /* check if the token caches keys at all */
    td[0].key = first;
    td[0].pub = pub;
    if (!sign_verify_op(&td[0])) {
        exit(EXIT_FAILURE);
    }
    caching = load_keys(NULL, CACHED_URI, NULL) > 0;
    EVP_PKEY_free(first);

    libctx = util_load_pkcs11_libctx(&def_prov, &p11_prov, NULL);
    if (load_keys(libctx, uri, &key) != 1) {
        PRINTERR("Failed to load key: %s\n", uri);
        exit(EXIT_FAILURE);
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        td[i].libctx = libctx;
        td[i].key = key;
        td[i].pub = pub;
    }
    cached = load_keys(libctx, CACHED_URI, NULL);
    run_threads(td, shared_keys_thread);

    /* read-write session with the key cached */
    gen = util_gen_key_ex(libctx, "P-256", "Threads-Second-Ctx-Gen");
    if (!sign_verify_op(&td[0])) {
        exit(EXIT_FAILURE);
    }
    if (caching && load_keys(libctx, CACHED_URI, NULL) <= cached) {
        PRINTERR("Key not cached in the second context\n");
        exit(EXIT_FAILURE);
    }

    EVP_PKEY_free(gen);
    EVP_PKEY_free(key);
    EVP_PKEY_free(pub);
    OSSL_PROVIDER_unload(p11_prov);
    OSSL_PROVIDER_unload(def_prov);
    OSSL_LIB_CTX_free(libctx);
}
#else
static void second_context(struct thread_data *td) {}
#endif

int main(int argc, char *argv[])
{
    const char *types[NUM_KEYS] = { "RSA 2048", "P-256" };
    struct thread_data td[NUM_THREADS] = { 0 };
    EVP_PKEY *keys[NUM_KEYS];
    EVP_PKEY *pubs[NUM_KEYS];

    run_threads(td, first_use_thread);

    for (int i = 0; i < NUM_KEYS; i++) {
        keys[i] = util_gen_key(types[i], "Threads-Shared");
        pubs[i] = export_pubkey(keys[i]);
        if (!pubs[i]) {
            exit(EXIT_FAILURE);
        }
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        td[i].key = keys[i % NUM_KEYS];
        td[i].pub = pubs[i % NUM_KEYS];
    }
    run_threads(td, shared_keys_thread);

    for (int i = 0; i < NUM_KEYS; i++) {
        EVP_PKEY_free(pubs[i]);
        EVP_PKEY_free(keys[i]);
    }

    second_context(td);

    PRINTERR("ALL A-OK!\n");
    exit(EXIT_SUCCESS);
}
