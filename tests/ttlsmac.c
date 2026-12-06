/* Copyright (C) 2026 Mounir IDRASSI
   SPDX-License-Identifier: Apache-2.0
*/

/* Exercise the lifetime of the MAC saved by the TLS CBC cipher context.
 * Each record has the TLS 1.2 layout and an explicit IV. The MAC bytes are
 * recognizable test values because libssl handles MAC authentication. */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>
#include <openssl/rand.h>

#define AES_BLOCK_LEN 16

static const unsigned char key[16] = { 0 };
static const unsigned char payload[] = { 0x10, 0x21, 0x32, 0x43,
                                         0x54, 0x65, 0x76, 0x87 };

struct test_mac {
    size_t len;
    unsigned char byte;
};

/* Inspect the saved MAC inside the allocator's free callback, while the
 * allocation is still live. Shrinking the configured size leaves detectable
 * nonzero bytes if either cleanup path uses that size for the wipe. */
static _Thread_local struct {
    const void *ptr;
    size_t len;
    bool cleansed;
} watched_mac;

static void *test_malloc(size_t len, const char *file, int line)
{
    return malloc(len);
}

static void *test_realloc(void *ptr, size_t len, const char *file, int line)
{
    return realloc(ptr, len);
}

static void test_free(void *ptr, const char *file, int line)
{
    static const unsigned char zeros[EVP_MAX_MD_SIZE];

    if (ptr != NULL && ptr == watched_mac.ptr) {
        watched_mac.cleansed = memcmp(ptr, zeros, watched_mac.len) == 0;
        watched_mac.ptr = NULL;
    }
    free(ptr);
}

static int check_mac_params(EVP_CIPHER_CTX *ctx)
{
    const OSSL_PARAM *mac = OSSL_PARAM_locate_const(
        EVP_CIPHER_CTX_gettable_params(ctx), OSSL_CIPHER_PARAM_TLS_MAC);
    const OSSL_PARAM *size = OSSL_PARAM_locate_const(
        EVP_CIPHER_CTX_settable_params(ctx), OSSL_CIPHER_PARAM_TLS_MAC_SIZE);

    if (mac == NULL || mac->data_type != OSSL_PARAM_OCTET_PTR || size == NULL
        || size->data_type != OSSL_PARAM_UNSIGNED_INTEGER) {
        fprintf(stderr, "Incorrect TLS MAC parameter descriptors\n");
        return 0;
    }
    return 1;
}

static const unsigned char *get_checked_mac(EVP_CIPHER_CTX *ctx,
                                            const struct test_mac *expected)
{
    void *ptr = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC, &ptr, 0), OSSL_PARAM_END
    };

    if (!EVP_CIPHER_CTX_get_params(ctx, params) || ptr == NULL
        || params[0].return_size != expected->len) {
        fprintf(stderr, "Expected a %zu-byte saved MAC, got %zu bytes\n",
                expected->len, params[0].return_size);
        return NULL;
    }

    const unsigned char *mac = ptr;
    for (size_t i = 0; i < expected->len; i++) {
        if (mac[i] != expected->byte) {
            fprintf(stderr, "Unexpected saved MAC byte at offset %zu\n", i);
            return NULL;
        }
    }
    return mac;
}

static int decrypt_record(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *reference,
                          const struct test_mac *mac)
{
    unsigned char plain[sizeof(payload) + EVP_MAX_MD_SIZE + AES_BLOCK_LEN];
    unsigned char record[AES_BLOCK_LEN + sizeof(plain) + EVP_MAX_BLOCK_LENGTH];
    size_t len = sizeof(payload) + mac->len;
    size_t padlen = AES_BLOCK_LEN - len % AES_BLOCK_LEN;
    EVP_CIPHER_CTX *enc = EVP_CIPHER_CTX_new();
    int outl = 0, finl = 0;
    int ok = 0;

    if (enc == NULL || mac->len > EVP_MAX_MD_SIZE) goto done;
    memcpy(plain, payload, sizeof(payload));
    memset(plain + sizeof(payload), mac->byte, mac->len);
    memset(plain + len, (int)padlen - 1, padlen);
    len += padlen;

    if (RAND_bytes(record, AES_BLOCK_LEN) != 1
        || !EVP_EncryptInit_ex(enc, reference, NULL, key, record)
        || !EVP_CIPHER_CTX_set_padding(enc, 0)
        || !EVP_EncryptUpdate(enc, record + AES_BLOCK_LEN, &outl, plain,
                              (int)len)
        || !EVP_EncryptFinal_ex(enc, record + AES_BLOCK_LEN + outl, &finl)
        || (size_t)(outl + finl) != len) {
        fprintf(stderr, "Failed to encrypt the reference TLS record\n");
        goto done;
    }

    if (!EVP_DecryptUpdate(ctx, record, &outl, record,
                           (int)(AES_BLOCK_LEN + len))
        || outl != (int)sizeof(payload)
        || memcmp(record + AES_BLOCK_LEN, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "Incorrect TLS payload or payload length\n");
        goto done;
    }
    ok = 1;

done:
    EVP_CIPHER_CTX_free(enc);
    return ok;
}

static int test_saved_mac(EVP_CIPHER *cipher, const EVP_CIPHER *reference)
{
    /* Shrink first so the free callback can detect a short wipe before the
     * test exercises a size increase. */
    static const struct test_mac records[] = { { 64, 0x33 },
                                               { 20, 0x22 },
                                               { 64, 0x44 } };
    const size_t nrecords = sizeof(records) / sizeof(records[0]);
    const unsigned char iv[AES_BLOCK_LEN] = { 0 };
    unsigned int tlsver = TLS1_2_VERSION;
    size_t macsize = records[0].len;
    OSSL_PARAM init[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_TLS_VERSION, &tlsver),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, &macsize),
        OSSL_PARAM_END
    };
    OSSL_PARAM resize[] = { OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
                                              &macsize),
                            OSSL_PARAM_END };
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = 0;

    if (ctx == NULL || !EVP_DecryptInit_ex2(ctx, cipher, key, iv, init)
        || !check_mac_params(ctx))
        goto done;

    for (size_t i = 0; i < nrecords; i++) {
        if (!decrypt_record(ctx, reference, &records[i])) goto done;
        if (i > 0 && !watched_mac.cleansed) {
            fprintf(stderr,
                    "Record replacement did not cleanse the saved MAC\n");
            goto done;
        }
        if (!check_mac_params(ctx) || !get_checked_mac(ctx, &records[i]))
            goto done;

        /* Change only the next record's MAC size. On the last iteration,
         * teardown must still cleanse the whole allocation with size set to 0. */
        macsize = i + 1 < nrecords ? records[i + 1].len : 0;
        if (!EVP_CIPHER_CTX_set_params(ctx, resize)) goto done;
        watched_mac.ptr = get_checked_mac(ctx, &records[i]);
        if (watched_mac.ptr == NULL) goto done;
        watched_mac.len = records[i].len;
        watched_mac.cleansed = false;
    }
    ok = 1;

done:
    EVP_CIPHER_CTX_free(ctx);
    if (ok && !watched_mac.cleansed) {
        fprintf(stderr, "Context teardown did not cleanse the saved MAC\n");
        return 0;
    }
    return ok;
}

int main(void)
{
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER *reference = NULL;
    int ok = 0;

    if (!CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free)) {
        fprintf(stderr, "Failed to install the test allocator\n");
        return EXIT_FAILURE;
    }
    cipher = EVP_CIPHER_fetch(NULL, "AES-128-CBC", "provider=pkcs11");
    reference = EVP_CIPHER_fetch(NULL, "AES-128-CBC", "provider=default");
    if (cipher == NULL || reference == NULL) {
        fprintf(stderr, "AES-128-CBC is required from pkcs11 and default\n");
    } else {
        ok = test_saved_mac(cipher, reference);
    }
    if (!ok) ERR_print_errors_fp(stderr);
    EVP_CIPHER_free(reference);
    EVP_CIPHER_free(cipher);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
