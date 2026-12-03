#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>

#define ALGORITHM "SLH-DSA-SHAKE-128s"
#define PROVIDER "provider=default"
#define PUBLIC_BYTES 32
#define SECRET_BYTES 64
#define SIGNATURE_BYTES 7856

static void require(int success, const char *operation) {
    if (!success) {
        fprintf(stderr, "OpenSSL %s failed\n", operation);
        ERR_print_errors_fp(stderr);
        abort();
    }
}

const char *bench_openssl_version(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}

EVP_SIGNATURE *bench_signature_new(void) {
    EVP_SIGNATURE *signature = EVP_SIGNATURE_fetch(NULL, ALGORITHM, PROVIDER);
    require(signature != NULL, "fetch");
    return signature;
}

void bench_signature_free(EVP_SIGNATURE *signature) {
    EVP_SIGNATURE_free(signature);
}

EVP_PKEY *bench_keygen(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, PROVIDER);
    EVP_PKEY *key = NULL;
    require(ctx != NULL && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_generate(ctx, &key) == 1,
            "key generation");
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY *bench_import(const unsigned char public_key[PUBLIC_BYTES],
                       const unsigned char *secret_key) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, PROVIDER);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[3];
    size_t count = 0;
    params[count++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                        (void *)public_key, PUBLIC_BYTES);
    if (secret_key != NULL) {
        params[count++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                            (void *)secret_key, SECRET_BYTES);
    }
    params[count] = OSSL_PARAM_construct_end();
    int selection = secret_key == NULL ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR;
    require(ctx != NULL && EVP_PKEY_fromdata_init(ctx) == 1 &&
                EVP_PKEY_fromdata(ctx, &key, selection, params) == 1,
            "key import");
    EVP_PKEY_CTX_free(ctx);
    return key;
}

void bench_export_secret(const EVP_PKEY *key, unsigned char output[SECRET_BYTES]) {
    size_t length = 0;
    require(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, output, SECRET_BYTES,
                                          &length) == 1 && length == SECRET_BYTES,
            "secret key export");
}

void bench_key_free(EVP_PKEY *key) {
    EVP_PKEY_free(key);
}

void bench_sign(EVP_SIGNATURE *algorithm, EVP_PKEY *key, const unsigned char *message,
                size_t message_len, const unsigned char *context, size_t context_len,
                unsigned char signature[SIGNATURE_BYTES]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, PROVIDER);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)context,
                                          context_len),
        OSSL_PARAM_construct_end(),
    };
    size_t length = SIGNATURE_BYTES;
    require(ctx != NULL && EVP_PKEY_sign_message_init(ctx, algorithm, context_len ? params : NULL) == 1 &&
                EVP_PKEY_sign(ctx, signature, &length, message, message_len) == 1 &&
                length == SIGNATURE_BYTES,
            "signing");
    EVP_PKEY_CTX_free(ctx);
}

int bench_verify(EVP_SIGNATURE *algorithm, EVP_PKEY *key, const unsigned char *message,
                 size_t message_len, const unsigned char *context, size_t context_len,
                 const unsigned char signature[SIGNATURE_BYTES]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, PROVIDER);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)context,
                                          context_len),
        OSSL_PARAM_construct_end(),
    };
    require(ctx != NULL && EVP_PKEY_verify_message_init(ctx, algorithm, context_len ? params : NULL) == 1,
            "verification initialization");
    int result = EVP_PKEY_verify(ctx, signature, SIGNATURE_BYTES, message, message_len);
    require(result >= 0, "verification");
    EVP_PKEY_CTX_free(ctx);
    return result;
}
