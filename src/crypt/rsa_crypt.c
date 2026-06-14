#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/types.h>
#include <openssl/decoder.h>
#include <openssl/core_names.h>
#include <openssl/cryptoerr_legacy.h>

#include "rsa_crypt.h"
#include "../happy.h"
#include "../logger/logger.h"

EVP_PKEY* 
rsa_init_key(FILE *fp, crypt_mode_t mode){
    EVP_PKEY* key = NULL; 
    switch (mode) {
      case M_DECRYPT:
        /* get private key */
        VERBOSE(logger_log(__func__, "initializing private key"));
        key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
        break;
      case M_ENCRYPT:
        /* get public key */
        VERBOSE(logger_log(__func__, "initializing public key"));
        key = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
        break;
      default:
        return NULL;
    }
    if (key == NULL) 
      logger_fatal(__func__, "key init failed");
    return key;
}

int 
rsa_encrypt(EVP_PKEY *pub_key,
           uint8_t **out, 
           size_t *outlen,
           uint8_t *in, 
           size_t inlen)
{
    int ret              = 0;
    size_t buf_len       = 0;
    uint8_t *buf         = NULL;
    EVP_PKEY_CTX *ctx    = NULL;
    OSSL_LIB_CTX *libctx = NULL;

    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pub_key, NULL);
    if(ctx == NULL) {
      logger_fatal(__func__, "EVP_PKEY_CTX_new_from_pkey() failed.");
      goto cleanup;
    }

    if(EVP_PKEY_encrypt_init_ex(ctx, NULL) <= 0) {
      logger_fatal(__func__, "EVP_PKEY_encrypt_init_ex() failed.");
      goto cleanup;
    }
    /* calculate the size required to hold the encrypted data */
    if(EVP_PKEY_encrypt(ctx, NULL, &buf_len, in, inlen) <= 0) {
      logger_fatal(__func__, "EVP_PKEY_encrypt() failed.");
      goto cleanup;
    }

    buf = OPENSSL_zalloc(buf_len);

    if(buf == NULL){
      logger_fatal(__func__, "OPENSSL_zalloc() failed.");
      goto cleanup;
    }

    if (EVP_PKEY_encrypt(ctx, buf, &buf_len, in, inlen) <= 0) {
      logger_fatal(__func__, "EVP_PKEY_encrypt() failed.");
      goto cleanup;
    }

    *out    = buf;
    *outlen = buf_len;
    ret     = 1;

cleanup:
    if(!ret){
      OPENSSL_free(buf);
      EVP_PKEY_free(pub_key);
    }
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

int 
rsa_decrypt(EVP_PKEY *priv_key,
           uint8_t **out, 
           size_t *outlen,
           uint8_t *in, 
           size_t inlen)
{
    int ret              = 0;
    size_t buf_len       = 0;
    unsigned char *buf   = NULL;
    EVP_PKEY_CTX *ctx    = NULL;
    OSSL_LIB_CTX *libctx = NULL;

    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, priv_key, NULL);
    if(ctx == NULL) {
      logger_fatal(__func__, "EVP_PKEY_CTX_new_from_pkey() failed.");
      goto cleanup;
    }

    if(EVP_PKEY_decrypt_init_ex(ctx, NULL) <= 0) {
      logger_fatal(__func__, "EVP_PKEY_CTX_new_from_pkey() failed.");
      goto cleanup;
    }
    /* calculate the size required to hold the decrypted data */
    if(EVP_PKEY_decrypt(ctx, NULL, &buf_len, in, inlen) <= 0) {
      logger_fatal(__func__, "EVP_PKEY_decrypt() failed.");
      goto cleanup;
    }

    buf = OPENSSL_zalloc(buf_len);

    if(buf == NULL) {
      logger_fatal(__func__, "OPENSSL_zalloc() failed.");
      goto cleanup;
    }

    if(EVP_PKEY_decrypt(ctx, buf, &buf_len, in, inlen) <= 0) {
      logger_fatal(__func__, "EVP_PKEY_decrypt() failed.");
      goto cleanup;
    }

    *out    = buf;
    *outlen = buf_len;
    ret     = 1;

cleanup:
    if (!ret){
        OPENSSL_free(buf);
        EVP_PKEY_free(priv_key);
    }
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

