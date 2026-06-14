#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <strings.h>
#include <sys/types.h>
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>

#include "aes_crypt.h"
#include "../happy.h"
#include "../logger/logger.h"

void aes_keyiv_free(keyiv_t *keyiv){
  free(keyiv);
}

keyiv_t* aes_keyiv_init(void){
  keyiv_t *keyiv;
  FILE *fp;

  fp = fopen("/dev/urandom", "rb");
  if(fp == NULL){
    VERBOSE(logger_fatal(__func__, "fopen: %s", strerror(errno)));
    return NULL;
  }

  keyiv = calloc(1, sizeof(keyiv_t));
  assert(keyiv != NULL && "keyiv alloc failed");

  fread(keyiv->iv, sizeof(uint8_t), AES_IV_SIZE, fp);
  fread(keyiv->key, sizeof(uint8_t), AES_KEY_SIZE, fp);
  fclose(fp);
  return keyiv;
}

int 
aes_decrypt(uint8_t *data, 
            size_t size, 
            uint8_t *outbuf,
            int *outlen,
            uint8_t *key,
            uint8_t *iv)
{
  int tmplen;
  int r                = 0;
  OSSL_LIB_CTX *libctx = NULL;
  EVP_CIPHER_CTX *ctx  = NULL;
  EVP_CIPHER *cipher   = NULL;

  if ((ctx = EVP_CIPHER_CTX_new()) == NULL){
    logger_fatal(__func__, "EVP_CIPHER_CTX_new() failed.");
    goto cleanup;
  }

  /* fetch the cipher implementation */
  if ((cipher = EVP_CIPHER_fetch(libctx, "AES-256-CBC", NULL)) == NULL){
    logger_fatal(__func__, "EVP_CIPHER_fetch() failed.");
    goto cleanup;
  }

  if (!EVP_DecryptInit_ex2(ctx, cipher, key, iv, NULL)){
    logger_fatal(__func__, "EVP_DecryptInit_ex2() failed.");
    goto cleanup;
  }

  if (!EVP_DecryptUpdate(ctx, outbuf, outlen, data, size)){
    logger_fatal(__func__, "EVP_DecryptUpdate() failed.");
    goto cleanup;
  }

  if(!EVP_DecryptFinal_ex(ctx, outbuf + *outlen, &tmplen)){
    logger_fatal(__func__, "EVP_DecryptFinal_ex() failed.");
    goto cleanup;
  }
  
  *outlen += tmplen;
  r        = 1;

cleanup:
  EVP_CIPHER_free(cipher);
  EVP_CIPHER_CTX_free(ctx);
  return r;
}

int
aes_encrypt(uint8_t *data, 
            size_t size,
            uint8_t *outbuf,
            int *outlen,
            uint8_t *key,
            uint8_t *iv)
{
  int tmplen;
  int r                = 0;
  OSSL_LIB_CTX *libctx = NULL;
  EVP_CIPHER_CTX *ctx  = NULL;
  EVP_CIPHER *cipher   = NULL;

  if ((ctx = EVP_CIPHER_CTX_new()) == NULL){
    logger_fatal(__func__, "EVP_CIPHER_CTX_new() failed.");
    goto cleanup;
  }

  /* fetch the cipher implementation */
  if ((cipher = EVP_CIPHER_fetch(libctx, "AES-256-CBC", NULL)) == NULL){
    logger_fatal(__func__, "EVP_CIPHER_fetch() failed.");
    goto cleanup;
  }
    
  if (!EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL)){
    logger_fatal(__func__, "EVP_EncryptInit_ex2() failed.");
    goto cleanup;
  }

  /* encrypt plaintext */
  if (!EVP_EncryptUpdate(ctx, outbuf, outlen, data, size)){
    logger_fatal(__func__, "EVP_EncryptUpdate() failed.");
    goto cleanup;
  }

  if (!EVP_EncryptFinal_ex(ctx, outbuf + *outlen, &tmplen)){
    logger_fatal(__func__, "EVP_EncryptFinal_ex() failed.");
    goto cleanup;
  }

  *outlen += tmplen;
  r        = 1;

cleanup:
  EVP_CIPHER_free(cipher);
  EVP_CIPHER_CTX_free(ctx);
  return r;
}
