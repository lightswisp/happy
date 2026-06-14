#pragma once
#include <openssl/rsa.h>
#include <stdint.h>

typedef enum {
  M_UNDEFINED,
  M_DECRYPT,
  M_ENCRYPT   
} crypt_mode_t;

extern int 
rsa_encrypt(EVP_PKEY *pub_key,
           uint8_t **out, 
           size_t *outlen,
           uint8_t *in, 
           size_t inlen);

extern int 
rsa_decrypt(EVP_PKEY *priv_key,
           uint8_t **out, 
           size_t *outlen,
           uint8_t *in, 
           size_t inlen);

extern EVP_PKEY* rsa_init_key(FILE *fp, crypt_mode_t mode);

/*
 * Usage example: 
 *
 *   int main(void)
 *   {
 *       int ret = EXIT_FAILURE;
 *       size_t msg_len = sizeof(msg) - 1;
 *       size_t encrypted_len = 0, decrypted_len = 0;
 *       unsigned char *encrypted = NULL, *decrypted = NULL;
 *       OSSL_LIB_CTX *libctx = NULL;

 *       FILE* public_pem = fopen("public.pem", "r");
 *       FILE* private_pem = fopen("private.pem", "r");
 *       if(public_pem == NULL || private_pem == NULL){
 *         perror("fopen");
 *         goto cleanup;
 *       }

 *       if (!rsa_do_encrypt(libctx, public_pem, msg, msg_len, &encrypted, &encrypted_len)) {
 *           fprintf(stderr, "encryption failed.\n");
 *           goto cleanup;
 *       }

 *       if (!rsa_do_decrypt(libctx, private_pem, encrypted, encrypted_len,
 *                       &decrypted, &decrypted_len)) {
 *           fprintf(stderr, "decryption failed.\n");
 *           goto cleanup;
 *       }

 *       ret = EXIT_SUCCESS;

 *   cleanup:
 *       OPENSSL_free(decrypted);
 *       OPENSSL_free(encrypted);
 *       OSSL_LIB_CTX_free(libctx);
 *       fclose(public_pem);
 *       fclose(private_pem);
 *       if (ret != EXIT_SUCCESS)
 *           ERR_print_errors_fp(stderr);
 *       return ret;
 *   }
*/
