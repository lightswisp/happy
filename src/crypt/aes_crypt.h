#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>  

#define AES_KEY_SIZE 32 
#define AES_IV_SIZE 16
#define AES_CALC_SIZE(x) (x + 16 - (x % 16))
#define TRAILING_MAGIC "\x45\x4e\x44"

typedef struct keyiv_t {
  uint8_t key[AES_KEY_SIZE];
  uint8_t iv[AES_IV_SIZE];
} keyiv_t;

extern keyiv_t* aes_keyiv_init(void);
extern void aes_keyiv_free(keyiv_t *keyiv);

extern int aes_decrypt(uint8_t *data, 
            size_t size, 
            uint8_t *outbuf,
            int *outlen,
            uint8_t *key,
            uint8_t *iv);

extern int aes_encrypt(uint8_t *data, 
            size_t size,
            uint8_t *outbuf,
            int *outlen,
            uint8_t *key,
            uint8_t *iv);
