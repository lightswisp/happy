#pragma once 
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../crypt/aes_crypt.h"

#define MAGIC "\x48\x55\x49"
/* this one is gonna be used only for writing */
#define MAGIC_SIZE (sizeof(MAGIC) - 1)

typedef struct segment_t {
  uint8_t magic[sizeof(MAGIC)];
  size_t original_length;
  size_t encrypted_length;
  uint8_t *data;
} segment_t;

extern segment_t* segment_read_and_encrypt(FILE* fp, size_t size, keyiv_t *keyiv);
extern uint8_t*   segment_read_and_decrypt(FILE *fp, int *size, keyiv_t *keyiv);
extern void       segment_free(segment_t *segment);
extern void       segment_print(segment_t *segment);
extern size_t     segment_write(FILE *fp, segment_t *segment);
extern void       segment_read(FILE *fp, segment_t *segment);
