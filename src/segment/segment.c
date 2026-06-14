#include <assert.h>
#include <openssl/aes.h>
#include <openssl/bio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#include "segment.h"
#include "../happy.h"
#include "../logger/logger.h"
#include "../crypt/aes_crypt.h"

static segment_t* segment_init(void){
  segment_t *segment;
  segment = calloc(1, sizeof(segment_t));
  assert(segment != NULL && "segment alloc failed");
  return segment;
}

segment_t* 
segment_read_and_encrypt(FILE* fp, size_t size, keyiv_t *keyiv){
  int encrypted_len;
  size_t bytes_read;
  segment_t *segment = NULL;
  uint8_t *encrypted, *read_buffer;

  read_buffer = malloc(size);
  assert(read_buffer != NULL && "read buffer alloc failed");
  bytes_read = fread(read_buffer, sizeof(uint8_t), size, fp);

  if(bytes_read == 0) goto cleanup; 
  
  encrypted = malloc(AES_CALC_SIZE(bytes_read));

  assert(
    aes_encrypt(
      read_buffer, 
      bytes_read, 
      encrypted, 
      &encrypted_len, 
      keyiv->key, 
      keyiv->iv) != 0 &&
      "aes encryption failed"
  );

  segment = segment_init();

  memcpy(segment->magic, MAGIC, sizeof(MAGIC));
  segment->original_length  = bytes_read;
  segment->encrypted_length = encrypted_len;
  segment->data             = encrypted;

cleanup:
  free(read_buffer);
  /* don't forget to free the segment after use */
  return segment;
}

void 
segment_print(segment_t *segment){
  puts("segment = {");
    printf("\tmagic: %s\n",             segment->magic);
    printf("\toriginal length: %lu\n",  segment->original_length);
    printf("\tencrypted length: %lu\n", segment->encrypted_length);
    puts("\tdata:");
    BIO_dump_fp(stdout, segment->data, segment->encrypted_length);
  puts("}");
}

size_t  
segment_write(FILE *fp, segment_t *segment){
  size_t written = 0;
  /* header */
  written += fwrite(segment->magic, sizeof(uint8_t), MAGIC_SIZE, fp);


  /* original length */
  written += fwrite(&segment->original_length, 1, sizeof(size_t), fp);

  /* encrypted length */
  written += fwrite(&segment->encrypted_length, 1, sizeof(size_t), fp);

  /* data */
  written += fwrite(segment->data, sizeof(uint8_t), segment->encrypted_length, fp);
  // data -> 4112 
  // encrypted_length -> 8
  // original_length -> 8
  // header -> 3
  return written;
}

uint8_t* 
segment_read_and_decrypt(FILE *fp, int *size, keyiv_t *keyiv){
  uint8_t *decrypted = NULL; 
  int decrypted_len;
  segment_t *segment;
  segment = segment_init();
  segment_read(fp, segment);

  if(strncmp((const char*)segment->magic, MAGIC, MAGIC_SIZE) != 0){
    VERBOSE(logger_log(__func__, "bad segment magic (possibly the END segment is reached)"));
    goto cleanup;
  }

  decrypted = malloc(segment->original_length);
  assert(decrypted != NULL && "decrypted alloc failed");
  
  segment->data = malloc(segment->encrypted_length);
  assert(segment->data != NULL && "segment data alloc failed");
  fread(segment->data, sizeof(uint8_t), segment->encrypted_length, fp);

  assert(
    aes_decrypt(
      segment->data, 
      segment->encrypted_length, 
      decrypted, 
      &decrypted_len, 
      keyiv->key, 
      keyiv->iv) != 0 &&
      "aes decryption failed"
  );

  *size = decrypted_len;

cleanup:
  segment_free(segment);
  /* don't forget to free it */
  return decrypted;
}

void 
segment_read(FILE *fp, segment_t *segment){
  /* header */
  fread(segment->magic, sizeof(uint8_t), MAGIC_SIZE, fp);

  /* original length */
  fread(&segment->original_length, sizeof(size_t), 1, fp);

  /* encrypted length */
  fread(&segment->encrypted_length, sizeof(size_t), 1, fp);
}

void 
segment_free(segment_t *segment){
  free(segment->data);
  free(segment);
}
