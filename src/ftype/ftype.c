#include <stdio.h>
#include <stdint.h>
#include <magic.h>
#include <assert.h>
#include <unistd.h>

#include "../happy.h"
#include "../logger/logger.h"

magic_t
ftype_init(void){
  magic_t magic;

  VERBOSE(logger_log(__func__, "initializing libmagic"));
  magic = magic_open(MAGIC_MIME_TYPE);
  if(magic == NULL){
    VERBOSE(logger_fatal(__func__, "magic_open failed %s", magic_error(magic)));
    goto exit;
  }

  VERBOSE(logger_log(__func__, "loading the magic database"));
  if(magic_load(magic, NULL) != 0){
    VERBOSE(logger_fatal(__func__, "magic_load failed %s", magic_error(magic)));
    magic_close(magic);
    goto exit;
  }

exit:
  return magic;
}

const char*
ftype_get_filetype(magic_t magic, const char *path){
  const char *filetype = NULL;

  if(access(path, F_OK) != 0){
    VERBOSE(logger_fatal(__func__, "file %s doesn't exist", path));
    goto exit;
  }

  filetype = magic_file(magic, path);
  if(filetype == NULL)
    VERBOSE(logger_fatal(__func__, "magic_file failed %s", magic_error(magic)));

exit:
  return filetype;
}

/* Usage example:
 *
 *   int main(){
 *     assert(ftype_init() != 0 && "magic_init failed");
 *     const char *path = "file";
 *     const char *magic_desc;
 *     magic_desc = ftype_get_filetype(path);
 *     if(magic_desc != NULL)
 *       printf("desc: %s: %s\n", path, magic_desc);
 *   
 *     magic_close(g_magic);
 *     return 0;
 *   }
 */
