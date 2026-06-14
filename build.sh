#/bin/bash 

set -xe
CC=$(which gcc)
WFLAGS="-Wall -Werror -Wextra -Wunused -pedantic"
DFLAGS="-O0 -ggdb"
OPENSSL_INCLUDE="~/openssl-3.4.1/include"
OPENSSL_LIBRARIES="-lcrypto -lssl -lmagic"
SRC="src"
OUT="-o happy"

rm -rf build
mkdir -p build

echo "building object files..."
$CC -c $WFLAGS $DFLAGS -o build/happy.o $SRC/happy.c
$CC -c $WFLAGS $DFLAGS -o build/segment.o $SRC/segment/segment.c 
$CC -c $WFLAGS $DFLAGS -o build/queue.o $SRC/queue/queue.c 
$CC -c $WFLAGS $DFLAGS -o build/ftype.o $SRC/ftype/ftype.c 
$CC -c $WFLAGS $DFLAGS -o build/logger.o $SRC/logger/logger.c 
$CC -c $WFLAGS $DFLAGS -I $OPENSSL_INCLUDE -o build/rsa_crypt.o $SRC/crypt/rsa_crypt.c 
$CC -c $WFLAGS $DFLAGS -I $OPENSSL_INCLUDE -o build/aes_crypt.o $SRC/crypt/aes_crypt.c 

echo "linking..."
$CC $OUT $OPENSSL_LIBRARIES build/rsa_crypt.o \
                            build/aes_crypt.o \
                            build/segment.o   \
                            build/queue.o     \
                            build/ftype.o     \
                            build/logger.o     \
                            build/happy.o 
echo "done"
