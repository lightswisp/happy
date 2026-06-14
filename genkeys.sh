#!/bin/bash

KEY_SIZE=4096

echo "Generating $KEY_SIZE bit private key..."
openssl genrsa -out private.pem $KEY_SIZE

echo "Generating public key..."
openssl rsa -in private.pem -pubout -out public.pem

