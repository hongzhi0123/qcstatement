#!/bin/bash
# This script generates a private key and a self-signed certificate for QWAC (Qualified Website Authentication Certificate)

# Generate private key
openssl genrsa -out qwac.key 2048

# Generate self-signed certificate
openssl req -new -x509 -key qwac.key -out qwac.crt -days 365 -config openssl-qc.cnf
