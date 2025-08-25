#!/bin/bash
# This script generates a private key and a self-signed certificate for QWAC (Qualified Website Authentication Certificate)

# Generate private key
#openssl genrsa -out qwac.key 2048

# Generate self-signed certificate
#openssl req -new -x509 -key qwac.key -out qwac.crt -days 365 -config openssl-qc.cnf


  export OPENSSL_CONF=openssl-RFC3739.cnf;         #use this conf \
  #openssl asn1parse -genstr OID:1.3.6.1.5.5.7.1.3; #check OID support \
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -keyout key.pem -out cert.pem -batch; 
