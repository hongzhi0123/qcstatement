// generate-qwac-test.ts
import * as fs from "fs";
import * as asn1js from "asn1js";
// import { Extension, X509Certificate } from "@peculiar/x509";
import { AsnSerializer } from "@peculiar/asn1-schema";
import { QcEuLimitValue, Iso4217CurrencyCode } from "@peculiar/asn1-x509-qualified-etsi";

// ---------------------------
// Step 1: Create QcEuLimitValue ASN.1
// ---------------------------
const monetaryValue = new QcEuLimitValue({
  amount: 1000,
  exponent: 2,
  currency: new Iso4217CurrencyCode("EUR"),
});

// Serialize to DER
const qcLimitValueDER = AsnSerializer.serialize(monetaryValue);

// Wrap in QCStatement (SEQUENCE { statementId, statementInfo })
const qcStatementSeq = new asn1js.Sequence({
  value: [
    new asn1js.ObjectIdentifier({ value: "0.4.0.1862.1.2" }), // id-etsi-qcs-qcLimitValue
    new asn1js.OctetString({ valueHex: qcLimitValueDER }),
  ],
});

// QCStatements = SEQUENCE OF QCStatement
const qcStatementsSeq = new asn1js.Sequence({ value: [qcStatementSeq] });
const qcStatementsDER = qcStatementsSeq.toBER(false);

// ---------------------------
// Step 2: Create self-signed certificate
// ---------------------------
import * as pkijs from "pkijs";
// import * as crypto from "crypto";
import { Crypto } from "@peculiar/webcrypto";
const crypto = new Crypto();
pkijs.setEngine("NodeWebCrypto", crypto, new pkijs.CryptoEngine({ name: "NodeWebCrypto", crypto, subtle: crypto.subtle }));

async function generateCertificate() {
  // Generate key pair
  const keyPair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: "SHA-256" },
    true,
    ["sign", "verify"]
  );

  // Create PKI.js Certificate
  const certificate = new pkijs.Certificate();

  certificate.version = 2;
  certificate.serialNumber = new asn1js.Integer({ value: 1 });
  certificate.issuer.typesAndValues.push(new pkijs.AttributeTypeAndValue({
    type: "2.5.4.6",
    value: new asn1js.PrintableString({ value: "DE" }),
  }));
  certificate.subject.typesAndValues.push(new pkijs.AttributeTypeAndValue({
    type: "2.5.4.3",
    value: new asn1js.PrintableString({ value: "Test QWAC" }),
  }));

  certificate.notBefore.value = new Date();
  certificate.notAfter.value = new Date();
  certificate.notAfter.value.setFullYear(certificate.notBefore.value.getFullYear() + 1);

  certificate.subjectPublicKeyInfo.importKey(keyPair.publicKey);

  // Add QCStatements extension
  const qcExtension = new pkijs.Extension({
    extnID: "1.3.6.1.5.5.7.1.3",
    critical: false,
    extnValue: new Uint8Array(qcStatementsDER),
  });

  certificate.extensions = [qcExtension];

  // Self-sign certificate
  await certificate.sign(keyPair.privateKey, "SHA-256");

  // Export to PEM
  const certDer = certificate.toSchema(true).toBER(false);
  const certPem = `-----BEGIN CERTIFICATE-----\n${Buffer.from(certDer).toString("base64").match(/.{1,64}/g)?.join("\n")}\n-----END CERTIFICATE-----\n`;
  fs.writeFileSync("qwac-test.crt", certPem);
  console.log("Certificate saved: qwac-test.crt");

  return certPem;
}

generateCertificate();
