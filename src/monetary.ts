import * as fs from "fs";

import { X509Certificate } from "@peculiar/x509";
import { AsnParser, AsnPropTypes } from "@peculiar/asn1-schema";
import { id_pe_qcStatements, id_qcs_pkixQCSyntax_v2 } from "@peculiar/asn1-x509-qualified";
import { id_etsi_qcs_qcCClegislation, id_etsi_qcs_qcCompliance, id_etsi_qcs_qcLimitValue, id_etsi_qcs_qcPDS, id_etsi_qcs_qcRetentionPeriod, id_etsi_qcs_qcSSCD, id_etsi_qcs_qcType, QcEuLimitValue } from "@peculiar/asn1-x509-qualified-etsi";

import { MonetaryValue } from "./qualified/qclimitvalue.js";
import { PdsLocations } from "./qualified/qcpds.js";
import { QcTypes } from "./qualified/qctype.js";
import { QCStatements } from "./qualified/qcStatements.js";
import { SemanticsInformation } from "./qualified/qcstatementsyntax.js";
import { QcEuRetentionPeriod } from "./qualified/qceuretensionperiod.js";
import { QcCClegislation } from "./qualified/qccclegislation.js";
import { id_etsi_qcs_psd2, QcPsd2RolesInfo } from "./qualified/qcTppRoles.js";

// Load certificate
const certPem = fs.readFileSync("./generate/openssl/cert.pem", "utf-8");
const cert = new X509Certificate(certPem);

// Find QCStatements extension (OID 1.3.6.1.5.5.7.1.3)
const qcExt = cert.extensions.find(e => e.type === id_pe_qcStatements); // "1.3.6.1.5.5.7.1.3"

if (!qcExt) {
  console.log("QCStatements extension not found");
  process.exit(1);
}

const qcStatements = AsnParser.parse(qcExt.value, QCStatements);

qcStatements.forEach(stmt => {
  console.log("QCStatement OID:", stmt.statementId);

  // Decode based on known OID
  switch (stmt.statementId) {
    case id_qcs_pkixQCSyntax_v2: { // "1.3.6.1.5.5.7.11.2"
      const info = AsnParser.parse(stmt.statementInfo!, SemanticsInformation);
      console.log("Semantics Identifier:", info.semanticsIdentifier);
      if (info.nameRegistrationAuthorities) {
        info.nameRegistrationAuthorities.forEach((nra, i) => {
          console.log(`NRA[${i}]`, nra);
        });
      }
      break;
    }
    case id_etsi_qcs_qcCompliance: { // "0.4.0.1862.1.1"
      console.log("QCCompliance statement present");
      break;
    }
    case id_etsi_qcs_qcLimitValue: { // "0.4.0.1862.1.2"

      // Following code is unnecessary as statementInfo of MonetaryValue is not wrapped in an OctetString
      // The code from chatgpt for generating the certificate to wrap the statementInfo into an OctetString was wrong 
      // const asn1 = asn1js.fromBER(stmt.statementInfo!);
      // If it's an OCTET STRING, unwrap
      // let bytes: ArrayBuffer;
      // if (asn1.result instanceof asn1js.OctetString) {
      //   // Narrowed type: now .valueBlock has valueHex
      //   bytes = (asn1.result as asn1js.OctetString).valueBlock.valueHex;
      // } else {
      //   bytes = stmt.statementInfo!;
      // }

      console.log("Raw statementInfo:", stmt.statementInfo);

      // Use the QcEuLimitValue class from @peculiar/asn1-x509-qualified-etsi
      // should get the same result
      console.log("Use QcEuLimitValue from @peculiar/asn1-x509-qualified-etsi");
      const val_x509 = AsnParser.parse(stmt.statementInfo!, QcEuLimitValue);
      console.log("Limit:", val_x509.amount, "Exponent:", val_x509.exponent, "Currency:", val_x509.currency.alphabetic);

      // or use our own MonetaryValue class
      console.log("Use MonetaryValue from this file");
      const val_own_class = AsnParser.parse(stmt.statementInfo!, MonetaryValue);
      console.log("Limit:", val_own_class.amount, "Exponent:", val_own_class.exponent, "Currency:", val_own_class.currency.alphabetic);

      break;
    }
    case id_etsi_qcs_qcRetentionPeriod: { // "0.4.0.1862.1.3"
      const period = AsnParser.parse(stmt.statementInfo!, QcEuRetentionPeriod);
      console.log("Retention Period (days):", period);
      break;
    }
    case id_etsi_qcs_qcSSCD: { // "0.4.0.1862.1.4"
      console.log("SSCD: use of a secure/qualified signature/seal creation device");
      break;
    }
    case id_etsi_qcs_qcPDS: { // "0.4.0.1862.1.5"
      const locs = AsnParser.parse(stmt.statementInfo!, PdsLocations);
      locs.forEach(l => console.log("PDS:", l.url, "Lang:", l.language));
      break;
    }
    case id_etsi_qcs_qcType: { // "0.4.0.1862.1.6"
      const types = AsnParser.parse(stmt.statementInfo!, QcTypes);
      console.log("Types:", types);
      break;
    }
    case id_etsi_qcs_qcCClegislation: { // "0.4.0.1862.1.7"
      const leg = AsnParser.parse(stmt.statementInfo!, QcCClegislation);
      console.log("QcCCllegislation country:", leg);
      break;
    }
    case id_etsi_qcs_psd2: { // "0.4.0.19495.2"
      const rolesInfo = AsnParser.parse(stmt.statementInfo!, QcPsd2RolesInfo);
      console.log("Psd2RolesInfo:", rolesInfo);
      break;
    }
    default:
      console.log("Unknown statementInfo format for OID:", stmt.statementId);
      console.log("Raw statementInfo:", stmt.statementInfo);
  }
});
