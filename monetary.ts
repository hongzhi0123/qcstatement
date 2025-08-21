import * as fs from "fs";
import * as asn1js from "asn1js";
import { X509Certificate } from "@peculiar/x509";
import { QcEuLimitValue } from "@peculiar/asn1-x509-qualified-etsi";
import { AsnProp, AsnPropTypes, AsnType, AsnTypeTypes, AsnParser } from "@peculiar/asn1-schema";

@AsnType({ type: AsnTypeTypes.Choice })
export class Iso4217CurrencyCode {
  @AsnProp({ type: AsnPropTypes.PrintableString, context: 0, optional: true })
  public alphabetic?: string;

  @AsnProp({ type: AsnPropTypes.Integer, context: 1, optional: true })
  public numeric?: number;
}

@AsnType({ type: AsnTypeTypes.Sequence })
export class MonetaryValue {
  @AsnProp({ type: Iso4217CurrencyCode })
  public currency = new Iso4217CurrencyCode();

  @AsnProp({ type: AsnPropTypes.Integer })
  public amount = 0;

  @AsnProp({ type: AsnPropTypes.Integer })
  public exponent = 0;
}

// RFC 3739 base structure

@AsnType({ type: AsnTypeTypes.Sequence })
export class QCStatement {
  @AsnProp({ type: AsnPropTypes.ObjectIdentifier })
  public statementId = "";

  // statementInfo is ANY, so we keep it as raw ASN.1 (OctetString or ArrayBuffer)
  @AsnProp({ type: AsnPropTypes.Any, optional: true })
  public statementInfo?: ArrayBuffer;
}

@AsnType({ type: AsnTypeTypes.Sequence, itemType: QCStatement })
export class QCStatements extends Array<QCStatement> {}

// Load certificate
const certPem = fs.readFileSync("./generate/qwac-test.crt", "utf-8");
const cert = new X509Certificate(certPem);

// Find QCStatements extension (OID 1.3.6.1.5.5.7.1.3)
const qcExt = cert.extensions.find(e => e.type === "1.3.6.1.5.5.7.1.3");

if (!qcExt) {
  console.log("QCStatements extension not found");
  process.exit(1);
}

const qcStatements = AsnParser.parse(qcExt.value, QCStatements);

qcStatements.forEach(stmt => {
  console.log("QCStatement OID:", stmt.statementId);

  // Decode based on known OID
  switch (stmt.statementId) {
    case "0.4.0.1862.1.2": { // QcLimitValue
      const asn1 = asn1js.fromBER(stmt.statementInfo!);
      // If it's an OCTET STRING, unwrap
      let bytes: ArrayBuffer;
      if (asn1.result instanceof asn1js.OctetString) {
        // Narrowed type: now .valueBlock has valueHex
        bytes = (asn1.result as asn1js.OctetString).valueBlock.valueHex;
      } else {
        bytes = stmt.statementInfo!;
      }

      // const val = AsnParser.parse(bytes, MonetaryValue);
      const val = AsnParser.parse(bytes, QcEuLimitValue);
      
      console.log("Limit:", val.amount, "Currency:", val.currency.alphabetic);
      break;
    }
    // case "0.4.0.1862.1.5": { // QcPDS
    //   const locs = AsnParser.parse(stmt.statementInfo!, PdsLocations);
    //   locs.forEach(l => console.log("PDS:", l.url, "Lang:", l.language));
    //   break;
    // }
    // case "0.4.0.1862.1.6": { // QcType
    //   const types = AsnParser.parse(stmt.statementInfo!, QcTypes);
    //   console.log("Types:", types);
    //   break;
    // }
    default:
      console.log("Unknown statementInfo format for OID:", stmt.statementId);
      console.log("Raw statementInfo:", stmt.statementInfo);
  }
});

// console.log("QcLimitValue:", {
//   amount: qcStatements.amount,
//   exponent: qcStatements.exponent,
//   currency: qcStatements.currency.alphabetic || qcStatements.currency.numeric,
// });