// RFC 3739 base structure

import { AsnProp, AsnPropTypes, AsnType, AsnTypeTypes } from "@peculiar/asn1-schema";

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