import {
  AsnProp,
  AsnPropTypes,
  AsnType,
  AsnTypeTypes,
  AsnArray,
} from "@peculiar/asn1-schema";
import { GeneralName } from "@peculiar/asn1-x509";

/**
 * SemanticsInformation ::= SEQUENCE {
 *   semanticsIdentifier        OBJECT IDENTIFIER OPTIONAL,
 *   nameRegistrationAuthorities SEQUENCE SIZE (1..MAX) OF GeneralName OPTIONAL
 * }
 */
@AsnType({ type: AsnTypeTypes.Sequence })
export class SemanticsInformation {
  @AsnProp({ type: AsnPropTypes.ObjectIdentifier, optional: true })
  public semanticsIdentifier?: string;

  @AsnProp({ type: GeneralName, repeated: "sequence", optional: true })
  public nameRegistrationAuthorities?: GeneralName[];

  constructor(params: Partial<SemanticsInformation> = {}) {
    Object.assign(this, params);
  }
}

/**
 * pkixQCSyntax-v2 QCStatementSyntax
 * It's basically the same as SemanticsInformation, but
 * some libraries treat them as distinct types.
 */
// @AsnType({ type: AsnTypeTypes.Sequence })
// export class QCStatementSyntax extends SemanticsInformation {}
