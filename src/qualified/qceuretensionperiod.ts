import { AsnProp, AsnPropTypes, AsnType, AsnTypeTypes } from "@peculiar/asn1-schema";

@AsnType({ type: AsnTypeTypes.Choice }) // actually it's a bare INTEGER, so Sequence not needed
export class QcEuRetentionPeriod {
  @AsnProp({ type: AsnPropTypes.Integer })
  public value = 0;

  constructor(value?: number) {
    if (value !== undefined) this.value = value;
  }
}
