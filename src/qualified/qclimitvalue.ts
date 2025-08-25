import { AsnProp, AsnPropTypes, AsnType, AsnTypeTypes } from "@peculiar/asn1-schema";

@AsnType({ type: AsnTypeTypes.Choice })
export class Iso4217CurrencyCode {
  @AsnProp({ type: AsnPropTypes.PrintableString, /*context: 0,*/ optional: true })
  public alphabetic?: string;

  @AsnProp({ type: AsnPropTypes.Integer, /*context: 1,*/ optional: true })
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