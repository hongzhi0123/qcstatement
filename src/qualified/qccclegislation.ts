import { AsnArray, AsnProp, AsnPropTypes, AsnType, AsnTypeTypes } from "@peculiar/asn1-schema";

export type CountryName = string;

@AsnType({ type: AsnTypeTypes.Sequence, itemType: AsnPropTypes.PrintableString  })
export class QcCClegislation extends AsnArray<CountryName> {
  constructor(items?: CountryName[]) {
    super(items);
    Object.setPrototypeOf(this, QcCClegislation.prototype);
  }

  // @AsnProp({ type: AsnPropTypes.PrintableString, repeated: "sequence" })
  // public items!: CountryName[];

}