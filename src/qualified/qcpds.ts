import { AsnProp, AsnPropTypes, AsnType, AsnTypeTypes } from "@peculiar/asn1-schema";

@AsnType({ type: AsnTypeTypes.Sequence })
export class PdsLocation {
  @AsnProp({ type: AsnPropTypes.IA5String })
  public url = "";

  @AsnProp({ type: AsnPropTypes.PrintableString })
  public language = "";
}

@AsnType({ type: AsnTypeTypes.Sequence, itemType: PdsLocation })
export class PdsLocations extends Array<PdsLocation> {}