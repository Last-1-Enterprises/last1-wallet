import { sha256Base64Url } from "../encoding.js";
import { WalletError } from "../errors.js";
import { signJwt } from "../jwt.js";
import type { Mldsa65Key } from "../mldsa.js";
import type { DisclosureRecord } from "../types.js";
import { sdHashInput } from "./disclosure.js";

export type Presentation = {
  presentation: string;
  sdJwtPart: string;
  disclosureCount: number;
  sdHash: string;
};

export async function presentSdJwt(options: {
  sdJwt: string;
  disclosures: readonly DisclosureRecord[];
  disclose: readonly string[];
  holderPrivateKey: Mldsa65Key;
  aud: string;
  nonce: string;
  iat: number;
}): Promise<Presentation> {
  if (options.disclose.length !== new Set(options.disclose).size) {
    throw new WalletError("malformed", "disclose list has a duplicate name");
  }
  const selected: DisclosureRecord[] = [];
  for (const name of options.disclose) {
    const found = options.disclosures.find((entry) => entry.name === name);
    if (!found) throw new WalletError("unknown_claim", `no disclosure for ${name}`);
    selected.push(found);
  }
  const sdJwtPart = sdHashInput(options.sdJwt, selected.map((entry) => entry.disclosure));
  const sdHash = await sha256Base64Url(sdJwtPart);
  // Claim order is aud, nonce, iat, sd_hash so Last1 ID presentation checks accept the KB-JWT.
  const kbJwt = await signJwt(
    { alg: "ML-DSA-65", typ: "kb+jwt" },
    { aud: options.aud, nonce: options.nonce, iat: options.iat, sd_hash: sdHash },
    options.holderPrivateKey,
  );
  return {
    presentation: sdJwtPart + kbJwt,
    sdJwtPart,
    disclosureCount: selected.length,
    sdHash,
  };
}
