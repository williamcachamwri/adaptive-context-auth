import { webcrypto } from "node:crypto";
import { canonicalizeJson } from "@aca/shared";

const subtle = webcrypto.subtle;

function toBase64Url(buffer: ArrayBuffer): string {
  return Buffer.from(buffer).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function createKeySigner() {
  const keyPair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicJwk = await subtle.exportKey("jwk", keyPair.publicKey);

  async function sign(payload: unknown): Promise<string> {
    const data = new TextEncoder().encode(canonicalizeJson(payload as never));
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, data);
    return toBase64Url(sig);
  }

  return { publicJwk, sign };
}
