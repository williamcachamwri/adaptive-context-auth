import { canonicalizeJson, fromBase64Url, sha256Base64Url, toBase64Url } from "@aca/shared";

export type StoredDeviceRecord = {
  deviceId: string;
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
  pinHash: string;
  createdAt: number;
};

export interface AuthKeyProvider {
  createDeviceKey(deviceId: string, pin: string): Promise<{ publicJwk: JsonWebKey }>;
  hasDevice(deviceId: string): boolean;
  signPayload(deviceId: string, pin: string, payload: unknown): Promise<string>;
  getPublicKey(deviceId: string): JsonWebKey | null;
  listDevices(): string[];
  linkEmailToDevice(email: string, deviceId: string): void;
  getEmailDevice(email: string): string | null;
}

const STORAGE_PREFIX = "aca-device:";
const EMAIL_MAP_PREFIX = "aca-email-device:";

function storageKey(deviceId: string): string {
  return `${STORAGE_PREFIX}${deviceId}`;
}

function emailMapKey(email: string): string {
  return `${EMAIL_MAP_PREFIX}${email.trim().toLowerCase()}`;
}

export class LocalPinKeyProvider implements AuthKeyProvider {
  async createDeviceKey(deviceId: string, pin: string): Promise<{ publicJwk: JsonWebKey }> {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const pinHash = await sha256Base64Url(pin);

    const record: StoredDeviceRecord = {
      deviceId,
      publicJwk,
      privateJwk,
      pinHash,
      createdAt: Date.now()
    };

    localStorage.setItem(storageKey(deviceId), JSON.stringify(record));
    return { publicJwk };
  }

  hasDevice(deviceId: string): boolean {
    return Boolean(localStorage.getItem(storageKey(deviceId)));
  }

  getPublicKey(deviceId: string): JsonWebKey | null {
    const raw = localStorage.getItem(storageKey(deviceId));
    if (!raw) return null;
    const record = JSON.parse(raw) as StoredDeviceRecord;
    return record.publicJwk;
  }

  listDevices(): string[] {
    return Object.keys(localStorage)
      .filter((k) => k.startsWith(STORAGE_PREFIX))
      .map((k) => k.replace(STORAGE_PREFIX, ""));
  }

  linkEmailToDevice(email: string, deviceId: string): void {
    localStorage.setItem(emailMapKey(email), deviceId);
  }

  getEmailDevice(email: string): string | null {
    return localStorage.getItem(emailMapKey(email));
  }

  async signPayload(deviceId: string, pin: string, payload: unknown): Promise<string> {
    const raw = localStorage.getItem(storageKey(deviceId));
    if (!raw) {
      throw new Error("Device private key is not available on this browser.");
    }

    const record = JSON.parse(raw) as StoredDeviceRecord;
    const pinHash = await sha256Base64Url(pin);
    if (pinHash !== record.pinHash) {
      throw new Error("Invalid local PIN.");
    }

    const privateKey = await crypto.subtle.importKey(
      "jwk",
      record.privateJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    );

    const canonical = canonicalizeJson(payload as never);
    const data = new TextEncoder().encode(canonical);
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data);
    return toBase64Url(signature);
  }
}

export const keyProvider: AuthKeyProvider = new LocalPinKeyProvider();

export async function encodePayloadHeader(payload: unknown): Promise<string> {
  const data = new TextEncoder().encode(canonicalizeJson(payload as never));
  return toBase64Url(data);
}

export async function buildBodyHash(body: unknown): Promise<string> {
  return sha256Base64Url(canonicalizeJson((body ?? {}) as never));
}

export function decodeBase64Payload<T>(payload: string): T {
  return JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as T;
}
