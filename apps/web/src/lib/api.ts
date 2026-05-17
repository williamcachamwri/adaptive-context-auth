import { PROTOCOL_VERSION, SESSION_PROOF_TYPE } from "@aca/shared";
import { buildBodyHash, encodePayloadHeader, keyProvider } from "./keyProvider";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {})
    },
    ...init
  });

  const data = (await response.json().catch(() => ({}))) as T & { error?: string; message?: string };
  if (!response.ok) {
    throw new Error((data as { message?: string }).message ?? (data as { error?: string }).error ?? "Request failed");
  }
  return data;
}

export async function signedRequest<T>(params: {
  sessionId: string;
  deviceId: string;
  pin: string;
  method: "POST" | "PATCH";
  path: string;
  body: Record<string, unknown>;
}): Promise<T> {
  const payload = {
    type: SESSION_PROOF_TYPE,
    version: PROTOCOL_VERSION,
    session_id: params.sessionId,
    device_id: params.deviceId,
    method: params.method,
    path: params.path,
    body_hash: await buildBodyHash(params.body),
    timestamp: Date.now(),
    nonce: crypto.randomUUID()
  };

  const signature = await keyProvider.signPayload(params.deviceId, params.pin, payload);
  const payloadHeader = await encodePayloadHeader(payload);

  return request<T>(params.path, {
    method: params.method,
    headers: {
      "X-Device-Id": params.deviceId,
      "X-Session-Proof": signature,
      "X-Session-Proof-Payload": payloadHeader
    },
    body: JSON.stringify(params.body)
  });
}

export const api = {
  request,
  signedRequest
};
