export type ClientContext = {
  user_agent: string;
  platform: string;
  timezone: string;
  screen?: string;
};

export type LoginAssertionPayload = {
  type: "LOGIN_ASSERTION";
  version: 1;
  pending_login_id: string;
  challenge: string;
  email: string;
  device_id: string;
  origin: string;
  timestamp: number;
  client_context: ClientContext;
};

export type SessionProofPayload = {
  type: "SESSION_PROOF";
  version: 1;
  session_id: string;
  device_id: string;
  method: string;
  path: string;
  body_hash: string;
  timestamp: number;
  nonce: string;
};
