# Adaptive Context-Bound Authentication (Demo)

A full-stack local demo of **passwordless, OTP-less authentication** using device-bound cryptographic keys, risk-based step-up, and session proof-of-possession.

This project demonstrates architecture ideas, not a security guarantee.

## Goal

Replace password + OTP/2FA flows with:
- Device key pairs (private key stays on client, public key on server)
- Server challenge signing (origin/context bound)
- Risk-based step-up using recovery codes
- Session binding + proof-of-possession for sensitive endpoints
- Replay protection with nonce and timestamp checks

## Important Disclaimer

- This is a **demo architecture**.
- It does **not** replace formal security review.
- Browser-stored private keys are weaker than hardware-backed keys.
- Malware on user endpoints remains a major risk.
- Recovery flows can become weak points if badly designed.

## Monorepo Structure

```txt
adaptive-context-auth/
  apps/
    api/                 # Express + Prisma + SQLite backend
    web/                 # React + Vite frontend
  packages/
    shared/              # canonical JSON, protocol constants, shared types
  .env.example
  README.md
```

## Architecture Overview

- Frontend generates device key pair via Web Crypto (`ECDSA P-256`)
- Server stores public key JWK + fingerprint
- Login:
1. `/auth/login/start` -> challenge + pending login
2. Client signs canonical assertion payload
3. `/auth/login/finish` verifies signature, origin, challenge, timestamp, risk
4. Low risk -> session created
5. Medium/high risk -> `STEP_UP_REQUIRED` (recovery code demo)
- Sensitive endpoints require `SESSION_PROOF` signature bound to:
  - `session_id`, `device_id`, `method`, `path`, `body_hash`, `timestamp`, `nonce`

## Main Flows

### Registration
1. User submits email + display name + device name.
2. Browser creates key pair and local PIN-gated signer abstraction.
3. Backend stores user + first trusted device public key.
4. Backend creates 10 recovery codes (hash stored, plaintext shown once).

### Login
1. `/auth/login/start` creates 2-minute one-time challenge.
2. Client signs `LOGIN_ASSERTION` with private key.
3. `/auth/login/finish` verifies signature + context.
4. Risk engine decides allow vs step-up.

### Session Proof
For sensitive routes, client sends:
- `X-Device-Id`
- `X-Session-Proof`
- `X-Session-Proof-Payload`

Server checks method/path/body hash/nonce/timestamp/signature. Cookie-only theft fails.

### Recovery
- Recovery code step-up endpoint: `/auth/step-up/recovery-code`
- Code is single-use.
- Regeneration invalidates all old codes.

## Backend Modules

- `AuthService`: register/login/start-finish/step-up logic
- `CryptoService`: challenge/nonce/hash/signature verify/timestamp checks
- `RiskEngine`: low/medium/high risk scoring
- `SessionService`: session create/validate/revoke
- `DeviceService`: register/list/revoke/trust/update devices
- `RecoveryService`: generate/hash/use/regenerate recovery codes
- `AuditService`: auth/security event logging
- `NonceService`: replay prevention for session proofs
- `RateLimiterService`: in-memory rate limit abstraction

## API Endpoints

### Auth
- `POST /auth/register`
- `POST /auth/login/start`
- `POST /auth/login/finish`
- `POST /auth/step-up/recovery-code`
- `POST /auth/logout`
- `POST /auth/logout-all` (session proof required)

### Me
- `GET /me`
- `GET /me/security-summary`

### Devices
- `GET /devices`
- `POST /devices/register` (session proof required)
- `PATCH /devices/:deviceId` (session proof required)
- `POST /devices/:deviceId/revoke` (session proof required)
- `POST /devices/:deviceId/trust` (session proof required)
- `POST /devices/:deviceId/untrust` (session proof required)

### Recovery
- `POST /recovery-codes/regenerate` (session proof required)

### Audit
- `GET /audit-events`

### Debug (dev only)
- `POST /debug/simulate-risk`
- `GET /debug/session`

## Database (Prisma + SQLite)

Core models:
- `User`
- `Device`
- `LoginChallenge`
- `Session`
- `RecoveryCode`
- `AuthEvent`
- `UsedNonce`
- `KnownContext`

## Local Setup

1. Copy environment:
```bash
cp .env.example .env
```

2. Install dependencies:
```bash
npm install
```

3. Create database schema:
```bash
npm run db:migrate
```

4. Optional seed:
```bash
npm run seed
```

5. Run backend + frontend:
```bash
npm run dev
```

Backend default: `http://localhost:4000`
Frontend default: `http://localhost:5173`

## Run Tests

```bash
npm run test
```

Implemented tests include:
- Crypto service checks
- Risk engine behavior
- Recovery code behavior
- Session proof checks (body hash, nonce replay, stale timestamp, invalid contexts)
- API integration flows (register/login/tampered signature/step-up/sensitive action)

## Required Demo Scenarios

1. Normal registration/login
- Register on `/register`
- Save recovery codes
- Login on `/login`
- Low-risk login reaches dashboard

2. Phishing resistance
- Tamper login payload `origin` (or sign with mismatched origin)
- Server rejects

3. Stolen cookie simulation
- Call sensitive endpoint without session proof headers
- Server returns failure

4. Replay attack simulation
- Reuse the same `SESSION_PROOF` nonce twice
- First succeeds, second fails

5. Lost-device-style recovery step-up
- Trigger high risk via `/debug/simulate-risk`
- Login returns `STEP_UP_REQUIRED`
- Submit recovery code -> login succeeds
- Reusing same recovery code fails

6. Device revocation
- Revoke from `/devices`
- Revoked device can no longer login

## Security Controls Implemented

- Canonical JSON signing (`packages/shared`)
- Origin allowlist validation (`ALLOWED_ORIGINS`)
- 32-byte random challenge, short expiry (2 minutes)
- One-time challenge state transitions
- Device-bound signature verification
- Session proof bound to method/path/body hash
- Nonce storage and replay rejection
- Timestamp skew checks (60 seconds)
- Basic in-memory rate limit service abstraction
- Audit event logging for auth/security actions

## What Is Mock / Demo-Only

- Local PIN-based private key confirmation (not hardware-backed)
- Browser storage private keys (for demo convenience)
- In-memory rate limiter (not distributed)
- Debug endpoints for risk simulation
- Simplified risk signals (country/impossible travel are placeholder-level)

## Production Considerations

- Use real **WebAuthn/FIDO2 passkeys** instead of custom key storage
- Enforce HTTPS everywhere
- Add CSP, CSRF defenses, secure cookie flags
- Move rate limiting to Redis/gateway
- Add device attestation where needed
- Define robust backup/recovery policy (including threshold recovery like 3-of-5)
- Add monitoring, anomaly detection, and alerting
- Perform threat modeling and external security review

