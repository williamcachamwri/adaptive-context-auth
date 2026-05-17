# Adaptive Context-Bound Authentication
## End-to-End Security Blueprint, Architecture, and Demo Operations Guide

> **Document scope**
> This document describes the **demo architecture** in depth. It is intentionally detailed and visually structured for security reviews, engineering onboarding, and future production migration planning.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Security Goals and Non-Goals](#2-security-goals-and-non-goals)
3. [Threat Model](#3-threat-model)
4. [System Architecture](#4-system-architecture)
5. [Trust Boundaries and Data Classification](#5-trust-boundaries-and-data-classification)
6. [Core Authentication Protocol](#6-core-authentication-protocol)
7. [Registration Flow](#7-registration-flow)
8. [Login Flow (Challenge-Response)](#8-login-flow-challenge-response)
9. [Risk-Based Authentication Engine](#9-risk-based-authentication-engine)
10. [Step-Up Recovery Flow](#10-step-up-recovery-flow)
11. [Session Binding and Proof-of-Possession](#11-session-binding-and-proof-of-possession)
12. [Replay Defense Model](#12-replay-defense-model)
13. [Database Design and Security Semantics](#13-database-design-and-security-semantics)
14. [API Surface and Security Contracts](#14-api-surface-and-security-contracts)
15. [Audit and Observability](#15-audit-and-observability)
16. [Rate Limiting Strategy](#16-rate-limiting-strategy)
17. [Detailed Demo Scenarios](#17-detailed-demo-scenarios)
18. [Test Coverage Mapping](#18-test-coverage-mapping)
19. [Known Limitations of This Demo](#19-known-limitations-of-this-demo)
20. [Production Hardening Roadmap](#20-production-hardening-roadmap)
21. [Operational Runbook](#21-operational-runbook)
22. [Appendix: Payload Schemas](#22-appendix-payload-schemas)

---

## 1. Executive Summary

Adaptive Context-Bound Authentication replaces password and OTP factors with:

- Device-generated key pairs (private key remains local)
- Origin-bound challenge signing
- Risk-based access decisions
- Recovery without SMS dependency
- Session proof-of-possession (PoP) for sensitive operations
- Replay-resistant nonce and timestamp validation

This design explicitly targets weaknesses of legacy MFA:

- OTP phishing
- SIM swap
- MFA fatigue prompts
- stolen cookie replay
- TOTP clock drift
- SMS delivery dependence

---

## 2. Security Goals and Non-Goals

### Goals

1. Make stolen credentials insufficient for login.
2. Make stolen session cookies insufficient for sensitive operations.
3. Bind authentication to context (origin, session, device, request metadata).
4. Support secure fallback via one-time recovery codes.
5. Preserve auditable trails for all auth-relevant actions.

### Non-Goals

1. This demo does **not** claim perfect endpoint compromise resistance.
2. This demo does **not** implement hardware-backed attestation.
3. This demo does **not** replace formal penetration testing.

---

## 3. Threat Model

```mermaid
flowchart TB
    A[Adversary] --> B1[Phishing Site]
    A --> B2[Session Cookie Theft]
    A --> B3[Request Replay]
    A --> B4[Network Observation]
    A --> B5[Brute Force Recovery Attempt]

    B1 --> C1[Origin mismatch in signed payload]
    B2 --> C2[Missing private key for Session Proof]
    B3 --> C3[Nonce uniqueness + timestamp window]
    B4 --> C4[No plaintext private key transit]
    B5 --> C5[Rate limit + one-time recovery code]

    C1 --> D[Server reject]
    C2 --> D
    C3 --> D
    C4 --> D
    C5 --> D
```

### Primary Attack Classes Addressed

- Credential theft replay
- Challenge replay
- Session hijack for high-risk actions
- Device impersonation without key possession
- Recovery code reuse

### Residual Risks

- Malware on endpoint can use local key while user session is active
- Browser local storage private key is weaker than secure element/TPM/SE
- Social engineering during recovery remains possible if process policy is weak

---

## 4. System Architecture

```mermaid
flowchart LR
    subgraph Browser[Client Browser]
      UI[React UI]
      KP[Key Provider\nWebCrypto + Local PIN abstraction]
      ST[Session + Local Device Mapping]
    end

    subgraph API[Node/Express API]
      AR[Auth Routes]
      SRV[Domain Services\nAuth/Risk/Session/Recovery/Nonce/Audit]
      MW[Security Middleware\nSession + SessionProof]
    end

    subgraph DB[SQLite via Prisma]
      U[(User)]
      D[(Device)]
      LC[(LoginChallenge)]
      S[(Session)]
      RC[(RecoveryCode)]
      AN[(UsedNonce)]
      AE[(AuthEvent)]
      KC[(KnownContext)]
    end

    UI --> KP
    UI --> AR
    AR --> SRV
    MW --> SRV
    SRV --> DB
    ST --> UI
```

---

## 5. Trust Boundaries and Data Classification

```mermaid
flowchart TB
    T1[Public Internet] --> T2[Browser Runtime]
    T2 --> T3[API Boundary]
    T3 --> T4[Service Layer]
    T4 --> T5[Persistence Layer]
```

| Data Type | Example | Confidentiality | Storage | Notes |
|---|---|---|---|---|
| Private key | Device signing key | Critical | Browser local storage (demo) | Never sent to server |
| Public key | JWK | Medium | `Device.publicKey` | Used only for verify |
| Challenge | random 32-byte b64url | High (short-lived) | `LoginChallenge` | One-time, 2-minute TTL |
| Session ID | cookie value | High | HttpOnly cookie + `Session` table | Sensitive but insufficient alone for PoP endpoints |
| Recovery code plaintext | `ABCD-EFGH-IJKL` | Critical | Display-only once | Server stores hash only |
| Recovery code hash | SHA-256 b64url | Medium | `RecoveryCode.codeHash` | One-time use |
| Nonce | UUID/random string | Medium | `UsedNonce` | Replay guard |

---

## 6. Core Authentication Protocol

```mermaid
sequenceDiagram
    participant U as User/Browser
    participant A as API
    participant K as Device Private Key

    U->>A: POST /auth/login/start (email, origin, context)
    A-->>U: pending_login_id + challenge

    U->>K: Sign canonical LOGIN_ASSERTION payload
    K-->>U: signature

    U->>A: POST /auth/login/finish (payload + signature)
    A->>A: verify origin, timestamp, challenge, signature
    A->>A: evaluate risk
    A-->>U: SUCCESS or STEP_UP_REQUIRED
```

Protocol invariants:

1. Signature covers context payload, not just challenge.
2. Origin is enforced against allowlist.
3. Challenge is one-time and short-lived.
4. Session creation only after successful verification and risk decision.

---

## 7. Registration Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant K as WebCrypto
    participant A as API
    participant DB as Database

    C->>K: generateKey(ECDSA P-256)
    K-->>C: publicJwk + privateJwk
    C->>C: set local PIN guard (demo abstraction)

    C->>A: POST /auth/register\n(email, display_name, device_id, public_key...)
    A->>DB: create User
    A->>DB: create Device(trusted=true)
    A->>DB: replace RecoveryCodes(hash only)
    A->>DB: insert AuthEvent(USER_REGISTERED, DEVICE_REGISTERED)
    A-->>C: recoveryCodes plaintext (one-time display)
```

Registration controls:

- origin allowlist check
- duplicate user/device conflict handling
- immediate trusted first-device bootstrap
- one-time recovery code issuance

---

## 8. Login Flow (Challenge-Response)

### 8.1 Login Start

- input: email + origin + client context
- output: generic success message + pending challenge
- anti-enumeration: server returns a generic response shape

### 8.2 Login Finish

```mermaid
flowchart TD
    A[Load pending challenge] --> B{valid state? PENDING, unused, unexpired}
    B -- No --> Z1[Reject CHALLENGE_INVALID/EXPIRED]
    B -- Yes --> C[Atomic lock: PENDING -> VERIFYING]
    C --> D{payload checks pass?}
    D -- No --> E[Mark challenge FAILED]
    E --> Z2[Reject]
    D -- Yes --> F[Verify device + signature]
    F --> G{signature valid?}
    G -- No --> E
    G -- Yes --> H[Risk evaluation]
    H --> I{risk LOW?}
    I -- Yes --> J[Create session + mark challenge SUCCESS]
    I -- No --> K[Set challenge STEP_UP_REQUIRED]
```

### 8.3 Concurrency Hardening

- Challenge lock uses atomic status transition.
- Only one request can claim `PENDING -> VERIFYING`.
- Prevents multi-session issuance under concurrent submit races.

---

## 9. Risk-Based Authentication Engine

Risk engine combines context signals and login history.

```mermaid
flowchart LR
    A[Input Signals] --> B[Risk Score Calculation]
    B --> C{0-30}
    B --> D{31-70}
    B --> E{71-100}
    C --> F[LOW: allow]
    D --> G[MEDIUM: step-up]
    E --> H[HIGH: step-up/block]
```

Signals considered:

- known device / trusted device
- known IP hash
- known user-agent hash
- recent failed attempts
- recent recovery usage
- recent new-device registration (extensible)

Decision bands:

- `0-30`: LOW
- `31-70`: MEDIUM
- `71-100`: HIGH

---

## 10. Step-Up Recovery Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant A as API
    participant DB as DB

    C->>A: POST /auth/step-up/recovery-code\n(pending_login_id, recovery_code)
    A->>DB: verify pending challenge in STEP_UP_REQUIRED
    A->>DB: atomic lock challenge STEP_UP_REQUIRED -> VERIFYING_STEP_UP
    A->>DB: atomic claim recovery code used=false -> used=true
    A->>DB: create Session
    A->>DB: mark challenge SUCCESS
    A->>DB: write RECOVERY_CODE_USED + LOGIN_SUCCESS
    A-->>C: login success + recommendation
```

Security properties:

- one-time recovery code claim is atomic
- concurrent replay attempts result in one success at most
- challenge lifecycle prevents duplicate completion

---

## 11. Session Binding and Proof-of-Possession

Sensitive actions require signed proof beyond cookie.

### Session Proof Payload

```json
{
  "type": "SESSION_PROOF",
  "version": 1,
  "session_id": "...",
  "device_id": "...",
  "method": "POST",
  "path": "/devices/device-1/revoke",
  "body_hash": "sha256_base64url",
  "timestamp": 1716000000000,
  "nonce": "uuid-or-random"
}
```

### Validation Pipeline

```mermaid
flowchart TD
    A[Headers present?] --> B[session/device match]
    B --> C[type/version check]
    C --> D[method/path match request]
    D --> E[body_hash recompute compare]
    E --> F[timestamp freshness <=60s]
    F --> G[nonce single-use check]
    G --> H[device active + not revoked]
    H --> I[signature verify by device public key]
    I --> J[Sensitive action allowed]
```

Why this matters:

- stolen session cookie alone is insufficient
- attacker needs private key possession and fresh nonce

---

## 12. Replay Defense Model

### Controls

1. Login challenge one-time state machine
2. Session-proof nonce uniqueness (`UsedNonce`)
3. Timestamp skew checks
4. Short challenge expiry window

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> VERIFYING: login finish lock
    VERIFYING --> SUCCESS: low risk success
    VERIFYING --> STEP_UP_REQUIRED: medium/high risk
    VERIFYING --> FAILED: verification failure
    STEP_UP_REQUIRED --> VERIFYING_STEP_UP: step-up lock
    VERIFYING_STEP_UP --> SUCCESS: valid recovery code
    VERIFYING_STEP_UP --> FAILED: invalid step-up
    SUCCESS --> [*]
    FAILED --> [*]
```

---

## 13. Database Design and Security Semantics

```mermaid
erDiagram
    User ||--o{ Device : owns
    User ||--o{ Session : has
    User ||--o{ RecoveryCode : has
    User ||--o{ LoginChallenge : initiates
    User ||--o{ KnownContext : accumulates
    User ||--o{ AuthEvent : emits

    Device {
      string id PK
      string userId
      string publicKey
      string publicKeyFingerprint
      boolean trusted
      boolean revoked
      datetime lastUsedAt
    }

    LoginChallenge {
      string id PK
      string userId
      string selectedDeviceId
      string challenge
      datetime expiresAt
      boolean used
      string status
      int riskScore
    }

    Session {
      string id PK
      string userId
      string deviceId
      string keyFingerprint
      datetime expiresAt
      boolean revoked
      string userAgentHash
    }

    RecoveryCode {
      string id PK
      string userId
      string codeHash
      boolean used
      datetime usedAt
    }

    UsedNonce {
      string id PK
      string nonce UNIQUE
      string purpose
      datetime expiresAt
    }
```

Key semantics:

- `UsedNonce.nonce` unique constraint is replay anchor
- `LoginChallenge.status` is protocol state marker
- `Device.revoked` is hard deny for authentication and session proof

---

## 14. API Surface and Security Contracts

### Authentication APIs

- `POST /auth/register`
- `POST /auth/login/start`
- `POST /auth/login/finish`
- `POST /auth/step-up/recovery-code`
- `POST /auth/logout`
- `POST /auth/logout-all` (requires session proof)

### Sensitive APIs (must include session proof)

- `POST /devices/register`
- `PATCH /devices/:deviceId`
- `POST /devices/:deviceId/revoke`
- `POST /devices/:deviceId/trust`
- `POST /devices/:deviceId/untrust`
- `POST /recovery-codes/regenerate`
- `POST /auth/logout-all`

### Contract Rules

1. Canonical JSON must be signed on both sides consistently.
2. `origin` must be in `ALLOWED_ORIGINS`.
3. `timestamp` outside skew window is rejected.
4. `nonce` reuse is rejected.
5. `body_hash` mismatch is rejected.

---

## 15. Audit and Observability

Important audit events:

- `USER_REGISTERED`
- `DEVICE_REGISTERED`
- `LOGIN_STARTED`
- `LOGIN_SUCCESS`
- `LOGIN_FAILED`
- `STEP_UP_REQUIRED`
- `RECOVERY_CODE_USED`
- `RECOVERY_CODE_FAILED`
- `DEVICE_REVOKED`
- `DEVICE_TRUSTED`
- `DEVICE_UNTRUSTED`
- `SESSION_PROOF_FAILED`
- `SENSITIVE_ACTION_SUCCESS`
- `SENSITIVE_ACTION_FAILED`

```mermaid
flowchart LR
    A[Action] --> B[Validation]
    B --> C[Result]
    C --> D[Audit Event Write]
    D --> E[Security Activity Timeline]
```

Recommended monitoring dimensions:

- failed login spikes by IP and user
- repeated replay detections
- repeated recovery failures
- sudden trust toggles or mass revocations

---

## 16. Rate Limiting Strategy

Current demo strategy uses in-memory counters, pluggable for Redis.

| Endpoint | Key Pattern | Limit | Window |
|---|---|---:|---:|
| `/auth/login/start` | `email + ip` | 10 | 1 min |
| `/auth/login/finish` | `pending_login_id + ip` | 20 | 1 min |
| `/auth/step-up/recovery-code` | `user + ip` | 10 | 5 min |

Future production:

- distributed store (Redis)
- adaptive dynamic limits by risk band
- global and per-tenant policies

---

## 17. Detailed Demo Scenarios

### Scenario A: Normal Registration + Login

```mermaid
sequenceDiagram
    participant U as User
    participant W as Web App
    participant A as API

    U->>W: Register
    W->>A: /auth/register
    A-->>W: recovery codes
    U->>W: Login
    W->>A: /auth/login/start
    W->>A: /auth/login/finish (signed)
    A-->>W: SUCCESS (low risk)
```

### Scenario B: Phishing Origin Mismatch

- Payload signed with foreign origin
- server origin allowlist check fails
- authentication denied

### Scenario C: Stolen Cookie Attempt

- attacker sends cookie only to sensitive endpoint
- missing valid session proof signature
- server returns `SESSION_PROOF_REQUIRED` / `SESSION_PROOF_INVALID`

### Scenario D: Nonce Replay Attempt

- first signed request with nonce succeeds
- second request with same nonce fails replay check

### Scenario E: Lost Device Recovery

- risk or unavailable local key triggers step-up
- valid unused recovery code completes login
- same code cannot be reused

### Scenario F: Device Revocation

- revoke target device
- login/proof from revoked device is denied

---

## 18. Test Coverage Mapping

| Security Requirement | Test Area |
|---|---|
| Challenge generation and signature verification | `CryptoService.test.ts` |
| Risk bands and signal handling | `RiskEngine.test.ts` |
| Recovery one-time semantics | `RecoveryService.test.ts` |
| Session proof body/method/path/timestamp/nonce checks | `sessionProof.test.ts` |
| End-to-end register/login/step-up | `auth.integration.test.ts` |
| Anti-abuse + anti-replay hardening | `auth.security.test.ts` |

Concurrency regression included:

- concurrent `login/finish` should create max 1 session
- concurrent step-up recovery should create max 1 session

---

## 19. Known Limitations of This Demo

1. Local private key storage is not hardware-backed.
2. Local PIN abstraction is a demo UX guard, not strong authenticator policy.
3. Geo-IP and impossible travel are placeholders.
4. In-memory rate limiting is single-node only.
5. No true WebAuthn attestation evidence in current flow.

---

## 20. Production Hardening Roadmap

### Phase 1: Protocol Hardening

- migrate key operations to WebAuthn/Passkeys
- enforce HTTPS + HSTS
- strict CSP, trusted types, anti-clickjacking headers

### Phase 2: Platform Hardening

- Redis-backed nonce/rate limit state
- KMS-backed server secrets
- robust CSRF strategy for mixed cookie APIs

### Phase 3: Detection and Response

- anomaly detection for auth events
- SIEM export of high-risk event streams
- automated account protection policies

### Phase 4: Governance

- threat modeling workshops
- external security review
- incident response tabletop exercises

---

## 21. Operational Runbook

### Local Setup

```bash
cp .env.example .env
npm install
npm run db:migrate
npm run dev
```

### Verify Security Tests

```bash
npm test
```

### Build Validation

```bash
npm run build
```

### Manual Validation Checklist

1. Register and store recovery codes once.
2. Login from same browser/device -> expect low-risk success.
3. Call sensitive endpoint without proof -> expect failure.
4. Replay same session proof nonce -> expect second failure.
5. Force high risk and complete step-up with recovery code.

---

## 22. Appendix: Payload Schemas

### LOGIN_ASSERTION

```json
{
  "type": "LOGIN_ASSERTION",
  "version": 1,
  "pending_login_id": "...",
  "challenge": "base64url_random",
  "email": "user@example.com",
  "device_id": "device-uuid",
  "origin": "http://localhost:5173",
  "timestamp": 1716000000000,
  "client_context": {
    "user_agent": "...",
    "platform": "...",
    "timezone": "..."
  }
}
```

### SESSION_PROOF

```json
{
  "type": "SESSION_PROOF",
  "version": 1,
  "session_id": "...",
  "device_id": "...",
  "method": "POST",
  "path": "/auth/logout-all",
  "body_hash": "sha256_base64url(canonical_body)",
  "timestamp": 1716000000000,
  "nonce": "unique-per-request"
}
```

---

## Final Note

This architecture demonstrates a strong direction for phishing-resistant, context-bound authentication.
It should be treated as a **reference implementation** for learning and iterative hardening, not as a drop-in production security guarantee.
