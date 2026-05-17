# Adaptive Context-Bound Authentication
## A Passwordless + OTP-less Demo with Risk-Based Step-Up and Session Proof-of-Possession

[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Node](https://img.shields.io/badge/Node.js-24.x-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Express](https://img.shields.io/badge/Express-4-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![Prisma](https://img.shields.io/badge/Prisma-ORM-2D3748?logo=prisma&logoColor=white)](https://www.prisma.io/)
[![SQLite](https://img.shields.io/badge/SQLite-Local-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)

This repository contains a full-stack local demo of **Adaptive Context-Bound Authentication**: an authentication model that avoids passwords and OTP/SMS while adding context binding, replay resistance, risk-based step-up, and session proof-of-possession.

---

## Table of Contents

1. [Why This Project Exists](#why-this-project-exists)
2. [What the Demo Solves](#what-the-demo-solves)
3. [Security Disclaimer](#security-disclaimer)
4. [Architecture Overview](#architecture-overview)
5. [Repository Structure](#repository-structure)
6. [Authentication Protocol Deep Dive](#authentication-protocol-deep-dive)
7. [Risk Engine](#risk-engine)
8. [Session Binding and PoP](#session-binding-and-pop)
9. [Replay Protection Model](#replay-protection-model)
10. [Data Model](#data-model)
11. [Backend Modules](#backend-modules)
12. [API Surface](#api-surface)
13. [Frontend Pages](#frontend-pages)
14. [Environment and Local Setup](#environment-and-local-setup)
15. [Testing](#testing)
16. [Demo Scenarios](#demo-scenarios)
17. [Security Controls Implemented](#security-controls-implemented)
18. [Known Demo-Only Limitations](#known-demo-only-limitations)
19. [Production Hardening Roadmap](#production-hardening-roadmap)
20. [Related Documentation](#related-documentation)

---

## Why This Project Exists

Traditional MFA implementations often still fail in practice because of:

- OTP phishing and real-time relay attacks
- SIM-swap and SMS interception
- MFA fatigue / push bombing
- stolen session cookies reused for sensitive actions
- TOTP clock skew issues
- dependence on mobile network availability

This demo explores a better default:

1. **Device-bound keys** instead of passwords/OTP
2. **Context-bound signing** (origin/session/method/path/timestamp/nonce)
3. **Risk-aware decisioning** for step-up
4. **Recovery without SMS**

---

## What the Demo Solves

### Core Design

- Private key remains on client device
- Server stores only public key
- Login is challenge-response signature verification
- Sensitive actions require signed session proof
- Recovery codes are one-time, server stores hashes only

### High-Level Security Objective

A stolen cookie or intercepted challenge should be insufficient to perform sensitive account actions.

---

## Security Disclaimer

This project is a **demo architecture**, not a production security guarantee.

- It does not replace a formal threat model and external security review.
- Browser storage private keys are weaker than hardware-backed passkeys.
- Endpoint malware remains a critical residual risk.
- Recovery flows can become weak points if policy design is poor.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph FE[Frontend - React + TypeScript]
      UI[Pages + Router]
      KP[Key Provider\nWebCrypto + Local PIN abstraction]
      CL[API Client + Signed Request helper]
    end

    subgraph BE[Backend - Express + TypeScript]
      RT[Route Layer]
      MW[Middleware\nSession + Session Proof]
      SV[Services\nAuth Risk Session Recovery Nonce Audit]
    end

    subgraph DB[SQLite + Prisma]
      U[(User)]
      D[(Device)]
      LC[(LoginChallenge)]
      S[(Session)]
      RC[(RecoveryCode)]
      AN[(UsedNonce)]
      KC[(KnownContext)]
      AE[(AuthEvent)]
    end

    UI --> KP
    UI --> CL
    CL --> RT
    RT --> MW
    MW --> SV
    SV --> DB
```

### Trust Boundary View

```mermaid
flowchart TB
    I[Internet/User Agent] --> B[Browser Runtime]
    B --> A[API Boundary]
    A --> L[Application Logic]
    L --> P[Persistence]
```

---

## Repository Structure

```txt
adaptive-context-auth/
  apps/
    api/                       # Express API + Prisma + tests
    web/                       # React app
  packages/
    shared/                    # Canonical JSON + protocol constants + shared crypto helpers
  docs/
    ADAPTIVE_CONTEXT_AUTH_SECURITY_BLUEPRINT.md
  .env.example
  README.md
```

---

## Authentication Protocol Deep Dive

### Registration Flow

```mermaid
sequenceDiagram
    participant U as User
    participant W as Web App
    participant K as WebCrypto
    participant A as API
    participant DB as Database

    U->>W: Enter email, display name, device name, local PIN
    W->>K: Generate ECDSA P-256 key pair
    K-->>W: public JWK + private key
    W->>A: POST /auth/register (public key + context)
    A->>DB: create User
    A->>DB: create Device (trusted first device)
    A->>DB: create RecoveryCode hashes
    A->>DB: log USER_REGISTERED + DEVICE_REGISTERED
    A-->>W: plaintext recovery codes (one-time)
```

### Login Start and Finish

```mermaid
sequenceDiagram
    participant W as Web App
    participant A as API
    participant DB as Database

    W->>A: POST /auth/login/start (email, origin, context)
    A->>DB: create LoginChallenge (2m expiry)
    A-->>W: pending_login_id + challenge + generic message

    W->>W: Build LOGIN_ASSERTION payload
    W->>W: Canonicalize JSON and sign with private key
    W->>A: POST /auth/login/finish (payload + signature)

    A->>DB: Atomic lock challenge PENDING -> VERIFYING
    A->>A: verify origin + timestamp + payload consistency
    A->>A: verify signature with stored public key
    A->>A: evaluate risk

    alt Low risk
      A->>DB: create Session + challenge SUCCESS
      A-->>W: SUCCESS + session cookie
    else Medium/High risk
      A->>DB: challenge STEP_UP_REQUIRED
      A-->>W: STEP_UP_REQUIRED + reasons
    end
```

### Challenge State Machine

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> VERIFYING: login finish lock
    VERIFYING --> SUCCESS: low-risk success
    VERIFYING --> STEP_UP_REQUIRED: medium/high risk
    VERIFYING --> FAILED: verify failure

    STEP_UP_REQUIRED --> VERIFYING_STEP_UP: recovery step-up lock
    VERIFYING_STEP_UP --> SUCCESS: valid recovery code
    VERIFYING_STEP_UP --> FAILED: invalid/used recovery code

    SUCCESS --> [*]
    FAILED --> [*]
```

### Anti-Enumeration Behavior

`POST /auth/login/start` returns a generic response shape to reduce account-existence leakage.

### Sensitive Action Proof Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant A as API Middleware
    participant D as Device Public Key
    participant DB as UsedNonce Store

    C->>A: POST /devices/:id/revoke + cookie + proof headers
    A->>A: Parse proof payload
    A->>A: Validate session_id/device_id/method/path/body_hash
    A->>A: Check timestamp freshness
    A->>DB: Assert nonce unused and store nonce
    A->>D: Verify signature against registered device key
    D-->>A: Signature valid
    A-->>C: Sensitive action allowed
```

---

## Risk Engine

Risk scoring combines context and behavior.

```mermaid
flowchart TD
    A[Input Signals] --> B[device known/trusted]
    A --> C[ip seen before]
    A --> D[user-agent seen before]
    A --> E[failed attempts]
    A --> F[recent recovery used]

    B --> G[Score Aggregation]
    C --> G
    D --> G
    E --> G
    F --> G

    G --> H{0-30}
    G --> I{31-70}
    G --> J{71-100}

    H --> K[LOW -> allow login]
    I --> L[MEDIUM -> step-up]
    J --> M[HIGH -> step-up / strict handling]
```

### Score Bands

| Risk Score | Level | Default Action |
|---|---|---|
| 0-30 | LOW | Issue session |
| 31-70 | MEDIUM | Step-up required |
| 71-100 | HIGH | Step-up required (strict) |

---

## Session Binding and PoP

Sensitive endpoints require **session proof** in headers:

- `X-Device-Id`
- `X-Session-Proof`
- `X-Session-Proof-Payload`

### Session Proof Validation Pipeline

```mermaid
flowchart TD
    A[Headers present] --> B[session_id + device_id match active session]
    B --> C[payload type/version checks]
    C --> D[method/path matches actual request]
    D --> E[body_hash matches canonical request body]
    E --> F[timestamp freshness <= 60s]
    F --> G[nonce single-use check]
    G --> H[device not revoked]
    H --> I[signature verify with device public key]
    I --> J[allow sensitive action]
```

### Why This Matters

If an attacker steals only the cookie but not the private key, sensitive routes fail.

---

## Replay Protection Model

```mermaid
flowchart LR
    R1[Challenge Replay] --> D1[One-time challenge status lock]
    R2[Session Proof Replay] --> D2[UsedNonce uniqueness]
    R3[Delayed Replay] --> D3[Timestamp skew enforcement]
    R4[Body Swap Replay] --> D4[Body hash binding]
```

Nonce data is stored in `UsedNonce` with TTL cleanup.

---

## Data Model

```mermaid
erDiagram
    User ||--o{ Device : owns
    User ||--o{ LoginChallenge : initiates
    User ||--o{ Session : has
    User ||--o{ RecoveryCode : has
    User ||--o{ KnownContext : accumulates
    User ||--o{ AuthEvent : emits

    Device {
      string id PK
      string userId
      string publicKey
      string publicKeyFingerprint
      bool trusted
      bool revoked
      datetime lastUsedAt
    }

    LoginChallenge {
      string id PK
      string userId
      string selectedDeviceId
      string challenge
      datetime expiresAt
      bool used
      string status
      int riskScore
    }

    Session {
      string id PK
      string userId
      string deviceId
      string keyFingerprint
      datetime expiresAt
      bool revoked
      string createdIp
      string userAgentHash
    }

    RecoveryCode {
      string id PK
      string userId
      string codeHash
      bool used
      datetime usedAt
    }

    UsedNonce {
      string id PK
      string nonce UNIQUE
      string purpose
      datetime expiresAt
    }
```

---

## Backend Modules

| Module | Responsibility |
|---|---|
| `AuthService` | register, login start/finish, step-up |
| `CryptoService` | challenge/nonce/hash/signature/timestamp verification |
| `RiskEngine` | context-aware risk decision |
| `SessionService` | session creation, cookie, revoke logic |
| `DeviceService` | register/list/revoke/trust device management |
| `RecoveryService` | recovery code generation, hashing, one-time use |
| `NonceService` | nonce replay prevention |
| `AuditService` | security event logging |
| `RateLimiterService` | in-memory abuse control abstraction |

---

## API Surface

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

### Debug (development only)

- `POST /debug/simulate-risk`
- `GET /debug/session`

---

## Frontend Pages

- `/register`
- `/login`
- `/step-up`
- `/dashboard`
- `/devices`
- `/security-activity`
- `/settings/security`

---

## Environment and Local Setup

### 1) Copy environment

```bash
cp .env.example .env
```

### 2) Install dependencies

```bash
npm install
```

### 3) Initialize local database

```bash
npm run db:migrate
```

### 4) Optional seed

```bash
npm run seed
```

### 5) Start API + Web

```bash
npm run dev
```

- API: `http://localhost:4000`
- Web: `http://localhost:5173`

---

## Testing

Run all backend security and integration tests:

```bash
npm test
```

### Current test categories

- crypto service validation
- risk engine behavior
- recovery code one-time semantics
- session proof validation (body hash, nonce, timestamp, path/method, revoked device)
- integration flow (register/login/step-up/sensitive-action proof)
- race condition regression tests for concurrent login/step-up

---

## Demo Scenarios

### Scenario 1: Normal registration + login

1. Register at `/register`
2. Save recovery codes
3. Login at `/login`
4. Reach `/dashboard` with low-risk context

### Scenario 2: Phishing resistance

1. Sign payload with wrong `origin`
2. Submit `/auth/login/finish`
3. Server rejects (`ORIGIN_NOT_ALLOWED`)

### Scenario 3: Stolen cookie simulation

1. Login normally
2. Call sensitive endpoint without proof headers
3. Request fails (`SESSION_PROOF_REQUIRED` / invalid)

### Scenario 4: Replay attack simulation

1. Send a valid signed sensitive request with nonce `N`
2. Re-send exact proof with same nonce `N`
3. Second request fails (`REPLAY_DETECTED`)

### Scenario 5: Lost-device-style recovery

1. Trigger high risk with debug endpoint
2. Login returns `STEP_UP_REQUIRED`
3. Submit one recovery code
4. Login succeeds
5. Reuse same code fails

### Scenario 6: Device revocation

### Scenario Coverage Map

```mermaid
flowchart LR
    S1[Scenario 1\\nNormal Login] --> C1[Challenge + Signature]
    S2[Scenario 2\\nPhishing Origin] --> C2[Origin Allowlist]
    S3[Scenario 3\\nStolen Cookie] --> C3[Session Proof Required]
    S4[Scenario 4\\nReplay] --> C4[Nonce Uniqueness]
    S5[Scenario 5\\nRecovery] --> C5[Step-up + One-time Code]
    S6[Scenario 6\\nRevocation] --> C6[Revoked Device Deny]
```

1. Revoke a device in `/devices`
2. Try login or PoP request from revoked device
3. Server rejects

---

## Security Controls Implemented

| Control | Implemented |
|---|---|
| Canonical JSON signing | Yes (`packages/shared`) |
| Origin allowlist | Yes (`ALLOWED_ORIGINS`) |
| 32-byte random challenge | Yes |
| Challenge expiry | Yes (2 minutes) |
| Atomic challenge lock | Yes |
| Device-bound signature verify | Yes |
| Session PoP bound to method/path/body | Yes |
| Nonce single-use replay guard | Yes |
| Timestamp skew guard | Yes (60 seconds) |
| Recovery code hashing | Yes |
| Recovery one-time atomic use | Yes |
| Audit logging | Yes |
| Basic rate limiting | Yes (in-memory) |

---

## Known Demo-Only Limitations

1. Local private key storage is not hardware-backed.
2. Local PIN abstraction is a UX consent layer only.
3. In-memory rate limit is not distributed.
4. Geo-IP and impossible travel checks are placeholders.
5. Debug endpoints exist for scenario simulation.

---

## Production Hardening Roadmap

### Phase 1: Authenticator hardening

- migrate to real WebAuthn/Passkeys
- leverage platform authenticators and attestation policy

### Phase 2: Transport and browser hardening

- mandatory HTTPS + HSTS
- hardened cookie policy
- CSP + anti-clickjacking + CSRF strategy

### Phase 3: Abuse and replay hardening at scale

- Redis for rate limits and nonce cache
- API gateway policies
- adaptive throttling by risk profile

### Phase 4: Detection and governance

- SIEM export for audit streams
- anomaly alerts for suspicious auth patterns
- regular threat modeling and external review

---

## Related Documentation

- Detailed security blueprint source file: [`docs/ADAPTIVE_CONTEXT_AUTH_SECURITY_BLUEPRINT.md`](docs/ADAPTIVE_CONTEXT_AUTH_SECURITY_BLUEPRINT.md)

---

## Full Security Blueprint (Merged Into README)

The complete blueprint below is embedded directly in this README for single-file review and sharing.

<details>
<summary><strong>Expand full blueprint (very detailed)</strong></summary>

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

</details>
