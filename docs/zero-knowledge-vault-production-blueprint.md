# Zero-Knowledge Secure Document Vault — Production Blueprint

## 1) Complete System Architecture

### 1.1 Zero-Knowledge Security Model

A **zero-knowledge vault** means the backend stores only encrypted blobs and encrypted key material. The server:

- Authenticates users
- Authorizes operations
- Stores encrypted data and metadata
- Logs security events

…but **cannot decrypt document contents**, because plaintext document keys never leave the browser in usable form.

Core principles:

1. **Client-side encryption first**: files are encrypted in the browser before upload.
2. **Per-file DEK** (Data Encryption Key): each file gets a random AES-256 key.
3. **User-owned KEK/identity keys**: DEKs are encrypted (“wrapped”) with user key material.
4. **Server stores ciphertext only**: both file bytes and wrapped keys are opaque to backend.
5. **Independent integrity metadata**: hash and auth tags validate tamper attempts.

---

### 1.2 Encryption and Data Flow (Client → Server → Client)

#### Upload flow

1. User logs in and unlocks local cryptographic context (derived key from password + optional hardware factor).
2. Browser generates random file DEK (AES-GCM 256-bit) + IV.
3. Browser encrypts file bytes with DEK (`AES-GCM`):
   - Output: `ciphertext`, `iv`, `authTag` (part of GCM result)
4. Browser computes SHA-256 hash of plaintext (for user-side integrity reference) and optionally ciphertext hash for transport integrity analytics.
5. Browser wraps DEK with user public key (RSA-OAEP) or with a master key derived locally and wrapped by public key.
6. Browser uploads:
   - Encrypted blob
   - Wrapped DEK
   - Encryption metadata (`alg`, `iv`, `aadVersion`, `hashes`, `size`, MIME)
7. Express API validates JWT, rate limits request, stores blob on disk and metadata in MongoDB.
8. Audit event is recorded (`FILE_UPLOAD_SUCCESS`).

#### Download/decrypt flow

1. Client requests encrypted file metadata + blob pointer.
2. Server verifies authZ and returns encrypted blob + wrapped DEK.
3. Browser unwraps DEK using user private key (unlocked locally).
4. Browser decrypts ciphertext with DEK + IV.
5. Browser recomputes plaintext SHA-256 and compares to stored hash.
6. If valid, file is rendered/downloaded in browser; plaintext is never sent to backend.
7. Audit event recorded (`FILE_DOWNLOAD_SUCCESS`).

---

### 1.3 Key Generation and Management Flow

#### User onboarding

1. User registers with strong password.
2. Client generates asymmetric keypair (RSA-OAEP 3072 or 4096; optionally ECC for future optimization).
3. Client derives key-encryption key from password using Argon2id (preferred) or PBKDF2-HMAC-SHA-256 with high iteration count + per-user salt.
4. Private key is encrypted client-side with derived key.
5. Server stores:
   - Public key
   - Encrypted private key blob
   - KDF parameters (`salt`, `memory`, `iterations`, `parallelism`)

#### Login/unlock

1. User authenticates (JWT issuance).
2. Client fetches encrypted private key + KDF params.
3. Client derives unlock key from entered password.
4. Client decrypts private key in-memory only (never persisted plaintext).
5. Session memory hardening:
   - Auto-lock on timeout/tab close
   - Re-prompt on sensitive actions

#### Key rotation & recovery

- **Password change**: re-encrypt private key with new derived key (no need to re-encrypt all files if DEKs are wrapped by RSA public key).
- **Asymmetric rotation**:
  - Generate new keypair
  - Re-wrap active DEKs lazily (on file access) or in background job
- **Recovery model**:
  - Strict zero-knowledge means no server-side plaintext recovery
  - Optional recovery through user-held recovery codes, split key escrow, or enterprise HSM policy

---

### 1.4 Threat Model Analysis

#### Assets to protect

- Plaintext documents
- Private keys and derived unlock keys
- Sharing secrets/tokens
- Auth tokens (access/refresh)
- Audit trail integrity

#### Adversaries

1. External attacker (network/API abuse)
2. Compromised user account
3. Malicious insider/admin
4. Database/storage theft
5. XSS/CSRF/session hijacking attacker

#### Threats and mitigations

- **Database exfiltration** → attacker gets only encrypted blobs/wrapped keys; no plaintext without user secrets.
- **Storage compromise** → encrypted at object level + integrity checks.
- **Credential stuffing/brute force** → rate limits, IP/device throttling, lockout/backoff, 2FA.
- **JWT theft** → short-lived access tokens, rotating refresh tokens, jti tracking, token binding heuristics.
- **XSS** → strict CSP, output encoding, no dangerous HTML injection, Trusted Types (where possible).
- **CSRF** → SameSite cookies + anti-CSRF token for cookie-based flows.
- **Replay/share-link abuse** → signed one-time or limited-use tokens with strict TTL and revocation.
- **Malicious admin** → cannot decrypt data; can only control availability/metadata.
- **Tampering** → AES-GCM auth tag + SHA-256 verification + append-only audit logs.

#### Residual risks to document

- Endpoint compromise (infected browser/device) can expose decrypted data at runtime.
- Weak user passwords can still break local key protection without MFA.
- Supply-chain risk in client dependencies.

---

## 2) Recommended Folder Structure

```txt
zk-doc-vault/
  frontend/                      # Next.js app
    src/
      app/
        (auth)/login/page.tsx
        (auth)/register/page.tsx
        vault/page.tsx
        share/[token]/page.tsx
      components/
        vault/FileUploader.tsx
        vault/FileList.tsx
        security/SessionLock.tsx
      lib/
        crypto/
          key-derivation.ts
          keypair.ts
          encrypt-file.ts
          decrypt-file.ts
          hash.ts
          share.ts
        api/client.ts
        auth/token-store.ts
        validators/
      hooks/
      types/
    public/
    package.json
    next.config.js

  backend/                       # Express API
    src/
      config/
        env.ts
        db.ts
        cors.ts
        helmet.ts
      middleware/
        auth-jwt.ts
        rate-limit.ts
        brute-force.ts
        validate.ts
        audit-context.ts
      models/
        User.ts
        EncryptedFile.ts
        ShareToken.ts
        AuditLog.ts
      routes/
        auth.routes.ts
        files.routes.ts
        share.routes.ts
        audit.routes.ts
      controllers/
      services/
        token.service.ts
        storage.service.ts
        share.service.ts
        audit.service.ts
      utils/
        crypto-meta.ts
        signed-url.ts
        logger.ts
      jobs/
        purge-expired-shares.job.ts
        rotate-refresh-tokens.job.ts
      app.ts
      server.ts
    storage/
      blobs/                     # encrypted files only
    package.json

  docs/
    architecture.md
    threat-model.md
    api-spec.md
    incident-response.md

  docker-compose.yml
  README.md
```

---

## 3) MongoDB Schema Design

### 3.1 User Model

```ts
// backend/src/models/User.ts
{
  _id: ObjectId,
  email: string,                 // unique, normalized
  passwordHash: string,          // Argon2id for auth password verification
  passwordAlgo: "argon2id",

  publicKeyPem: string,          // RSA public key
  encryptedPrivateKey: string,   // private key encrypted client-side
  keyDerivation: {
    method: "argon2id" | "pbkdf2",
    saltB64: string,
    iterations?: number,
    memoryCost?: number,
    parallelism?: number,
    hash: "sha256"
  },

  mfa: {
    enabled: boolean,
    totpSecretEnc?: string,      // encrypted server-side (KMS/HSM-backed key)
    backupCodesHash?: string[]
  },

  refreshTokenFamily: [{
    tokenId: string,
    createdAt: Date,
    expiresAt: Date,
    revokedAt?: Date,
    replacedBy?: string,
    userAgent?: string,
    ip?: string
  }],

  security: {
    failedLoginCount: number,
    lockUntil?: Date,
    lastLoginAt?: Date,
    lastPasswordChangeAt?: Date
  },

  createdAt: Date,
  updatedAt: Date
}
```

### 3.2 Encrypted File Model

```ts
// backend/src/models/EncryptedFile.ts
{
  _id: ObjectId,
  ownerId: ObjectId,

  originalNameEnc?: string,      // optional encrypted filename metadata
  mimeType: string,
  sizeBytes: number,

  storage: {
    provider: "local",
    blobPath: string,            // path to encrypted blob
    blobSha256: string           // hash of ciphertext blob
  },

  encryption: {
    algorithm: "AES-256-GCM",
    ivB64: string,
    wrappedDekB64: string,       // DEK wrapped using owner's public key
    wrappedDekAlgo: "RSA-OAEP-256",
    aadVersion: string,
    plaintextSha256: string      // generated client-side
  },

  sharing: {
    isShareable: boolean,
    defaultExpiryMinutes?: number
  },

  deletedAt?: Date,
  createdAt: Date,
  updatedAt: Date
}
```

### 3.3 Sharing Token Model

```ts
// backend/src/models/ShareToken.ts
{
  _id: ObjectId,
  fileId: ObjectId,
  ownerId: ObjectId,

  tokenId: string,               // random identifier (jti-style)
  tokenHash: string,             // store hash, not raw token
  signatureAlgo: "HS512" | "EdDSA",

  encryptedDekForRecipient?: string, // if recipient-specific sharing
  constraints: {
    expiresAt: Date,
    maxDownloads: number,
    downloadCount: number,
    allowedIps?: string[],
    requirePassphrase?: boolean,
    passphraseHash?: string
  },

  revokedAt?: Date,
  createdAt: Date
}
```

### 3.4 Audit Log Model

```ts
// backend/src/models/AuditLog.ts
{
  _id: ObjectId,
  actor: {
    userId?: ObjectId,
    type: "user" | "system" | "admin",
    ip?: string,
    userAgent?: string
  },

  event: {
    type: string,                // LOGIN_SUCCESS, FILE_UPLOAD_SUCCESS, SHARE_CREATED, etc.
    severity: "INFO" | "WARN" | "CRITICAL",
    resourceType?: "user" | "file" | "share",
    resourceId?: ObjectId,
    status: "SUCCESS" | "FAILURE"
  },

  metadata: {
    requestId?: string,
    geo?: string,
    reason?: string,
    diff?: Record<string, unknown>
  },

  integrity: {
    previousLogHash?: string,    // hash chain for tamper evidence
    currentLogHash: string
  },

  createdAt: Date
}
```

---

## 4) Security Features to Implement (Production Checklist)

1. **AES-256-GCM client-side encryption** for file contents.
2. **RSA keypair per user** for DEK wrapping/unwrapping.
3. **Argon2id (preferred) or PBKDF2** for password-based key derivation.
4. **SHA-256 integrity checks** (plaintext hash + ciphertext hash where useful).
5. **Expiring signed share links** with revocation + download limits.
6. **Rate limiting** per route class (auth stricter than file routes).
7. **Helmet.js** hardened headers + strict CSP.
8. **CORS allowlist** by exact production origins only.
9. **Request validation** with Zod/Joi + strict schema enforcement.
10. **Brute-force protection** on login and token endpoints.
11. **JWT hardening**:
    - short access token TTL
    - rotating refresh tokens
    - jti + revocation store
12. **Optional TOTP 2FA** for privileged or all users.
13. **Secure secrets management** using environment vault/KMS.
14. **Audit logging** with tamper-evident hash chaining.
15. **Dependency/SCA scanning** and signed CI artifacts.

---

## 5) Step-by-Step Implementation Plan

### Phase 1: Foundations

1. Bootstrap monorepo (`frontend`, `backend`, `docs`).
2. Configure TypeScript strict mode and linting.
3. Setup MongoDB connection, env validation, centralized logging.
4. Add baseline Express security middleware (Helmet, CORS, body size limits).

### Phase 2: Authentication + Session Security

1. Implement register/login with Argon2id password hashing.
2. Implement JWT access/refresh flow with rotation and revocation.
3. Add brute-force protections and account lock policies.
4. Add optional TOTP enrollment/verification endpoints.

### Phase 3: Client Cryptography

1. Build browser crypto utilities for keypair generation and KDF.
2. Add private key encryption/decryption lifecycle.
3. Implement file encryption + integrity hashing + upload payload preparation.
4. Implement download + decryption + hash verification.

### Phase 4: File Storage + Metadata

1. Create upload/download APIs for encrypted blobs only.
2. Store encrypted blob in local storage path partitioned by tenant/user.
3. Persist metadata model with wrapped DEK and crypto parameters.
4. Add secure deletion strategy (soft delete + delayed physical purge).

### Phase 5: Sharing + Revocation

1. Implement share-token creation with expiry and constraints.
2. Implement token validation endpoint and download limits.
3. Add share revocation and share audit events.
4. Add recipient-specific sharing (optional advanced mode).

### Phase 6: Audit & Detection

1. Implement centralized audit service.
2. Hash-chain audit entries.
3. Add security dashboards (failed logins, unusual downloads).
4. Define incident response runbooks.

### Phase 7: Hardening & Production Readiness

1. Add CSP nonces, secure cookies, HSTS (behind TLS).
2. Add CI pipelines: SAST, dependency scanning, secret scanning.
3. Add backup/restore strategy for encrypted blobs + metadata consistency checks.
4. Run penetration test and threat-model review updates.

---

## 6) Key Code Snippets

### 6.1 Client-side file encryption (Web Crypto API)

```ts
// frontend/src/lib/crypto/encrypt-file.ts
export async function encryptFile(file: File, userPublicKey: CryptoKey) {
  const fileBuffer = await file.arrayBuffer();

  // 1) Generate per-file DEK
  const dek = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );

  // 2) Encrypt file bytes
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    dek,
    fileBuffer
  );

  // 3) Hash plaintext for integrity verification
  const plaintextHash = await crypto.subtle.digest("SHA-256", fileBuffer);

  // 4) Wrap DEK with user's RSA public key
  const wrappedDek = await crypto.subtle.wrapKey(
    "raw",
    dek,
    userPublicKey,
    { name: "RSA-OAEP" }
  );

  return {
    ciphertext,
    iv,
    wrappedDek,
    plaintextSha256: btoa(String.fromCharCode(...new Uint8Array(plaintextHash))),
  };
}
```

### 6.2 File upload API (Express)

```ts
// backend/src/routes/files.routes.ts
import { Router } from "express";
import { authJwt } from "../middleware/auth-jwt";
import { rateLimitFiles } from "../middleware/rate-limit";

const router = Router();

router.post("/upload", authJwt, rateLimitFiles, async (req, res, next) => {
  try {
    // expected body: encryptedBlob, ivB64, wrappedDekB64, plaintextSha256, metadata
    const { encryptedBlobB64, ivB64, wrappedDekB64, plaintextSha256, mimeType, sizeBytes } = req.body;

    // 1) validate strict schema (omitted here)
    // 2) persist encrypted blob to local storage
    // 3) persist metadata in MongoDB
    // 4) emit audit log

    return res.status(201).json({ message: "Encrypted file stored", success: true });
  } catch (err) {
    return next(err);
  }
});

export default router;
```

### 6.3 Client-side decryption logic

```ts
// frontend/src/lib/crypto/decrypt-file.ts
export async function decryptFile(params: {
  ciphertext: ArrayBuffer;
  iv: Uint8Array;
  wrappedDek: ArrayBuffer;
  userPrivateKey: CryptoKey;
  expectedPlaintextSha256: string;
}) {
  const { ciphertext, iv, wrappedDek, userPrivateKey, expectedPlaintextSha256 } = params;

  // 1) Unwrap file DEK
  const dek = await crypto.subtle.unwrapKey(
    "raw",
    wrappedDek,
    userPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  // 2) Decrypt
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, dek, ciphertext);

  // 3) Verify integrity
  const digest = await crypto.subtle.digest("SHA-256", plaintext);
  const digestB64 = btoa(String.fromCharCode(...new Uint8Array(digest)));
  if (digestB64 !== expectedPlaintextSha256) {
    throw new Error("Integrity verification failed");
  }

  return plaintext;
}
```

### 6.4 Shareable encrypted link logic

```ts
// backend/src/services/share.service.ts
import crypto from "crypto";

export function createShareToken(payload: {
  fileId: string;
  ownerId: string;
  expiresInSec: number;
  maxDownloads: number;
}) {
  const rawToken = crypto.randomBytes(32).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const expiresAt = new Date(Date.now() + payload.expiresInSec * 1000);

  // persist tokenHash + constraints in DB (not raw token)
  // return URL containing rawToken + tokenId reference
  return { rawToken, tokenHash, expiresAt };
}

export function validateShareToken(rawToken: string, storedHash: string) {
  const computed = crypto.createHash("sha256").update(rawToken).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(storedHash));
}
```

### 6.5 JWT auth middleware

```ts
// backend/src/middleware/auth-jwt.ts
import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";

export function authJwt(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Missing access token" });
  }

  const token = authHeader.slice(7);
  try {
    const decoded = jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
      sub: string;
      jti: string;
      type: "access";
    };

    // optional: verify jti not revoked in redis/db
    (req as any).user = { id: decoded.sub, jti: decoded.jti };
    return next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}
```

---

## 7) Professional Presentation Strategy

### 7.1 Cybersecurity academic submission

Frame as a secure-systems engineering artifact:

- Include formal threat model (STRIDE/LINDDUN mapping).
- Document trust boundaries and cryptographic assumptions.
- Provide attack simulations:
  - DB dump scenario
  - Rogue admin scenario
  - token replay attempts
- Provide measurable controls:
  - login throttle metrics
  - token TTL
  - cryptographic parameter table
- Add ethical and legal considerations (GDPR data minimization, key ownership).

### 7.2 Resume positioning

Use impact-focused bullets:

- “Designed and implemented zero-knowledge document vault with client-side AES-256-GCM encryption and per-file key wrapping (RSA-OAEP).”
- “Engineered JWT rotation, brute-force defense, and tamper-evident audit logs for production security posture.”
- “Built secure sharing model with expiring, constrained encrypted links and revocation.”
- “Authored threat model and security hardening roadmap aligned to OWASP ASVS.”

### 7.3 GitHub README structure

Recommended sections:

1. Problem statement
2. Zero-knowledge architecture diagram
3. Crypto design decisions and rationale
4. Setup and run instructions
5. Security controls checklist
6. API endpoints
7. Threat model summary
8. Limitations and roadmap
9. Demo flow GIF/screenshot + audit sample
10. Responsible disclosure policy

---

## 8) Real-World Enhancements

1. **Hardware-backed keys**: WebAuthn/FIDO2 resident credentials for key unlock and phishing-resistant MFA.
2. **HSM/KMS integration**: protect server-side signing keys, TOTP encryption keys, and audit-signing keys.
3. **Confidential computing**: isolate high-risk token/signing operations in TEEs.
4. **Post-quantum readiness**: hybrid key wrapping (RSA/ECC + PQ KEM pilot).
5. **Advanced anomaly detection**: UEBA-style signals for unusual access/download patterns.
6. **Immutable audit storage**: append-only WORM or external SIEM with signed log batches.
7. **DLP and malware scanning design**: scanning encrypted content is hard; use client-side scanning or policy-driven decrypt-in-quarantine workflow for enterprises.
8. **Tenant isolation**: per-tenant encryption context and storage partitions.
9. **Key transparency log**: detect unauthorized public key replacements.
10. **Disaster recovery drills**: metadata/blob consistency recovery and key availability testing.

---

## Production Notes

- Prefer **Argon2id** for password derivation and authentication hashes.
- Keep private keys in memory only for shortest feasible duration.
- Use TLS 1.2+ everywhere and HSTS in production.
- Enforce secure SDLC: code review, SAST/DAST, dependency pinning, and secret scanning.
- Treat frontend supply chain as part of the trusted computing base.
