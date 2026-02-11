# Zero-Knowledge Secure Document Vault

Production-oriented starter implementation for a zero-knowledge encrypted document vault:

- Client-side AES-256-GCM file encryption (Web Crypto)
- Per-user RSA key pairs and wrapped DEKs
- Express + MongoDB backend stores encrypted blobs/metadata only
- JWT access + refresh token auth model
- Share token flow with expiry/download limits
- Tamper-evident audit log chaining

## Structure

- `frontend/` Next.js app with crypto utilities and basic auth/vault pages
- `backend/` Express API with security middleware, routes, models, and encrypted blob storage
- `docs/` architecture blueprint and implementation guidance

## Backend quick start

```bash
cd backend
npm install
cp .env.example .env
npm run dev
```

Create `.env` with:

```env
NODE_ENV=development
PORT=4000
MONGODB_URI=mongodb://localhost:27017/docsec
JWT_ACCESS_SECRET=replace-with-32+-char-secret
JWT_REFRESH_SECRET=replace-with-32+-char-secret
CORS_ORIGINS=http://localhost:3000
```

## Frontend quick start

```bash
cd frontend
npm install
npm run dev
```

Set `NEXT_PUBLIC_API_URL=http://localhost:4000/api`.

## Security notes

This is a hardened starter, not a final audited product. Before production:

- Replace PBKDF2 registration helper with Argon2id in-browser flow or secure alternative strategy.
- Add secure private-key encryption-at-rest logic in client (password-derived wrapping).
- Move refresh-token revocation to Redis and implement rotation checks on every refresh.
- Add SIEM forwarding, full CSP nonce strategy, and end-to-end security testing.
