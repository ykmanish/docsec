import crypto from "crypto";

export function generateShareSecret() {
  const rawToken = crypto.randomBytes(32).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  return { rawToken, tokenHash };
}

export function isTokenMatch(rawToken: string, hash: string) {
  const computed = crypto.createHash("sha256").update(rawToken).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(hash));
}
