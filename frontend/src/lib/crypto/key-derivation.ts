import { toBase64 } from "./base64";

export async function derivePbkdf2Key(password: string, salt?: Uint8Array) {
  const usedSalt = salt ?? crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  const key = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: usedSalt,
      iterations: 600_000
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );

  return { key, saltB64: toBase64(usedSalt), iterations: 600_000 };
}
