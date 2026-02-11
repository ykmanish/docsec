import { fromBase64, toBase64 } from "./base64";

export async function decryptFile(params: {
  encryptedBlobB64: string;
  ivB64: string;
  wrappedDekB64: string;
  expectedPlaintextSha256: string;
  userPrivateKey: CryptoKey;
}) {
  const cipher = fromBase64(params.encryptedBlobB64);
  const iv = fromBase64(params.ivB64);
  const wrappedDek = fromBase64(params.wrappedDekB64);

  const dek = await crypto.subtle.unwrapKey(
    "raw",
    wrappedDek,
    params.userPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, dek, cipher);
  const digest = await crypto.subtle.digest("SHA-256", plaintext);

  if (toBase64(digest) !== params.expectedPlaintextSha256) {
    throw new Error("Integrity check failed");
  }

  return new Blob([plaintext]);
}
