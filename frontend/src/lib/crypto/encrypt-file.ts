import { toBase64 } from "./base64";

export async function encryptFile(file: File, userPublicKey: CryptoKey) {
  const fileBuffer = await file.arrayBuffer();
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const dek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);

  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, dek, fileBuffer);
  const wrappedDek = await crypto.subtle.wrapKey("raw", dek, userPublicKey, { name: "RSA-OAEP" });
  const plaintextHash = await crypto.subtle.digest("SHA-256", fileBuffer);

  return {
    encryptedBlobB64: toBase64(ciphertext),
    ivB64: toBase64(iv),
    wrappedDekB64: toBase64(wrappedDek),
    plaintextSha256: toBase64(plaintextHash),
    sizeBytes: file.size,
    mimeType: file.type || "application/octet-stream"
  };
}
