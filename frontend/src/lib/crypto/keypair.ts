import { fromBase64, toBase64 } from "./base64";

export async function generateRsaKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256"
    },
    true,
    ["wrapKey", "unwrapKey"]
  );

  const publicSpki = await crypto.subtle.exportKey("spki", keyPair.publicKey);
  const privatePkcs8 = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

  return {
    publicKeyB64: toBase64(publicSpki),
    privateKeyB64: toBase64(privatePkcs8)
  };
}

export async function importPublicKey(publicKeyB64: string) {
  return crypto.subtle.importKey(
    "spki",
    fromBase64(publicKeyB64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["wrapKey"]
  );
}

export async function importPrivateKey(privateKeyB64: string) {
  return crypto.subtle.importKey(
    "pkcs8",
    fromBase64(privateKeyB64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["unwrapKey"]
  );
}
