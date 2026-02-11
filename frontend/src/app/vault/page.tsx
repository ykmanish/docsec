"use client";

import { ChangeEvent, useState } from "react";
import { apiFetch } from "@/lib/api/client";
import { encryptFile } from "@/lib/crypto/encrypt-file";
import { getAccessToken } from "@/lib/auth/token-store";
import { importPublicKey } from "@/lib/crypto/keypair";

export default function VaultPage() {
  const [status, setStatus] = useState("");

  async function onFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;

    const publicKeyB64 = prompt("Paste your account public key (Base64 SPKI):");
    if (!publicKeyB64) return;

    const publicKey = await importPublicKey(publicKeyB64);
    const payload = await encryptFile(file, publicKey);
    const token = getAccessToken();

    await apiFetch("/files/upload", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: JSON.stringify(payload)
    });

    setStatus("Encrypted upload successful.");
  }

  return (
    <main style={{ padding: 24 }}>
      <h1>Your Vault</h1>
      <input type="file" onChange={onFileChange} />
      <p>{status}</p>
    </main>
  );
}
