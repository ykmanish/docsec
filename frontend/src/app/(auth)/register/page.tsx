"use client";

import { FormEvent, useState } from "react";
import { apiFetch } from "@/lib/api/client";
import { generateRsaKeyPair } from "@/lib/crypto/keypair";
import { derivePbkdf2Key } from "@/lib/crypto/key-derivation";

export default function RegisterPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState("");

  async function onSubmit(e: FormEvent) {
    e.preventDefault();

    const { publicKeyB64, privateKeyB64 } = await generateRsaKeyPair();
    const { saltB64, iterations } = await derivePbkdf2Key(password);

    await apiFetch("/auth/register", {
      method: "POST",
      body: JSON.stringify({
        email,
        password,
        publicKeyPem: publicKeyB64,
        encryptedPrivateKey: privateKeyB64,
        keyDerivation: {
          method: "pbkdf2",
          saltB64,
          iterations,
          hash: "sha256"
        }
      })
    });

    setStatus("Registration complete. You can now log in.");
  }

  return (
    <main style={{ padding: 24 }}>
      <h1>Register</h1>
      <form onSubmit={onSubmit}>
        <input placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} />
        <input placeholder="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        <button type="submit">Create account</button>
      </form>
      <p>{status}</p>
    </main>
  );
}
