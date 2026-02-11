"use client";

export default function SharePage({ params }: { params: { token: string } }) {
  return (
    <main style={{ padding: 24 }}>
      <h1>Shared encrypted file</h1>
      <p>Token: {params.token}</p>
      <p>Implement retrieval/decryption UX using your private key in-browser.</p>
    </main>
  );
}
