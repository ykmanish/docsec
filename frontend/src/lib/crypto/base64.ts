export function toBase64(bytes: ArrayBuffer | Uint8Array): string {
  const uint8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let str = "";
  for (const byte of uint8) str += String.fromCharCode(byte);
  return btoa(str);
}

export function fromBase64(base64: string): Uint8Array {
  const str = atob(base64);
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) out[i] = str.charCodeAt(i);
  return out;
}
