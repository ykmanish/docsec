import crypto from "crypto";
import fs from "fs/promises";
import path from "path";

const baseDir = path.resolve("storage/blobs");

export async function storeEncryptedBlob(ownerId: string, encryptedBlobB64: string) {
  const ownerDir = path.join(baseDir, ownerId);
  await fs.mkdir(ownerDir, { recursive: true });

  const blobId = crypto.randomUUID();
  const blobPath = path.join(ownerDir, `${blobId}.bin`);
  const bytes = Buffer.from(encryptedBlobB64, "base64");
  const blobSha256 = crypto.createHash("sha256").update(bytes).digest("hex");

  await fs.writeFile(blobPath, bytes, { flag: "wx" });

  return { blobPath, blobSha256 };
}

export async function readEncryptedBlob(blobPath: string) {
  const data = await fs.readFile(blobPath);
  return data.toString("base64");
}
