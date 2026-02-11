import { Router } from "express";
import { z } from "zod";
import { authJwt, AuthenticatedRequest } from "../middleware/auth-jwt.js";
import { filesRateLimit } from "../middleware/rate-limit.js";
import { validateBody } from "../middleware/validate.js";
import { EncryptedFileModel } from "../models/EncryptedFile.js";
import { writeAuditLog } from "../services/audit.service.js";
import { readEncryptedBlob, storeEncryptedBlob } from "../services/storage.service.js";

const uploadSchema = z.object({
  encryptedBlobB64: z.string().min(1),
  ivB64: z.string().min(1),
  wrappedDekB64: z.string().min(1),
  plaintextSha256: z.string().min(1),
  mimeType: z.string().min(1),
  sizeBytes: z.number().int().positive(),
  originalNameEnc: z.string().optional()
});

const router = Router();

router.post("/upload", authJwt, filesRateLimit, validateBody(uploadSchema), async (req: AuthenticatedRequest, res) => {
  const { encryptedBlobB64, ivB64, wrappedDekB64, plaintextSha256, mimeType, sizeBytes, originalNameEnc } = req.body;
  const ownerId = req.user!.id;

  const storage = await storeEncryptedBlob(ownerId, encryptedBlobB64);
  const fileDoc = await EncryptedFileModel.create({
    ownerId,
    originalNameEnc,
    mimeType,
    sizeBytes,
    storage,
    encryption: {
      ivB64,
      wrappedDekB64,
      plaintextSha256
    }
  });

  await writeAuditLog({
    actor: { type: "user", userId: ownerId, ip: req.ip, userAgent: req.get("user-agent") },
    event: { type: "FILE_UPLOAD", status: "SUCCESS", resourceType: "file", resourceId: String(fileDoc._id) }
  });

  return res.status(201).json({ fileId: fileDoc._id });
});

router.get("/:id", authJwt, filesRateLimit, async (req: AuthenticatedRequest, res) => {
  const file = await EncryptedFileModel.findOne({ _id: req.params.id, ownerId: req.user!.id }).lean();
  if (!file || file.deletedAt) {
    return res.status(404).json({ message: "File not found" });
  }

  const encryptedBlobB64 = await readEncryptedBlob(file.storage.blobPath);
  return res.json({
    encryptedBlobB64,
    metadata: {
      id: file._id,
      ivB64: file.encryption.ivB64,
      wrappedDekB64: file.encryption.wrappedDekB64,
      plaintextSha256: file.encryption.plaintextSha256,
      mimeType: file.mimeType,
      sizeBytes: file.sizeBytes
    }
  });
});

export default router;
