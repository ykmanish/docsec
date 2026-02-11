import crypto from "crypto";
import { Router } from "express";
import { z } from "zod";
import { authJwt, AuthenticatedRequest } from "../middleware/auth-jwt.js";
import { validateBody } from "../middleware/validate.js";
import { EncryptedFileModel } from "../models/EncryptedFile.js";
import { ShareTokenModel } from "../models/ShareToken.js";
import { generateShareSecret, isTokenMatch } from "../services/share.service.js";

const createShareSchema = z.object({
  fileId: z.string().min(1),
  expiresInSec: z.number().int().positive().max(7 * 24 * 60 * 60),
  maxDownloads: z.number().int().positive().max(100).default(1)
});

const router = Router();

router.post("/create", authJwt, validateBody(createShareSchema), async (req: AuthenticatedRequest, res) => {
  const { fileId, expiresInSec, maxDownloads } = req.body;
  const file = await EncryptedFileModel.findOne({ _id: fileId, ownerId: req.user!.id }).lean();
  if (!file) {
    return res.status(404).json({ message: "File not found" });
  }

  const { rawToken, tokenHash } = generateShareSecret();
  const tokenId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + expiresInSec * 1000);

  await ShareTokenModel.create({
    fileId,
    ownerId: req.user!.id,
    tokenId,
    tokenHash,
    expiresAt,
    maxDownloads
  });

  return res.status(201).json({ shareUrl: `/share/${tokenId}.${rawToken}`, expiresAt });
});

router.get("/:token", async (req, res) => {
  const [tokenId, rawToken] = req.params.token.split(".");
  if (!tokenId || !rawToken) {
    return res.status(400).json({ message: "Invalid share token format" });
  }

  const share = await ShareTokenModel.findOne({ tokenId });
  if (!share || share.revokedAt || share.expiresAt.getTime() < Date.now()) {
    return res.status(404).json({ message: "Share link invalid or expired" });
  }

  if (share.downloadCount >= share.maxDownloads) {
    return res.status(410).json({ message: "Share download limit reached" });
  }

  if (!isTokenMatch(rawToken, share.tokenHash)) {
    return res.status(401).json({ message: "Share token invalid" });
  }

  share.downloadCount += 1;
  await share.save();

  const file = await EncryptedFileModel.findById(share.fileId).lean();
  if (!file) {
    return res.status(404).json({ message: "File not found" });
  }

  return res.json({
    fileId: String(file._id),
    ivB64: file.encryption.ivB64,
    wrappedDekB64: file.encryption.wrappedDekB64,
    plaintextSha256: file.encryption.plaintextSha256,
    mimeType: file.mimeType,
    blobPath: file.storage.blobPath
  });
});

export default router;
