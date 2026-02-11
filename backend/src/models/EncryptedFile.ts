import { Schema, model, Types } from "mongoose";

const EncryptedFileSchema = new Schema(
  {
    ownerId: { type: Types.ObjectId, required: true, index: true },
    originalNameEnc: { type: String },
    mimeType: { type: String, required: true },
    sizeBytes: { type: Number, required: true },
    storage: {
      provider: { type: String, enum: ["local"], default: "local" },
      blobPath: { type: String, required: true },
      blobSha256: { type: String, required: true }
    },
    encryption: {
      algorithm: { type: String, enum: ["AES-256-GCM"], default: "AES-256-GCM" },
      ivB64: { type: String, required: true },
      wrappedDekB64: { type: String, required: true },
      wrappedDekAlgo: { type: String, default: "RSA-OAEP-256" },
      aadVersion: { type: String, default: "v1" },
      plaintextSha256: { type: String, required: true }
    },
    deletedAt: { type: Date }
  },
  { timestamps: true }
);

export const EncryptedFileModel = model("EncryptedFile", EncryptedFileSchema);
