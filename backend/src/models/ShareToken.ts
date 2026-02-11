import { Schema, model, Types } from "mongoose";

const ShareTokenSchema = new Schema(
  {
    fileId: { type: Types.ObjectId, required: true, index: true },
    ownerId: { type: Types.ObjectId, required: true, index: true },
    tokenId: { type: String, required: true, unique: true },
    tokenHash: { type: String, required: true },
    expiresAt: { type: Date, required: true },
    maxDownloads: { type: Number, default: 1 },
    downloadCount: { type: Number, default: 0 },
    revokedAt: { type: Date }
  },
  { timestamps: true }
);

export const ShareTokenModel = model("ShareToken", ShareTokenSchema);
