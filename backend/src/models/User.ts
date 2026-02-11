import { Schema, model } from "mongoose";

const RefreshTokenSchema = new Schema(
  {
    tokenId: { type: String, required: true },
    expiresAt: { type: Date, required: true },
    revokedAt: { type: Date },
    userAgent: { type: String },
    ip: { type: String }
  },
  { _id: false }
);

const UserSchema = new Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    passwordAlgo: { type: String, default: "argon2id" },
    publicKeyPem: { type: String, required: true },
    encryptedPrivateKey: { type: String, required: true },
    keyDerivation: {
      method: { type: String, enum: ["argon2id", "pbkdf2"], required: true },
      saltB64: { type: String, required: true },
      iterations: { type: Number },
      memoryCost: { type: Number },
      parallelism: { type: Number },
      hash: { type: String, default: "sha256" }
    },
    mfa: {
      enabled: { type: Boolean, default: false },
      totpSecretEnc: { type: String }
    },
    refreshTokenFamily: { type: [RefreshTokenSchema], default: [] },
    security: {
      failedLoginCount: { type: Number, default: 0 },
      lockUntil: { type: Date },
      lastLoginAt: { type: Date }
    }
  },
  { timestamps: true }
);

export const UserModel = model("User", UserSchema);
