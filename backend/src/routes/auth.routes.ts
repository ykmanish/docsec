import { Router } from "express";
import { z } from "zod";
import { authRateLimit } from "../middleware/rate-limit.js";
import { validateBody } from "../middleware/validate.js";
import { UserModel } from "../models/User.js";
import { writeAuditLog } from "../services/audit.service.js";
import { generateTokenId, signAccessToken, signRefreshToken } from "../services/token.service.js";
import { hashPassword, verifyPassword } from "../utils/password.js";

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(12),
  publicKeyPem: z.string().min(1),
  encryptedPrivateKey: z.string().min(1),
  keyDerivation: z.object({
    method: z.enum(["argon2id", "pbkdf2"]),
    saltB64: z.string().min(1),
    iterations: z.number().optional(),
    memoryCost: z.number().optional(),
    parallelism: z.number().optional(),
    hash: z.literal("sha256")
  })
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1)
});

const router = Router();

router.post("/register", authRateLimit, validateBody(registerSchema), async (req, res) => {
  const { email, password, publicKeyPem, encryptedPrivateKey, keyDerivation } = req.body;
  const existing = await UserModel.findOne({ email }).lean();
  if (existing) {
    return res.status(409).json({ message: "Email already in use" });
  }

  const user = await UserModel.create({
    email,
    passwordHash: hashPassword(password),
    publicKeyPem,
    encryptedPrivateKey,
    keyDerivation
  });

  await writeAuditLog({
    actor: { type: "user", userId: String(user._id), ip: req.ip, userAgent: req.get("user-agent") },
    event: { type: "REGISTER", status: "SUCCESS" }
  });

  return res.status(201).json({ message: "Registered" });
});

router.post("/login", authRateLimit, validateBody(loginSchema), async (req, res) => {
  const { email, password } = req.body;
  const user = await UserModel.findOne({ email });

  if (!user || !verifyPassword(password, user.passwordHash)) {
    await writeAuditLog({
      actor: { type: "system", ip: req.ip, userAgent: req.get("user-agent") },
      event: { type: "LOGIN", status: "FAILURE", severity: "WARN" },
      metadata: { email }
    });
    return res.status(401).json({ message: "Invalid credentials" });
  }

  const jti = generateTokenId();
  const accessToken = signAccessToken(String(user._id), jti);
  const refreshToken = signRefreshToken(String(user._id), generateTokenId());

  user.security.lastLoginAt = new Date();
  user.refreshTokenFamily.push({
    tokenId: jti,
    expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    ip: req.ip,
    userAgent: req.get("user-agent")
  });
  await user.save();

  await writeAuditLog({
    actor: { type: "user", userId: String(user._id), ip: req.ip, userAgent: req.get("user-agent") },
    event: { type: "LOGIN", status: "SUCCESS" }
  });

  return res.json({
    accessToken,
    refreshToken,
    user: {
      id: user._id,
      email: user.email,
      publicKeyPem: user.publicKeyPem,
      encryptedPrivateKey: user.encryptedPrivateKey,
      keyDerivation: user.keyDerivation
    }
  });
});

export default router;
