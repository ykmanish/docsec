import crypto from "crypto";
import jwt from "jsonwebtoken";
import { env } from "../config/env.js";

export function generateTokenId() {
  return crypto.randomUUID();
}

export function signAccessToken(userId: string, jti: string) {
  return jwt.sign({ sub: userId, jti, type: "access" }, env.JWT_ACCESS_SECRET, { expiresIn: "15m" });
}

export function signRefreshToken(userId: string, jti: string) {
  return jwt.sign({ sub: userId, jti, type: "refresh" }, env.JWT_REFRESH_SECRET, { expiresIn: "7d" });
}
