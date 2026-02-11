import { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { env } from "../config/env.js";

export type AuthenticatedRequest = Request & { user?: { id: string; jti: string } };

export function authJwt(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Missing access token" });
  }

  const token = authHeader.slice("Bearer ".length);

  try {
    const decoded = jwt.verify(token, env.JWT_ACCESS_SECRET) as {
      sub: string;
      jti: string;
      type: "access";
    };
    req.user = { id: decoded.sub, jti: decoded.jti };
    return next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}
