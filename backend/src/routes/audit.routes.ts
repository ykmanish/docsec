import { Router } from "express";
import { authJwt, AuthenticatedRequest } from "../middleware/auth-jwt.js";
import { AuditLogModel } from "../models/AuditLog.js";

const router = Router();

router.get("/me", authJwt, async (req: AuthenticatedRequest, res) => {
  const logs = await AuditLogModel.find({ "actor.userId": req.user!.id })
    .sort({ createdAt: -1 })
    .limit(100)
    .lean();

  return res.json({ logs });
});

export default router;
