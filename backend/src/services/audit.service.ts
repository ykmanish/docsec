import crypto from "crypto";
import { AuditLogModel } from "../models/AuditLog.js";

type AuditPayload = {
  actor: { userId?: string; type: "user" | "system" | "admin"; ip?: string; userAgent?: string };
  event: {
    type: string;
    severity?: "INFO" | "WARN" | "CRITICAL";
    status: "SUCCESS" | "FAILURE";
    resourceType?: string;
    resourceId?: string;
  };
  metadata?: Record<string, unknown>;
};

export async function writeAuditLog(payload: AuditPayload) {
  const previous = await AuditLogModel.findOne().sort({ createdAt: -1 }).lean();
  const previousLogHash = previous?.integrity?.currentLogHash;
  const currentLogHash = crypto
    .createHash("sha256")
    .update(JSON.stringify({ previousLogHash, payload }))
    .digest("hex");

  await AuditLogModel.create({
    actor: payload.actor,
    event: payload.event,
    metadata: payload.metadata,
    integrity: { previousLogHash, currentLogHash }
  });
}
