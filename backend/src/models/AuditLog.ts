import { Schema, model, Types } from "mongoose";

const AuditLogSchema = new Schema(
  {
    actor: {
      userId: { type: Types.ObjectId },
      type: { type: String, enum: ["user", "system", "admin"], required: true },
      ip: { type: String },
      userAgent: { type: String }
    },
    event: {
      type: { type: String, required: true },
      severity: { type: String, enum: ["INFO", "WARN", "CRITICAL"], default: "INFO" },
      status: { type: String, enum: ["SUCCESS", "FAILURE"], required: true },
      resourceType: { type: String },
      resourceId: { type: Types.ObjectId }
    },
    metadata: { type: Schema.Types.Mixed },
    integrity: {
      previousLogHash: { type: String },
      currentLogHash: { type: String, required: true }
    }
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);

export const AuditLogModel = model("AuditLog", AuditLogSchema);
