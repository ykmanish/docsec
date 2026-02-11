import cors from "cors";
import { corsOrigins } from "./env.js";

export const corsMiddleware = cors({
  origin(origin, cb) {
    if (!origin || corsOrigins.includes(origin)) {
      return cb(null, true);
    }
    return cb(new Error("CORS blocked"));
  },
  credentials: true,
  methods: ["GET", "POST", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"]
});
