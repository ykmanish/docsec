import express from "express";
import { corsMiddleware } from "./config/cors.js";
import { helmetMiddleware } from "./config/helmet.js";
import authRoutes from "./routes/auth.routes.js";
import filesRoutes from "./routes/files.routes.js";
import shareRoutes from "./routes/share.routes.js";
import auditRoutes from "./routes/audit.routes.js";

export function createApp() {
  const app = express();

  app.use(helmetMiddleware);
  app.use(corsMiddleware);
  app.use(express.json({ limit: "25mb" }));

  app.get("/health", (_, res) => res.json({ ok: true }));
  app.use("/api/auth", authRoutes);
  app.use("/api/files", filesRoutes);
  app.use("/api/share", shareRoutes);
  app.use("/api/audit", auditRoutes);

  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    return res.status(500).json({ message: "Internal error", error: err.message });
  });

  return app;
}
