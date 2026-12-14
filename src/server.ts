import cors from "cors";
import express, { NextFunction, Request, Response } from "express";
import helmet from "helmet";
import { config } from "./config";
import apiRouter from "./routes/api";

export function createApp() {
  const app = express();

  app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) return callback(null, true);
        if (config.allowedOrigins.includes("*")) return callback(null, true);
        if (config.allowedOrigins.includes(origin)) return callback(null, true);
        return callback(new Error(`Origin ${origin} not allowed by CORS`));
      },
      credentials: true,
    })
  );

  app.use(express.json({ limit: "25mb" }));
  app.use(express.urlencoded({ extended: true, limit: "25mb" }));

  app.get("/", (_req: Request, res: Response) => {
    res.json({
      name: "GrowHaz Blockchain Relayer & Enterprise Trust API",
      status: "running",
      network: config.chainNetwork,
      health: "/api/health",
      pricing: "/api/v1/pricing",
    });
  });

  app.use(apiRouter);

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : "Internal server error";
    const status = message.includes("CORS") ? 403 : 500;
    res.status(status).json({ error: message });
  });

  return app;
}

if (require.main === module) {
  const app = createApp();
  app.listen(config.port, () => {
    console.log(`GrowHaz Blockchain Backend listening on port ${config.port}`);
    console.log(`Network: ${config.chainNetwork} | Explorer: ${config.chainExplorerUrl}`);
  });
}
