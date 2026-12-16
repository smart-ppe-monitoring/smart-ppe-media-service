import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import cookieParser from "cookie-parser";
import {
  errorMiddleware,
  notFoundMiddleware,
} from "./middlewares/error.middleware";
import fileRoute, { fileInternalRouter } from "./modules/files/file.route";
import {
  rateLimitMiddleware,
  internalRateLimitMiddleware,
} from "./middlewares/rate-limit.middleware";
import {
  requestIdMiddleware,
  requireGatewayOrigin,
} from "./middlewares/request-id.middleware";
import { envConfig } from "./config/env.config";
import { buildOpenApiSpec } from "./config/openapi/openapi.registry";
import { registerFileOpenApi } from "./modules/files/file.openapi";
import { prisma } from "./database/prisma.client";
import { r2Service } from "./common/services/r2.service";

// Khởi tạo các định nghĩa OpenAPI
registerFileOpenApi();

// SEC-45: Đảm bảo JSON.stringify tuần tự hóa an toàn kiểu dữ liệu BigInt sang số nguyên chuẩn
if (typeof (BigInt.prototype as any).toJSON !== "function") {
  (BigInt.prototype as any).toJSON = function () {
    return Number(this);
  };
}

/**
 * Express Application cho Media & File Storage Microservice (Phase 6: Second Satellite Service)
 *
 * Đảm nhiệm:
 * - REST API cho File & Media domain (/api/v1/files/*)
 * - Xử lý presigned upload/download URLs với Cloudflare R2 / S3
 * - Tối ưu hóa, resize, crop và chuyển đổi định dạng ảnh bằng Sharp (WebP, AVIF, JPEG, PNG)
 * - Quét dọn tệp tin rác mồ côi (orphan & unconfirmed files cleanup)
 * - Health check cho API Gateway (Traefik) load balancer
 */
const mediaApp = express();

mediaApp.set("trust proxy", envConfig.trustProxy);

// 1. Distributed Tracing & Security Headers
mediaApp.use(requestIdMiddleware);
mediaApp.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'none'"],
        styleSrc: ["'none'"],
        imgSrc: ["'self'", "data:", "blob:"],
        frameAncestors: ["'none'"],
      },
    },
    // SEC-53: Restrict Cross-Origin Resource Policy to same-origin (camera-videos private dùng presigned URL trực tiếp từ MinIO)
    crossOriginResourcePolicy: { policy: "same-origin" },
  }),
);

// 2. CORS Handling
const corsOptions: cors.CorsOptions = {
  origin: (origin, callback) => {
    const allowed = envConfig.cors.allowedOrigins.map((o) =>
      o.replace(/\/+$/, ""),
    );
    if (!origin) {
      callback(null, true);
      return;
    }
    const cleanOrigin = origin.replace(/\/+$/, "");
    if (allowed.includes("*")) {
      if (envConfig.nodeEnv !== "production") {
        callback(null, true);
        return;
      }
      console.error(
        "[CORS] CORS_ALLOWED_ORIGINS=* is not permitted in production.",
      );
      callback(null, false);
      return;
    }
    if (allowed.includes(cleanOrigin)) {
      callback(null, true);
    } else {
      callback(null, false);
    }
  },
  credentials: true,
};
mediaApp.use(cors(corsOptions));
morgan.token("sanitized-url", (req: express.Request) => {
  const raw = req.originalUrl || req.url || "/";
  const qIdx = raw.indexOf("?");
  if (qIdx === -1) return raw;
  const pathname = raw.slice(0, qIdx);
  const params = new URLSearchParams(raw.slice(qIdx + 1));
  for (const key of [
    "token",
    "ticket",
    "access_token",
    "sig",
    "X-Amz-Signature",
    "X-Amz-Credential",
    "X-Amz-Security-Token",
  ]) {
    if (params.has(key)) params.set(key, "[REDACTED]");
  }
  return `${pathname}?${params.toString()}`;
});
mediaApp.use(
  morgan(
    envConfig.nodeEnv === "production"
      ? ':remote-addr - :remote-user [:date[clf]] ":method :sanitized-url HTTP/:http-version" :status :res[content-length] ":referrer" ":user-agent"'
      : ":method :sanitized-url :status :response-time ms - :res[content-length]",
  ),
);
// SEC-44: Restrict global body parsers to 100kb to prevent V8 Event Loop starvation and JSON ReDoS.
// Direct file uploads stream via Multer multipart or direct S3/R2 presigned URLs.
mediaApp.use(express.json({ limit: "100kb" }));
mediaApp.use(express.urlencoded({ extended: true, limit: "100kb" }));
mediaApp.use(cookieParser());

// 3. Health check endpoints cho Traefik Gateway & Monitoring
const HEALTH_CACHE_TTL_MS = 5000;
let cachedHealth: {
  dbHealthy: boolean;
  storageHealthy: boolean;
  expiresAt: number;
} | null = null;

const healthHandler = async (_req: express.Request, res: express.Response) => {
  const now = Date.now();
  let dbHealthy: boolean;
  let storageHealthy: boolean;

  if (
    envConfig.nodeEnv !== "test" &&
    cachedHealth &&
    now < cachedHealth.expiresAt
  ) {
    dbHealthy = cachedHealth.dbHealthy;
    storageHealthy = cachedHealth.storageHealthy;
  } else {
    dbHealthy = false;
    try {
      await prisma.$queryRaw`SELECT 1`;
      dbHealthy = true;
    } catch {
      dbHealthy = false;
    }
    storageHealthy = await r2Service.checkStorageHealth().catch(() => false);
    cachedHealth = {
      dbHealthy,
      storageHealthy,
      expiresAt: now + HEALTH_CACHE_TTL_MS,
    };
  }

  const ok = dbHealthy && storageHealthy;

  res.status(ok ? 200 : 503).json({
    status: ok ? "ok" : "degraded",
    service: "media-service",
    checks: {
      database: dbHealthy ? "up" : "down",
      storage: storageHealthy ? "up" : "down",
    },
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
};

mediaApp.get("/health", healthHandler);
mediaApp.get("/health/live", (_req, res) =>
  res.status(200).json({ status: "ok", service: "media-service" }),
);
mediaApp.get("/api/v1/files/health", healthHandler);
mediaApp.get("/files/health", healthHandler);

// 3.1 OpenAPI Specification Endpoint (Chỉ mở trên dev/staging, ẩn trên production)
if (envConfig.nodeEnv !== "production") {
  mediaApp.get("/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
  mediaApp.get("/api/v1/files/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
}

// 4. Mount File & Media Routes (dual-mount hỗ trợ cả prefix /api/v1/files và /files)
// Internal M2M routes bypass requireGatewayOrigin (fail-closed via requireInternalServiceToken + Traefik block)
mediaApp.use(
  "/api/v1/files/internal",
  internalRateLimitMiddleware,
  fileInternalRouter,
);
mediaApp.use(
  "/files/internal",
  internalRateLimitMiddleware,
  fileInternalRouter,
);

// SEC-09: Mount requireGatewayOrigin để bảo vệ endpoints khỏi bypass API Gateway
mediaApp.use(
  "/api/v1/files",
  requireGatewayOrigin,
  rateLimitMiddleware,
  fileRoute,
);
mediaApp.use(
  "/files",
  requireGatewayOrigin,
  rateLimitMiddleware,
  fileRoute,
);

// 5. Error handling middlewares
mediaApp.use(notFoundMiddleware);
mediaApp.use(errorMiddleware);

export default mediaApp;
