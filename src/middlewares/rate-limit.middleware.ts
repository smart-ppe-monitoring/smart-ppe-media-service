import { Request, Response, NextFunction } from "express";
import IORedis from "ioredis";
import { ERROR_CODE } from "../common/errors/error-code";
import { envConfig } from "../config/env.config";

export interface RateLimitOptions {
  windowMs?: number;
  maxRequests?: number;
  message?: string;
  keyGenerator?: (req: Request) => string;
  redisClient?: IORedis;
}

let sharedRedisClient: IORedis | null = null;
let isRedisConnected = false;

export function getSharedRateLimitRedisClient(): IORedis | null {
  // Tuyệt đối không mở kết nối Redis trong test hoặc khi Redis bị tắt
  if (
    process.env.NODE_ENV === "test" ||
    Boolean(process.env.NODE_TEST_CONTEXT) ||
    process.env.npm_lifecycle_event === "test" ||
    !envConfig.redis.enabled
  ) {
    return null;
  }
  if (!sharedRedisClient) {
    sharedRedisClient = new IORedis({
      host: envConfig.redis.host,
      port: envConfig.redis.port,
      password: envConfig.redis.password,
      lazyConnect: true,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      retryStrategy: (times) => Math.min(times * 500, 10000),
    });

    sharedRedisClient.on("ready", () => {
      isRedisConnected = true;
    });
    sharedRedisClient.on("close", () => {
      isRedisConnected = false;
    });
    sharedRedisClient.on("end", () => {
      isRedisConnected = false;
    });
    sharedRedisClient.on("error", () => {
      isRedisConnected = false;
    });
    sharedRedisClient.connect().catch(() => {
      isRedisConnected = false;
    });
  }
  return isRedisConnected ? sharedRedisClient : null;
}

export async function closeSharedRateLimitRedisClient(): Promise<void> {
  if (!sharedRedisClient) return;
  const client = sharedRedisClient;
  sharedRedisClient = null;
  isRedisConnected = false;
  try {
    if (typeof client.quit === "function") {
      await client.quit();
    } else if (typeof client.disconnect === "function") {
      client.disconnect();
    }
  } catch {
    // Ignore close errors during shutdown
  }
}

/**
 * Chuẩn hóa route prefix để chống chia tách rate limit buckets (SEC-25).
 * Các route dual-mount như /api/v1/files và /files chia sẻ chung bucket "/api/v1/files",
 * ngăn chặn kẻ tấn công gọi xen kẽ giữa hai tiền tố để tiêu thụ x2 hạn mức yêu cầu.
 */
export function normalizeRateLimitPrefix(req: Request): string {
  const prefix =
    req.baseUrl ||
    (req.originalUrl ? req.originalUrl.split("?")[0] : "") ||
    req.path ||
    "";
  if (prefix.startsWith("/files") || prefix.startsWith("/api/v1/files")) {
    return "/api/v1/files";
  }
  return prefix;
}

/**
 * Factory tạo Rate Limiter Middleware hỗ trợ Redis phân tán (cho cluster/multi-pod)
 * và tự động fallback về in-memory sliding-window nếu Redis chưa sẵn sàng.
 * Trả về HTTP headers chuẩn RFC 6585 (Retry-After, X-RateLimit-*).
 */
export function createRateLimiter(options: RateLimitOptions = {}) {
  const windowMs = options.windowMs ?? envConfig.rateLimit.windowMs;
  const maxRequests = options.maxRequests ?? envConfig.rateLimit.maxRequests;
  const message =
    options.message ?? "Too many requests, please try again later";
  const requestCounts = new Map<string, { count: number; resetAt: number }>();

  // Dọn dẹp định kỳ các record in-memory đã hết hạn để ngăn ngừa rò rỉ bộ nhớ
  const cleanupTimer = setInterval(
    () => {
      const now = Date.now();
      for (const [key, record] of requestCounts.entries()) {
        if (now > record.resetAt) {
          requestCounts.delete(key);
        }
      }
    },
    5 * 60 * 1000,
  );
  cleanupTimer.unref();

  return (
    req: Request,
    res: Response,
    next: NextFunction,
  ): void | Promise<void> => {
    const clientIp = req.ip || req.socket.remoteAddress || "unknown";
    const routePrefix = normalizeRateLimitPrefix(req);
    const key = options.keyGenerator
      ? options.keyGenerator(req)
      : `${clientIp}:${routePrefix}`;
    const now = Date.now();

    // 1. Nếu không có Redis (môi trường test hoặc Redis tắt), thực thi hoàn toàn đồng bộ
    const redis = options.redisClient ?? getSharedRateLimitRedisClient();
    if (!redis) {
      const record = requestCounts.get(key);
      if (!record || now > record.resetAt) {
        if (requestCounts.size >= 50_000) {
          for (const [k, v] of requestCounts.entries()) {
            if (now > v.resetAt) requestCounts.delete(k);
          }
          if (requestCounts.size >= 50_000) {
            const firstKey = requestCounts.keys().next().value;
            if (firstKey !== undefined) requestCounts.delete(firstKey);
          }
        }
        const resetAt = now + windowMs;
        requestCounts.set(key, { count: 1, resetAt });

        res.setHeader("X-RateLimit-Limit", maxRequests);
        res.setHeader("X-RateLimit-Remaining", Math.max(0, maxRequests - 1));
        res.setHeader("X-RateLimit-Reset", Math.ceil(resetAt / 1000));

        next();
        return;
      }

      record.count += 1;
      const remaining = Math.max(0, maxRequests - record.count);
      const resetTimeSeconds = Math.ceil(record.resetAt / 1000);

      res.setHeader("X-RateLimit-Limit", maxRequests);
      res.setHeader("X-RateLimit-Remaining", remaining);
      res.setHeader("X-RateLimit-Reset", resetTimeSeconds);

      if (record.count > maxRequests) {
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((record.resetAt - now) / 1000),
        );
        res.setHeader("Retry-After", retryAfterSeconds);
        res.status(429).json({
          success: false,
          message,
          code: ERROR_CODE.RATE_LIMIT_EXCEEDED,
        });
        return;
      }

      next();
      return;
    }

    // 2. Thử nghiệm rate limit phân tán qua Redis bất đồng bộ
    return (async () => {
      try {
        const redisKey = `ratelimit:${key}`;
        const results = await redis
          .multi()
          .incr(redisKey)
          .pttl(redisKey)
          .exec();

        if (
          results &&
          results[0] &&
          !results[0][0] &&
          results[1] &&
          !results[1][0]
        ) {
          const count = results[0][1] as number;
          let pttl = results[1][1] as number;

          if (count === 1 || pttl < 0) {
            await redis.pexpire(redisKey, windowMs);
            pttl = windowMs;
          }

          const resetAt = now + Math.max(0, pttl);
          const remaining = Math.max(0, maxRequests - count);

          res.setHeader("X-RateLimit-Limit", maxRequests);
          res.setHeader("X-RateLimit-Remaining", remaining);
          res.setHeader("X-RateLimit-Reset", Math.ceil(resetAt / 1000));

          if (count > maxRequests) {
            const retryAfterSeconds = Math.max(1, Math.ceil(pttl / 1000));
            res.setHeader("Retry-After", retryAfterSeconds);
            res.status(429).json({
              success: false,
              message,
              code: ERROR_CODE.RATE_LIMIT_EXCEEDED,
            });
            return;
          }

          next();
          return;
        }
      } catch (err: any) {
        // SEC (F-02): Cảnh báo khi Redis gặp lỗi và phải fallback sang in-memory rate limiting.
        // Trong môi trường multi-process/cluster (K8s/PM2), in-memory counters không được chia sẻ giữa các worker.
        if (envConfig.nodeEnv === "production") {
          console.warn(
            `[SECURITY-WARN][RateLimit] Redis error (${err?.message || "unknown"}). Falling back to in-memory rate limiter. Multi-process rate limits may be diluted.`,
          );
        }
      }

      const record = requestCounts.get(key);
      if (!record || now > record.resetAt) {
        if (requestCounts.size >= 50_000) {
          for (const [k, v] of requestCounts.entries()) {
            if (now > v.resetAt) requestCounts.delete(k);
          }
          if (requestCounts.size >= 50_000) {
            const firstKey = requestCounts.keys().next().value;
            if (firstKey !== undefined) requestCounts.delete(firstKey);
          }
        }
        const resetAt = now + windowMs;
        requestCounts.set(key, { count: 1, resetAt });
        res.setHeader("X-RateLimit-Limit", maxRequests);
        res.setHeader("X-RateLimit-Remaining", Math.max(0, maxRequests - 1));
        res.setHeader("X-RateLimit-Reset", Math.ceil(resetAt / 1000));
        next();
        return;
      }

      record.count += 1;
      const remaining = Math.max(0, maxRequests - record.count);
      res.setHeader("X-RateLimit-Limit", maxRequests);
      res.setHeader("X-RateLimit-Remaining", remaining);
      res.setHeader("X-RateLimit-Reset", Math.ceil(record.resetAt / 1000));

      if (record.count > maxRequests) {
        res.setHeader(
          "Retry-After",
          Math.max(1, Math.ceil((record.resetAt - now) / 1000)),
        );
        res.status(429).json({
          success: false,
          message,
          code: ERROR_CODE.RATE_LIMIT_EXCEEDED,
        });
        return;
      }
      next();
    })();
  };
}

/**
 * Rate Limiter chung cho toàn bộ API routes (/api/v1): cấu hình động từ RATE_LIMIT_MAX_REQUESTS & RATE_LIMIT_WINDOW_MS
 */
export const rateLimitMiddleware = createRateLimiter({
  windowMs: envConfig.rateLimit.windowMs,
  maxRequests: envConfig.rateLimit.maxRequests,
  message: "Too many requests, please try again later",
});

/**
 * Rate Limiter nghiêm ngặt dành riêng cho các auth endpoints nhạy cảm
 * (login, register, forgot-password, resend-verification, reset-password): cấu hình động từ AUTH_RATE_LIMIT_MAX_REQUESTS & AUTH_RATE_LIMIT_WINDOW_MS
 */
export const authRateLimitMiddleware = createRateLimiter({
  windowMs: envConfig.rateLimit.authWindowMs,
  maxRequests: envConfig.rateLimit.authMaxRequests,
  message: "Too many authentication attempts, please try again later",
});

/**
 * Rate Limiter nghiêm ngặt dành riêng cho các tác vụ xử lý và biến đổi ảnh CPU-intensive qua Sharp (SEC-35)
 * Cấu hình động từ SHARP_RATE_LIMIT_MAX_REQUESTS & SHARP_RATE_LIMIT_WINDOW_MS
 */
export const sharpRateLimitMiddleware = createRateLimiter({
  windowMs: envConfig.rateLimit.sharpWindowMs ?? 60000,
  maxRequests: envConfig.rateLimit.sharpMaxRequests ?? 30,
  message: "Too many image processing requests, please try again later",
  keyGenerator: (req) => {
    const clientIp = req.ip || req.socket.remoteAddress || "unknown";
    return `sharp:${clientIp}`;
  },
});

/**
 * Rate Limiter dành riêng cho kênh gọi nội bộ M2M (/internal/*).
 */
export const internalRateLimitMiddleware = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 1200,
  message: "Internal service rate limit exceeded",
});
