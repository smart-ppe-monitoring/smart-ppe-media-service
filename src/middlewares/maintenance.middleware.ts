import { Request, Response, NextFunction } from "express";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import { getSharedRateLimitRedisClient } from "./rate-limit.middleware";
import {
  SharedMaintenanceState,
  evaluateMaintenanceRequest,
  extractMaintenanceClientIp,
  parseSharedMaintenancePayload,
} from "../common/helpers/maintenance-guard.helper";

export interface MaintenanceGuardOptions {
  isMaintenanceMode?: boolean | (() => boolean | Promise<boolean>);
  exemptPaths?: (string | RegExp)[];
}

const DEFAULT_EXEMPT_PATHS: (string | RegExp)[] = [
  "/health",
  "/health/live",
  /^\/api\/v1\/files\/health/,
  /^\/files\/health/,
  /^\/openapi\.json/,
  /^\/api\/v1\/files\/openapi\.json/,
];

async function resolveMaintenanceState(
  options?: MaintenanceGuardOptions,
): Promise<SharedMaintenanceState | null> {
  if (typeof options?.isMaintenanceMode === "function") {
    const active = await options.isMaintenanceMode();
    return active ? { enabled: true, status: "MAINTENANCE" } : null;
  }
  if (typeof options?.isMaintenanceMode === "boolean") {
    return options.isMaintenanceMode
      ? { enabled: true, status: "MAINTENANCE" }
      : null;
  }
  if (
    process.env.MAINTENANCE_MODE === "true" ||
    process.env.MAINTENANCE_ENABLED === "true"
  ) {
    return { enabled: true, status: "MAINTENANCE" };
  }

  const redis = getSharedRateLimitRedisClient();
  if (!redis) return null;

  try {
    const raw = await redis.get("system:maintenance");
    return parseSharedMaintenancePayload(raw);
  } catch {
    return null;
  }
}

/**
 * SEC-14: Maintenance Guard Middleware
 * Supports ONLINE, MAINTENANCE (full block), and READ_ONLY (GET/HEAD/OPTIONS allowed)
 * plus dynamic bypassRoles, bypassPermissions, and bypassIps.
 */
export function maintenanceGuard(options?: MaintenanceGuardOptions) {
  const exemptPaths = options?.exemptPaths ?? DEFAULT_EXEMPT_PATHS;

  return async (
    req: Request,
    _res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const state = await resolveMaintenanceState(options);
      if (!state || (!state.enabled && state.status === "ONLINE")) {
        return next();
      }

      const path = req.originalUrl || req.url || req.path || "";
      const isExempt = exemptPaths.some((pattern) =>
        typeof pattern === "string"
          ? path.startsWith(pattern) || path === pattern
          : pattern.test(path),
      );
      if (isExempt) {
        return next();
      }

      const evaluation = evaluateMaintenanceRequest(state, {
        method: req.method,
        clientIp: extractMaintenanceClientIp(req),
        user: req.user,
        apiKey: (req as any).apiKey,
      });

      if (!evaluation.blocked) {
        return next();
      }

      next(
        new AppError(
          state.message ||
            "Hệ thống đang được bảo trì để nâng cấp dịch vụ. Vui lòng quay lại sau.",
          503,
          ERROR_CODE.SYSTEM_MAINTENANCE,
        ),
      );
    } catch (err) {
      next(err);
    }
  };
}
