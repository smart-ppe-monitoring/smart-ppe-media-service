import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../config/jwt.config";
import { jwtKeyService } from "../common/services/jwt-key.service";
import { defaultJwksResolver } from "../common/helpers/jwks.helper";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import { JWT_PURPOSE, JWT_ALGORITHM } from "../common/constants/jwt.constant";
import {
  isTokenRevoked,
  registerRevocationRedisProvider,
} from "../common/helpers/token-revocation.helper";
import { getSharedRateLimitRedisClient } from "./rate-limit.middleware";

registerRevocationRedisProvider(getSharedRateLimitRedisClient);

export function extractTokenFromRequest(req: Request): string | undefined {
  const authHeader = req.headers?.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }

  return req.cookies?.accessToken;
}

export async function authMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  // SEC-10: Cấm truyền token xác thực qua query string (?token=, ?ticket=, ?access_token=)
  if (Boolean(req.query && (req.query.token || req.query.ticket || req.query.access_token))) {
    next(
      new AppError(
        "Không được phép truyền token xác thực qua query parameters để tránh rò rỉ qua access logs và browser history",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      ),
    );
    return;
  }

  const token = extractTokenFromRequest(req);

  if (!token) {
    next(new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED));
    return;
  }

  try {
    const decoded = jwt.decode(token, { complete: true });
    if (!decoded || typeof decoded !== "object" || !decoded.header) {
      next(new AppError("Token không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
      return;
    }

    const { alg, kid } = decoded.header;
    if (alg !== JWT_ALGORITHM.RS256) {
      next(
        new AppError(
          `Thuật toán '${alg}' không được chấp nhận. Hệ thống chỉ hỗ trợ RS256.`,
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    const staticKey = (
      jwtKeyService.getPublicKeyPem() ||
      jwtConfig.publicKey ||
      ""
    ).trim();
    const jwksUri =
      typeof jwtConfig.authJwksUrl === "string"
        ? jwtConfig.authJwksUrl.trim()
        : "";

    if (!staticKey && !jwksUri) {
      next(
        new AppError(
          "Chưa cấu hình khóa công khai JWT",
          500,
          ERROR_CODE.INTERNAL_SERVER_ERROR,
        ),
      );
      return;
    }

    const kidStr =
      typeof kid === "string" && kid.trim().length > 0 ? kid.trim() : undefined;

    let payload: any;
    if (staticKey) {
      try {
        payload = jwt.verify(token, staticKey, {
          algorithms: [JWT_ALGORITHM.RS256],
        });
      } catch (staticErr) {
        if (
          !jwksUri ||
          staticErr instanceof jwt.TokenExpiredError ||
          staticErr instanceof jwt.NotBeforeError
        ) {
          throw staticErr;
        }
      }
    }

    if (!payload && jwksUri) {
      const resolvedKey = await defaultJwksResolver.resolveKey(
        jwksUri,
        kidStr,
        false,
      );
      try {
        payload = jwt.verify(token, resolvedKey, {
          algorithms: [JWT_ALGORITHM.RS256],
        });
      } catch (jwksErr) {
        if (
          jwksErr instanceof jwt.TokenExpiredError ||
          jwksErr instanceof jwt.NotBeforeError
        ) {
          throw jwksErr;
        }
        const refreshedKey = await defaultJwksResolver.resolveKey(
          jwksUri,
          kidStr,
          true,
        );
        payload = jwt.verify(token, refreshedKey, {
          algorithms: [JWT_ALGORITHM.RS256],
        });
      }
    }

    if (!payload || typeof payload !== "object") {
      next(new AppError("Token không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
      return;
    }

    // 5. Kiểm tra mục đích token (fail-closed: bắt buộc purpose=ACCESS)
    if (
      payload.purpose === JWT_PURPOSE.TWO_FACTOR ||
      payload.type === "TEMP" ||
      !payload.purpose ||
      payload.purpose !== JWT_PURPOSE.ACCESS
    ) {
      next(
        new AppError(
          "Token không hợp lệ để truy cập tài nguyên được bảo vệ",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    // SEC-07: Chặn token mang cờ mustChangePassword truy cập tài nguyên
    if (
      payload.mustChangePassword === true ||
      payload.mustChangePassword === "true"
    ) {
      next(
        new AppError(
          "Yêu cầu đổi mật khẩu trước khi truy cập tài nguyên hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        ),
      );
      return;
    }

    const rawSiteId =
      typeof payload.siteId === "string" && payload.siteId.trim().length > 0
        ? payload.siteId.trim()
        : null;
    const normalizedSiteIds = Array.isArray(payload.siteIds)
      ? payload.siteIds.filter(
          (sid: unknown): sid is string =>
            typeof sid === "string" && sid.trim().length > 0,
        )
      : rawSiteId
        ? [rawSiteId]
        : [];

    // Immediate Redis revocation check (fail-open if Redis unavailable)
    const resolvedUserId = payload.id || payload.sub || payload.userId;
    if (
      await isTokenRevoked(
        {
          userId: resolvedUserId,
          roleId: payload.roleId,
          iat: payload.iat,
        },
        getSharedRateLimitRedisClient(),
      )
    ) {
      next(
        new AppError(
          "Phiên đăng nhập hoặc quyền hạn đã bị thu hồi",
          401,
          ERROR_CODE.TOKEN_REVOKED,
        ),
      );
      return;
    }

    req.user = {
      id: payload.id || payload.sub || payload.userId,
      email: payload.email,
      role: payload.role,
      roleId: payload.roleId,
      siteId: rawSiteId,
      siteIds: normalizedSiteIds,
      permissions: Array.isArray(payload.permissions) ? payload.permissions : [],
    };

    next();
  } catch (error) {
    if (error instanceof AppError) {
      next(error);
      return;
    }
    next(new AppError("Token xác thực không hợp lệ hoặc đã hết hạn", 401, ERROR_CODE.UNAUTHORIZED));
  }
}
