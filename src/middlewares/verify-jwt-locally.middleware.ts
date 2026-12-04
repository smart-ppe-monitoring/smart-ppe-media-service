import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import {
  JWT_ALGORITHM,
  JWKS_CONSTANTS,
  JWT_PURPOSE,
} from "../common/constants/jwt.constant";
import { jwtKeyService } from "../common/services/jwt-key.service";
import { defaultJwksResolver } from "../common/helpers/jwks.helper";
import { jwtConfig } from "../config/jwt.config";
import { extractTokenFromRequest } from "./auth.middleware";

export interface VerifyJwtLocallyOptions {
  /**
   * Khóa công khai RSA PEM trực tiếp (Offline Mode - không phụ thuộc mạng, độ trễ 0.01ms)
   */
  publicKey?: string;
  /**
   * URL của JWKS endpoint (ví dụ: http://auth-service:9999/.well-known/jwks.json)
   */
  jwksUri?: string;
  /**
   * Thời gian sống của cache trong RAM (mặc định 24 giờ)
   */
  cacheTtlMs?: number;
  /**
   * Chế độ xác thực tùy chọn (nếu không có token thì bỏ qua, không trả về 401)
   */
  optional?: boolean;
  /**
   * Tự động làm mới cache khi gặp kid mới (hỗ trợ Key Rotation không downtime)
   */
  autoRefreshOnUnknownKid?: boolean;
}

/**
 * Xóa cache (phục vụ testing hoặc manual invalidation)
 */
export function clearJwtPublicKeyCache(): void {
  defaultJwksResolver.clearCache();
}

interface AccessTokenClaims {
  id: string;
  email: string;
  role: string;
  roleId?: string;
  siteId?: string | null;
  siteIds?: string[];
  purpose?: string;
  type?: string;
  mustChangePassword?: boolean;
}

/**
 * Lấy Public Key qua resolver dùng chung (@smart-ppe/common jwks.helper):
 * cache theo kid, cooldown 10s, single-flight, negative cache có giới hạn.
 */
async function getPublicKey(
  options: VerifyJwtLocallyOptions,
  kid?: string,
): Promise<string> {
  if (options.publicKey) {
    return options.publicKey;
  }

  const jwksUri = options.jwksUri || jwtConfig.authJwksUrl;
  if (jwksUri) {
    try {
      return await defaultJwksResolver.resolveKey(jwksUri, kid);
    } catch (err) {
      // Dùng JWKS URL từ env: fallback local JwtKeyService nếu kid khớp khóa local
      if (!options.jwksUri) {
        const localKeyId = jwtKeyService.getKeyId();
        if (!kid || kid === localKeyId || kid === JWKS_CONSTANTS.DEFAULT_KEY_ID) {
          return jwtKeyService.getPublicKeyPem();
        }
      }
      throw err;
    }
  }

  // Fallback về local JwtKeyService trong môi trường monolith
  return jwtKeyService.getPublicKeyPem();
}

/**
 * Factory tạo middleware xác thực JWT phi tập trung (Decentralized Local Verification).
 * Cho phép mỗi microservice tự verify chữ ký token RS256 bằng Public Key trong 0.01ms
 * mà không cần gọi HTTP sang Auth Service.
 */
export function createVerifyJwtLocally(options: VerifyJwtLocallyOptions = {}) {
  const { optional = false, autoRefreshOnUnknownKid = true } = options;

  return async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    // SEC-10: Cấm truyền token xác thực qua query string (?token= hoặc ?ticket=) trên toàn bộ endpoints
    // để triệt tiêu nguy cơ rò rỉ JWT qua access logs, reverse proxy và browser history (RFC 6750 Section 2.3 / CWE-598)
    if (Boolean(req.query && (req.query.token || req.query.ticket))) {
      return next(
        new AppError(
          "Không được phép truyền token xác thực qua query parameters để tránh rò rỉ qua access logs và browser history",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        ),
      );
    }

    const token = extractTokenFromRequest(req);

    if (!token) {
      if (optional) {
        return next();
      }
      return next(new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED));
    }

    const cleanPath = (
      (req.baseUrl || "") + (req.path || req.originalUrl || "")
    ).split("?")[0];
    const isStreamPath = cleanPath.endsWith("/stream");

    // Nếu là stream connection, ưu tiên verify bằng tempSecret dành cho short-lived SSE ticket
    if (isStreamPath) {
      try {
        const payload = jwt.verify(token, jwtConfig.tempSecret, {
          algorithms: [JWT_ALGORITHM.HS256],
        }) as AccessTokenClaims;

        if (payload.purpose === JWT_PURPOSE.SSE_STREAM_TICKET) {
          req.user = {
            id: (payload as any).sub || payload.id || (payload as any).userId,
            email: payload.email,
            role: payload.role as any,
            roleId: payload.roleId,
            siteId: (payload as any).siteId || null,
            siteIds: Array.isArray((payload as any).siteIds)
              ? (payload as any).siteIds
              : (payload as any).siteId
                ? [(payload as any).siteId]
                : [],
          };
          return next();
        }
      } catch {
        // Fallback sang accessSecret / RS256 bên dưới
      }
    }

    try {
      // 1. Phân tích header của token mà chưa verify chữ ký
      const decodedComplete = jwt.decode(token, { complete: true });
      if (!decodedComplete || !decodedComplete.header) {
        throw new AppError(
          "Invalid token format",
          401,
          ERROR_CODE.TOKEN_INVALID,
        );
      }

      const { alg, kid } = decodedComplete.header;

      // 2. Chặn các thuật toán không an toàn (chỉ chấp nhận RS256 qua JWKS Public Key)
      if (alg !== JWT_ALGORITHM.RS256) {
        throw new AppError(
          `Thuật toán '${alg}' không được chấp nhận. Hệ thống chỉ hỗ trợ RS256.`,
          401,
          ERROR_CODE.TOKEN_INVALID,
        );
      }

      // 3. Lấy Public Key tương ứng với kid (từ cache 24h hoặc JWKS endpoint)
      let publicKey: string;
      try {
        publicKey = await getPublicKey(options, kid);
      } catch {
        throw new AppError(
          "Không tìm thấy khóa công khai để xác thực token",
          401,
          ERROR_CODE.TOKEN_INVALID,
        );
      }

      // 4. Xác thực chữ ký RS256 tại chỗ trong 0.01ms (kèm fallback refresh nếu key đã bị xoay vòng)
      let payload: AccessTokenClaims;
      try {
        payload = jwt.verify(token, publicKey, {
          algorithms: [JWT_ALGORITHM.RS256],
        }) as AccessTokenClaims;
      } catch (verifyErr) {
        const jwksUri = options.jwksUri || jwtConfig.authJwksUrl;
        // SEC-36: forceRefresh qua resolver dùng chung (tự tôn trọng cooldown 10s)
        if (kid && autoRefreshOnUnknownKid && jwksUri) {
          try {
            const refreshedKey = await defaultJwksResolver.resolveKey(
              jwksUri,
              kid,
              true,
            );
            payload = jwt.verify(token, refreshedKey, {
              algorithms: [JWT_ALGORITHM.RS256],
            }) as AccessTokenClaims;
          } catch {
            throw verifyErr;
          }
        } else {
          throw verifyErr;
        }
      }

      // 5. Kiểm tra mục đích token (fail-closed: bắt buộc purpose=ACCESS, hoặc SSE_STREAM_TICKET trên /stream)
      if (
        payload.purpose === JWT_PURPOSE.TWO_FACTOR ||
        payload.type === "TEMP" ||
        !payload.purpose ||
        (payload.purpose !== JWT_PURPOSE.ACCESS &&
          (!isStreamPath || payload.purpose !== JWT_PURPOSE.SSE_STREAM_TICKET))
      ) {
        throw new AppError(
          "Token không hợp lệ để truy cập tài nguyên được bảo vệ",
          401,
          ERROR_CODE.UNAUTHORIZED,
        );
      }

      // SEC-07: Chặn token mang cờ mustChangePassword truy cập tài nguyên
      if (payload.mustChangePassword === true) {
        throw new AppError(
          "Yêu cầu đổi mật khẩu trước khi truy cập tài nguyên hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      // 6. Gán context user cho microservice hiện tại (SEC-46: Tuân thủ RFC 7519 trích xuất sub claim)
      const resolvedUserId =
        (payload as any).sub || payload.id || (payload as any).userId;
      req.user = {
        id: resolvedUserId,
        email: payload.email,
        role: payload.role as any,
        roleId: payload.roleId,
        siteId: (payload as any).siteId || null,
        siteIds: Array.isArray((payload as any).siteIds)
          ? (payload as any).siteIds
          : (payload as any).siteId
            ? [(payload as any).siteId]
            : [],
        permissions: Array.isArray((payload as any).permissions)
          ? (payload as any).permissions
          : [],
      };

      next();
    } catch (error) {
      if (optional) {
        return next();
      }

      if (error instanceof AppError) {
        next(error);
      } else if (error instanceof jwt.TokenExpiredError) {
        next(new AppError("Token expired", 401, ERROR_CODE.TOKEN_EXPIRED));
      } else {
        next(new AppError("Invalid token", 401, ERROR_CODE.TOKEN_INVALID));
      }
    }
  };
}

/**
 * Middleware chuẩn mặc định cho Decentralized Local Verification
 */
export const verifyJwtLocally = createVerifyJwtLocally();
