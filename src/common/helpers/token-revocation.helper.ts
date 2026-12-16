import { AUTH_REVOCATION_REDIS_KEYS } from "../constants/jwt.constant";

export interface RevocationRedisLike {
  mget(...keys: string[]): Promise<Array<string | null>>;
}

export type RevocationRedisProvider = () => RevocationRedisLike | null;

let defaultRedisProvider: RevocationRedisProvider | null = null;

/**
 * Registers the process-local Redis client getter for 1-arg `isTokenRevoked` calls.
 */
export function registerRevocationRedisProvider(
  provider: RevocationRedisProvider | null,
): void {
  defaultRedisProvider = provider;
}

export async function isTokenRevoked(
  input: { userId?: string | null; roleId?: string | null; iat?: number },
  redisClient?: RevocationRedisLike | null,
): Promise<boolean> {
  if (typeof input.iat !== "number" || !Number.isFinite(input.iat)) {
    return false;
  }

  const redis =
    redisClient !== undefined
      ? redisClient
      : defaultRedisProvider
        ? defaultRedisProvider()
        : null;
  if (!redis) {
    return false;
  }

  const keys: string[] = [];
  if (input.userId) {
    keys.push(`${AUTH_REVOCATION_REDIS_KEYS.USER_PREFIX}${input.userId}`);
  }
  if (input.roleId) {
    keys.push(`${AUTH_REVOCATION_REDIS_KEYS.ROLE_PREFIX}${input.roleId}`);
  }
  if (keys.length === 0) {
    return false;
  }

  try {
    const values = await redis.mget(...keys);
    for (const raw of values) {
      if (raw === null || raw === undefined) continue;
      const revokedBefore = Number(raw);
      if (Number.isFinite(revokedBefore) && input.iat < revokedBefore) {
        return true;
      }
    }
    return false;
  } catch (err: any) {
    console.warn(
      "[AuthMiddleware] Redis revocation check failed (fail-open):",
      err?.message || err,
    );
    return false;
  }
}
