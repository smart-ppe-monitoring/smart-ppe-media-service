import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isTokenRevoked } from "../src/common/helpers/token-revocation.helper";
import { AUTH_REVOCATION_REDIS_KEYS } from "../src/common/constants/jwt.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("M7 Distributed Token Revocation Guard (Media Service)", () => {
  it("rejects user and role tokens with iat strictly before revoked_before and allows same-second iat", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const store = new Map<string, string>([
      [`${AUTH_REVOCATION_REDIS_KEYS.USER_PREFIX}u-1`, String(nowSec)],
      [`${AUTH_REVOCATION_REDIS_KEYS.ROLE_PREFIX}r-2`, String(nowSec + 10)],
    ]);
    const mockRedis = {
      mget: async (...keys: string[]) => keys.map((k) => store.get(k) ?? null),
    };

    assert.equal(ERROR_CODE.TOKEN_REVOKED, "TOKEN_REVOKED");
    assert.equal(await isTokenRevoked({ userId: "u-1", iat: nowSec - 1 }, mockRedis), true);
    assert.equal(await isTokenRevoked({ userId: "u-1", iat: nowSec }, mockRedis), false);
    assert.equal(await isTokenRevoked({ userId: "u-2", roleId: "r-2", iat: nowSec }, mockRedis), true);
  });

  it("fails open when Redis is unavailable or errors", async () => {
    assert.equal(await isTokenRevoked({ userId: "u-1", iat: 100 }, null), false);
    assert.equal(
      await isTokenRevoked(
        { userId: "u-1", roleId: "r-1", iat: 100 },
        { mget: async () => { throw new Error("ECONNREFUSED"); } },
      ),
      false,
    );
  });
});
