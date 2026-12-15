import net from "node:net";

/**
 * Shared Maintenance Guard Helper
 *
 * Canonical maintenance evaluation logic shared across Identity and all satellite services
 * via @smart-ppe/common sync-common. Handles ONLINE / MAINTENANCE / READ_ONLY modes,
 * safe HTTP methods in READ_ONLY, and dynamic bypassRoles / bypassPermissions / bypassIps.
 */

export const MAINTENANCE_SAFE_READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export const DEFAULT_MAINTENANCE_BYPASS_ROLES = ["ADMIN"] as const;

export const DEFAULT_MAINTENANCE_BYPASS_PERMISSIONS = [
  "MAINTENANCE_MANAGE",
  "MAINTENANCE_BYPASS",
] as const;

export interface SharedMaintenanceState {
  enabled: boolean;
  status: string;
  title?: string;
  message?: string;
  startAt?: string | null;
  estimatedEndAt?: string | null;
  bypassRoles?: string[];
  bypassPermissions?: string[];
  bypassIps?: string[];
}

export interface MaintenanceCallerContext {
  method?: string;
  clientIp?: string;
  user?: {
    id?: string;
    role?: string;
    permissions?: string[];
    [key: string]: unknown;
  } | null;
  apiKey?: {
    permissions?: string[];
    [key: string]: unknown;
  } | null;
}

export interface MaintenanceEvaluationResult {
  blocked: boolean;
  canBypass: boolean;
  mode: "ONLINE" | "READ_ONLY" | "MAINTENANCE";
  reason:
    | "NOT_ENABLED"
    | "IP_WHITELIST_BYPASS"
    | "ROLE_BYPASS"
    | "PERMISSION_BYPASS"
    | "READ_ONLY_SAFE_METHOD"
    | "MAINTENANCE_BLOCKED"
    | "READ_ONLY_WRITE_BLOCKED";
}

function normalizeStringList(
  value: unknown,
  fallback: readonly string[],
): string[] {
  if (!Array.isArray(value)) {
    return [...fallback];
  }
  return Array.from(
    new Set(
      value
        .filter((item): item is string => typeof item === "string")
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  );
}

/**
 * Normalizes IPv4 / IPv6 (RFC 5952) / bracketed / IPv4-mapped addresses for consistent whitelist matching.
 */
export function normalizeMaintenanceIp(ip: string): string {
  if (!ip || typeof ip !== "string") return "";
  let trimmed = ip.trim().toLowerCase();

  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    trimmed = trimmed.slice(1, -1);
  }

  // Strip IPv6 zone index if present before URL normalization
  const zoneIdx = trimmed.indexOf("%");
  if (zoneIdx !== -1) {
    trimmed = trimmed.slice(0, zoneIdx);
  }

  if (net.isIPv6(trimmed)) {
    try {
      const u = new URL(`http://[${trimmed}]`);
      trimmed = u.hostname.slice(1, -1);
    } catch {
      // Keep original canonicalization attempt
    }
  }

  if (trimmed.startsWith("::ffff:")) {
    const mapped = trimmed.slice(7);
    if (mapped.includes(".")) {
      return mapped;
    }
    const parts = mapped.split(":");
    if (parts.length === 2 && parts.every((p) => /^[0-9a-f]{1,4}$/i.test(p))) {
      const high = parseInt(parts[0], 16);
      const low = parseInt(parts[1], 16);
      return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
    }
  }

  return trimmed;
}

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = (result << 8) + octet;
  }
  return result >>> 0;
}

function isIpv4CidrMatch(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf("/");
  if (slashIdx <= 0) return false;
  const network = cidr.slice(0, slashIdx);
  const prefixRaw = cidr.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixRaw)) return false;
  const prefix = Number(prefixRaw);
  if (prefix < 0 || prefix > 32) return false;

  const ipInt = ipv4ToUint32(ip);
  const netInt = ipv4ToUint32(network);
  if (ipInt === null || netInt === null) return false;
  if (prefix === 0) return true;

  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function ipv6ToBigInt(ip: string): bigint | null {
  const clean = ip.trim().toLowerCase();
  if (net.isIPv6(clean) === false) return null;

  let expandedSource = clean;
  if (clean.includes(".")) {
    const lastColon = clean.lastIndexOf(":");
    if (lastColon === -1) return null;
    const ipv4Part = clean.slice(lastColon + 1);
    const v4Int = ipv4ToUint32(ipv4Part);
    if (v4Int === null) return null;
    const high = ((v4Int >>> 16) & 0xffff).toString(16);
    const low = (v4Int & 0xffff).toString(16);
    expandedSource = `${clean.slice(0, lastColon)}:${high}:${low}`;
  }

  const sides = expandedSource.split("::");
  if (sides.length > 2) return null;

  const left = sides[0] ? sides[0].split(":").filter(Boolean) : [];
  const right =
    sides.length === 2 && sides[1] ? sides[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && missing !== 0) return null;
  if (sides.length === 2 && missing < 0) return null;

  const full = [...left, ...Array<string>(Math.max(0, missing)).fill("0"), ...right];
  if (full.length !== 8) return null;

  let result = 0n;
  for (const hextet of full) {
    if (!/^[0-9a-f]{1,4}$/.test(hextet)) return null;
    result = (result << 16n) | BigInt(parseInt(hextet, 16));
  }
  return result;
}

function isIpv6CidrMatch(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf("/");
  if (slashIdx <= 0) return false;
  const network = cidr.slice(0, slashIdx);
  const prefixRaw = cidr.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixRaw)) return false;
  const prefix = Number(prefixRaw);
  if (prefix < 0 || prefix > 128) return false;

  const ipInt = ipv6ToBigInt(ip);
  const netInt = ipv6ToBigInt(network);
  if (ipInt === null || netInt === null) return false;
  if (prefix === 0) return true;

  const allOnes = (1n << 128n) - 1n;
  const mask = (allOnes << BigInt(128 - prefix)) & allOnes;
  return (ipInt & mask) === (netInt & mask);
}

/**
 * Extracts and normalizes the client IP from an Express-like request object.
 */
export function extractMaintenanceClientIp(req: {
  ip?: string;
  socket?: { remoteAddress?: string };
}): string {
  return normalizeMaintenanceIp(req.ip || req.socket?.remoteAddress || "");
}

/**
 * Checks whether clientIp matches any exact IP or IPv4/IPv6 CIDR entry in whitelist.
 */
export function isMaintenanceIpInWhitelist(
  clientIp: string | undefined,
  whitelist: readonly unknown[] | undefined,
): boolean {
  if (!clientIp || !Array.isArray(whitelist) || whitelist.length === 0) {
    return false;
  }
  const normalizedClient = normalizeMaintenanceIp(clientIp);
  if (!normalizedClient) return false;

  for (const entry of whitelist) {
    if (typeof entry !== "string") continue;
    const trimmed = normalizeMaintenanceIp(entry);
    if (!trimmed) continue;

    if (trimmed.includes("/")) {
      const clientFamily = net.isIP(normalizedClient);
      if (clientFamily === 4 && isIpv4CidrMatch(normalizedClient, trimmed)) {
        return true;
      }
      if (clientFamily === 6 && isIpv6CidrMatch(normalizedClient, trimmed)) {
        return true;
      }
      continue;
    }

    if (trimmed === normalizedClient) {
      return true;
    }
  }

  return false;
}

/**
 * Parses a Redis JSON string or object payload into a normalized SharedMaintenanceState.
 */
export function parseSharedMaintenancePayload(
  rawPayload: unknown,
): SharedMaintenanceState | null {
  if (!rawPayload) return null;

  let parsed: Record<string, unknown> | null = null;
  if (typeof rawPayload === "string") {
    try {
      const obj = JSON.parse(rawPayload);
      if (obj && typeof obj === "object") {
        parsed = obj as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  } else if (typeof rawPayload === "object") {
    parsed = rawPayload as Record<string, unknown>;
  }

  if (!parsed) return null;

  const rawStatus =
    typeof parsed.status === "string" && parsed.status.trim()
      ? parsed.status.trim().toUpperCase()
      : parsed.enabled
        ? "MAINTENANCE"
        : "ONLINE";

  return {
    enabled: Boolean(parsed.enabled),
    status: rawStatus,
    title: typeof parsed.title === "string" ? parsed.title : undefined,
    message: typeof parsed.message === "string" ? parsed.message : undefined,
    startAt: typeof parsed.startAt === "string" ? parsed.startAt : null,
    estimatedEndAt:
      typeof parsed.estimatedEndAt === "string" ? parsed.estimatedEndAt : null,
    bypassRoles: normalizeStringList(
      parsed.bypassRoles,
      DEFAULT_MAINTENANCE_BYPASS_ROLES,
    ),
    bypassPermissions: normalizeStringList(
      parsed.bypassPermissions,
      DEFAULT_MAINTENANCE_BYPASS_PERMISSIONS,
    ),
    bypassIps: normalizeStringList(parsed.bypassIps, []),
  };
}

function getBypassReason(
  state: SharedMaintenanceState,
  caller?: MaintenanceCallerContext,
): "IP_WHITELIST_BYPASS" | "ROLE_BYPASS" | "PERMISSION_BYPASS" | null {
  if (!caller) return null;

  if (isMaintenanceIpInWhitelist(caller.clientIp, state.bypassIps)) {
    return "IP_WHITELIST_BYPASS";
  }

  // API keys must never inherit user role bypass; they must explicitly hold a bypass permission.
  if (!caller.apiKey) {
    const callerRole =
      typeof caller.user?.role === "string"
        ? caller.user.role.trim().toUpperCase()
        : "";
    const allowedRoles = (
      state.bypassRoles !== undefined
        ? state.bypassRoles
        : [...DEFAULT_MAINTENANCE_BYPASS_ROLES]
    ).map((role) => role.trim().toUpperCase());

    if (callerRole && allowedRoles.includes(callerRole)) {
      return "ROLE_BYPASS";
    }
  }

  const userPermissions = Array.isArray(caller.user?.permissions)
    ? caller.user.permissions
        .filter((perm): perm is string => typeof perm === "string")
        .map((perm) => perm.trim())
    : [];
  const apiKeyPermissions = Array.isArray(caller.apiKey?.permissions)
    ? caller.apiKey.permissions
        .filter((perm): perm is string => typeof perm === "string")
        .map((perm) => perm.trim())
    : null;

  const allowedPermissions =
    state.bypassPermissions !== undefined
      ? state.bypassPermissions
      : [...DEFAULT_MAINTENANCE_BYPASS_PERMISSIONS];

  const hasPermissionBypass = allowedPermissions.some(
    (perm) =>
      userPermissions.includes(perm) &&
      (!caller.apiKey || Boolean(apiKeyPermissions?.includes(perm))),
  );

  if (hasPermissionBypass) {
    return "PERMISSION_BYPASS";
  }

  return null;
}

/**
 * Returns true if the caller holds an API key, whitelisted IP, bypass role, or bypass permission.
 */
export function isCallerBypassedForMaintenance(
  state: SharedMaintenanceState | null | undefined,
  caller?: MaintenanceCallerContext,
): boolean {
  if (!state) return false;
  return getBypassReason(state, caller) !== null;
}

/**
 * Evaluates whether a request is permitted or blocked with 503 during maintenance.
 * In READ_ONLY mode, safe methods (GET, HEAD, OPTIONS) are allowed even when canBypass is false,
 * while mutating methods from non-bypassed callers are blocked.
 */
export function evaluateMaintenanceRequest(
  state: SharedMaintenanceState | null | undefined,
  caller?: MaintenanceCallerContext,
): MaintenanceEvaluationResult {
  if (!state || !state.enabled || state.status === "ONLINE") {
    return {
      blocked: false,
      canBypass: true,
      mode: "ONLINE",
      reason: "NOT_ENABLED",
    };
  }

  const normalizedStatus =
    typeof state.status === "string"
      ? state.status.trim().toUpperCase()
      : "MAINTENANCE";
  const mode: "READ_ONLY" | "MAINTENANCE" =
    normalizedStatus === "READ_ONLY" ? "READ_ONLY" : "MAINTENANCE";

  const bypassReason = getBypassReason(state, caller);
  if (bypassReason) {
    return {
      blocked: false,
      canBypass: true,
      mode,
      reason: bypassReason,
    };
  }

  if (mode === "READ_ONLY") {
    const method = (caller?.method || "GET").trim().toUpperCase();
    if (MAINTENANCE_SAFE_READ_METHODS.has(method)) {
      return {
        blocked: false,
        canBypass: false,
        mode: "READ_ONLY",
        reason: "READ_ONLY_SAFE_METHOD",
      };
    }
    return {
      blocked: true,
      canBypass: false,
      mode: "READ_ONLY",
      reason: "READ_ONLY_WRITE_BLOCKED",
    };
  }

  return {
    blocked: true,
    canBypass: false,
    mode: "MAINTENANCE",
    reason: "MAINTENANCE_BLOCKED",
  };
}
