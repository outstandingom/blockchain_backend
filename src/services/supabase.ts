import crypto from "crypto";
import { createClient, SupabaseClient } from "@supabase/supabase-js";
import { NextFunction, Request, Response } from "express";
import { config } from "../config";
import { sha256Text } from "./qr";

let adminClient: SupabaseClient | null = null;

export function getSupabaseAdmin(): SupabaseClient {
  if (!config.supabaseUrl || !config.supabaseServiceRoleKey) {
    throw new Error(
      "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured"
    );
  }
  if (!adminClient) {
    adminClient = createClient(config.supabaseUrl, config.supabaseServiceRoleKey);
  }
  return adminClient;
}

export interface OrganizationRow {
  id: string;
  user_id: string;
  org_name: string;
  org_type: string;
  domain: string | null;
  registration_number: string | null;
  status: string;
  pricing_tier?: string;
  price_per_document?: number;
  api_key_prefix?: string;
  onchain_profile_tx?: string | null;
  onchain_explorer_url?: string | null;
}

export interface AuthenticatedRequest extends Request {
  callerOrg?: OrganizationRow;
  callerUserId?: string;
  isTrustedBridge?: boolean;
  callerScopes?: string[];
}

export function hasScope(req: AuthenticatedRequest, requiredScope: string): boolean {
  if (req.isTrustedBridge) return true;
  if (!req.callerScopes || req.callerScopes.length === 0) return true; // user JWT checked via org membership
  return req.callerScopes.includes("*") || req.callerScopes.includes(requiredScope);
}

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Accepts either:
 * 1) X-API-Key (verified organization integration key)
 * 2) X-Backend-Secret (trusted Supabase Edge Function bridge) + optional body.orgId / body.userId
 * 3) Bearer Supabase user JWT (resolves verified org owned by that user)
 */
export async function requireOrgOrBridgeAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const admin = getSupabaseAdmin();
    const sharedSecretHeader = String(req.header("x-backend-secret") || "").trim();
    const apiKeyHeader = String(req.header("x-api-key") || "").trim();
    const authHeader = String(req.header("authorization") || "")
      .replace(/^Bearer\s+/i, "")
      .trim();

    if (
      config.backendSharedSecret &&
      sharedSecretHeader &&
      safeEqual(sharedSecretHeader, config.backendSharedSecret)
    ) {
      req.isTrustedBridge = true;
      const orgId = String(req.body?.orgId || req.query?.orgId || "").trim();
      const userId = String(req.body?.userId || req.query?.userId || "").trim();

      if (orgId) {
        const { data: orgRow } = await admin
          .from("trust_organizations")
          .select("*")
          .eq("id", orgId)
          .maybeSingle();
        if (orgRow) {
          req.callerOrg = orgRow as OrganizationRow;
          req.callerUserId = orgRow.user_id;
        }
      } else if (userId) {
        req.callerUserId = userId;
        const { data: orgRow } = await admin
          .from("trust_organizations")
          .select("*")
          .eq("user_id", userId)
          .eq("status", "verified")
          .maybeSingle();
        if (orgRow) req.callerOrg = orgRow as OrganizationRow;
      }
      next();
      return;
    }

    if (apiKeyHeader) {
      const keyHash = sha256Text(apiKeyHeader);

      // First check scoped API keys (`trust_api_keys`), then legacy single org key
      const { data: scopedKey } = await admin
        .from("trust_api_keys")
        .select("org_id, scopes, status, expires_at")
        .eq("key_hash", keyHash)
        .maybeSingle();

      if (scopedKey) {
        if (scopedKey.status !== "active") {
          res.status(401).json({ error: "API key has been revoked" });
          return;
        }
        if (scopedKey.expires_at && new Date(scopedKey.expires_at).getTime() <= Date.now()) {
          res.status(401).json({ error: "API key has expired" });
          return;
        }
        const { data: orgRow } = await admin
          .from("trust_organizations")
          .select("*")
          .eq("id", scopedKey.org_id)
          .maybeSingle();
        if (!orgRow || orgRow.status !== "verified") {
          res.status(403).json({
            error: `Organization status is '${orgRow?.status || "unknown"}' and not verified`,
          });
          return;
        }
        req.callerOrg = orgRow as OrganizationRow;
        req.callerUserId = orgRow.user_id;
        req.callerScopes = Array.isArray(scopedKey.scopes) ? scopedKey.scopes : ["verify"];
        next();
        return;
      }

      const { data: orgByKey } = await admin
        .from("trust_organizations")
        .select("*")
        .eq("api_key_hash", keyHash)
        .maybeSingle();

      if (!orgByKey) {
        res.status(401).json({ error: "Invalid organization API key" });
        return;
      }
      if (orgByKey.status !== "verified") {
        res.status(403).json({
          error: `Organization status is '${orgByKey.status}' and awaiting admin approval`,
        });
        return;
      }
      req.callerOrg = orgByKey as OrganizationRow;
      req.callerUserId = orgByKey.user_id;
      // Default org key is scoped to standard issuance/process/verify (never unilateral approve/key-admin)
      req.callerScopes = ["issue", "process", "verify", "stats"];
      next();
      return;
    }

    if (authHeader) {
      const { data: userData, error } = await admin.auth.getUser(authHeader);
      if (error || !userData?.user) {
        res.status(401).json({ error: "Invalid or expired user token" });
        return;
      }
      req.callerUserId = userData.user.id;
      const requestedOrgId = String(req.body?.orgId || req.query?.orgId || "").trim();
      const query = requestedOrgId
        ? admin.from("trust_organizations").select("*").eq("id", requestedOrgId)
        : admin
            .from("trust_organizations")
            .select("*")
            .eq("user_id", userData.user.id)
            .eq("status", "verified");

      const { data: orgRow } = await query.maybeSingle();
      if (orgRow && orgRow.user_id === userData.user.id) {
        req.callerOrg = orgRow as OrganizationRow;
      }
      next();
      return;
    }

    res.status(401).json({
      error: "Missing authentication (provide X-API-Key, Bearer JWT, or X-Backend-Secret)",
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : "Authentication failure",
    });
  }
}

export async function spendCoins(
  userId: string,
  amount: number,
  description: string
): Promise<{ ok: boolean; error?: string }> {
  if (amount <= 0) return { ok: true };
  const admin = getSupabaseAdmin();
  const { data, error } = await admin.rpc("spend_user_coins", {
    p_user_id: userId,
    p_amount: amount,
    p_description: description,
  });
  if (error) return { ok: false, error: error.message };
  if (data === false) return { ok: false, error: `Insufficient coins (requires ${amount} coins)` };
  return { ok: true };
}

export async function refundCoins(
  userId: string,
  amount: number,
  description: string
): Promise<void> {
  if (amount <= 0) return;
  try {
    const admin = getSupabaseAdmin();
    await admin.rpc("add_user_coins", {
      p_user_id: userId,
      p_amount: amount,
      p_description: `Refund: ${description}`,
    });
  } catch {
    // Best-effort refund
  }
}

export function generateApiKey(): {
  plainKey: string;
  keyHash: string;
  keyPrefix: string;
} {
  const raw = crypto.randomBytes(24).toString("hex");
  const plainKey = `gh_org_${raw}`;
  return {
    plainKey,
    keyHash: sha256Text(plainKey),
    keyPrefix: plainKey.slice(0, 14),
  };
}
