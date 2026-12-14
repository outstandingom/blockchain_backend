import dotenv from "dotenv";

dotenv.config();

export const PRICING_INR = {
  ORG_REGISTRATION: 999,
  HASH_ONLY: 99,
  ONCHAIN_STORAGE_PROCESS: 299,
  GST_RATE: 0.18,
} as const;

export type StorageTier = "hash_only" | "onchain_storage";

export function tierPriceCoins(tier: StorageTier): number {
  return tier === "onchain_storage"
    ? PRICING_INR.ONCHAIN_STORAGE_PROCESS
    : PRICING_INR.HASH_ONLY;
}

export function withGst(baseInr: number) {
  const gst = Math.round(baseInr * PRICING_INR.GST_RATE * 100) / 100;
  return {
    baseInr,
    gstInr: gst,
    totalInr: Math.round((baseInr + gst) * 100) / 100,
    gstRatePercent: 18,
  };
}

export const config = {
  port: Number(process.env.PORT || 8787),
  nodeEnv: process.env.NODE_ENV || "production",
  frontendBaseUrl: (process.env.FRONTEND_BASE_URL || "https://growhaz.com").replace(/\/+$/, ""),
  allowedOrigins: (
    process.env.ALLOWED_ORIGINS ||
    "https://growhaz.com,https://www.growhaz.com,http://localhost:8080,http://localhost:5173"
  )
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
  rpcUrl:
    process.env.QUICKNODE_RPC_URL ||
    process.env.ARBITRUM_RPC_URL ||
    process.env.BLOCKCHAIN_RPC_URL ||
    "https://arb1.arbitrum.io/rpc",
  privateKey:
    process.env.RELAYER_PRIVATE_KEY || process.env.BLOCKCHAIN_PRIVATE_KEY || "",
  trustRegistryAddress: process.env.TRUST_REGISTRY_ADDRESS || "",
  chainNetwork: process.env.CHAIN_NETWORK || "arbitrumOne",
  chainExplorerUrl: (
    process.env.CHAIN_EXPLORER_URL ||
    ((process.env.CHAIN_NETWORK || "arbitrumOne") === "arbitrumSepolia"
      ? "https://sepolia.arbiscan.io"
      : "https://arbiscan.io")
  ).replace(/\/+$/, ""),
  ardriveApiKey: process.env.ARDRIVE_API_KEY || "",
  ardriveUploadUrl:
    process.env.ARDRIVE_UPLOAD_URL || "https://upload.ardrive.io/v1/tx",
  arweaveGatewayUrl: (
    process.env.ARWEAVE_GATEWAY_URL || "https://arweave.net"
  ).replace(/\/+$/, ""),
  supabaseUrl: process.env.SUPABASE_URL || "",
  supabaseServiceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY || "",
  backendSharedSecret: process.env.BACKEND_SHARED_SECRET || "",
};
