import { config } from "../config";

export interface StorageAvailabilityResult {
  arweaveId: string;
  url: string;
  available: boolean;
  httpStatus: number | null;
  contentLength: number | null;
  checkedAt: string;
  error?: string;
}

/**
 * Verifies that permanent off-chain content stored on ArDrive/Arweave remains
 * retrievable via gateway HTTP HEAD (fixing Bug #20: storage availability monitoring).
 */
export async function checkArweaveAvailability(
  arweaveId: string
): Promise<StorageAvailabilityResult> {
  const cleanId = (arweaveId || "").trim();
  const url = `${config.arweaveGatewayUrl}/${encodeURIComponent(cleanId)}`;
  const checkedAt = new Date().toISOString();

  if (!cleanId) {
    return {
      arweaveId: "",
      url,
      available: false,
      httpStatus: null,
      contentLength: null,
      checkedAt,
      error: "arweaveId is required",
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const resp = await fetch(url, {
      method: "HEAD",
      redirect: "follow",
      signal: controller.signal,
    }).finally(() => clearTimeout(timer));

    const lenHeader = resp.headers.get("content-length");
    return {
      arweaveId: cleanId,
      url,
      available: resp.ok,
      httpStatus: resp.status,
      contentLength: lenHeader ? Number(lenHeader) : null,
      checkedAt,
    };
  } catch (err) {
    return {
      arweaveId: cleanId,
      url,
      available: false,
      httpStatus: null,
      contentLength: null,
      checkedAt,
      error: err instanceof Error ? err.message : "Gateway check failed",
    };
  }
}
