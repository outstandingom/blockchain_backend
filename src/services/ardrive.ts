import { config } from "../config";

export interface ArDriveUploadResult {
  uploaded: boolean;
  arweaveId: string | null;
  arweaveUrl: string | null;
  provider: "ardrive" | "skipped";
  error?: string;
}

/**
 * Uploads a document or metadata buffer to ArDrive / Arweave Turbo using ARDRIVE_API_KEY
 * for the ₹299 + GST permanent on-chain document storage tier.
 */
export async function uploadToArDrive(
  payload: Buffer,
  fileName: string,
  contentType = "application/octet-stream",
  tags: Record<string, string> = {}
): Promise<ArDriveUploadResult> {
  if (!config.ardriveApiKey) {
    return {
      uploaded: false,
      arweaveId: null,
      arweaveUrl: null,
      provider: "skipped",
      error: "ARDRIVE_API_KEY is not configured in environment",
    };
  }

  try {
    const tagEntries = Object.entries({
      "App-Name": "GrowHaz-Trust-Ledger",
      "Content-Type": contentType,
      "File-Name": fileName,
      ...tags,
    });

    const response = await fetch(config.ardriveUploadUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.ardriveApiKey}`,
        "x-api-key": config.ardriveApiKey,
        "Content-Type": contentType,
        "x-tags": JSON.stringify(
          tagEntries.map(([name, value]) => ({ name, value }))
        ),
      },
      body: new Uint8Array(payload),
    });

    if (!response.ok) {
      const errText = await response.text().catch(() => "");
      return {
        uploaded: false,
        arweaveId: null,
        arweaveUrl: null,
        provider: "ardrive",
        error: `ArDrive HTTP ${response.status}: ${errText.slice(0, 300)}`,
      };
    }

    const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    const arweaveId = String(
      data.id || data.dataItemId || data.txId || data.transactionId || ""
    );

    if (!arweaveId) {
      return {
        uploaded: false,
        arweaveId: null,
        arweaveUrl: null,
        provider: "ardrive",
        error: "ArDrive response did not include a transaction ID",
      };
    }

    return {
      uploaded: true,
      arweaveId,
      arweaveUrl: `${config.arweaveGatewayUrl}/${arweaveId}`,
      provider: "ardrive",
    };
  } catch (err) {
    return {
      uploaded: false,
      arweaveId: null,
      arweaveUrl: null,
      provider: "ardrive",
      error: err instanceof Error ? err.message : "ArDrive upload failed",
    };
  }
}
