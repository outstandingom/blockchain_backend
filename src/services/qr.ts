import crypto from "crypto";
import QRCode from "qrcode";
import { config } from "../config";

export function sha256Buffer(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function sha256Text(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Generates a human-readable, URL-safe unique certificate / tracking number,
 * e.g. GHZ-20261214-A1B2C3D4.
 */
export function generateTrackingId(prefix = "GHZ"): string {
  const datePart = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const randPart = crypto.randomBytes(4).toString("hex").toUpperCase();
  return `${prefix}-${datePart}-${randPart}`;
}

export function buildVerifyUrl(trackingId: string): string {
  return `${config.frontendBaseUrl}/verify/${encodeURIComponent(trackingId)}`;
}

export async function generateQrDataUrl(trackingId: string): Promise<string> {
  return QRCode.toDataURL(buildVerifyUrl(trackingId), {
    errorCorrectionLevel: "M",
    margin: 2,
    width: 300,
  });
}

export async function generateQrPngBuffer(trackingId: string): Promise<Buffer> {
  return QRCode.toBuffer(buildVerifyUrl(trackingId), {
    type: "png",
    errorCorrectionLevel: "M",
    margin: 2,
    width: 320,
  });
}

export async function generateQrSvg(trackingId: string): Promise<string> {
  return QRCode.toString(buildVerifyUrl(trackingId), {
    type: "svg",
    errorCorrectionLevel: "M",
    margin: 2,
    width: 320,
  });
}
