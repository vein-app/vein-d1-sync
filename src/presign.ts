import { hmacSha256, sha256Hex, textEncoder, toHex } from "./crypto";

export interface PresignOptions {
  method: "GET" | "PUT" | "HEAD";
  host: string;
  path: string;
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  expiresInSeconds: number;
  now?: Date;
}

export interface PresignedUrl {
  url: string;
  expiresAt: string;
}

function uriEncode(value: string, keepSlash: boolean): string {
  let out = "";
  for (const ch of value) {
    if (/[A-Za-z0-9-._~]/.test(ch) || (keepSlash && ch === "/")) {
      out += ch;
    } else {
      for (const b of textEncoder.encode(ch)) {
        out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
      }
    }
  }
  return out;
}

function toAmzDate(date: Date): string {
  return date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

export async function presignR2Url(opts: PresignOptions): Promise<PresignedUrl> {
  const now = opts.now ?? new Date();
  const amzDate = toAmzDate(now);
  const dateStamp = amzDate.slice(0, 8);
  const scope = `${dateStamp}/${opts.region}/s3/aws4_request`;

  const canonicalUri = uriEncode(opts.path, true);
  const params: Array<[string, string]> = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", `${opts.accessKeyId}/${scope}`],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(opts.expiresInSeconds)],
    ["X-Amz-SignedHeaders", "host"],
  ];
  params.sort(([a], [b]) => (a < b ? -1 : 1));
  const canonicalQuery = params
    .map(([k, v]) => `${uriEncode(k, false)}=${uriEncode(v, false)}`)
    .join("&");

  const canonicalRequest =
    `${opts.method}\n${canonicalUri}\n${canonicalQuery}\n` +
    `host:${opts.host}\n\nhost\nUNSIGNED-PAYLOAD`;

  const stringToSign =
    `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${await sha256Hex(canonicalRequest)}`;

  const kDate = await hmacSha256(
    textEncoder.encode(`AWS4${opts.secretAccessKey}`),
    dateStamp,
  );
  const kRegion = await hmacSha256(kDate, opts.region);
  const kService = await hmacSha256(kRegion, "s3");
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = toHex(await hmacSha256(kSigning, stringToSign));

  return {
    url: `https://${opts.host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    expiresAt: new Date(now.getTime() + opts.expiresInSeconds * 1000).toISOString(),
  };
}
