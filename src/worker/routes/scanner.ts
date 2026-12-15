import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";
import { isIP } from "node:net";
import {
  createScannerToken,
  verifyScannerToken,
} from "../services/scanner-token";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  VIRUSTOTAL_API_KEY: string;
};

type DetectionStats = {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  timeout?: number;
};

type VirusTotalFileResponse = {
  data?: {
    attributes?: {
      last_analysis_stats?: DetectionStats;
      last_analysis_date?: number;
      meaningful_name?: string;
      type_description?: string;
    };
  };
};

export const scannerRoutes = new Hono<{
  Bindings: Bindings;
}>();

// GET /api/scanner/hash/:sha256
scannerRoutes.get("/hash/:sha256", async (c) => {
  try {
    // 1. Authenticate the user.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    // 2. Verify the active Reporter profile.
    const reporter = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.is_active = 1
         AND u.role = 'REPORTER'
         AND a.role = 'REPORTER'`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!reporter || session.user.role !== "REPORTER") {
      return c.json(
        { success: false, error: "Reporter access required." },
        403,
      );
    }

    // 3. Validate SHA-256 input.
    const sha256 = c.req.param("sha256").trim().toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(sha256)) {
      return c.json(
        {
          success: false,
          error: "Enter a valid 64-character SHA-256 hash.",
        },
        400,
      );
    }

    // 4. Verify VirusTotal configuration.
    if (!c.env.VIRUSTOTAL_API_KEY) {
      console.error("VirusTotal API key is not configured.");

      return c.json({ success: false, error: "Scanner unavailable." }, 503);
    }

    // 5. Retrieve the file reputation report.
    let response: Response;

    try {
      response = await fetch(
        `https://www.virustotal.com/api/v3/files/${sha256}`,
        {
          method: "GET",
          headers: {
            "x-apikey": c.env.VIRUSTOTAL_API_KEY,
          },
          signal: AbortSignal.timeout(10000),
        },
      );
    } catch (error) {
      console.error("VirusTotal request failed:", error);

      return c.json(
        {
          success: false,
          error: "Unable to contact the scanning service.",
        },
        502,
      );
    }

    // 6. Handle VirusTotal errors.
    if (response.status === 404) {
      return c.json({
        success: true,
        status: "NOT_FOUND",
        sha256,
        message: "No existing VirusTotal report was found.",
      });
    }

    if (response.status === 429) {
      return c.json(
        {
          success: false,
          error: "Scanner rate limit reached. Try again later.",
        },
        429,
      );
    }

    if (!response.ok) {
      console.error("VirusTotal lookup failed:", response.status);

      return c.json(
        {
          success: false,
          error: "Unable to retrieve the scan result.",
        },
        502,
      );
    }

    // 7. Read the detection statistics.
    const report = (await response.json()) as VirusTotalFileResponse;

    const attributes = report.data?.attributes;
    const stats = attributes?.last_analysis_stats;

    if (!stats) {
      return c.json({
        success: true,
        status: "NO_ANALYSIS",
        sha256,
        message: "No antivirus analysis is available.",
      });
    }

    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;

    const status =
      malicious > 0
        ? "MALICIOUS_DETECTIONS"
        : suspicious > 0
          ? "SUSPICIOUS_DETECTIONS"
          : "NO_DETECTIONS";

    // 8. Return safe result data to the frontend.
    return c.json({
      success: true,
      status,
      sha256,
      file_name: attributes?.meaningful_name ?? null,
      file_type: attributes?.type_description ?? null,
      detections: {
        malicious,
        suspicious,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
      },
      last_analysis_date: attributes?.last_analysis_date ?? null,
      message:
        status === "NO_DETECTIONS"
          ? "No detections were reported in the available analysis. This does not guarantee the file is safe."
          : "Security detections were reported. Review the result carefully.",
    });
  } catch (error) {
    console.error("Security scanner failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to complete security scan.",
      },
      500,
    );
  }
});

/* ==========================================
   IP ADDRESS REPUTATION LOOKUP
   GET /api/scanner/ip/:address
========================================== */

scannerRoutes.get("/ip/:address", async (c) => {
  try {
    // 1. Authenticate using Better Auth.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    // 2. Verify the active Reporter profile.
    const reporter = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.is_active = 1
         AND u.role = 'REPORTER'
         AND a.role = 'REPORTER'`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!reporter || session.user.role !== "REPORTER") {
      return c.json(
        { success: false, error: "Reporter access required." },
        403,
      );
    }

    // 3. Validate IPv4 or IPv6.
    const address = c.req.param("address").trim();

    if (!isIP(address)) {
      return c.json(
        {
          success: false,
          error: "Enter a valid IPv4 or IPv6 address.",
        },
        400,
      );
    }

    // 4. Check VirusTotal configuration.
    if (!c.env.VIRUSTOTAL_API_KEY) {
      return c.json({ success: false, error: "Scanner unavailable." }, 503);
    }

    // 5. Retrieve existing IP reputation information.
    let response: Response;

    try {
      response = await fetch(
        `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(address)}`,
        {
          method: "GET",
          headers: {
            "x-apikey": c.env.VIRUSTOTAL_API_KEY,
          },
          signal: AbortSignal.timeout(10000),
        },
      );
    } catch (error) {
      console.error("VirusTotal IP lookup failed:", error);

      return c.json(
        {
          success: false,
          error: "Unable to contact the scanning service.",
        },
        502,
      );
    }

    // 6. Handle unavailable results and API errors.
    if (response.status === 404) {
      return c.json({
        success: true,
        status: "NOT_FOUND",
        ip_address: address,
        message: "No existing IP reputation report was found.",
      });
    }

    if (response.status === 429) {
      return c.json(
        {
          success: false,
          error: "VirusTotal rate limit reached. Try again later.",
        },
        429,
      );
    }

    if (!response.ok) {
      console.error("VirusTotal IP report HTTP status:", response.status);

      return c.json(
        {
          success: false,
          error: "Unable to retrieve the IP reputation report.",
        },
        502,
      );
    }

    // 7. Read VirusTotal detection statistics.
    const report = (await response.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: DetectionStats;
          last_analysis_date?: number;
          country?: string;
          as_owner?: string;
          reputation?: number;
        };
      };
    };

    const attributes = report.data?.attributes;
    const stats = attributes?.last_analysis_stats;

    if (!stats) {
      return c.json({
        success: true,
        status: "NO_ANALYSIS",
        ip_address: address,
        message: "No IP security analysis is available.",
      });
    }

    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;

    const status =
      malicious > 0
        ? "MALICIOUS_DETECTIONS"
        : suspicious > 0
          ? "SUSPICIOUS_DETECTIONS"
          : "NO_DETECTIONS";

    // 8. Return structured information to the frontend.
    return c.json({
      success: true,
      scan_type: "IP",
      status,
      ip_address: address,
      country: attributes?.country ?? null,
      network_owner: attributes?.as_owner ?? null,
      reputation: attributes?.reputation ?? null,
      detections: {
        malicious,
        suspicious,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
      },
      last_analysis_date: attributes?.last_analysis_date ?? null,
      message:
        status === "NO_DETECTIONS"
          ? "No detections were reported. This does not guarantee the IP address is safe."
          : "Security detections were reported for this IP address.",
    });
  } catch (error) {
    console.error("IP scanner failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to complete IP reputation lookup.",
      },
      500,
    );
  }
});

/* ==========================================
   URL REPUTATION LOOKUP
   POST /api/scanner/url/lookup
========================================== */

scannerRoutes.post("/url/lookup", async (c) => {
  try {
    // Authenticate the requester.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    // Only active Reporter accounts may use this scanner.
    const reporter = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.is_active = 1
         AND u.role = 'REPORTER'
         AND a.role = 'REPORTER'`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!reporter || session.user.role !== "REPORTER") {
      return c.json(
        { success: false, error: "Reporter access required." },
        403,
      );
    }

    // Parse and validate the supplied URL.
    const body: unknown = await c.req.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ success: false, error: "Invalid request body." }, 400);
    }

    const input = body as Record<string, unknown>;

    if (typeof input.url !== "string") {
      return c.json({ success: false, error: "A URL is required." }, 400);
    }

    const urlText = input.url.trim();

    if (!urlText || urlText.length > 2048) {
      return c.json({ success: false, error: "Invalid URL length." }, 400);
    }

    let parsedURL: URL;

    try {
      parsedURL = new URL(urlText);
    } catch {
      return c.json({ success: false, error: "Enter a valid URL." }, 400);
    }

    if (
      !["http:", "https:"].includes(parsedURL.protocol) ||
      !parsedURL.hostname ||
      parsedURL.username ||
      parsedURL.password
    ) {
      return c.json(
        {
          success: false,
          error: "Only HTTP/HTTPS URLs without credentials are supported.",
        },
        400,
      );
    }

    // This endpoint never connects directly to the submitted URL.
    // It only requests an existing report from VirusTotal.

    if (!c.env.VIRUSTOTAL_API_KEY) {
      return c.json({ success: false, error: "Scanner unavailable." }, 503);
    }

    // VirusTotal expects URL-safe Base64 without padding.
    const bytes = new TextEncoder().encode(urlText);

    let binary = "";
    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }

    const urlId = btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    let response: Response;

    try {
      response = await fetch(
        `https://www.virustotal.com/api/v3/urls/${urlId}`,
        {
          method: "GET",
          headers: {
            "x-apikey": c.env.VIRUSTOTAL_API_KEY,
          },
          signal: AbortSignal.timeout(10000),
        },
      );
    } catch (error) {
      console.error("VirusTotal URL lookup failed:", error);

      return c.json(
        {
          success: false,
          error: "Unable to contact the scanning service.",
        },
        502,
      );
    }

    if (response.status === 404) {
      return c.json({
        success: true,
        scan_type: "URL",
        status: "NOT_FOUND",
        url: urlText,
        message: "No existing VirusTotal URL report was found.",
      });
    }

    if (response.status === 429) {
      return c.json(
        {
          success: false,
          error: "VirusTotal rate limit reached. Try again later.",
        },
        429,
      );
    }

    if (!response.ok) {
      console.error("VirusTotal URL lookup status:", response.status);

      return c.json(
        {
          success: false,
          error: "Unable to retrieve the URL reputation report.",
        },
        502,
      );
    }

    const report = (await response.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: DetectionStats;
          last_analysis_date?: number;
          reputation?: number;
          title?: string;
        };
      };
    };

    const attributes = report.data?.attributes;
    const stats = attributes?.last_analysis_stats;

    if (!stats) {
      return c.json({
        success: true,
        scan_type: "URL",
        status: "NO_ANALYSIS",
        url: urlText,
        message: "No completed URL analysis is available.",
      });
    }

    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;

    const status =
      malicious > 0
        ? "MALICIOUS_DETECTIONS"
        : suspicious > 0
          ? "SUSPICIOUS_DETECTIONS"
          : "NO_DETECTIONS";

    return c.json({
      success: true,
      scan_type: "URL",
      status,
      url: urlText,
      title: attributes?.title ?? null,
      reputation: attributes?.reputation ?? null,
      detections: {
        malicious,
        suspicious,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
      },
      last_analysis_date: attributes?.last_analysis_date ?? null,
      message:
        status === "NO_DETECTIONS"
          ? "No detections were reported. This does not guarantee the URL is safe."
          : "Security detections were reported for this URL.",
    });
  } catch (error) {
    console.error("URL scanner failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to complete URL reputation lookup.",
      },
      500,
    );
  }
});

/* ==========================================
   STANDALONE FILE SCANNER
   POST /api/scanner/file/submit
========================================== */

scannerRoutes.post("/file/submit", async (c) => {
  const MAX_FILE_SIZE = 5 * 1024 * 1024;
  const MAX_REQUEST_SIZE = MAX_FILE_SIZE + 512 * 1024;

  try {
    // 1. Authenticate the Reporter.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    const reporter = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.is_active = 1
         AND u.role = 'REPORTER'
         AND a.role = 'REPORTER'`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!reporter || session.user.role !== "REPORTER") {
      return c.json(
        { success: false, error: "Reporter access required." },
        403,
      );
    }

    // 2. Check request type and advertised size.
    const contentType = c.req.header("content-type") ?? "";

    if (!contentType.toLowerCase().startsWith("multipart/form-data")) {
      return c.json(
        { success: false, error: "Multipart form data is required." },
        415,
      );
    }

    const advertisedLength = c.req.header("content-length");

    if (
      advertisedLength &&
      (!Number.isSafeInteger(Number(advertisedLength)) ||
        Number(advertisedLength) > MAX_REQUEST_SIZE)
    ) {
      return c.json(
        { success: false, error: "Upload request is too large." },
        413,
      );
    }

    // 3. Read the multipart request with a strict size limit.
    // Never buffer unlimited request data into Worker memory.

    let form: FormData;

    try {
      const requestBody = c.req.raw.body;

      if (!requestBody) {
        return c.json(
          {
            success: false,
            error: "Upload request body is missing.",
          },
          400,
        );
      }

      const reader = requestBody.getReader();

      const chunks: Uint8Array[] = [];
      let totalBytes = 0;

      try {
        while (true) {
          const { done, value } = await reader.read();

          if (done) {
            break;
          }

          totalBytes += value.byteLength;

          // MAX_REQUEST_SIZE includes the file plus
          // multipart form fields and overhead.
          if (totalBytes > MAX_REQUEST_SIZE) {
            await reader.cancel();

            return c.json(
              {
                success: false,
                error: "Upload request exceeds the maximum size.",
              },
              413,
            );
          }

          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }

      // Create one bounded buffer for multipart parsing.
      const requestBuffer = new ArrayBuffer(totalBytes);
      const requestBytes = new Uint8Array(requestBuffer);

      let offset = 0;

      for (const chunk of chunks) {
        requestBytes.set(chunk, offset);
        offset += chunk.byteLength;
      }

      // Parse only after confirming the complete request
      // does not exceed MAX_REQUEST_SIZE.
      const boundedResponse = new Response(requestBuffer, {
        headers: {
          "Content-Type": contentType,
        },
      });

      form = await boundedResponse.formData();
    } catch (error) {
      console.error("File upload parsing failed:", error);

      return c.json(
        {
          success: false,
          error: "Invalid upload form.",
        },
        400,
      );
    }

    const selectedFile = form.get("file");
    const consent = form.get("public_submission_consent");

    if (!(selectedFile instanceof File)) {
      return c.json({ success: false, error: "Please select a file." }, 400);
    }

    if (selectedFile.size === 0 || selectedFile.size > MAX_FILE_SIZE) {
      return c.json(
        {
          success: false,
          error: "File must be between 1 byte and 5 MB.",
        },
        413,
      );
    }

    // 4. Calculate file SHA-256.
    const bytes = await selectedFile.arrayBuffer();

    const digest = await crypto.subtle.digest("SHA-256", bytes);

    const sha256 = Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");

    if (!c.env.VIRUSTOTAL_API_KEY) {
      return c.json({ success: false, error: "Scanner unavailable." }, 503);
    }

    // 5. Check whether VirusTotal already knows this hash.
    let existing: Response;

    try {
      existing = await fetch(
        `https://www.virustotal.com/api/v3/files/${sha256}`,
        {
          headers: {
            "x-apikey": c.env.VIRUSTOTAL_API_KEY,
            Accept: "application/json",
          },
          signal: AbortSignal.timeout(15000),
        },
      );
    } catch {
      return c.json(
        {
          success: false,
          error: "Unable to contact VirusTotal.",
        },
        502,
      );
    }

    if (existing.status === 429) {
      return c.json(
        {
          success: false,
          error: "VirusTotal rate limit reached.",
        },
        429,
      );
    }

    if (existing.ok) {
      const report = (await existing.json()) as {
        data?: {
          id?: string;
          attributes?: {
            last_analysis_stats?: DetectionStats;
            last_analysis_date?: number;
          };
        };
      };

      if (report.data?.id?.toLowerCase() !== sha256) {
        return c.json(
          {
            success: false,
            error: "VirusTotal file identity verification failed.",
          },
          502,
        );
      }

      const stats = report.data.attributes?.last_analysis_stats;

      if (!stats) {
        return c.json({
          success: true,
          status: "NO_ANALYSIS",
          sha256,
          uploaded: false,
          message: "An existing report has no analysis statistics.",
        });
      }

      const malicious = stats.malicious ?? 0;
      const suspicious = stats.suspicious ?? 0;

      return c.json({
        success: true,
        status:
          malicious > 0
            ? "MALICIOUS_DETECTIONS"
            : suspicious > 0
              ? "SUSPICIOUS_DETECTIONS"
              : "NO_DETECTIONS",
        sha256,
        uploaded: false,
        detections: {
          malicious,
          suspicious,
          harmless: stats.harmless ?? 0,
          undetected: stats.undetected ?? 0,
        },
        last_analysis_date: report.data.attributes?.last_analysis_date ?? null,
        message:
          "Existing VirusTotal report retrieved. File contents were not uploaded to VirusTotal.",
      });
    }

    if (existing.status !== 404) {
      return c.json(
        {
          success: false,
          error: "Unable to check existing file reputation.",
        },
        502,
      );
    }

    // 6. Only submit unknown files with affirmative consent.
    if (consent !== "true") {
      return c.json({
        success: true,
        status: "CONSENT_REQUIRED",
        sha256,
        uploaded: false,
        message:
          "No existing report was found. Explicit permission is required before uploading the file to VirusTotal.",
      });
    }

    // 7. Submit the file directly to VirusTotal.
    const uploadBody = new FormData();

    uploadBody.append(
      "file",
      new Blob([bytes], {
        type: "application/octet-stream",
      }),
      selectedFile.name.slice(0, 150) || "uploaded-file",
    );

    let upload: Response;

    try {
      upload = await fetch("https://www.virustotal.com/api/v3/files", {
        method: "POST",
        headers: {
          "x-apikey": c.env.VIRUSTOTAL_API_KEY,
          Accept: "application/json",
        },
        body: uploadBody,
        signal: AbortSignal.timeout(30000),
      });
    } catch {
      // Upload outcome may be uncertain: don't retry automatically.
      return c.json(
        {
          success: false,
          error:
            "File submission outcome is uncertain. Do not retry immediately.",
        },
        502,
      );
    }

    if (upload.status === 429) {
      return c.json(
        {
          success: false,
          error: "VirusTotal rate limit reached.",
        },
        429,
      );
    }

    if (!upload.ok) {
      console.error("VirusTotal file upload failed:", upload.status);

      return c.json(
        {
          success: false,
          error: "VirusTotal could not accept the file.",
        },
        502,
      );
    }

    // 8. Return the analysis identifier.
    const result = (await upload.json()) as {
      data?: {
        id?: string;
        type?: string;
      };
    };

    if (result.data?.type !== "analysis" || !result.data.id) {
      return c.json(
        {
          success: false,
          error: "VirusTotal returned an invalid analysis response.",
        },
        502,
      );
    }

    // 9. Generate a signed, short-lived scan token.
    // This associates the analysis with the authenticated Reporter.
    // No D1 or R2 storage is required.

    const scanToken = await createScannerToken(
      c.env.BETTER_AUTH_SECRET,
      session.user.id,
      sha256,
      result.data.id,
    );

    return c.json(
      {
        success: true,
        scan_type: "FILE",
        status: "QUEUED",
        sha256,
        uploaded: true,

        // The browser uses this token to request results.
        scan_token: scanToken,

        message: "File submitted to VirusTotal. Analysis is pending.",
      },
      202,
    );
  } catch (error) {
    console.error("Standalone file scanner failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to process the selected file.",
      },
      500,
    );
  }
});

/* ==========================================
   STANDALONE FILE ANALYSIS RESULTS
   POST /api/scanner/file/result

   No D1 scan records or R2 file storage.
========================================== */

scannerRoutes.post("/file/result", async (c) => {
  try {
    // 1. Authenticate the current user.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    // 2. Verify the active Reporter account.
    const reporter = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.is_active = 1
         AND u.role = 'REPORTER'
         AND a.role = 'REPORTER'`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!reporter || session.user.role !== "REPORTER") {
      return c.json(
        {
          success: false,
          error: "Reporter access required.",
        },
        403,
      );
    }

    // 3. Read the scanner token supplied by the browser.
    const body: unknown = await c.req.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ success: false, error: "Invalid request body." }, 400);
    }

    const input = body as Record<string, unknown>;

    if (
      typeof input.scan_token !== "string" ||
      input.scan_token.length > 4096
    ) {
      return c.json(
        { success: false, error: "A valid scan token is required." },
        400,
      );
    }

    // 4. Verify the HMAC signature, expiry and ownership.
    const token = await verifyScannerToken(
      c.env.BETTER_AUTH_SECRET,
      input.scan_token,
      session.user.id,
    );

    if (!token) {
      return c.json(
        {
          success: false,
          error: "Invalid or expired scan token.",
        },
        403,
      );
    }

    if (!c.env.VIRUSTOTAL_API_KEY) {
      return c.json(
        {
          success: false,
          error: "Scanner unavailable.",
        },
        503,
      );
    }

    // 5. Retrieve the analysis from VirusTotal.
    let response: Response;

    try {
      response = await fetch(
        `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(
          token.analysisId,
        )}`,
        {
          method: "GET",
          headers: {
            "x-apikey": c.env.VIRUSTOTAL_API_KEY,
            Accept: "application/json",
          },
          signal: AbortSignal.timeout(15000),
        },
      );
    } catch {
      return c.json(
        {
          success: false,
          error: "Unable to contact VirusTotal.",
        },
        502,
      );
    }

    if (response.status === 429) {
      return c.json(
        {
          success: false,
          error: "VirusTotal rate limit reached.",
        },
        429,
      );
    }

    if (!response.ok) {
      return c.json(
        {
          success: false,
          error: "Unable to retrieve the file analysis.",
        },
        502,
      );
    }

    // 6. Parse the VirusTotal analysis response.
    const result = (await response.json()) as {
      data?: {
        id?: string;
        type?: string;
        attributes?: {
          status?: string;
          stats?: DetectionStats;
        };
      };
      meta?: {
        file_info?: {
          sha256?: string;
        };
      };
    };

    // 7. Verify the analysis belongs to the expected file.
    const returnedHash = result.meta?.file_info?.sha256?.toLowerCase();

    if (
      result.data?.type !== "analysis" ||
      result.data?.id !== token.analysisId ||
      returnedHash !== token.sha256
    ) {
      return c.json(
        {
          success: false,
          error: "VirusTotal file identity verification failed.",
        },
        502,
      );
    }

    // 8. Handle analysis still in progress.
    const analysisStatus = result.data.attributes?.status;

    if (analysisStatus !== "completed") {
      if (analysisStatus !== "queued" && analysisStatus !== "in-progress") {
        return c.json(
          {
            success: false,
            error: "Unknown VirusTotal analysis status.",
          },
          502,
        );
      }

      return c.json({
        success: true,
        scan_type: "FILE",
        status: "QUEUED",
        analysis_status: analysisStatus,
        sha256: token.sha256,
        message: "File analysis is still in progress.",
      });
    }

    // 9. Read completed detection statistics.
    const stats = result.data.attributes?.stats;

    if (!stats) {
      return c.json(
        {
          success: false,
          error: "Completed analysis contains no statistics.",
        },
        502,
      );
    }

    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;

    const scanStatus =
      malicious > 0
        ? "MALICIOUS_DETECTIONS"
        : suspicious > 0
          ? "SUSPICIOUS_DETECTIONS"
          : "NO_DETECTIONS";

    // 10. Return the results without saving scan history.
    return c.json({
      success: true,
      scan_type: "FILE",
      status: "COMPLETED",
      scan_status: scanStatus,
      sha256: token.sha256,
      detections: {
        malicious,
        suspicious,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
      },
      message:
        scanStatus === "NO_DETECTIONS"
          ? "No detections reported. This does not guarantee the file is safe."
          : "Security detections were reported for this file.",
    });
  } catch (error) {
    console.error("File analysis result lookup failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to retrieve file analysis results.",
      },
      500,
    );
  }
});
