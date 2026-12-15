import { Hono } from "hono";
import type { D1Database, R2Bucket } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  VIRUSTOTAL_API_KEY: string;
  EVIDENCE_BUCKET: R2Bucket;
};

type VirusTotalStats = {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  timeout?: number;
};

type ScanStatus =
  | "NOT_FOUND"
  | "NO_ANALYSIS"
  | "NO_DETECTIONS"
  | "SUSPICIOUS_DETECTIONS"
  | "MALICIOUS_DETECTIONS";

type CachedScan = {
  status: ScanStatus;
  malicious_count: number;
  suspicious_count: number;
  harmless_count: number;
  undetected_count: number;
  last_analysis_date: number | null;
  checked_at: string;
};

type EvidenceRecord = {
  id: number;
  incident_id: number;
  original_filename: string;
  sha256_hash: string;
};

type VirusTotalReport = {
  data?: {
    attributes?: {
      last_analysis_stats?: VirusTotalStats;
      last_analysis_date?: number;
    };
  };
};

export const virusTotalRoutes = new Hono<{
  Bindings: Bindings;
}>();

// Save a VirusTotal lookup result to D1.
// A cache error must not prevent a valid live result.
async function saveScan(
  db: D1Database,
  evidenceId: number,
  hash: string,
  status: ScanStatus,
  stats: VirusTotalStats = {},
  lastAnalysisDate: number | null = null,
): Promise<void> {
  try {
    await db
      .prepare(
        `INSERT INTO virustotal_scans (
         evidence_id,
         sha256_hash,
         status,
         malicious_count,
         suspicious_count,
         harmless_count,
         undetected_count,
         last_analysis_date
       )
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        evidenceId,
        hash,
        status,
        stats.malicious ?? 0,
        stats.suspicious ?? 0,
        stats.harmless ?? 0,
        stats.undetected ?? 0,
        lastAnalysisDate,
      )
      .run();
  } catch (error) {
    console.error("VirusTotal cache save failed:", error);
  }
}

// GET /api/evidence/file/:evidenceId/virustotal
virusTotalRoutes.get("/file/:evidenceId/virustotal", async (c) => {
  try {
    // 1. Authenticate the request
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json(
        {
          success: false,
          error: "Authentication required",
        },
        401,
      );
    }

    // 2. Validate the active security-team profile
    const user = await c.env.DB.prepare(
      `SELECT u.id, u.role
         FROM users u
         INNER JOIN "user" a
           ON a.id = u.auth_user_id
         WHERE u.auth_user_id = ?
           AND u.is_active = 1
           AND u.role = a.role
           AND u.role IN ('ANALYST', 'RESPONDER')`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string }>();

    if (!user || session.user.role !== user.role) {
      return c.json(
        {
          success: false,
          error: "Security team access required",
        },
        403,
      );
    }

    // 3. Validate the evidence ID
    const evidenceId = Number(c.req.param("evidenceId"));

    if (!Number.isSafeInteger(evidenceId) || evidenceId <= 0) {
      return c.json(
        {
          success: false,
          error: "Invalid evidence ID",
        },
        400,
      );
    }

    // 4. Verify evidence-level authorization
    const evidence = await c.env.DB.prepare(
      `SELECT
           e.id,
           e.incident_id,
           e.original_filename,
           e.sha256_hash
         FROM evidence e
         INNER JOIN incidents i
           ON i.id = e.incident_id
         WHERE e.id = ?
           AND (
             ? = 'ANALYST'
             OR (
               ? = 'RESPONDER'
               AND i.assigned_responder_id = ?
             )
           )`,
    )
      .bind(evidenceId, user.role, user.role, user.id)
      .first<EvidenceRecord>();

    if (!evidence) {
      return c.json(
        {
          success: false,
          error: "Evidence not found or access denied",
        },
        404,
      );
    }

    // Copy validated values into local constants
    const validEvidence = evidence;
    const hash = validEvidence.sha256_hash.toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(hash)) {
      return c.json(
        {
          success: false,
          error: "Invalid stored SHA-256 hash",
        },
        422,
      );
    }

    // 5. Check the 24-hour D1 cache
    const cached = await c.env.DB.prepare(
      `SELECT
           status,
           malicious_count,
           suspicious_count,
           harmless_count,
           undetected_count,
           last_analysis_date,
           checked_at
         FROM virustotal_scans
         WHERE evidence_id = ?
           AND sha256_hash = ?
           AND checked_at >= datetime('now', '-24 hours')
         ORDER BY checked_at DESC, id DESC
         LIMIT 1`,
    )
      .bind(validEvidence.id, hash)
      .first<CachedScan>();

    const reportUrl = `https://www.virustotal.com/gui/file/${hash}`;

    if (cached) {
      return c.json({
        success: true,
        cached: true,
        evidence_id: validEvidence.id,
        incident_id: validEvidence.incident_id,
        filename: validEvidence.original_filename,
        sha256: hash,
        status: cached.status,
        statistics: {
          malicious: cached.malicious_count,
          suspicious: cached.suspicious_count,
          harmless: cached.harmless_count,
          undetected: cached.undetected_count,
        },
        last_analysis_date: cached.last_analysis_date,
        checked_at: cached.checked_at,
        report_url: cached.status === "NOT_FOUND" ? null : reportUrl,
        message:
          cached.status === "NOT_FOUND"
            ? "No existing VirusTotal report was found."
            : undefined,
      });
    }

    // 6. Check the API key
    if (!c.env.VIRUSTOTAL_API_KEY) {
      return c.json(
        {
          success: false,
          error: "VirusTotal integration is not configured",
        },
        503,
      );
    }

    // 7. Request an existing file report by SHA-256
    const response = await fetch(
      `https://www.virustotal.com/api/v3/files/${hash}`,
      {
        method: "GET",
        headers: {
          "x-apikey": c.env.VIRUSTOTAL_API_KEY,
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(10000),
      },
    );

    // File hash not present in VirusTotal
    if (response.status === 404) {
      await saveScan(c.env.DB, validEvidence.id, hash, "NOT_FOUND");

      return c.json({
        success: true,
        cached: false,
        evidence_id: validEvidence.id,
        sha256: hash,
        status: "NOT_FOUND",
        message: "No existing VirusTotal report was found.",
      });
    }

    if (response.status === 429) {
      return c.json(
        {
          success: false,
          error: "VirusTotal API quota exceeded.",
        },
        429,
      );
    }

    if (response.status === 401 || response.status === 403) {
      return c.json(
        {
          success: false,
          error: "VirusTotal API authentication failed.",
        },
        502,
      );
    }

    if (!response.ok) {
      return c.json(
        {
          success: false,
          error: "VirusTotal service unavailable.",
        },
        502,
      );
    }

    // 8. Read VirusTotal analysis statistics
    const report = (await response.json()) as VirusTotalReport;

    const stats = report.data?.attributes?.last_analysis_stats;

    const lastAnalysisDate =
      report.data?.attributes?.last_analysis_date ?? null;

    if (!stats) {
      await saveScan(c.env.DB, validEvidence.id, hash, "NO_ANALYSIS");

      return c.json({
        success: true,
        cached: false,
        evidence_id: validEvidence.id,
        sha256: hash,
        status: "NO_ANALYSIS",
        message:
          "A VirusTotal report exists, but analysis statistics are unavailable.",
      });
    }

    // 9. Classify the detection result
    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;

    const status: ScanStatus =
      malicious > 0
        ? "MALICIOUS_DETECTIONS"
        : suspicious > 0
          ? "SUSPICIOUS_DETECTIONS"
          : "NO_DETECTIONS";

    // 10. Cache the completed lookup
    await saveScan(
      c.env.DB,
      validEvidence.id,
      hash,
      status,
      stats,
      lastAnalysisDate,
    );

    // 11. Return a limited, safe API response
    return c.json({
      success: true,
      cached: false,
      evidence_id: validEvidence.id,
      incident_id: validEvidence.incident_id,
      filename: validEvidence.original_filename,
      sha256: hash,
      status,
      statistics: {
        malicious,
        suspicious,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
        timeout: stats.timeout ?? 0,
      },
      last_analysis_date: lastAnalysisDate,
      report_url: reportUrl,
    });
  } catch (error) {
    console.error("VirusTotal lookup failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to complete VirusTotal lookup",
      },
      502,
    );
  }
});

/**
 * POST /api/evidence/file/:evidenceId/virustotal/consent
 *
 * Records explicit Reporter authorization for public
 * VirusTotal submission of one evidence file.
 *
 * This endpoint does NOT submit the file.
 */
virusTotalRoutes.post("/file/:evidenceId/virustotal/consent", async (c) => {
  try {
    // 1. Authenticate the user
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json(
        {
          success: false,
          error: "Authentication required",
        },
        401,
      );
    }

    // 2. Verify active Reporter role
    const user = await c.env.DB.prepare(
      `SELECT u.id, u.role
         FROM users u
         INNER JOIN "user" a
           ON a.id = u.auth_user_id
         WHERE u.auth_user_id = ?
           AND u.is_active = 1
           AND u.role = a.role
           AND u.role = 'REPORTER'`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string }>();

    if (!user || session.user.role !== "REPORTER") {
      return c.json(
        {
          success: false,
          error: "Reporter access required",
        },
        403,
      );
    }

    // 3. Validate evidence ID
    const evidenceId = Number(c.req.param("evidenceId"));

    if (!Number.isSafeInteger(evidenceId) || evidenceId <= 0) {
      return c.json(
        {
          success: false,
          error: "Invalid evidence ID",
        },
        400,
      );
    }

    // 4. Require explicit affirmative consent
    const body = await c.req.json().catch(() => null);

    if (
      !body ||
      typeof body !== "object" ||
      body.public_submission_consent !== true
    ) {
      return c.json(
        {
          success: false,
          error: "Explicit public submission consent required",
        },
        400,
      );
    }

    // 5. Verify file and incident ownership
    const evidence = await c.env.DB.prepare(
      `SELECT e.id
         FROM evidence e
         INNER JOIN incidents i
           ON i.id = e.incident_id
         WHERE e.id = ?
           AND e.uploaded_by = ?
           AND i.reporter_id = ?
           AND e.visibility = 'SHARED'`,
    )
      .bind(evidenceId, user.id, user.id)
      .first<{ id: number }>();

    if (!evidence) {
      return c.json(
        {
          success: false,
          error: "Evidence not found or access denied",
        },
        404,
      );
    }

    // 6. Record consent only once for this file
    const result = await c.env.DB.prepare(
      `INSERT OR IGNORE INTO virustotal_submissions
           (evidence_id, authorized_by, status)
         VALUES (?, ?, 'PENDING')`,
    )
      .bind(evidenceId, user.id)
      .run();

    if (!result.success) {
      return c.json(
        {
          success: false,
          error: "Unable to record consent",
        },
        500,
      );
    }

    // 7. Retrieve the recorded consent
    const submission = await c.env.DB.prepare(
      `SELECT
           evidence_id,
           authorized_by,
           consent_recorded_at,
           status
         FROM virustotal_submissions
         WHERE evidence_id = ?
           AND authorized_by = ?`,
    )
      .bind(evidenceId, user.id)
      .first<{
        evidence_id: number;
        authorized_by: number;
        consent_recorded_at: string;
        status: string;
      }>();

    if (!submission) {
      return c.json(
        {
          success: false,
          error: "Consent record could not be verified",
        },
        409,
      );
    }

    return c.json({
      success: true,
      message: "VirusTotal public submission consent recorded",
      submission: {
        evidence_id: submission.evidence_id,
        consent_recorded_at: submission.consent_recorded_at,
        status: submission.status,
      },
    });
  } catch (error) {
    console.error("VirusTotal consent recording failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to record VirusTotal consent",
      },
      500,
    );
  }
});

/**
 * POST /api/evidence/file/:evidenceId/virustotal/submit
 *
 * Submit an explicitly authorized evidence file
 * for public VirusTotal analysis.
 */
virusTotalRoutes.post("/file/:evidenceId/virustotal/submit", async (c) => {
  const evidenceId = Number(c.req.param("evidenceId"));

  if (!Number.isSafeInteger(evidenceId) || evidenceId <= 0) {
    return c.json(
      {
        success: false,
        error: "Invalid evidence ID",
      },
      400,
    );
  }

  const auth = createAuth(c.env);
  const session = await auth.api.getSession({
    headers: c.req.raw.headers,
  });

  if (!session?.user) {
    return c.json(
      {
        success: false,
        error: "Authentication required",
      },
      401,
    );
  }

  // Only the original active Reporter may initiate submission.
  const user = await c.env.DB.prepare(
    `SELECT u.id, u.role
       FROM users u
       INNER JOIN "user" a ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.is_active = 1
         AND u.role = 'REPORTER'
         AND u.role = a.role`,
  )
    .bind(session.user.id)
    .first<{ id: number; role: string }>();

  if (!user || session.user.role !== "REPORTER") {
    return c.json(
      {
        success: false,
        error: "Reporter access required",
      },
      403,
    );
  }

  // Verify the file, incident ownership and recorded consent.
  const evidence = await c.env.DB.prepare(
    `SELECT
         e.id,
         e.original_filename,
         e.storage_key,
         e.file_type,
         e.file_size,
         e.sha256_hash
       FROM evidence e
       INNER JOIN incidents i
         ON i.id = e.incident_id
       INNER JOIN virustotal_submissions s
         ON s.evidence_id = e.id
       WHERE e.id = ?
         AND e.uploaded_by = ?
         AND i.reporter_id = ?
         AND e.visibility = 'SHARED'
         AND s.authorized_by = ?
         AND s.status = 'PENDING'`,
  )
    .bind(evidenceId, user.id, user.id, user.id)
    .first<{
      id: number;
      original_filename: string;
      storage_key: string;
      file_type: string;
      file_size: number;
      sha256_hash: string;
    }>();

  if (!evidence) {
    return c.json(
      {
        success: false,
        error: "Evidence unavailable, already submitted, or consent missing",
      },
      409,
    );
  }

  if (!c.env.VIRUSTOTAL_API_KEY) {
    return c.json(
      {
        success: false,
        error: "VirusTotal API is not configured",
      },
      503,
    );
  }

  // Atomically claim this pending submission.
  // Prevent two requests from intentionally submitting it twice.
  const claim = await c.env.DB.prepare(
    `UPDATE virustotal_submissions
       SET status = 'SUBMITTING',
           updated_at = CURRENT_TIMESTAMP
       WHERE evidence_id = ?
         AND authorized_by = ?
         AND status = 'PENDING'`,
  )
    .bind(evidenceId, user.id)
    .run();

  if (claim.meta.changes !== 1) {
    return c.json(
      {
        success: false,
        error: "Submission already started",
      },
      409,
    );
  }

  // This flag distinguishes failures before and after
  // an external submission may have been accepted.
  let externalRequestStarted = false;

  try {
    const hash = evidence.sha256_hash.toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(hash)) {
      throw new Error("Invalid stored SHA-256 hash");
    }

    if (evidence.file_size <= 0 || evidence.file_size > 5 * 1024 * 1024) {
      throw new Error("Unsupported evidence size");
    }

    // Look for an existing analysis first.
    const existing = await fetch(
      `https://www.virustotal.com/api/v3/files/${hash}`,
      {
        headers: {
          "x-apikey": c.env.VIRUSTOTAL_API_KEY,
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(15000),
      },
    );

    if (existing.ok) {
      // Retrieve the existing VirusTotal file report.
      const report = (await existing.json()) as {
        data?: {
          id?: string;
          attributes?: {
            last_analysis_stats?: VirusTotalStats;
            last_analysis_date?: number;
          };
        };
      };

      // Verify that the report corresponds to this evidence.
      if (report.data?.id?.toLowerCase() !== hash) {
        throw new Error("VirusTotal file hash verification failed");
      }

      const stats = report.data?.attributes?.last_analysis_stats;

      // Save statistics when VirusTotal has completed analysis.
      if (stats) {
        const scanStatus: ScanStatus =
          (stats.malicious ?? 0) > 0
            ? "MALICIOUS_DETECTIONS"
            : (stats.suspicious ?? 0) > 0
              ? "SUSPICIOUS_DETECTIONS"
              : "NO_DETECTIONS";

        await saveScan(
          c.env.DB,
          evidenceId,
          hash,
          scanStatus,
          stats,
          report.data?.attributes?.last_analysis_date ?? null,
        );
      }

      await c.env.DB.prepare(
        `UPDATE virustotal_submissions
     SET status = 'COMPLETED',
         completed_at = CURRENT_TIMESTAMP,
         updated_at = CURRENT_TIMESTAMP,
         error_message = NULL
     WHERE evidence_id = ?
       AND status = 'SUBMITTING'`,
      )
        .bind(evidenceId)
        .run();

      return c.json({
        success: true,
        status: "COMPLETED",
        evidence_id: evidenceId,
        scan_status: stats
          ? (stats.malicious ?? 0) > 0
            ? "MALICIOUS_DETECTIONS"
            : (stats.suspicious ?? 0) > 0
              ? "SUSPICIOUS_DETECTIONS"
              : "NO_DETECTIONS"
          : "NO_ANALYSIS",
        statistics: stats ?? null,
        message: stats
          ? "Existing VirusTotal report retrieved and cached"
          : "Existing report found; analysis statistics unavailable",
        report_url: `https://www.virustotal.com/gui/file/${hash}`,
      });
    }

    if (existing.status !== 404) {
      throw new Error(`VirusTotal lookup returned HTTP ${existing.status}`);
    }

    // No existing report: retrieve the consented file from R2.
    const object = await c.env.EVIDENCE_BUCKET.get(evidence.storage_key);

    if (!object) {
      throw new Error("Evidence file missing from R2");
    }

    const bytes = await object.arrayBuffer();

    if (bytes.byteLength !== evidence.file_size) {
      throw new Error("Evidence size verification failed");
    }

    // Verify file integrity before public submission.
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    const actualHash = Array.from(new Uint8Array(digest), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");

    if (actualHash !== hash) {
      throw new Error("Evidence SHA-256 integrity mismatch");
    }

    const body = new FormData();

    body.append(
      "file",
      new Blob([bytes], { type: evidence.file_type }),
      evidence.original_filename,
    );

    externalRequestStarted = true;

    const response = await fetch("https://www.virustotal.com/api/v3/files", {
      method: "POST",
      headers: {
        "x-apikey": c.env.VIRUSTOTAL_API_KEY,
        Accept: "application/json",
      },
      body,
      signal: AbortSignal.timeout(30000),
    });

    if (!response.ok) {
      throw new Error(`VirusTotal submission returned HTTP ${response.status}`);
    }

    const result = (await response.json()) as {
      data?: { id?: string; type?: string };
    };

    const analysisId = result.data?.id;

    if (!analysisId || result.data?.type !== "analysis") {
      throw new Error("VirusTotal did not return a valid analysis ID");
    }

    await c.env.DB.prepare(
      `UPDATE virustotal_submissions
         SET status = 'QUEUED',
             analysis_id = ?,
             submitted_at = CURRENT_TIMESTAMP,
             updated_at = CURRENT_TIMESTAMP,
             error_message = NULL
         WHERE evidence_id = ?
           AND status = 'SUBMITTING'`,
    )
      .bind(analysisId, evidenceId)
      .run();

    return c.json({
      success: true,
      status: "QUEUED",
      evidence_id: evidenceId,
      message: "File submitted to VirusTotal for analysis",
    });
  } catch (error) {
    console.error("VirusTotal submission failed:", error);

    // If transmission may have started, do not automatically retry:
    // VirusTotal might have received the file already.
    const errorText =
      error instanceof Error ? error.message : "Unknown submission error";

    await c.env.DB.prepare(
      `UPDATE virustotal_submissions
         SET status = 'FAILED',
             error_message = ?,
             updated_at = CURRENT_TIMESTAMP
         WHERE evidence_id = ?
           AND status = 'SUBMITTING'`,
    )
      .bind(
        externalRequestStarted
          ? "Submission outcome uncertain; manual review required"
          : errorText.slice(0, 300),
        evidenceId,
      )
      .run()
      .catch(console.error);

    return c.json(
      {
        success: false,
        error: externalRequestStarted
          ? "Submission outcome uncertain. Check status before retrying."
          : "VirusTotal submission preparation failed.",
      },
      502,
    );
  }
});

/**
 * GET /api/evidence/file/:evidenceId/virustotal/submission-status
 *
 * Check the status of a previously authorized submission.
 * No file is uploaded by this endpoint.
 */
virusTotalRoutes.get(
  "/file/:evidenceId/virustotal/submission-status",
  async (c) => {
    try {
      const auth = createAuth(c.env);
      const session = await auth.api.getSession({
        headers: c.req.raw.headers,
      });

      if (!session?.user) {
        return c.json(
          {
            success: false,
            error: "Authentication required",
          },
          401,
        );
      }

      const user = await c.env.DB.prepare(
        `SELECT u.id, u.role
         FROM users u
         INNER JOIN "user" a ON a.id = u.auth_user_id
         WHERE u.auth_user_id = ?
           AND u.is_active = 1
           AND u.role = a.role`,
      )
        .bind(session.user.id)
        .first<{ id: number; role: string }>();

      if (!user || session.user.role !== user.role) {
        return c.json(
          {
            success: false,
            error: "Access denied",
          },
          403,
        );
      }

      const evidenceId = Number(c.req.param("evidenceId"));

      if (!Number.isSafeInteger(evidenceId) || evidenceId <= 0) {
        return c.json(
          {
            success: false,
            error: "Invalid evidence ID",
          },
          400,
        );
      }

      // Enforce authorization at the individual evidence level.
      const submission = await c.env.DB.prepare(
        `SELECT
           s.evidence_id,
           s.status,
           s.analysis_id,
           e.sha256_hash
         FROM virustotal_submissions s
         JOIN evidence e ON e.id = s.evidence_id
         JOIN incidents i ON i.id = e.incident_id
         WHERE e.id = ?
           AND (
             (? = 'REPORTER'
               AND i.reporter_id = ?
               AND e.uploaded_by = ?
               AND e.visibility = 'SHARED')
             OR (? = 'ANALYST')
             OR (? = 'RESPONDER'
               AND i.assigned_responder_id = ?)
           )`,
      )
        .bind(
          evidenceId,
          user.role,
          user.id,
          user.id,
          user.role,
          user.role,
          user.id,
        )
        .first<{
          evidence_id: number;
          status: string;
          analysis_id: string | null;
          sha256_hash: string;
        }>();

      if (!submission) {
        return c.json(
          {
            success: false,
            error: "Submission not found or access denied",
          },
          404,
        );
      }

      // Return saved results for completed submissions.
      // Only queued analyses need another VirusTotal API call.
      if (submission.status === "COMPLETED") {
        const savedScan = await c.env.DB.prepare(
          `SELECT
             status,
             malicious_count,
             suspicious_count,
             harmless_count,
             undetected_count,
             last_analysis_date,
             checked_at
           FROM virustotal_scans
           WHERE evidence_id = ?
             AND sha256_hash = ?
           ORDER BY checked_at DESC, id DESC
           LIMIT 1`,
        )
          .bind(evidenceId, submission.sha256_hash.toLowerCase())
          .first<CachedScan>();

        // If a submission is complete but its statistics
        // were never cached, retrieve the existing file
        // report from VirusTotal without uploading again.
        if (!savedScan) {
          if (!c.env.VIRUSTOTAL_API_KEY) {
            return c.json(
              {
                success: false,
                error: "VirusTotal is not configured",
              },
              503,
            );
          }

          const hash = submission.sha256_hash.toLowerCase();

          if (!/^[a-f0-9]{64}$/.test(hash)) {
            return c.json(
              {
                success: false,
                error: "Invalid evidence SHA-256",
              },
              422,
            );
          }

          const reportResponse = await fetch(
            `https://www.virustotal.com/api/v3/files/${hash}`,
            {
              headers: {
                "x-apikey": c.env.VIRUSTOTAL_API_KEY,
                Accept: "application/json",
              },
              signal: AbortSignal.timeout(15000),
            },
          );

          if (reportResponse.status === 429) {
            return c.json(
              {
                success: false,
                error: "VirusTotal API rate limit reached",
              },
              429,
            );
          }

          if (!reportResponse.ok) {
            return c.json(
              {
                success: false,
                error: "Unable to retrieve VirusTotal file report",
              },
              502,
            );
          }

          const report = (await reportResponse.json()) as {
            data?: {
              id?: string;
              attributes?: {
                last_analysis_stats?: VirusTotalStats;
                last_analysis_date?: number;
              };
            };
          };

          // Verify that the returned report belongs to
          // the same evidence file.
          if (report.data?.id?.toLowerCase() !== hash) {
            return c.json(
              {
                success: false,
                error: "VirusTotal file hash verification failed",
              },
              502,
            );
          }

          const stats = report.data?.attributes?.last_analysis_stats;

          if (!stats) {
            return c.json({
              success: true,
              evidence_id: evidenceId,
              status: "COMPLETED",
              scan_status: "NO_ANALYSIS",
              statistics: null,
              message: "Analysis statistics are not yet available",
            });
          }

          const scanStatus: ScanStatus =
            (stats.malicious ?? 0) > 0
              ? "MALICIOUS_DETECTIONS"
              : (stats.suspicious ?? 0) > 0
                ? "SUSPICIOUS_DETECTIONS"
                : "NO_DETECTIONS";

          await saveScan(
            c.env.DB,
            evidenceId,
            hash,
            scanStatus,
            stats,
            report.data?.attributes?.last_analysis_date ?? null,
          );

          return c.json({
            success: true,
            evidence_id: evidenceId,
            status: "COMPLETED",
            scan_status: scanStatus,
            statistics: {
              malicious: stats.malicious ?? 0,
              suspicious: stats.suspicious ?? 0,
              harmless: stats.harmless ?? 0,
              undetected: stats.undetected ?? 0,
            },
            report_url: `https://www.virustotal.com/gui/file/${hash}`,
          });
        }

        return c.json({
          success: true,
          evidence_id: evidenceId,
          status: "COMPLETED",
          scan_status: savedScan?.status ?? "NO_ANALYSIS",
          statistics: savedScan
            ? {
                malicious: savedScan.malicious_count,
                suspicious: savedScan.suspicious_count,
                harmless: savedScan.harmless_count,
                undetected: savedScan.undetected_count,
              }
            : null,
          checked_at: savedScan?.checked_at ?? null,
          report_url: `https://www.virustotal.com/gui/file/${submission.sha256_hash}`,
        });
      }

      // Pending, failed and submitting records do not need polling.
      if (submission.status !== "QUEUED" || !submission.analysis_id) {
        return c.json({
          success: true,
          evidence_id: evidenceId,
          status: submission.status,
        });
      }

      if (!c.env.VIRUSTOTAL_API_KEY) {
        return c.json(
          {
            success: false,
            error: "VirusTotal is not configured",
          },
          503,
        );
      }

      const response = await fetch(
        `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(
          submission.analysis_id,
        )}`,
        {
          headers: {
            "x-apikey": c.env.VIRUSTOTAL_API_KEY,
            Accept: "application/json",
          },
          signal: AbortSignal.timeout(15000),
        },
      );

      if (response.status === 429) {
        return c.json(
          {
            success: false,
            error: "VirusTotal rate limit reached",
          },
          429,
        );
      }

      if (!response.ok) {
        return c.json(
          {
            success: false,
            error: "Unable to retrieve VirusTotal analysis",
          },
          502,
        );
      }

      const result = (await response.json()) as {
        data?: {
          id?: string;
          type?: string;
          attributes?: {
            status?: string;
            stats?: VirusTotalStats;
          };
        };
        meta?: {
          file_info?: {
            sha256?: string;
          };
        };
      };

      // Verify the VirusTotal response represents an analysis
      // associated with the evidence file stored in CaseVigil.
      const expectedHash = submission.sha256_hash.toLowerCase();

      const returnedHash = result.meta?.file_info?.sha256?.toLowerCase();

      if (result.data?.type !== "analysis" || returnedHash !== expectedHash) {
        console.error("VirusTotal verification failed:", {
          evidenceId,
          returnedType: result.data?.type,
          hasFileHash: Boolean(returnedHash),
          matchingHash: returnedHash === expectedHash,
        });

        return c.json(
          {
            success: false,
            error: "VirusTotal analysis file verification failed",
          },
          502,
        );
      }

      const analysisStatus = result.data?.attributes?.status;

      if (analysisStatus !== "completed") {
        return c.json({
          success: true,
          evidence_id: evidenceId,
          status: "QUEUED",
          analysis_status: analysisStatus ?? "unknown",
          message: "VirusTotal analysis is not complete",
        });
      }

      const stats = result.data?.attributes?.stats;

      if (!stats) {
        return c.json(
          {
            success: false,
            error: "Completed analysis has no statistics",
          },
          502,
        );
      }

      const malicious = stats.malicious ?? 0;
      const suspicious = stats.suspicious ?? 0;

      const scanStatus: ScanStatus =
        malicious > 0
          ? "MALICIOUS_DETECTIONS"
          : suspicious > 0
            ? "SUSPICIOUS_DETECTIONS"
            : "NO_DETECTIONS";

      // Persist scan statistics in the existing cache.
      await saveScan(
        c.env.DB,
        evidenceId,
        submission.sha256_hash.toLowerCase(),
        scanStatus,
        stats,
      );

      // Mark the submission completed.
      await c.env.DB.prepare(
        `UPDATE virustotal_submissions
         SET status = 'COMPLETED',
             completed_at = CURRENT_TIMESTAMP,
             updated_at = CURRENT_TIMESTAMP,
             error_message = NULL
         WHERE evidence_id = ?
           AND status = 'QUEUED'`,
      )
        .bind(evidenceId)
        .run();

      return c.json({
        success: true,
        evidence_id: evidenceId,
        status: "COMPLETED",
        scan_status: scanStatus,
        statistics: {
          malicious,
          suspicious,
          harmless: stats.harmless ?? 0,
          undetected: stats.undetected ?? 0,
        },
        report_url: `https://www.virustotal.com/gui/file/${submission.sha256_hash}`,
      });
    } catch (error) {
      console.error("VirusTotal status check failed:", error);

      return c.json(
        {
          success: false,
          error: "Unable to check analysis status",
        },
        502,
      );
    }
  },
);
