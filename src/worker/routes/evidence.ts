import { Hono } from "hono";
import type { D1Database, R2Bucket } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  EVIDENCE_BUCKET: R2Bucket;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  VIRUSTOTAL_API_KEY: string;
};

export const evidenceRoutes = new Hono<{
  Bindings: Bindings;
}>();

const MAX_FILE_SIZE = 5 * 1024 * 1024;

function detectFileType(bytes: Uint8Array): string | null {
  if (
    bytes.length >= 5 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46 &&
    bytes[4] === 0x2d
  ) {
    return "application/pdf";
  }

  if (
    bytes.length >= 8 &&
    [137, 80, 78, 71, 13, 10, 26, 10].every((value, i) => bytes[i] === value)
  ) {
    return "image/png";
  }

  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  ) {
    return "image/jpeg";
  }

  try {
    const text = new TextDecoder("utf-8", {
      fatal: true,
    }).decode(bytes);

    if (!text.includes("\0")) {
      return "text/plain";
    }
  } catch {
    return null;
  }

  return null;
}

// POST /api/evidence/:incidentId/upload
evidenceRoutes.post("/:incidentId/upload", async (c) => {
  try {
    // 1. Verify login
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

    // 2. Identify the authenticated application user
    const user = await c.env.DB.prepare(
      `SELECT id, role
       FROM users
       WHERE auth_user_id = ?
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string }>();

    if (!user) {
      return c.json(
        {
          success: false,
          error: "Active user profile required",
        },
        403,
      );
    }

    if (
      session.user.role !== user.role ||
      !["REPORTER", "RESPONDER"].includes(user.role)
    ) {
      return c.json(
        {
          success: false,
          error: "Evidence upload access denied",
        },
        403,
      );
    }

    // 3. Validate the incident ID
    const incidentId = Number(c.req.param("incidentId"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json(
        {
          success: false,
          error: "Invalid incident ID",
        },
        400,
      );
    }

    // 4. Verify incident-specific upload permission
    let incident;

    if (user.role === "REPORTER") {
      // Reporters can upload only to their own active incidents
      incident = await c.env.DB.prepare(
        `SELECT id FROM incidents
         WHERE id = ?
           AND reporter_id = ?
           AND status NOT IN ('RESOLVED', 'CLOSED')`,
      )
        .bind(incidentId, user.id)
        .first<{ id: number }>();
    } else {
      // Responders retain their existing assignment restrictions
      incident = await c.env.DB.prepare(
        `SELECT id FROM incidents
         WHERE id = ?
           AND assigned_responder_id = ?
           AND status = 'UNDER_INVESTIGATION'`,
      )
        .bind(incidentId, user.id)
        .first<{ id: number }>();
    }

    if (!incident) {
      return c.json(
        {
          success: false,
          error: "Incident unavailable for evidence upload",
        },
        403,
      );
    }

    // 4. Read the uploaded file
    const contentLength = Number(c.req.header("content-length") ?? 0);

    if (contentLength > MAX_FILE_SIZE + 1024 * 1024) {
      return c.json(
        {
          success: false,
          error: "Upload request is too large",
        },
        413,
      );
    }

    const form = await c.req.formData().catch(() => null);
    const file = form?.get("file");

    if (!(file instanceof File)) {
      return c.json(
        {
          success: false,
          error: "Evidence file required",
        },
        400,
      );
    }

    if (file.size === 0 || file.size > MAX_FILE_SIZE) {
      return c.json(
        {
          success: false,
          error: "File must be between 1 byte and 5 MB",
        },
        400,
      );
    }

    // 5. Check filename and actual file signature
    const filename = file.name;

    if (
      !filename ||
      filename.length > 255 ||
      /[\/\\\x00-\x1f\x7f]/.test(filename)
    ) {
      return c.json(
        {
          success: false,
          error: "Invalid filename",
        },
        400,
      );
    }

    const extension = filename.split(".").pop()?.toLowerCase();

    const allowedExtensions: Record<string, string> = {
      pdf: "application/pdf",
      png: "image/png",
      jpg: "image/jpeg",
      jpeg: "image/jpeg",
      txt: "text/plain",
    };

    const expectedType = allowedExtensions[extension ?? ""];

    if (!expectedType) {
      return c.json(
        {
          success: false,
          error: "Unsupported file extension",
        },
        400,
      );
    }

    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const detectedType = detectFileType(bytes);

    if (detectedType !== expectedType) {
      return c.json(
        {
          success: false,
          error: "File content does not match its extension",
        },
        400,
      );
    }

    // 6. Calculate SHA-256
    const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);

    const sha256Hash = Array.from(new Uint8Array(hashBuffer))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");

    // 7. Generate a private R2 storage key
    const storageKey = `incidents/${incidentId}/${crypto.randomUUID()}`;

    // 8. Save file to R2
    await c.env.EVIDENCE_BUCKET.put(storageKey, buffer, {
      httpMetadata: {
        contentType: detectedType,
      },
    });

    // 9. Save metadata in D1
    try {
      const visibility = user.role === "REPORTER" ? "SHARED" : "INTERNAL";

      const result = await c.env.DB.prepare(
        `INSERT INTO evidence
         (
           incident_id,
           uploaded_by,
           original_filename,   
           storage_key,
           file_type,
           file_size,
           sha256_hash,
           visibility
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          incidentId,
          user.id,
          filename,
          storageKey,
          detectedType,
          file.size,
          sha256Hash,
          visibility,
        )
        .run();

      return c.json(
        {
          success: true,
          evidence_id: result.meta.last_row_id,
          filename,
          file_size: file.size,
          sha256_hash: sha256Hash,
          visibility,
          message: "Evidence uploaded successfully",
        },
        201,
      );
    } catch (dbError) {
      try {
        await c.env.EVIDENCE_BUCKET.delete(storageKey);
      } catch (cleanupError) {
        console.error("Evidence cleanup failed:", cleanupError);
      }

      throw dbError;
    }
  } catch (error) {
    console.error("Evidence upload failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to upload evidence",
      },
      500,
    );
  }
});

// GET /api/evidence/file/:evidenceId/download
evidenceRoutes.get("/:incidentId", async (c) => {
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

    // Identify the active application user
    const user = await c.env.DB.prepare(
      `SELECT id, role
       FROM users
       WHERE auth_user_id = ?
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string }>();

    if (
      !user ||
      session.user.role !== user.role ||
      !["REPORTER", "ANALYST", "RESPONDER"].includes(user.role)
    ) {
      return c.json(
        {
          success: false,
          error: "Evidence access denied",
        },
        403,
      );
    }

    const incidentId = Number(c.req.param("incidentId"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json(
        {
          success: false,
          error: "Invalid incident ID",
        },
        400,
      );
    }

    // Check incident-specific access permissions
    const incident = await c.env.DB.prepare(
      `SELECT id
       FROM incidents
       WHERE id = ?
         AND (
           (? = 'REPORTER' AND reporter_id = ?)
           OR (? = 'RESPONDER' AND assigned_responder_id = ?)
           OR (? = 'ANALYST')
         )`,
    )
      .bind(incidentId, user.role, user.id, user.role, user.id, user.role)
      .first<{ id: number }>();

    if (!incident) {
      return c.json(
        {
          success: false,
          error: "Incident not found or access denied",
        },
        404,
      );
    }

    // Reporters see SHARED evidence only.
    // Analysts and assigned Responders can see both visibility levels.
    const result = await c.env.DB.prepare(
      `SELECT
         id,
         incident_id,
         original_filename,
         file_type,
         file_size,
         sha256_hash,
         visibility,
         uploaded_at
       FROM evidence
       WHERE incident_id = ?
         AND (? != 'REPORTER' OR visibility = 'SHARED')
       ORDER BY uploaded_at DESC, id DESC`,
    )
      .bind(incidentId, user.role)
      .all();

    return c.json({
      success: true,
      evidence: result.results,
    });
  } catch (error) {
    console.error("Evidence listing failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to retrieve evidence",
      },
      500,
    );
  }
});

// GET /api/evidence/file/:evidenceId/download
evidenceRoutes.get("/file/:evidenceId/download", async (c) => {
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
      `SELECT id, role
       FROM users
       WHERE auth_user_id = ?
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string }>();

    if (
      !user ||
      session.user.role !== user.role ||
      !["REPORTER", "ANALYST", "RESPONDER"].includes(user.role)
    ) {
      return c.json(
        {
          success: false,
          error: "Evidence access denied",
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

    const evidence = await c.env.DB.prepare(
      `SELECT
         e.storage_key,
         e.original_filename
       FROM evidence e
       JOIN incidents i ON i.id = e.incident_id
       WHERE e.id = ?
         AND (
           (
             ? = 'REPORTER'
             AND i.reporter_id = ?
             AND e.visibility = 'SHARED'
           )
           OR (
             ? = 'RESPONDER'
             AND i.assigned_responder_id = ?
           )
           OR (? = 'ANALYST')
         )`,
    )
      .bind(evidenceId, user.role, user.id, user.role, user.id, user.role)
      .first<{
        storage_key: string;
        original_filename: string;
      }>();

    if (!evidence) {
      return c.json(
        {
          success: false,
          error: "Evidence not found or access denied",
        },
        404,
      );
    }

    const object = await c.env.EVIDENCE_BUCKET.get(evidence.storage_key);

    if (!object) {
      return c.json(
        {
          success: false,
          error: "Evidence file missing from storage",
        },
        404,
      );
    }

    const safeFilename = evidence.original_filename.replace(/[\r\n"\\]/g, "_");

    const encodedFilename = encodeURIComponent(evidence.original_filename);

    return new Response(object.body as unknown as BodyInit, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition":
          `attachment; filename="${safeFilename}"; ` +
          `filename*=UTF-8''${encodedFilename}`,
        "Content-Length": String(object.size),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
    });
  } catch (error) {
    console.error("Evidence download failed:", error);

    return new Response(
      JSON.stringify({
        success: false,
        error: "Unable to download evidence",
      }),
      {
        status: 500,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        },
      },
    );
  }
});

evidenceRoutes.get("/file/:evidenceId/verify", async (c) => {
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

    // 1. Retrieve the active CaseVigil user
    const user = await c.env.DB.prepare(
      `SELECT id, role
       FROM users
       WHERE auth_user_id = ?
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string }>();

    if (!user) {
      return c.json(
        {
          success: false,
          error: "Active user profile required",
        },
        403,
      );
    }

    // 2. Confirm the role matches the authenticated session
    if (
      session.user.role !== user.role ||
      !["REPORTER", "ANALYST", "RESPONDER"].includes(user.role)
    ) {
      return c.json(
        {
          success: false,
          error: "Evidence verification access denied",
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

    // 4. Retrieve evidence only if access is authorised

    const evidence = await c.env.DB.prepare(
      `SELECT
         e.id,
         e.original_filename,
         e.storage_key,
         e.sha256_hash
       FROM evidence e
       JOIN incidents i ON i.id = e.incident_id
       WHERE e.id = ?
         AND (
           (
             ? = 'REPORTER'
             AND i.reporter_id = ?
             AND e.visibility = 'SHARED'
           )
           OR (
             ? = 'RESPONDER'
             AND i.assigned_responder_id = ?
           )
           OR (? = 'ANALYST')
         )`,
    )

      .bind(evidenceId, user.role, user.id, user.role, user.id, user.role)
      .first<{
        id: number;
        original_filename: string;
        storage_key: string;
        sha256_hash: string;
      }>();

    if (!evidence) {
      return c.json(
        {
          success: false,
          error: "Evidence not found or access denied",
        },
        404,
      );
    }

    // 5. Retrieve the file from private Cloudflare R2 storage
    const object = await c.env.EVIDENCE_BUCKET.get(evidence.storage_key);

    if (!object) {
      return c.json(
        {
          success: false,
          error: "Evidence file missing from storage",
        },
        404,
      );
    }

    // 6. Limit verification memory usage
    if (object.size > MAX_FILE_SIZE) {
      return c.json(
        {
          success: false,
          error: "Stored evidence exceeds verification limit",
        },
        413,
      );
    }

    // 7. Recalculate the SHA-256 hash
    const buffer = await object.arrayBuffer();

    const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);

    const calculatedHash = Array.from(new Uint8Array(hashBuffer))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");

    // 8. Compare against the original stored hash
    const verified = calculatedHash === evidence.sha256_hash.toLowerCase();

    return c.json({
      success: true,
      evidence_id: evidence.id,
      filename: evidence.original_filename,
      verified,
      status: verified ? "VERIFIED" : "MISMATCH",
      original_hash: evidence.sha256_hash,
      calculated_hash: calculatedHash,
    });
  } catch (error) {
    console.error("Evidence verification failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to verify evidence integrity",
      },
      500,
    );
  }
});
