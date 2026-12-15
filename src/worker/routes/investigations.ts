import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
};

export const investigationRoutes = new Hono<{ Bindings: Bindings }>();

// Retrieve incidents assigned to the logged-in Responder
investigationRoutes.get("/assigned", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "RESPONDER") {
      return c.json({ error: "Responder access required." }, 403);
    }

    // Find the Responder's application profile
    const responder = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!responder) {
      return c.json({ error: "Active Responder profile not found." }, 403);
    }

    // Only retrieve incidents assigned to this Responder
    const result = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.category,
         i.description,
        i.status,
        (
        SELECT ra.confirmed_severity
        FROM risk_assessments ra
        WHERE ra.incident_id = i.id
        ORDER BY ra.id DESC
        LIMIT 1
        ) AS severity,
        i.incident_date,
         i.affected_asset,
         i.observed_impact,
         i.actions_taken,
         i.created_at,
         i.updated_at
       FROM incidents i
       WHERE i.assigned_responder_id = ?
       ORDER BY i.updated_at DESC, i.id DESC`,
    )
      .bind(responder.id)
      .all();

    return c.json({
      success: true,
      incidents: result.results,
    });
  } catch (error) {
    console.error("Unable to load assigned incidents:", error);

    return c.json({ error: "Unable to retrieve assigned incidents." }, 500);
  }
});

investigationRoutes.post("/:id/start", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "RESPONDER") {
      return c.json({ error: "Responder access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    // Find the logged-in Responder's application profile
    const responder = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!responder) {
      return c.json({ error: "Active Responder profile required." }, 403);
    }

    // Check the incident and ownership
    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status, assigned_responder_id
       FROM incidents
       WHERE id = ?`,
    )
      .bind(incidentId)
      .first<{
        id: number;
        ticket_number: string;
        status: string;
        assigned_responder_id: number | null;
      }>();

    if (!incident) {
      return c.json({ error: "Incident not found." }, 404);
    }

    if (incident.assigned_responder_id !== responder.id) {
      return c.json({ error: "This incident is not assigned to you." }, 403);
    }

    if (incident.status !== "ASSIGNED") {
      return c.json(
        { error: "Only assigned incidents can start investigation." },
        409,
      );
    }

    // Update only if ownership and status are still valid
    const update = await c.env.DB.prepare(
      `UPDATE incidents
       SET status = 'UNDER_INVESTIGATION',
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?
         AND assigned_responder_id = ?
         AND status = 'ASSIGNED'`,
    )
      .bind(incidentId, responder.id)
      .run();

    if (update.meta.changes !== 1) {
      return c.json(
        { error: "Incident status changed. Refresh and retry." },
        409,
      );
    }

    // Record the investigation start
    await c.env.DB.prepare(
      `INSERT INTO audit_logs
       (user_id, incident_id, action, details)
       VALUES (?, ?, 'INVESTIGATION_STARTED', ?)`,
    )
      .bind(
        responder.id,
        incidentId,
        JSON.stringify({
          previous_status: "ASSIGNED",
          new_status: "UNDER_INVESTIGATION",
        }),
      )
      .run();

    return c.json({
      success: true,
      incident_id: incidentId,
      ticket_number: incident.ticket_number,
      status: "UNDER_INVESTIGATION",
    });
  } catch (error) {
    console.error("Start investigation failed:", error);

    return c.json({ error: "Unable to start investigation." }, 500);
  }
});

investigationRoutes.post("/:id/save", async (c) => {
  try {
    // Verify logged-in user
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "RESPONDER") {
      return c.json({ error: "Responder access required." }, 403);
    }

    // Validate incident ID
    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    // Read request body
    const body: unknown = await c.req.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ error: "Invalid request body." }, 400);
    }

    const input = body as Record<string, unknown>;

    const fieldLimits: Record<string, number> = {
      root_cause: 100,
      findings: 5000,
      containment_actions: 3000,
      recovery_actions: 3000,
      resolution_notes: 3000,
      public_resolution_summary: 2000,
    };

    for (const [field, limit] of Object.entries(fieldLimits)) {
      if (
        input[field] !== undefined &&
        (typeof input[field] !== "string" || input[field].length > limit)
      ) {
        return c.json({ error: `Invalid ${field}.` }, 400);
      }
    }

    const value = (field: string) => String(input[field] ?? "").trim();

    const rootCause = value("root_cause");
    const findings = value("findings");
    const containment = value("containment_actions");
    const recovery = value("recovery_actions");
    const resolution = value("resolution_notes");
    const publicSummary = value("public_resolution_summary");
    const validRootCauses = [
      "",
      "PHISHING",
      "MALWARE",
      "CREDENTIAL_COMPROMISE",
      "MISCONFIGURATION",
      "HUMAN_ERROR",
      "OTHER",
    ];

    if (!validRootCauses.includes(rootCause)) {
      return c.json({ error: "Invalid root cause." }, 400);
    }

    if (!findings && !containment && !recovery && !resolution) {
      return c.json({ error: "Enter at least one investigation note." }, 400);
    }

    // Find the authenticated Responder profile
    const responder = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!responder) {
      return c.json({ error: "Active Responder profile required." }, 403);
    }

    // Save investigation and audit log
    const results = await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO investigations
         (
           incident_id,
           responder_id,
           root_cause,
           findings,
           containment_actions,
           recovery_actions,
           resolution_notes,
           public_resolution_summary,
           resolution_summary_approved
         )
         SELECT id, ?, ?, ?, ?, ?, ?, ?, 0
         FROM incidents
         WHERE id = ?
           AND assigned_responder_id = ?
           AND status = 'UNDER_INVESTIGATION'`,
      ).bind(
        responder.id,
        rootCause || null,
        findings || null,
        containment || null,
        recovery || null,
        resolution || null,
        publicSummary || null,
        incidentId,
        responder.id,
      ),

      c.env.DB.prepare(
        `INSERT INTO audit_logs 
         (user_id, incident_id, action, details)
         SELECT ?, id, 'INVESTIGATION_SAVED', ?
         FROM incidents
         WHERE id = ?
           AND assigned_responder_id = ?
           AND status = 'UNDER_INVESTIGATION'`,
      ).bind(
        responder.id,
        JSON.stringify({
          root_cause: rootCause || null,
          findings_recorded: Boolean(findings),
          containment_recorded: Boolean(containment),
          recovery_recorded: Boolean(recovery),
          resolution_notes_recorded: Boolean(resolution),
        }),
        incidentId,
        responder.id,
      ),
    ]);

    if (results[0].meta.changes !== 1) {
      return c.json(
        {
          error:
            "Incident is not assigned to you or is not under investigation.",
        },
        409,
      );
    }

    return c.json(
      {
        success: true,
        incident_id: incidentId,
        status: "UNDER_INVESTIGATION",
        message: "Investigation saved successfully.",
      },
      201,
    );
  } catch (error) {
    console.error("Investigation save failed:", error);

    return c.json({ error: "Unable to save investigation." }, 500);
  }
});

investigationRoutes.get("/:id/latest", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "RESPONDER") {
      return c.json({ error: "Responder access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    // Find the authenticated Responder
    const responder = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!responder) {
      return c.json({ error: "Active Responder required." }, 403);
    }

    // Verify the incident belongs to this Responder
    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status
       FROM incidents
       WHERE id = ?
         AND assigned_responder_id = ?`,
    )
      .bind(incidentId, responder.id)
      .first();

    if (!incident) {
      return c.json({ error: "Assigned incident not found." }, 404);
    }

    const investigation = await c.env.DB.prepare(
      `SELECT
         id,
         incident_id,
         responder_id,
         root_cause,
         findings,
         containment_actions,
         recovery_actions,
         resolution_notes,
         public_resolution_summary,
         resolution_summary_approved,
         created_at,
         updated_at
       FROM investigations
       WHERE incident_id = ?
         AND responder_id = ?
       ORDER BY id DESC
       LIMIT 1`,
    )
      .bind(incidentId, responder.id)
      .first();

    return c.json({
      success: true,
      incident,
      investigation: investigation ?? null,
    });
  } catch (error) {
    console.error("Load investigation failed:", error);

    return c.json({ error: "Unable to load investigation." }, 500);
  }
});

investigationRoutes.post("/:id/resolve", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "RESPONDER") {
      return c.json({ error: "Responder access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    // Find the authenticated Responder
    const responder = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!responder) {
      return c.json({ error: "Active Responder profile required." }, 403);
    }

    // Check ownership and current incident status
    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status
       FROM incidents
       WHERE id = ?
         AND assigned_responder_id = ?`,
    )
      .bind(incidentId, responder.id)
      .first<{
        id: number;
        ticket_number: string;
        status: string;
      }>();

    if (!incident) {
      return c.json(
        { error: "Incident not found or not assigned to you." },
        404,
      );
    }

    if (incident.status !== "UNDER_INVESTIGATION") {
      return c.json(
        { error: "Only incidents under investigation can be resolved." },
        409,
      );
    }

    // Get the latest investigation record
    const latest = await c.env.DB.prepare(
      `SELECT id, findings, resolution_notes
       FROM investigations
       WHERE incident_id = ?
         AND responder_id = ?
       ORDER BY id DESC
       LIMIT 1`,
    )
      .bind(incidentId, responder.id)
      .first<{
        id: number;
        findings: string | null;
        resolution_notes: string | null;
      }>();

    if (
      !latest ||
      !latest.findings?.trim() ||
      !latest.resolution_notes?.trim()
    ) {
      return c.json(
        {
          error:
            "Save investigation findings and resolution notes before resolving.",
        },
        409,
      );
    }

    // Apply incident resolution, SLA completion and audit logging
    // together in one D1 transaction.
    // The latest saved investigation must remain complete.
    const results = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE incidents
         SET status = 'RESOLVED',
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?
           AND assigned_responder_id = ?
           AND status = 'UNDER_INVESTIGATION'
           AND EXISTS (
             SELECT 1
             FROM investigations inv
             WHERE inv.id = (
               SELECT id FROM investigations
               WHERE incident_id = incidents.id
                 AND responder_id = ?
               ORDER BY id DESC
               LIMIT 1
             )
             AND LENGTH(TRIM(COALESCE(inv.findings, ''))) > 0
             AND LENGTH(TRIM(COALESCE(inv.resolution_notes, ''))) > 0
           )`,
      ).bind(incidentId, responder.id, responder.id),

      c.env.DB.prepare(
        `UPDATE incident_slas
         SET resolved_at = CURRENT_TIMESTAMP,
             updated_at = CURRENT_TIMESTAMP
         WHERE incident_id = ?
           AND resolved_at IS NULL
           AND EXISTS (
             SELECT 1
             FROM incidents
             WHERE id = ?
               AND assigned_responder_id = ?
               AND status = 'RESOLVED'
           )`,
      ).bind(incidentId, incidentId, responder.id),

      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         SELECT ?, id, 'INCIDENT_RESOLVED', ?
         FROM incidents
         WHERE id = ?
           AND assigned_responder_id = ?
           AND status = 'RESOLVED'`,
      ).bind(
        responder.id,
        JSON.stringify({
          previous_status: "UNDER_INVESTIGATION",
          new_status: "RESOLVED",
          investigation_id: latest.id,
        }),
        incidentId,
        responder.id,
      ),
    ]);

    if (results[0].meta.changes !== 1) {
      return c.json(
        { error: "Resolution conflict. Refresh and try again." },
        409,
      );
    }

    return c.json({
      success: true,
      incident_id: incidentId,
      ticket_number: incident.ticket_number,
      status: "RESOLVED",
      message: "Incident resolved successfully.",
    });
  } catch (error) {
    console.error("Resolve incident failed:", error);

    return c.json({ error: "Unable to resolve incident." }, 500);
  }
});
