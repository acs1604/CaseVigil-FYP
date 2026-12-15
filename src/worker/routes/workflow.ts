import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
};

export const workflowRoutes = new Hono<{ Bindings: Bindings }>();

workflowRoutes.post("/:id/start-review", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    const analyst = await c.env.DB.prepare(
      `SELECT id FROM users
       WHERE auth_user_id = ?
         AND role = 'ANALYST'
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!analyst) {
      return c.json({ error: "Active Analyst profile required." }, 403);
    }

    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status
       FROM incidents
       WHERE id = ?`,
    )
      .bind(incidentId)
      .first<{
        id: number;
        ticket_number: string;
        status: string;
      }>();

    if (!incident) {
      return c.json({ error: "Incident not found." }, 404);
    }

    if (incident.status !== "SUBMITTED") {
      return c.json(
        { error: "Only submitted incidents can enter review." },
        409,
      );
    }

    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE incidents
         SET status = 'UNDER_REVIEW',
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND status = 'SUBMITTED'`,
      ).bind(incidentId),

      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         SELECT ?, id, 'INCIDENT_REVIEW_STARTED', ?
         FROM incidents
         WHERE id = ? AND status = 'UNDER_REVIEW'`,
      ).bind(
        analyst.id,
        JSON.stringify({
          previous_status: "SUBMITTED",
          new_status: "UNDER_REVIEW",
        }),
        incidentId,
      ),
    ]);

    return c.json({
      success: true,
      incident_id: incidentId,
      ticket_number: incident.ticket_number,
      status: "UNDER_REVIEW",
    });
  } catch (error) {
    console.error("Start review failed:", error);

    return c.json({ error: "Unable to start incident review." }, 500);
  }
});

workflowRoutes.get("/responders", async (c) => {
  try {
    // Verify the authenticated user
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    // Only Analysts can view available Responders
    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    // Create missing application profiles for
    // accounts currently assigned the RESPONDER role
    await c.env.DB.prepare(
      `INSERT OR IGNORE INTO users
       (auth_user_id, full_name, email, role)
       SELECT id, name, email, 'RESPONDER'
       FROM "user"
       WHERE role = 'RESPONDER'`,
    ).run();

    // Maximum active incidents allowed per Responder.
    const MAX_ACTIVE_ASSIGNMENTS = 5;

    // Retrieve active Responders with their current workload.
    const result = await c.env.DB.prepare(
      `SELECT
         u.id,
         u.full_name,
         u.email,

         (
           SELECT COUNT(*)
           FROM incidents i
           WHERE i.assigned_responder_id = u.id
             AND i.status NOT IN ('RESOLVED', 'CLOSED')
         ) AS active_assignments

       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id

       WHERE u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1

       ORDER BY u.full_name ASC`,
    ).all<{
      id: number;
      full_name: string;
      email: string;
      active_assignments: number;
    }>();

    const responders = result.results.map((responder) => ({
      ...responder,
      max_assignments: MAX_ACTIVE_ASSIGNMENTS,
      available: responder.active_assignments < MAX_ACTIVE_ASSIGNMENTS,
    }));

    return c.json({
      success: true,
      responders,
    });
  } catch (error) {
    console.error("Failed to retrieve Responders:", error);

    return c.json({ error: "Unable to retrieve Responders." }, 500);
  }
});

workflowRoutes.post("/:id/assign", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    const body: unknown = await c.req.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ error: "Invalid request body." }, 400);
    }

    const input = body as Record<string, unknown>;
    const responderId = input.responder_id;

    if (
      typeof responderId !== "number" ||
      !Number.isSafeInteger(responderId) ||
      responderId <= 0
    ) {
      return c.json({ error: "Invalid Responder ID." }, 400);
    }

    // Verify the Analyst's active application profile
    const analyst = await c.env.DB.prepare(
      `SELECT id FROM users
       WHERE auth_user_id = ?
         AND role = 'ANALYST'
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!analyst) {
      return c.json({ error: "Active Analyst profile required." }, 403);
    }

    // Verify the Responder is active in both user tables
    const responder = await c.env.DB.prepare(
      `SELECT u.id, u.full_name
       FROM users u
       INNER JOIN "user" a ON a.id = u.auth_user_id
       WHERE u.id = ?
         AND u.role = 'RESPONDER'
         AND a.role = 'RESPONDER'
         AND u.is_active = 1`,
    )
      .bind(responderId)
      .first<{ id: number; full_name: string }>();

    if (!responder) {
      return c.json({ error: "Active Responder not found." }, 404);
    }

    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status
       FROM incidents
       WHERE id = ?`,
    )
      .bind(incidentId)
      .first<{
        id: number;
        ticket_number: string;
        status: string;
      }>();

    if (!incident) {
      return c.json({ error: "Incident not found." }, 404);
    }

    if (incident.status !== "UNDER_REVIEW") {
      return c.json(
        { error: "Only incidents under review can be assigned." },
        409,
      );
    }

    const assessment = await c.env.DB.prepare(
      `SELECT id FROM risk_assessments
       WHERE incident_id = ?
       ORDER BY id DESC
       LIMIT 1`,
    )
      .bind(incidentId)
      .first();

    if (!assessment) {
      return c.json(
        { error: "Complete a risk assessment before assignment." },
        409,
      );
    }

    const details = JSON.stringify({
      previous_status: "UNDER_REVIEW",
      new_status: "ASSIGNED",
      responder_id: responder.id,
      responder_name: responder.full_name,
    });

    // Audit and update execute in one D1 transaction.
    // Both statements require the original UNDER_REVIEW status.
    const results = await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         SELECT ?, id, 'INCIDENT_ASSIGNED', ?
         FROM incidents
         WHERE id = ?
           AND status = 'UNDER_REVIEW'
           AND EXISTS (
             SELECT 1 FROM risk_assessments
             WHERE incident_id = incidents.id
           )`,
      ).bind(analyst.id, details, incidentId),

      c.env.DB.prepare(
        `UPDATE incidents
         SET assigned_responder_id = ?,
             status = 'ASSIGNED',
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?
           AND status = 'UNDER_REVIEW'
           AND EXISTS (
             SELECT 1 FROM risk_assessments
             WHERE incident_id = incidents.id
           )`,
      ).bind(responder.id, incidentId),
    ]);

    if (results[1].meta.changes !== 1) {
      return c.json(
        { error: "Incident assignment conflict. Refresh and retry." },
        409,
      );
    }

    return c.json({
      success: true,
      incident_id: incidentId,
      ticket_number: incident.ticket_number,
      status: "ASSIGNED",
      responder: {
        id: responder.id,
        name: responder.full_name,
      },
    });
  } catch (error) {
    console.error("Incident assignment failed:", error);

    return c.json({ error: "Unable to assign incident." }, 500);
  }
});

workflowRoutes.post("/:id/close", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    const analyst = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'ANALYST'
         AND a.role = 'ANALYST'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!analyst) {
      return c.json({ error: "Active Analyst profile required." }, 403);
    }

    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status
       FROM incidents
       WHERE id = ?`,
    )
      .bind(incidentId)
      .first<{
        id: number;
        ticket_number: string;
        status: string;
      }>();

    if (!incident) {
      return c.json({ error: "Incident not found." }, 404);
    }

    if (incident.status !== "RESOLVED") {
      return c.json({ error: "Only resolved incidents can be closed." }, 409);
    }

    // Close the incident and record the action together
    const results = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE incidents   
         SET status = 'CLOSED',
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?
           AND status = 'RESOLVED'`,
      ).bind(incidentId),

      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         SELECT ?, id, 'INCIDENT_CLOSED', ?
         FROM incidents
         WHERE id = ?
           AND status = 'CLOSED'`,
      ).bind(
        analyst.id,
        JSON.stringify({
          previous_status: "RESOLVED",
          new_status: "CLOSED",
        }),
        incidentId,
      ),
    ]);

    if (results[0].meta.changes !== 1) {
      return c.json({ error: "Incident closure conflict." }, 409);
    }

    return c.json({
      success: true,
      incident_id: incidentId,
      ticket_number: incident.ticket_number,
      status: "CLOSED",
      message: "Incident closed successfully.",
    });
  } catch (error) {
    console.error("Incident closure failed:", error);

    return c.json({ error: "Unable to close incident." }, 500);
  }
});

workflowRoutes.get("/resolved", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    const analyst = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'ANALYST'
         AND a.role = 'ANALYST'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!analyst) {
      return c.json({ error: "Active Analyst required." }, 403);
    }

    const result = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.status,
         i.updated_at,
         (
           SELECT ra.confirmed_severity
           FROM risk_assessments ra
           WHERE ra.incident_id = i.id
           ORDER BY ra.id DESC
           LIMIT 1
         ) AS severity,
         (
           SELECT inv.findings
           FROM investigations inv
           WHERE inv.incident_id = i.id
           ORDER BY inv.id DESC
           LIMIT 1
         ) AS findings,

         (
           SELECT inv.resolution_notes
           FROM investigations inv
           WHERE inv.incident_id = i.id
           ORDER BY inv.id DESC
           LIMIT 1
         ) AS resolution_notes,
         (
           SELECT inv.public_resolution_summary
           FROM investigations inv
           WHERE inv.incident_id = i.id
           ORDER BY inv.id DESC
           LIMIT 1
         ) AS public_resolution_summary,
         (
           SELECT inv.resolution_summary_approved
           FROM investigations inv
           WHERE inv.incident_id = i.id
           ORDER BY inv.id DESC
           LIMIT 1
         ) AS resolution_summary_approved

       FROM incidents i
       WHERE i.status = 'RESOLVED'
       ORDER BY i.updated_at DESC, i.id DESC`,
    ).all();

    return c.json({
      success: true,
      incidents: result.results,
    });
  } catch (error) {
    console.error("Unable to load resolved incidents:", error);

    return c.json({ error: "Unable to load resolved incidents." }, 500);
  }
});

workflowRoutes.post("/:id/approve-summary", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    const analyst = await c.env.DB.prepare(
      `SELECT u.id
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = 'ANALYST'
         AND a.role = 'ANALYST'
         AND u.is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!analyst) {
      return c.json({ error: "Active Analyst profile required." }, 403);
    }

    const latest = await c.env.DB.prepare(
      `SELECT
         inv.id,
         inv.public_resolution_summary,
         inv.resolution_summary_approved,
         i.status
       FROM investigations inv
       INNER JOIN incidents i
         ON i.id = inv.incident_id
       WHERE i.id = ?
       ORDER BY inv.id DESC
       LIMIT 1`,
    )
      .bind(incidentId)
      .first<{
        id: number;
        public_resolution_summary: string | null;
        resolution_summary_approved: number;
        status: string;
      }>();

    if (!latest) {
      return c.json(
        { error: "No investigation found for this incident." },
        404,
      );
    }

    if (!["RESOLVED", "CLOSED"].includes(latest.status)) {
      return c.json(
        { error: "Incident must be resolved before approval." },
        409,
      );
    }

    if (!latest.public_resolution_summary?.trim()) {
      return c.json(
        { error: "No Reporter resolution summary to approve." },
        409,
      );
    }

    if (latest.resolution_summary_approved === 1) {
      return c.json(
        { error: "This resolution summary is already approved." },
        409,
      );
    }

    const results = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE investigations
         SET resolution_summary_approved = 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?
           AND incident_id = ?
           AND resolution_summary_approved = 0
           AND LENGTH(TRIM(COALESCE(public_resolution_summary, ''))) > 0
           AND id = (
             SELECT MAX(id)
             FROM investigations
             WHERE incident_id = ?
           )
           AND EXISTS (
             SELECT 1
             FROM incidents
             WHERE id = ?
               AND status IN ('RESOLVED', 'CLOSED')
           )`,
      ).bind(latest.id, incidentId, incidentId, incidentId),

      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         SELECT ?, ?, 'RESOLUTION_SUMMARY_APPROVED', ?
         WHERE EXISTS (
           SELECT 1
           FROM investigations
           WHERE id = ?
             AND incident_id = ?
             AND resolution_summary_approved = 1
         )`,
      ).bind(
        analyst.id,
        incidentId,
        JSON.stringify({
          investigation_id: latest.id,
          approved_by: analyst.id,
        }),
        latest.id,
        incidentId,
      ),
    ]);

    if (results[0].meta.changes !== 1) {
      return c.json(
        { error: "Summary approval conflict. Refresh and retry." },
        409,
      );
    }

    return c.json({
      success: true,
      incident_id: incidentId,
      investigation_id: latest.id,
      resolution_summary_approved: true,
      message: "Reporter resolution summary approved successfully.",
    });
  } catch (error) {
    console.error("Summary approval failed:", error);

    return c.json({ error: "Unable to approve resolution summary." }, 500);
  }
});
