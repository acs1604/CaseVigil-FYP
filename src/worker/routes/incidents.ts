import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";
import { sendTelegramMessage } from "../services/telegram";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
};

export const incidentRoutes = new Hono<{
  Bindings: Bindings;
}>();

const incidentCategories = [
  "PHISHING",
  "MALWARE",
  "ACCOUNT_COMPROMISE",
  "UNAUTHORISED_ACCESS",
  "DATA_LEAKAGE",
  "SUSPICIOUS_NETWORK_ACTIVITY",
  "LOST_STOLEN_DEVICE",
  "OTHER",
];

incidentRoutes.post("/", async (c) => {
  try {
    // 1. Verify Better Auth session
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "REPORTER") {
      return c.json({ error: "Reporter access required." }, 403);
    }

    // 2. Read and validate incident data
    const body: unknown = await c.req.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ error: "Invalid request body." }, 400);
    }

    const input = body as Record<string, unknown>;

    const fields = [
      "title",
      "category",
      "description",
      "incident_date",
      "affected_asset",
      "observed_impact",
      "actions_taken",
    ];

    for (const field of fields) {
      if (
        input[field] !== undefined &&
        input[field] !== null &&
        typeof input[field] !== "string"
      ) {
        return c.json({ error: `Invalid ${field}.` }, 400);
      }
    }

    const value = (field: string) => String(input[field] ?? "").trim();

    const title = value("title");
    const category = value("category");
    const description = value("description");
    const incidentDate = value("incident_date");
    const affectedAsset = value("affected_asset");
    const observedImpact = value("observed_impact");
    const actionsTaken = value("actions_taken");

    if (!title || title.length > 150) {
      return c.json({ error: "Invalid incident title." }, 400);
    }

    if (!incidentCategories.includes(category)) {
      return c.json({ error: "Invalid incident category." }, 400);
    }

    if (description.length < 10 || description.length > 5000) {
      return c.json({ error: "Description must be 10–5000 characters." }, 400);
    }

    if (
      affectedAsset.length > 200 ||
      observedImpact.length > 1000 ||
      actionsTaken.length > 1000
    ) {
      return c.json({ error: "A text field is too long." }, 400);
    }

    if (
      incidentDate &&
      (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(incidentDate) ||
        Number.isNaN(Date.parse(incidentDate)))
    ) {
      return c.json({ error: "Invalid incident date." }, 400);
    }

    // 3. Link Better Auth account to application users table
    await c.env.DB.prepare(
      `INSERT OR IGNORE INTO users
       (auth_user_id, full_name, email, role)
       VALUES (?, ?, ?, 'REPORTER')`,
    )
      .bind(session.user.id, session.user.name, session.user.email)
      .run();

    const reporter = await c.env.DB.prepare(
      `SELECT id, role, is_active
       FROM users
       WHERE auth_user_id = ?`,
    )
      .bind(session.user.id)
      .first<{ id: number; role: string; is_active: number }>();

    if (!reporter || reporter.role !== "REPORTER" || reporter.is_active !== 1) {
      return c.json({ error: "Reporter profile unavailable." }, 403);
    }

    // 4. Generate a unique incident ticket number
    const ticketNumber = `INC-${crypto
      .randomUUID()
      .replace(/-/g, "")
      .slice(0, 12)
      .toUpperCase()}`;

    // 5. Save incident and audit event atomically
    const statements = [
      c.env.DB.prepare(
        `INSERT INTO incidents
         (ticket_number, reporter_id, title, category, description,
          incident_date, affected_asset, observed_impact, actions_taken)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        ticketNumber,
        reporter.id,
        title,
        category,
        description,
        incidentDate || null,
        affectedAsset || null,
        observedImpact || null,
        actionsTaken || null,
      ),

      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         VALUES (
           ?,
           (SELECT id FROM incidents WHERE ticket_number = ?),
           'INCIDENT_SUBMITTED',
           ?
         )`,
      ).bind(reporter.id, ticketNumber, `Incident ${ticketNumber} submitted`),
    ];

    await c.env.DB.batch(statements);

    // Retrieve the newly created incident ID
    const createdIncident = await c.env.DB.prepare(
      `SELECT id
       FROM incidents
       WHERE ticket_number = ?
         AND reporter_id = ?`,
    )
      .bind(ticketNumber, reporter.id)
      .first<{ id: number }>();

    if (!createdIncident) {
      console.error("Incident created but ID lookup failed:", ticketNumber);

      return c.json(
        {
          success: false,
          error: "Incident saved, but confirmation could not be completed.",
          ticket_number: ticketNumber,
        },
        500,
      );
    }

    // 6. Send Telegram notification after successful incident creation
    if (c.env.TELEGRAM_BOT_TOKEN && c.env.TELEGRAM_CHAT_ID) {
      const submittedAt = new Date().toLocaleString("en-MY", {
        timeZone: "Asia/Kuala_Lumpur",
        dateStyle: "medium",
        timeStyle: "short",
      });

      const notification = [
        "CASEVIGIL - NEW INCIDENT REPORT",
        "",
        `Ticket: ${ticketNumber}`,
        `Title: ${title.slice(0, 100)}`,
        `Category: ${category.replace(/_/g, " ")}`,
        "Status: SUBMITTED",
        `Submitted: ${submittedAt} (MYT)`,
        "",
        "A new incident is awaiting security team review.",
      ].join("\n");

      // Keep Telegram delivery separate from the API response.
      // Cloudflare keeps the task alive using waitUntil().
      c.executionCtx.waitUntil(
        sendTelegramMessage(c.env, notification).catch((error) => {
          console.error(
            "New incident Telegram notification failed:",
            error instanceof Error ? error.message : "Unknown error",
          );
        }),
      );
    }

    // Return confirmation with the incident ID
    return c.json(
      {
        success: true,
        incident_id: createdIncident.id,
        ticket_number: ticketNumber,
        status: "SUBMITTED",
      },
      201,
    );
  } catch (error) {
    console.error("Incident submission failed:", error);

    return c.json({ error: "Unable to submit incident." }, 500);
  }
});

incidentRoutes.get("/", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    if (session.user.role !== "REPORTER") {
      return c.json({ error: "Reporter access required." }, 403);
    }

    const reporter = await c.env.DB.prepare(
      `SELECT id
       FROM users
       WHERE auth_user_id = ? AND role = 'REPORTER' AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!reporter) {
      return c.json({
        success: true,
        incidents: [],
      });
    }

    const result = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.category,
         i.status,
         i.created_at,
         s.severity AS sla_severity,
         s.target_minutes AS sla_target_minutes,
         s.started_at AS sla_started_at,
         s.deadline_at AS sla_deadline_at,
         s.resolved_at AS sla_resolved_at,
         (
           SELECT ra.confirmed_severity
           FROM risk_assessments ra
           WHERE ra.incident_id = i.id
             AND ra.confirmed_severity IS NOT NULL
           ORDER BY ra.id DESC
           LIMIT 1
         ) AS confirmed_severity,
         (
           SELECT inv.public_resolution_summary
           FROM investigations inv
           WHERE inv.incident_id = i.id
             AND inv.id = (
               SELECT MAX(latest.id)
               FROM investigations latest
               WHERE latest.incident_id = i.id
             )
             AND inv.resolution_summary_approved = 1
             AND i.status IN ('RESOLVED', 'CLOSED')
           LIMIT 1
         ) AS public_resolution_summary
          FROM incidents i
          LEFT JOIN incident_slas s
            ON s.incident_id = i.id
          WHERE i.reporter_id = ?
       ORDER BY i.created_at DESC, i.id DESC`,
    )
      .bind(reporter.id)
      .all();

    return c.json({
      success: true,
      incidents: result.results,
    });
  } catch (error) {
    console.error("Failed to retrieve incidents:", error);

    return c.json({ error: "Unable to retrieve incidents." }, 500);
  }
});
/**
 * FR16 - Incident Timeline
 *
 * Returns chronological incident lifecycle events.
 * Access:
 * - REPORTER: Own incidents, safe public events only
 * - ANALYST: Full operational timeline
 * - RESPONDER: Assigned incidents only
 */
incidentRoutes.get("/:id/timeline", async (c) => {
  try {
    // 1. Authenticate user
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    const role = session.user.role;

    if (!["REPORTER", "ANALYST", "RESPONDER"].includes(role ?? "")) {
      return c.json({ success: false, error: "Access denied." }, 403);
    }

    // 2. Verify active application profile
    const user = await c.env.DB.prepare(
      `SELECT u.id, u.role
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = ?
         AND a.role = ?
         AND u.is_active = 1`,
    )
      .bind(session.user.id, role, role)
      .first<{ id: number; role: string }>();

    if (!user) {
      return c.json(
        { success: false, error: "Active user profile required." },
        403,
      );
    }

    // 3. Validate incident ID
    const incidentId = Number(c.req.param("id"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ success: false, error: "Invalid incident ID." }, 400);
    }

    // 4. Retrieve incident ownership and assignment
    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, reporter_id, assigned_responder_id
       FROM incidents
       WHERE id = ?`,
    )
      .bind(incidentId)
      .first<{
        id: number;
        ticket_number: string;
        reporter_id: number;
        assigned_responder_id: number | null;
      }>();

    if (!incident) {
      return c.json({ success: false, error: "Incident not found." }, 404);
    }

    // 5. Enforce incident-level authorisation
    const allowed =
      role === "ANALYST" ||
      (role === "REPORTER" && incident.reporter_id === user.id) ||
      (role === "RESPONDER" && incident.assigned_responder_id === user.id);

    if (!allowed) {
      return c.json({ success: false, error: "Incident access denied." }, 403);
    }

    // 6. Retrieve chronological audit events
    const result = await c.env.DB.prepare(
      `SELECT
         logs.id,
         logs.action,
         logs.created_at,
         logs.details,
         u.full_name AS performed_by,
         u.role AS performed_by_role
       FROM audit_logs logs
       LEFT JOIN users u
         ON u.id = logs.user_id
       WHERE logs.incident_id = ?
       ORDER BY datetime(logs.created_at) ASC, logs.id ASC`,
    )
      .bind(incidentId)
      .all<{
        id: number;
        action: string;
        created_at: string;
        details: string | null;
        performed_by: string | null;
        performed_by_role: string | null;
      }>();

    // 7. Restrict Reporter-visible events
    const reporterVisibleActions = new Set([
      "INCIDENT_SUBMITTED",
      "INCIDENT_REVIEW_STARTED",
      "INCIDENT_ASSIGNED",
      "INVESTIGATION_STARTED",
      "INCIDENT_RESOLVED",
      "RESOLUTION_SUMMARY_APPROVED",
      "INCIDENT_CLOSED",
    ]);

    const events = (result.results ?? [])
      .filter(
        (event) =>
          role !== "REPORTER" || reporterVisibleActions.has(event.action),
      )
      .map((event) => ({
        id: event.id,
        action: event.action,
        created_at: event.created_at,

        details: role === "REPORTER" ? null : event.details,

        performed_by: role === "REPORTER" ? null : event.performed_by,

        performed_by_role: role === "REPORTER" ? null : event.performed_by_role,
      }));

    return c.json({
      success: true,
      incident_id: incident.id,
      ticket_number: incident.ticket_number,
      events,
    });
  } catch (error) {
    console.error("Incident timeline retrieval failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to retrieve incident timeline.",
      },
      500,
    );
  }
});

/**
 * FR16 - Incident Activity History List
 *
 * Returns incidents visible to the authenticated user.
 *
 * REPORTER: Own submitted incidents
 * ANALYST: All incidents
 * RESPONDER: Currently assigned incidents
 */
incidentRoutes.get("/history-list", async (c) => {
  try {
    // 1. Authenticate using Better Auth.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    const role = session.user.role;

    if (!["REPORTER", "ANALYST", "RESPONDER"].includes(role ?? "")) {
      return c.json({ success: false, error: "Access denied." }, 403);
    }

    // 2. Validate the active application user profile.
    const user = await c.env.DB.prepare(
      `SELECT u.id, u.role
       FROM users u
       INNER JOIN "user" a
         ON a.id = u.auth_user_id
       WHERE u.auth_user_id = ?
         AND u.role = ?
         AND a.role = ?
         AND u.is_active = 1`,
    )
      .bind(session.user.id, role, role)
      .first<{ id: number; role: string }>();

    if (!user) {
      return c.json(
        { success: false, error: "Active user profile required." },
        403,
      );
    }

    // 3. Build role-based incident restrictions.
    let whereClause = "";
    const bindings: number[] = [];

    if (role === "REPORTER") {
      whereClause = "WHERE i.reporter_id = ?";
      bindings.push(user.id);
    } else if (role === "RESPONDER") {
      whereClause = "WHERE i.assigned_responder_id = ?";
      bindings.push(user.id);
    }

    // Analysts have access to the complete incident list.
    // Every role receives only permitted incident metadata.
    const result = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.category,
         i.status,
         i.created_at
       FROM incidents i
       ${whereClause}
       ORDER BY datetime(i.created_at) DESC, i.id DESC`,
    )
      .bind(...bindings)
      .all();

    const incidents = result.results ?? [];

    // 4. Return the authorised incident list.
    return c.json({
      success: true,
      role,
      total: incidents.length,
      incidents,
    });
  } catch (error) {
    console.error("Incident history list failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to retrieve incident history.",
      },
      500,
    );
  }
});
