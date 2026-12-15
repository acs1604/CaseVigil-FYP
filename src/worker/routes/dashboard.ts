import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
};

type Role = "REPORTER" | "ANALYST" | "RESPONDER";

type Statistics = {
  total: number;
  open: number;
  under_investigation: number;
  resolved: number;
  closed: number;
};

type SLAStatistics = {
  within_sla: number;
  approaching_deadline: number;
  breached: number;
  met: number;
  resolved_late: number;
};

export const dashboardRoutes = new Hono<{
  Bindings: Bindings;
}>();

dashboardRoutes.get("/", async (c) => {
  try {
    // 1. Verify the logged-in user
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    const role = session.user.role;

    if (role !== "REPORTER" && role !== "ANALYST" && role !== "RESPONDER") {
      return c.json({ error: "Unsupported account role." }, 403);
    }

    // 2. Verify the application user profile
    // The Better Auth role and application role must match.
    const profile = await c.env.DB.prepare(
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
      .first<{ id: number; role: Role }>();

    // A newly registered Reporter may not have submitted
    // any incidents or created an application profile yet.
    if (!profile && role === "REPORTER") {
      return c.json({
        success: true,
        role,
        statistics: {
          total: 0,
          open: 0,
          under_investigation: 0,
          resolved: 0,
          closed: 0,
        },
        recent_incidents: [],
        status_distribution: [],
        severity_distribution: [],
        category_distribution: [],
        incident_trend: [],

        sla_statistics: {
          within_sla: 0,
          approaching_deadline: 0,
          breached: 0,
          met: 0,
          resolved_late: 0,
        },
      });
    }

    if (!profile) {
      return c.json({ error: "Active application profile required." }, 403);
    }

    // 3. Apply the correct incident visibility filter
    // These SQL fragments are predefined, not user input.
    let filter: string;
    let parameters: number[];

    if (role === "REPORTER") {
      filter = "reporter_id = ?";
      parameters = [profile.id];
    } else if (role === "RESPONDER") {
      filter = "assigned_responder_id = ?";
      parameters = [profile.id];
    } else {
      // Analysts have organisation-wide visibility.
      filter = "1 = 1";
      parameters = [];
    }

    // 4. Calculate live dashboard statistics
    const statistics = await c.env.DB.prepare(
      `SELECT
         COUNT(*) AS total,

         COALESCE(SUM(
           CASE
             WHEN status NOT IN ('RESOLVED', 'CLOSED')
             THEN 1 ELSE 0
           END
         ), 0) AS open,

         COALESCE(SUM(
           CASE
             WHEN status = 'UNDER_INVESTIGATION'
             THEN 1 ELSE 0
           END
         ), 0) AS under_investigation,


         COALESCE(SUM(
           CASE
             WHEN status = 'RESOLVED'
             THEN 1 ELSE 0
           END
         ), 0) AS resolved,

         COALESCE(SUM(
           CASE
             WHEN status = 'CLOSED'
             THEN 1 ELSE 0
           END
         ), 0) AS closed


       FROM incidents
       WHERE ${filter}`,
    )
      .bind(...parameters)
      .first<Statistics>();

    // Incident Reporting Trend - Last 30 Days
    // Reuses the existing role-based incident visibility filter.
    const incidentTrend = await c.env.DB.prepare(
      `SELECT
         date(created_at) AS report_date,
         COUNT(*) AS incident_count
       FROM incidents
       WHERE ${filter}
         AND date(created_at) BETWEEN date('now', '-29 days')
                                  AND date('now')
       GROUP BY date(created_at)
       ORDER BY report_date ASC`,
    )
      .bind(...parameters)
      .all<{
        report_date: string;
        incident_count: number;
      }>();

    // 5. Retrieve incidents using role-appropriate ordering.
    // Only Analysts can change the sorting method.
    const requestedSort = c.req.query("sort");

    const analystSort =
      role === "ANALYST" &&
      (requestedSort === "risk" ||
        requestedSort === "sla" ||
        requestedSort === "newest")
        ? requestedSort
        : role === "ANALYST"
          ? "risk"
          : "newest";

    // All ORDER BY fragments are predefined constants.
    // No user-provided SQL is interpolated.
    const recentOrder =
      analystSort === "risk"
        ? `CASE
             WHEN i.status IN ('RESOLVED', 'CLOSED')
             THEN 1 ELSE 0
           END ASC,
           CASE confirmed_severity
             WHEN 'CRITICAL' THEN 0
             WHEN 'HIGH' THEN 1
             WHEN 'MEDIUM' THEN 2
             WHEN 'LOW' THEN 3
             ELSE 4
           END ASC,
           CASE WHEN s.deadline_at IS NULL
             THEN 1 ELSE 0
           END ASC,
           datetime(s.deadline_at) ASC,
           datetime(i.created_at) DESC,
           i.id DESC`
        : analystSort === "sla"
          ? `CASE
               WHEN i.status IN ('RESOLVED', 'CLOSED')
               THEN 1 ELSE 0
             END ASC,
             CASE WHEN s.deadline_at IS NULL
               THEN 1 ELSE 0
             END ASC,
             datetime(s.deadline_at) ASC,
             datetime(i.created_at) DESC,
             i.id DESC`
          : `datetime(i.created_at) DESC, i.id DESC`;

    const recent = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.category,
         i.status,
         i.created_at,

         COALESCE(
           (
             SELECT ra.confirmed_severity
             FROM risk_assessments ra
             WHERE ra.incident_id = i.id
               AND ra.confirmed_severity IS NOT NULL
             ORDER BY ra.id DESC
             LIMIT 1
           ),
           'NOT_ASSESSED'
         ) AS confirmed_severity,

         s.severity AS sla_severity,
         s.target_minutes AS sla_target_minutes,
         s.started_at AS sla_started_at,
         s.deadline_at AS sla_deadline_at,
         s.resolved_at AS sla_resolved_at

       FROM incidents i

       LEFT JOIN incident_slas s
         ON s.incident_id = i.id

       WHERE ${filter}

       ORDER BY ${recentOrder}
       LIMIT 5`,
    )
      .bind(...parameters)
      .all();

    // Incident status distribution
    const statusResults = await c.env.DB.prepare(
      `SELECT
         status,
         COUNT(*) AS count
       FROM incidents
       WHERE ${filter}
       GROUP BY status`,
    )
      .bind(...parameters)
      .all<{ status: string; count: number }>();

    // Incident category distribution
    // Uses the existing role-based visibility filter.
    const categoryResults = await c.env.DB.prepare(
      `SELECT
         category,
         COUNT(*) AS count
       FROM incidents
       WHERE ${filter}
       GROUP BY category
       ORDER BY count DESC, category ASC`,
    )
      .bind(...parameters)
      .all<{ category: string; count: number }>();

    // Incident severity distribution
    // Uses the latest confirmed severity for each incident.
    const severityResults = await c.env.DB.prepare(
      `SELECT
         COALESCE(
           (
             SELECT ra.confirmed_severity
             FROM risk_assessments ra
             WHERE ra.incident_id = i.id
               AND ra.confirmed_severity IS NOT NULL
             ORDER BY ra.id DESC
             LIMIT 1
           ),
           'NOT_ASSESSED'
         ) AS severity,
         COUNT(*) AS count
       FROM incidents i
       WHERE ${filter}
       GROUP BY severity`,
    )
      .bind(...parameters)
      .all<{ severity: string; count: number }>();

    // 6. Calculate SLA statistics for visible incidents.
    // Uses the same role-based incident filter.
    const slaStatistics = await c.env.DB.prepare(
      `SELECT
         COALESCE(SUM(
           CASE
             WHEN s.resolved_at IS NULL
              AND i.status NOT IN ('RESOLVED', 'CLOSED')
              AND datetime('now') <
                  datetime(
                    s.deadline_at,
                    '-' || CAST(s.target_minutes * 0.25 AS INTEGER)
                    || ' minutes'
                  )
             THEN 1 ELSE 0
           END
         ), 0) AS within_sla,

         COALESCE(SUM(
           CASE
             WHEN s.resolved_at IS NULL
              AND i.status NOT IN ('RESOLVED', 'CLOSED')
              AND datetime('now') >=
                  datetime(
                    s.deadline_at,
                    '-' || CAST(s.target_minutes * 0.25 AS INTEGER)
                    || ' minutes'
                  )
              AND datetime('now') <= datetime(s.deadline_at)
             THEN 1 ELSE 0
           END
         ), 0) AS approaching_deadline,

         COALESCE(SUM(
           CASE
             WHEN s.resolved_at IS NULL
              AND i.status NOT IN ('RESOLVED', 'CLOSED')
              AND datetime('now') > datetime(s.deadline_at)
             THEN 1 ELSE 0
           END
         ), 0) AS breached,

         COALESCE(SUM(
           CASE
             WHEN s.resolved_at IS NOT NULL
              AND datetime(s.resolved_at) <= datetime(s.deadline_at)
             THEN 1 ELSE 0
           END
         ), 0) AS met,

         COALESCE(SUM(
           CASE
             WHEN s.resolved_at IS NOT NULL
              AND datetime(s.resolved_at) > datetime(s.deadline_at)
             THEN 1 ELSE 0
           END
         ), 0) AS resolved_late

       FROM incidents i
       INNER JOIN incident_slas s
         ON s.incident_id = i.id
       WHERE ${filter}`,
    )
      .bind(...parameters)
      .first<SLAStatistics>();

    // 6. Return the data to the frontend

    return c.json({
      success: true,
      role,
      statistics: statistics ?? {
        total: 0,
        open: 0,
        under_investigation: 0,
        resolved: 0,
        closed: 0,
      },

      recent_incidents: recent.results,
      status_distribution: statusResults.results,
      severity_distribution: severityResults.results,
      category_distribution: categoryResults.results,
      incident_trend: incidentTrend.results,
      sla_statistics: slaStatistics ?? {
        within_sla: 0,
        approaching_deadline: 0,
        breached: 0,
        met: 0,
        resolved_late: 0,
      },
    });
  } catch (error) {
    console.error("Dashboard API failed:", error);

    return c.json({ error: "Unable to retrieve dashboard data." }, 500);
  }
});

/**
 * GET /api/dashboard/priority
 *
 * Analyst-only incident risk prioritisation queue.
 * Uses confirmed risk severity and SLA deadlines.
 *
 * Sorting:
 * - risk: Highest confirmed severity first
 * - sla: Nearest active SLA deadline first
 * - newest: Most recently created incident first
 */
dashboardRoutes.get("/priority", async (c) => {
  try {
    // 1. Authenticate using Better Auth.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ error: "Authentication required." }, 401);
    }

    // 2. Only Security Analysts can access this queue.
    if (session.user.role !== "ANALYST") {
      return c.json({ error: "Analyst access required." }, 403);
    }

    // 3. Verify the active Analyst application profile.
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

    // 4. Validate the requested sorting method.
    const requestedSort = c.req.query("sort") ?? "risk";

    const validSorts = ["risk", "sla", "newest"];

    if (!validSorts.includes(requestedSort)) {
      return c.json({ error: "Invalid prioritisation sorting method." }, 400);
    }

    const orderBy =
      requestedSort === "risk"
        ? `CASE
             WHEN i.status IN ('RESOLVED', 'CLOSED')
             THEN 1 ELSE 0
           END ASC,
           CASE confirmed_severity
             WHEN 'CRITICAL' THEN 0
             WHEN 'HIGH' THEN 1
             WHEN 'MEDIUM' THEN 2
             WHEN 'LOW' THEN 3
             ELSE 4
           END ASC,
           CASE WHEN s.deadline_at IS NULL
             THEN 1 ELSE 0
           END ASC,
           datetime(s.deadline_at) ASC,
           datetime(i.created_at) DESC,
           i.id DESC`
        : requestedSort === "sla"
          ? `CASE
               WHEN i.status IN ('RESOLVED', 'CLOSED')
               THEN 1 ELSE 0
             END ASC,
             CASE WHEN s.deadline_at IS NULL
               THEN 1 ELSE 0
             END ASC,
             datetime(s.deadline_at) ASC,
             datetime(i.created_at) DESC,
             i.id DESC`
          : `datetime(i.created_at) DESC, i.id DESC`;

    // 5. Retrieve incidents and their latest confirmed risk.
    const results = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.category,
         i.status,
         i.created_at,
         i.updated_at,
         i.assigned_responder_id,
         r.full_name AS responder_name,

         COALESCE(
           (
             SELECT ra.confirmed_severity
             FROM risk_assessments ra
             WHERE ra.incident_id = i.id
               AND ra.confirmed_severity IS NOT NULL
             ORDER BY ra.id DESC
             LIMIT 1
           ),
           'NOT_ASSESSED'
         ) AS confirmed_severity,

         (
           SELECT ra.risk_score
           FROM risk_assessments ra
           WHERE ra.incident_id = i.id
           ORDER BY ra.id DESC
           LIMIT 1
         ) AS risk_score,

         s.severity AS sla_severity,
         s.target_minutes AS sla_target_minutes,
         s.started_at AS sla_started_at,
         s.deadline_at AS sla_deadline_at,
         s.resolved_at AS sla_resolved_at

        FROM incidents i

        LEFT JOIN incident_slas s
          ON s.incident_id = i.id

        LEFT JOIN users r
          ON r.id = i.assigned_responder_id

        ORDER BY ${orderBy}`,
    ).all();

    const incidents = results.results ?? [];

    // 6. Calculate summary statistics.
    const summary = {
      total: incidents.length,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      unassessed: 0,
      breached: 0,
    };

    const now = Date.now();

    for (const incident of incidents) {
      const severity = String(incident.confirmed_severity ?? "NOT_ASSESSED");

      if (severity === "CRITICAL") summary.critical++;
      else if (severity === "HIGH") summary.high++;
      else if (severity === "MEDIUM") summary.medium++;
      else if (severity === "LOW") summary.low++;
      else summary.unassessed++;

      const isActive = !["RESOLVED", "CLOSED"].includes(
        String(incident.status),
      );

      const deadline = incident.sla_deadline_at;

      if (isActive && typeof deadline === "string") {
        const normalized = deadline.replace(" ", "T") + "Z";

        const deadlineTime = Date.parse(normalized);

        if (Number.isFinite(deadlineTime) && deadlineTime < now) {
          summary.breached++;
        }
      }
    }

    // 7. Return the ordered queue and summary.
    return c.json({
      success: true,
      sort: requestedSort,
      total: incidents.length,
      summary,
      incidents,
    });
  } catch (error) {
    console.error("Risk prioritisation queue failed:", error);

    return c.json({ error: "Unable to load incident priority queue." }, 500);
  }
});

/**
 * GET /api/dashboard/active-slas
 *
 * Active resolution SLA monitoring for Analysts
 * and assigned Responders.
 */
dashboardRoutes.get("/active-slas", async (c) => {
  try {
    // 1. Authenticate the user.
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json({ success: false, error: "Authentication required." }, 401);
    }

    // 2. Authorize active Analysts or Responders.
    const profile = await c.env.DB.prepare(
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

    if (!profile || session.user.role !== profile.role) {
      return c.json(
        { success: false, error: "Security team access required." },
        403,
      );
    }

    // 3. Apply incident-level authorization.
    const isAnalyst = profile.role === "ANALYST";

    const result = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.ticket_number,
         i.title,
         i.status,
         i.assigned_responder_id,

         s.severity,
         s.target_minutes,
         s.started_at,
         s.deadline_at,

         CASE
           WHEN datetime('now') > datetime(s.deadline_at)
             THEN 'BREACHED'

           WHEN datetime('now') >=
             datetime(
               s.deadline_at,
               '-' || CAST(s.target_minutes * 0.25 AS INTEGER)
               || ' minutes'
             )
             THEN 'APPROACHING'

           ELSE 'WITHIN_SLA'
         END AS sla_status

       FROM incidents i
       INNER JOIN incident_slas s
         ON s.incident_id = i.id

       WHERE i.status NOT IN ('RESOLVED', 'CLOSED')
         AND s.resolved_at IS NULL
         AND (
           ? = 'ANALYST'
           OR (
             ? = 'RESPONDER'
             AND i.assigned_responder_id = ?
           )
         )

       ORDER BY datetime(s.deadline_at) ASC, i.id ASC`,
    )
      .bind(profile.role, profile.role, profile.id)
      .all<{
        id: number;
        ticket_number: string;
        title: string;
        status: string;
        assigned_responder_id: number | null;
        severity: string;
        target_minutes: number;
        started_at: string;
        deadline_at: string;
        sla_status: string;
      }>();

    return c.json({
      success: true,
      role: profile.role,
      count: result.results.length,
      active_slas: result.results,
    });
  } catch (error) {
    console.error("Active SLA monitor failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to retrieve active SLA records.",
      },
      500,
    );
  }
});
