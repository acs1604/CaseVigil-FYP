import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
};

export const riskRoutes = new Hono<{ Bindings: Bindings }>();

const assetScores: Record<string, number> = {
  LOW: 0,
  MEDIUM: 10,
  HIGH: 20,
  CRITICAL: 30,
};

// Protect all risk API endpoints
riskRoutes.use("*", async (c, next) => {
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

  await next();
});

// Retrieve incidents for Analyst review

riskRoutes.get("/incidents", async (c) => {
  try {
    const result = await c.env.DB.prepare(
      `SELECT
         id,
         ticket_number,
         title,
         category,
         description,
         incident_date,
         affected_asset,
         observed_impact,
         actions_taken,
         status,
         created_at
       FROM incidents
       WHERE status NOT IN ('RESOLVED', 'CLOSED')
       ORDER BY created_at DESC, id DESC`,
    ).all();

    return c.json({
      success: true,
      incidents: result.results,
    });
  } catch (error) {
    console.error("Unable to load incidents:", error);

    return c.json({ error: "Unable to load incidents." }, 500);
  }
});

// Calculate risk score
riskRoutes.post("/calculate", async (c) => {
  const body: unknown = await c.req.json().catch(() => null);

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return c.json({ error: "Invalid request body." }, 400);
  }

  const input = body as Record<string, unknown>;

  const incidentId = input.incident_id;
  const assetCriticality = input.asset_criticality;

  if (!Number.isSafeInteger(incidentId) || Number(incidentId) <= 0) {
    return c.json({ error: "Invalid incident ID." }, 400);
  }

  if (
    typeof assetCriticality !== "string" ||
    !Object.hasOwn(assetScores, assetCriticality)
  ) {
    return c.json({ error: "Invalid asset criticality." }, 400);
  }

  const booleanFields = [
    "credential_exposure",
    "sensitive_information_exposure",
    "operational_disruption",
    "threat_active",
  ] as const;

  for (const field of booleanFields) {
    if (typeof input[field] !== "boolean") {
      return c.json({ error: `Invalid ${field}.` }, 400);
    }
  }

  try {
    const incident = await c.env.DB.prepare(
      `SELECT id
       FROM incidents
       WHERE id = ?
         AND status NOT IN ('RESOLVED', 'CLOSED')`,
    )
      .bind(incidentId)
      .first();

    if (!incident) {
      return c.json({ error: "Incident not found or closed." }, 404);
    }

    let score = assetScores[assetCriticality];
    const factors: string[] = [];

    factors.push(`Asset criticality: ${assetCriticality} (+${score})`);

    if (input.credential_exposure) {
      score += 20;
      factors.push("Credential exposure (+20)");
    }

    if (input.sensitive_information_exposure) {
      score += 20;
      factors.push("Sensitive information exposure (+20)");
    }

    if (input.operational_disruption) {
      score += 15;
      factors.push("Operational disruption (+15)");
    }

    if (input.threat_active) {
      score += 15;
      factors.push("Active threat (+15)");
    }

    let severity = "LOW";

    if (score >= 75) {
      severity = "CRITICAL";
    } else if (score >= 50) {
      severity = "HIGH";
    } else if (score >= 25) {
      severity = "MEDIUM";
    }

    return c.json({
      success: true,
      incident_id: incidentId,
      risk_score: score,
      suggested_severity: severity,
      contributing_factors: factors,
    });
  } catch (error) {
    console.error("Risk calculation failed:", error);

    return c.json({ error: "Unable to calculate risk." }, 500);
  }
});

riskRoutes.post("/save", async (c) => {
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

    const body: unknown = await c.req.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ error: "Invalid request body." }, 400);
    }

    const input = body as Record<string, unknown>;

    // Validate incident ID
    const incidentId = input.incident_id;

    if (
      typeof incidentId !== "number" ||
      !Number.isSafeInteger(incidentId) ||
      incidentId <= 0
    ) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    // Validate asset criticality
    const assetCriticality = input.asset_criticality;

    if (
      typeof assetCriticality !== "string" ||
      !Object.hasOwn(assetScores, assetCriticality)
    ) {
      return c.json({ error: "Invalid asset criticality." }, 400);
    }

    // Validate boolean risk factors
    const booleanFields = [
      "credential_exposure",
      "sensitive_information_exposure",
      "operational_disruption",
      "threat_active",
    ] as const;

    for (const field of booleanFields) {
      if (typeof input[field] !== "boolean") {
        return c.json({ error: `Invalid ${field}.` }, 400);
      }
    }

    // Validate confirmed severity
    const validSeverities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

    const confirmedSeverity = input.confirmed_severity;

    if (
      typeof confirmedSeverity !== "string" ||
      !validSeverities.includes(confirmedSeverity)
    ) {
      return c.json({ error: "Invalid confirmed severity." }, 400);
    }

    if (
      input.override_reason !== undefined &&
      typeof input.override_reason !== "string"
    ) {
      return c.json({ error: "Invalid override reason." }, 400);
    }

    const overrideReason = String(input.override_reason ?? "").trim();

    if (overrideReason.length > 1000) {
      return c.json({ error: "Override reason is too long." }, 400);
    }

    // Ensure incident is still eligible
    const incident = await c.env.DB.prepare(
      `SELECT id
       FROM incidents
       WHERE id = ?
         AND status NOT IN ('RESOLVED', 'CLOSED')`,
    )
      .bind(incidentId)
      .first();

    if (!incident) {
      return c.json({ error: "Incident not found or already closed." }, 404);
    }

    // Recalculate risk on the server
    let score = assetScores[assetCriticality];

    if (input.credential_exposure) score += 20;
    if (input.sensitive_information_exposure) score += 20;
    if (input.operational_disruption) score += 15;
    if (input.threat_active) score += 15;

    let suggestedSeverity = "LOW";

    if (score >= 75) {
      suggestedSeverity = "CRITICAL";
    } else if (score >= 50) {
      suggestedSeverity = "HIGH";
    } else if (score >= 25) {
      suggestedSeverity = "MEDIUM";
    }

    // Resolution SLA targets in minutes
    const SLA_TARGET_MINUTES: Record<string, number> = {
      CRITICAL: 240,
      HIGH: 480,
      MEDIUM: 1440,
      LOW: 4320,
    };

    const slaTargetMinutes = SLA_TARGET_MINUTES[confirmedSeverity];

    const isOverride = confirmedSeverity !== suggestedSeverity;

    if (isOverride && !overrideReason) {
      return c.json({ error: "Override reason is required." }, 400);
    }

    // Create or retrieve the Analyst's application profile
    await c.env.DB.prepare(
      `INSERT OR IGNORE INTO users
       (auth_user_id, full_name, email, role)
       VALUES (?, ?, ?, 'ANALYST')`,
    )
      .bind(session.user.id, session.user.name, session.user.email)
      .run();

    const analyst = await c.env.DB.prepare(
      `SELECT id
       FROM users
       WHERE auth_user_id = ?
         AND role = 'ANALYST'
         AND is_active = 1`,
    )
      .bind(session.user.id)
      .first<{ id: number }>();

    if (!analyst) {
      return c.json({ error: "Active Analyst profile unavailable." }, 403);
    }

    // Save assessment, SLA and audit event together
    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO risk_assessments
         (
           incident_id,
           analyst_id,
           asset_criticality,
           credential_exposure,
           sensitive_information_exposure,
           operational_disruption,
           threat_active,
           risk_score,
           suggested_severity,
           confirmed_severity,
           override_reason
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        incidentId,
        analyst.id,
        assetCriticality,
        input.credential_exposure ? 1 : 0,
        input.sensitive_information_exposure ? 1 : 0,
        input.operational_disruption ? 1 : 0,
        input.threat_active ? 1 : 0,
        score,
        suggestedSeverity,
        confirmedSeverity,
        isOverride ? overrideReason : null,
      ),

      // Create the SLA when severity is first confirmed.
      // ON CONFLICT preserves the original SLA start and deadline.
      c.env.DB.prepare(
        `INSERT INTO incident_slas
         (
           incident_id,
           severity,
           target_minutes,
           started_at,
           deadline_at
         )
         VALUES (
           ?,
           ?,
           ?,
           datetime('now'),
           datetime('now', '+' || ? || ' minutes')
         )
         ON CONFLICT(incident_id) DO NOTHING`,
      ).bind(incidentId, confirmedSeverity, slaTargetMinutes, slaTargetMinutes),

      c.env.DB.prepare(
        `INSERT INTO audit_logs
         (user_id, incident_id, action, details)
         VALUES (?, ?, 'RISK_ASSESSMENT_SAVED', ?)`,
      ).bind(
        analyst.id,
        incidentId,
        JSON.stringify({
          risk_score: score,
          suggested_severity: suggestedSeverity,
          confirmed_severity: confirmedSeverity,
          override_reason: isOverride ? overrideReason : null,
        }),
      ),
    ]);

    return c.json(
      {
        success: true,
        message: "Risk assessment saved successfully.",
        incident_id: incidentId,
        risk_score: score,
        suggested_severity: suggestedSeverity,
        confirmed_severity: confirmedSeverity,
        overridden: isOverride,
      },
      201,
    );
  } catch (error) {
    console.error("Unable to save risk assessment:", error);

    return c.json({ error: "Unable to save risk assessment." }, 500);
  }
});

riskRoutes.get("/assessments/:incidentId", async (c) => {
  try {
    const incidentId = Number(c.req.param("incidentId"));

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      return c.json({ error: "Invalid incident ID." }, 400);
    }

    const incident = await c.env.DB.prepare(
      `SELECT id, ticket_number, status
       FROM incidents
       WHERE id = ?`,
    )
      .bind(incidentId)
      .first();

    if (!incident) {
      return c.json({ error: "Incident not found." }, 404);
    }

    const assessment = await c.env.DB.prepare(
      `SELECT
         id,
         incident_id,
         analyst_id,
         asset_criticality,
         credential_exposure,
         sensitive_information_exposure,
         operational_disruption,
         threat_active,
         risk_score,
         suggested_severity,
         confirmed_severity,
         override_reason,
         created_at
       FROM risk_assessments
       WHERE incident_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT 1`,
    )
      .bind(incidentId)
      .first();

    return c.json({
      success: true,
      incident,
      assessment: assessment ?? null,
    });
  } catch (error) {
    console.error("Failed to retrieve risk assessment:", error);

    return c.json({ error: "Unable to retrieve risk assessment." }, 500);
  }
});
