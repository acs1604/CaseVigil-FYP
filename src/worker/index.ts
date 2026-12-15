import { Hono } from "hono";
import type {
  D1Database,
  R2Bucket,
  ScheduledController,
  ExecutionContext,
} from "@cloudflare/workers-types";
import { createAuth } from "./auth";
import { incidentRoutes } from "./routes/incidents";
import { dashboardRoutes } from "./routes/dashboard";
import { riskRoutes } from "./routes/risk";
import { workflowRoutes } from "./routes/workflow";
import { investigationRoutes } from "./routes/investigations";
import { adminRoutes } from "./routes/admin";
import { evidenceRoutes } from "./routes/evidence";
import { virusTotalRoutes } from "./routes/virustotal";
import { processSLANotifications } from "./services/sla-notifications";
import { scannerRoutes } from "./routes/scanner";

type Bindings = {
  DB: D1Database;
  EVIDENCE_BUCKET: R2Bucket;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;

  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
};

const app = new Hono<{ Bindings: Bindings }>();

// Health check
app.get("/api/health", (c) => {
  return c.json({
    success: true,
    application: "CaseVigil V2",
    status: "running",
  });
});

// Local database connection check
app.get("/api/database-status", async (c) => {
  try {
    const result = await c.env.DB.prepare(
      "SELECT COUNT(*) AS total FROM incidents",
    ).first<{ total: number }>();

    return c.json({
      success: true,
      database: "Cloudflare D1",
      connected: true,
      incident_count: result?.total ?? 0,
    });
  } catch (error) {
    console.error("Database connection failed:", error);

    return c.json(
      {
        success: false,
        connected: false,
        error: "Database connection failed",
      },
      500,
    );
  }
});

// Better Auth API
app.all("/api/auth/*", (c) => {
  const auth = createAuth(c.env);

  return auth.handler(c.req.raw);
});

app.route("/api/incidents", incidentRoutes);
app.route("/api/dashboard", dashboardRoutes);
app.route("/api/risk", riskRoutes);
app.route("/api/workflow", workflowRoutes);
app.route("/api/investigations", investigationRoutes);
app.route("/api/admin", adminRoutes);
app.route("/api/evidence", evidenceRoutes);
app.route("/api/evidence", virusTotalRoutes);
app.route("/api/scanner", scannerRoutes);

export default {
  fetch: app.fetch,

  async scheduled(
    controller: ScheduledController,
    env: Bindings,
    ctx: ExecutionContext,
  ): Promise<void> {
    ctx.waitUntil(
      (async () => {
        try {
          const summary = await processSLANotifications(env);

          console.log("CaseVigil scheduled SLA check:", {
            cron: controller.cron,
            eligible: summary.eligible,
            sent: summary.sent,
            failed: summary.failed,
            skipped: summary.skipped,
          });
        } catch (error) {
          console.error(
            "CaseVigil scheduled SLA check failed:",
            error instanceof Error ? error.message : "Unknown error",
          );
        }
      })(),
    );
  },
};
