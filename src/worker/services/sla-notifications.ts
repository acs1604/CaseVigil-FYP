import type { D1Database } from "@cloudflare/workers-types";

import { sendTelegramMessage, TelegramDeliveryError } from "./telegram";

type NotificationEnv = {
  DB: D1Database;
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
};

type SLAEvent = {
  incident_id: number;
  ticket_number: string;
  severity: string;
  target_minutes: number;
  deadline_at: string;
  notification_type: "APPROACHING" | "BREACHED";
};

export type SLANotificationSummary = {
  eligible: number;
  sent: number;
  failed: number;
  skipped: number;
};

/**
 * Check unresolved incidents for SLA alerts.
 * Intended to run from a Cloudflare scheduled handler.
 */
export async function processSLANotifications(
  env: NotificationEnv,
): Promise<SLANotificationSummary> {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) {
    throw new Error("Telegram notification settings are missing.");
  }

  // Select currently eligible SLA events.
  // Exclude events already recorded in notification history.
  const result = await env.DB.prepare(
    `
    WITH eligible AS (
      SELECT
        i.id AS incident_id,
        i.ticket_number,
        s.severity,
        s.target_minutes,
        s.deadline_at,

        CASE
          WHEN datetime('now') > datetime(s.deadline_at)
            THEN 'BREACHED'

          WHEN datetime('now') >= datetime(
            s.deadline_at,
            '-' || CAST(s.target_minutes * 0.25 AS INTEGER)
            || ' minutes'
          )
            THEN 'APPROACHING'

          ELSE NULL
        END AS notification_type

      FROM incidents i
      INNER JOIN incident_slas s
        ON s.incident_id = i.id

      WHERE i.status NOT IN ('RESOLVED', 'CLOSED')
        AND s.resolved_at IS NULL
        AND s.deadline_at IS NOT NULL
    )

    SELECT *
    FROM eligible e

    WHERE e.notification_type IS NOT NULL
      AND NOT EXISTS (
        SELECT 1
        FROM sla_notifications n
        WHERE n.incident_id = e.incident_id
          AND n.notification_type = e.notification_type
          AND n.channel = 'TELEGRAM'
      )

    ORDER BY datetime(e.deadline_at) ASC
    LIMIT 100
    `,
  ).all<SLAEvent>();

  const events = result.results ?? [];

  const summary: SLANotificationSummary = {
    eligible: events.length,
    sent: 0,
    failed: 0,
    skipped: 0,
  };

  for (const event of events) {
    const claim = await env.DB.prepare(
      `
      INSERT OR IGNORE INTO sla_notifications (
        incident_id,
        notification_type,
        channel,
        status,
        attempts
      )
      VALUES (?, ?, 'TELEGRAM', 'SENDING', 1)
      `,
    )
      .bind(event.incident_id, event.notification_type)
      .run();

    if (claim.meta.changes !== 1) {
      summary.skipped++;
      continue;
    }

    const isBreached = event.notification_type === "BREACHED";

    const heading = isBreached
      ? "CASEVIGIL - SLA BREACHED"
      : "CASEVIGIL - SLA DEADLINE APPROACHING";

    const message = [
      heading,
      "",
      `Ticket: ${event.ticket_number}`,
      `Severity: ${event.severity}`,
      `SLA Target: ${event.target_minutes} minutes`,
      `Deadline (UTC): ${event.deadline_at}`,
      "",
      isBreached
        ? "Action required: The resolution deadline has passed."
        : "Action required: Review this incident before its deadline.",
      "",
      "CaseVigil Incident Response System",
    ].join("\n");

    try {
      const delivery = await sendTelegramMessage(env, message);

      await env.DB.prepare(
        `
        UPDATE sla_notifications
        SET
          status = 'SENT',
          telegram_message_id = ?,
          sent_at = CURRENT_TIMESTAMP,
          updated_at = CURRENT_TIMESTAMP,
          error_message = NULL
        WHERE incident_id = ?
          AND notification_type = ?
          AND channel = 'TELEGRAM'
          AND status = 'SENDING'
        `,
      )
        .bind(delivery.messageId, event.incident_id, event.notification_type)
        .run();

      summary.sent++;
    } catch (error) {
      // Avoid exposing API credentials or raw responses.
      const safeError =
        error instanceof TelegramDeliveryError
          ? error.message
          : "Notification processing failed.";

      await env.DB.prepare(
        `
        UPDATE sla_notifications
        SET
          status = 'FAILED',
          error_message = ?,
          updated_at = CURRENT_TIMESTAMP
        WHERE incident_id = ?
          AND notification_type = ?
          AND channel = 'TELEGRAM'
          AND status = 'SENDING'
        `,
      )
        .bind(safeError, event.incident_id, event.notification_type)
        .run();

      summary.failed++;

      console.error(
        "SLA notification failed:",
        event.incident_id,
        event.notification_type,
        safeError,
      );
    }
  }

  return summary;
}
