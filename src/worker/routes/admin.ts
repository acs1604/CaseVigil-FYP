
import { Hono } from "hono";
import type { D1Database } from "@cloudflare/workers-types";
import { createAuth } from "../auth";

type Bindings = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
};

type AdminUser = {
  id: string;
  name: string;
  email: string;
  role: string;
  application_user_id: number | null;
  is_active: number | null;
  is_admin: number;
};

export const adminRoutes = new Hono<{
  Bindings: Bindings;
}>();

// GET /api/admin/users
// List registered CaseVigil accounts.
// Accessible only to authorised administrators.
adminRoutes.get("/users", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json(
        { success: false, error: "Authentication required" },
        401
      );
    }

    const administrator = await c.env.DB.prepare(
      `SELECT auth_user_id
       FROM admin_users
       WHERE auth_user_id = ?`
    )
      .bind(session.user.id)
      .first<{ auth_user_id: string }>();

    if (!administrator) {
      return c.json(
        { success: false, error: "Administrator access required" },
        403
      );
    }

    const result = await c.env.DB.prepare(
      `SELECT
         auth_user.id,
         auth_user.name,
         auth_user.email,
         auth_user.role,
         app_user.id AS application_user_id,
         app_user.is_active,
         CASE
           WHEN admin.auth_user_id IS NOT NULL THEN 1
           ELSE 0
         END AS is_admin
       FROM "user" AS auth_user
       LEFT JOIN users AS app_user
         ON app_user.auth_user_id = auth_user.id
       LEFT JOIN admin_users AS admin
         ON admin.auth_user_id = auth_user.id
       ORDER BY auth_user."createdAt" DESC`
    ).all<AdminUser>();

    return c.json({
      success: true,
      users: result.results,
    });

  } catch (error) {
    console.error("Admin user listing failed:", error);

    return c.json(
      { success: false, error: "Unable to retrieve users" },
      500
    );
  }
});

adminRoutes.get("/me", async (c) => {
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
        401
      );
    }

    const admin = await c.env.DB.prepare(
      `SELECT auth_user_id
       FROM admin_users
       WHERE auth_user_id = ?`
    )
      .bind(session.user.id)
      .first<{ auth_user_id: string }>();

    return c.json({
      success: true,
      is_admin: Boolean(admin),
    });

  } catch (error) {
    console.error("Admin permission check failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to verify administrator permissions",
      },
      500
    );
  }
});


type OperationalRole = "REPORTER" | "ANALYST" | "RESPONDER";

// PATCH /api/admin/users/:id/role
adminRoutes.patch("/users/:id/role", async (c) => {
  try {
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers,
    });

    if (!session?.user) {
      return c.json(
        { success: false, error: "Authentication required" },
        401
      );
    }

    const administrator = await c.env.DB.prepare(
      `SELECT auth_user_id
       FROM admin_users
       WHERE auth_user_id = ?`
    )
      .bind(session.user.id)
      .first<{ auth_user_id: string }>();

    if (!administrator) {
      return c.json(
        { success: false, error: "Administrator access required" },
        403
      );
    }

    const targetId = c.req.param("id");

    if (targetId === session.user.id) {
      return c.json(
        { success: false, error: "You cannot change your own role" },
        403
      );
    }

    const body = await c.req.json().catch(() => null);
    const requestedRole = body?.role;

    const validRoles: OperationalRole[] = [
      "REPORTER",
      "ANALYST",
      "RESPONDER"
    ];

    if (
      typeof requestedRole !== "string" ||
      !validRoles.includes(requestedRole as OperationalRole)
    ) {
      return c.json(
        { success: false, error: "Invalid user role" },
        400
      );
    }

    const target = await c.env.DB.prepare(
      `SELECT
         auth_user.id,
         auth_user.role,
         app_user.id AS application_user_id
       FROM "user" AS auth_user
       LEFT JOIN users AS app_user
         ON app_user.auth_user_id = auth_user.id
       WHERE auth_user.id = ?`
    )
      .bind(targetId)
      .first<{
        id: string;
        role: string;
        application_user_id: number | null;
      }>();

    if (!target) {
      return c.json(
        { success: false, error: "User not found" },
        404
      );
    }

    if (target.application_user_id === null) {
      return c.json(
        {
          success: false,
          error: "User application profile is missing"
        },
        409
      );
    }

    if (target.role === requestedRole) {
      return c.json({
        success: true,
        message: "User already has this role",
        role: requestedRole
      });
    }

    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE "user"
         SET role = ?, "updatedAt" = ?
         WHERE id = ?`
      ).bind(requestedRole, Date.now(), targetId),

      c.env.DB.prepare(
        `UPDATE users
         SET role = ?
         WHERE auth_user_id = ?`
      ).bind(requestedRole, targetId)
    ]);

    return c.json({
      success: true,
      message: "User role updated successfully",
      role: requestedRole
    });

  } catch (error) {
    console.error("Admin role update failed:", error);

    return c.json(
      { success: false, error: "Unable to update user role" },
      500
    );
  }
});


/**
 * GET /api/admin/audit-logs
 * Retrieve recent security audit events.
 * Accessible only to authorised administrators.
 */
adminRoutes.get("/audit-logs", async (c) => {
  try {
    // 1. Verify the Better Auth session
    const auth = createAuth(c.env);

    const session = await auth.api.getSession({
      headers: c.req.raw.headers
    });

    if (!session?.user) {
      return c.json(
        { success: false, error: "Authentication required" },
        401
      );
    }

    // 2. Verify administrator privileges
    const administrator = await c.env.DB.prepare(
      `SELECT auth_user_id
       FROM admin_users
       WHERE auth_user_id = ?`
    )
      .bind(session.user.id)
      .first<{ auth_user_id: string }>();

    if (!administrator) {
      return c.json(
        { success: false, error: "Administrator access required" },
        403
      );
    }

    // 3. Retrieve recent audit events
    const result = await c.env.DB.prepare(
      `SELECT
         logs.id,
         logs.incident_id,
         incidents.ticket_number,
         logs.action,
         logs.created_at,
         auth_user.name AS performed_by,
         app_user.role AS performed_by_role
       FROM audit_logs AS logs
       LEFT JOIN incidents
         ON incidents.id = logs.incident_id
       LEFT JOIN users AS app_user
         ON app_user.id = logs.user_id
       LEFT JOIN "user" AS auth_user
         ON auth_user.id = app_user.auth_user_id
       ORDER BY logs.id DESC
       LIMIT 100`
    ).all();

    return c.json({
      success: true,
      audit_logs: result.results
    });

  } catch (error) {
    console.error("Audit log retrieval failed:", error);

    return c.json(
      {
        success: false,
        error: "Unable to retrieve security audit logs"
      },
      500
    );
  }
});

