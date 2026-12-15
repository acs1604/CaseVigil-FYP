import { betterAuth } from "better-auth";
import type { D1Database } from "@cloudflare/workers-types";

export type AuthEnvironment = {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
};

export function createAuth(env: AuthEnvironment) {
  return betterAuth({
    database: env.DB,

    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.BETTER_AUTH_URL,

    trustedOrigins: new URL(env.BETTER_AUTH_URL).hostname.endsWith(
      ".app.github.dev",
    )
      ? [env.BETTER_AUTH_URL, "http://localhost:8787", "http://127.0.0.1:8787"]
      : [env.BETTER_AUTH_URL],

    emailAndPassword: {
      enabled: true,
      minPasswordLength: 12,
    },

    rateLimit: {
      enabled: true,
      storage: "database",
      customRules: {
        "/sign-in/email": {
          window: 60,
          max: 5,
        },
      },
    },

    advanced: {
      ipAddress: {
        ipAddressHeaders: ["cf-connecting-ip"],
      },
    },

    user: {
      additionalFields: {
        role: {
          type: "string",
          required: false,
          defaultValue: "REPORTER",
          input: false,
        },
      },
    },
  });
}
