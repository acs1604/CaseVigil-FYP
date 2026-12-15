// Telegram Notification

type TelegramConfig = {
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
};

type TelegramResponse = {
  ok: boolean;
  description?: string;
  result?: {
    message_id: number;
  };
  parameters?: {
    retry_after?: number;
  };
};

export type TelegramSendResult = {
  messageId: number;
};

export class TelegramDeliveryError extends Error {
  constructor(
    message: string,
    public readonly retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = "TelegramDeliveryError";
  }
}

export async function sendTelegramMessage(
  env: TelegramConfig,
  message: string,
): Promise<TelegramSendResult> {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) {
    throw new TelegramDeliveryError("Telegram credentials are not configured.");
  }

  // Do not allow unlimited message lengths.
  if (!message.trim() || message.length > 4096) {
    throw new TelegramDeliveryError(
      "Telegram message must contain 1 to 4096 characters.",
    );
  }

  const endpoint = `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`;

  let response: Response;

  try {
    response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        chat_id: env.TELEGRAM_CHAT_ID,
        text: message,
        disable_web_page_preview: true,
      }),
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    // Avoid logging the request URL because it contains the bot token.
    throw new TelegramDeliveryError("Unable to connect to Telegram.");
  }

  let data: TelegramResponse;

  try {
    data = (await response.json()) as TelegramResponse;
  } catch {
    throw new TelegramDeliveryError("Telegram returned an invalid response.");
  }

  if (!response.ok || !data.ok || !data.result?.message_id) {
    // Do not include the full API response in logs.
    throw new TelegramDeliveryError(
      `Telegram delivery failed (HTTP ${response.status}).`,
      data.parameters?.retry_after,
    );
  }

  return {
    messageId: data.result.message_id,
  };
}
