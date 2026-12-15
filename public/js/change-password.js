const form = document.querySelector("#change-password-form");
const currentInput = document.querySelector("#current-password");
const newInput = document.querySelector("#new-password");
const confirmInput = document.querySelector("#confirm-password");
const showPasswords = document.querySelector("#show-passwords");
const message = document.querySelector("#password-message");
const submitButton = document.querySelector("#change-password-button");

// Require an authenticated user.
async function checkSession() {
  try {
    const response = await fetch("/api/auth/get-session", {
      credentials: "same-origin",
      cache: "no-store",
    });

    const data = response.ok ? await response.json() : null;

    if (!data?.user) {
      window.location.replace("/login.html");
      return;
    }

    form.hidden = false;
  } catch (error) {
    message.textContent = "Unable to verify your session.";
  }
}

form.hidden = true;
void checkSession();

showPasswords.addEventListener("change", () => {
  const type = showPasswords.checked ? "text" : "password";

  currentInput.type = type;
  newInput.type = type;
  confirmInput.type = type;
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  message.textContent = "";

  const currentPassword = currentInput.value;
  const newPassword = newInput.value;
  const confirmPassword = confirmInput.value;

  if (newPassword.length < 12) {
    message.textContent = "New password must contain at least 12 characters.";
    return;
  }

  if (newPassword !== confirmPassword) {
    message.textContent = "New passwords do not match.";
    return;
  }

  if (currentPassword === newPassword) {
    message.textContent =
      "New password must be different from your current password.";
    return;
  }

  submitButton.disabled = true;
  submitButton.textContent = "Updating...";

  try {
    const response = await fetch("/api/auth/change-password", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      credentials: "same-origin",
      body: JSON.stringify({
        currentPassword,
        newPassword,
        revokeOtherSessions: true,
      }),
    });

    const result = await response.json().catch(() => ({}));

    if (!response.ok) {
      if (response.status === 401) {
        throw new Error("Your session has expired. Please sign in again.");
      }

      if (response.status === 429) {
        throw new Error("Too many requests. Please try again later.");
      }

      throw new Error(result.message || "Unable to change password.");
    }

    form.reset();
    message.textContent = "Password updated successfully.";
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Unable to change password.";
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "Update Password";
  }
});
