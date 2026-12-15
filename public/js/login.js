const loginForm = document.querySelector("#login-form");
const loginButton = document.querySelector("#login-button");
const loginMessage = document.querySelector("#login-message");

loginButton.disabled = false;

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  loginMessage.textContent = "";
  loginButton.disabled = true;
  loginButton.textContent = "Signing in...";

  const formData = new FormData(loginForm);

  try {
    const response = await fetch("/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      credentials: "same-origin",
      body: JSON.stringify({
        email: String(formData.get("email") || "").trim(),
        password: String(formData.get("password") || ""),
      }),
    });

    const result = await response.json().catch(() => ({}));

    if (response.status === 429) {
      throw new Error("Too many sign-in attempts. Please try again later.");
    }

    if (!response.ok) {
      throw new Error(result.message || "Invalid email or password.");
    }

    window.location.replace("/index.html");
  } catch (error) {
    loginMessage.textContent =
      error instanceof Error ? error.message : "Unable to sign in.";
  } finally {
    loginButton.disabled = false;
    loginButton.textContent = "Sign In";
  }
});
