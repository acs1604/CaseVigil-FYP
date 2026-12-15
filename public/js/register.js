
const registerForm = document.querySelector("#register-form");
const registerButton = document.querySelector("#register-button");
const registerMessage = document.querySelector("#register-message");

registerButton.disabled = false;

registerForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  registerMessage.textContent = "";

  const formData = new FormData(registerForm);

  const name = String(formData.get("name") || "").trim();
  const email = String(formData.get("email") || "").trim();
  const password = String(formData.get("password") || "");
  const confirmPassword = String(
    formData.get("confirm_password") || ""
  );

  if (password !== confirmPassword) {
    registerMessage.textContent = "Passwords do not match.";
    return;
  }

  if (password.length < 12) {
    registerMessage.textContent =
      "Password must contain at least 12 characters.";
    return;
  }

  registerButton.disabled = true;
  registerButton.textContent = "Creating account...";

  try {
    const response = await fetch("/api/auth/sign-up/email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      credentials: "same-origin",
      body: JSON.stringify({
        name,
        email,
        password
      })
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(
        result.message || "Registration failed."
      );
    }

    registerMessage.textContent =
      "Account created successfully. Redirecting...";

    window.location.replace("/index.html");

  } catch (error) {
    registerMessage.textContent =
      error instanceof Error
        ? error.message
        : "Unable to create account.";
  } finally {
    registerButton.disabled = false;
    registerButton.textContent = "Create Account";
  }
});
