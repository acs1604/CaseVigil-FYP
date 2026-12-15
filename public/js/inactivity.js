(() => {
  "use strict";

  const TIMEOUT_MS = 10 * 60 * 1000;
  const WARNING_MS = 60 * 1000;

  let lastActivity = Date.now();
  let warningVisible = false;
  let signingOut = false;

  const overlay = document.createElement("div");
  overlay.className = "inactivity-overlay";
  overlay.hidden = true;

  overlay.innerHTML = `
    <div class="inactivity-dialog"
         role="alertdialog"
         aria-modal="true"
         aria-labelledby="inactivity-title"
         aria-describedby="inactivity-message">
      <h2 id="inactivity-title">Session Expiring</h2>
      <p id="inactivity-message">
        You have been inactive. Your session will expire soon.
      </p>
      <p id="inactivity-countdown" aria-live="off"></p>
      <p id="inactivity-error" role="alert"></p>
      <button type="button" id="inactivity-stay"
              class="primary-button">
        Stay Signed In
      </button>
    </div>
  `;

  document.body.appendChild(overlay);

  const countdown = overlay.querySelector("#inactivity-countdown");
  const stayButton = overlay.querySelector("#inactivity-stay");
  const errorMessage = overlay.querySelector("#inactivity-error");

  function recordActivity() {
    if (warningVisible || signingOut) return;
    lastActivity = Date.now();
  }

  async function signOutForInactivity() {
    if (signingOut) return;

    signingOut = true;
    warningVisible = true;
    overlay.hidden = false;
    stayButton.hidden = true;
    countdown.textContent = "Signing out...";
    errorMessage.textContent = "";

    try {
      const response = await fetch("/api/auth/sign-out", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        credentials: "same-origin",
        body: JSON.stringify({}),
      });

      if (!response.ok) {
        throw new Error("Unable to end the session.");
      }

      window.location.replace("/login.html?reason=inactive");
    } catch (error) {
      console.error("Automatic logout failed:", error);

      countdown.textContent = "Session timeout reached.";
      errorMessage.textContent =
        "Unable to sign out. Please refresh the page or try again.";

      stayButton.hidden = false;
      stayButton.textContent = "Retry Sign Out";
      stayButton.onclick = () => {
        signingOut = false;
        void signOutForInactivity();
      };
    }
  }

  function checkInactivity() {
    if (signingOut) return;

    const remaining = TIMEOUT_MS - (Date.now() - lastActivity);

    if (remaining <= 0) {
      void signOutForInactivity();
      return;
    }

    if (remaining <= WARNING_MS) {
      warningVisible = true;
      overlay.hidden = false;

      countdown.textContent = `Automatic logout in ${Math.ceil(remaining / 1000)} seconds.`;
    }
  }

  stayButton.addEventListener("click", () => {
    if (signingOut) return;

    lastActivity = Date.now();
    warningVisible = false;
    overlay.hidden = true;
    stayButton.focus();
  });

  for (const eventName of ["pointerdown", "keydown", "scroll", "touchstart"]) {
    document.addEventListener(eventName, recordActivity, {
      passive: true,
    });
  }

  document.addEventListener("visibilitychange", checkInactivity);

  window.addEventListener("focus", checkInactivity);

  window.setInterval(checkInactivity, 1000);
})();
