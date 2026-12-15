/**
 * CaseVigil Theme Controller
 * Supports light/dark mode with a saved preference.
 */

(() => {
  const STORAGE_KEY = "casevigil-theme";
  const root = document.documentElement;

  function getPreferredTheme() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);

      if (saved === "light" || saved === "dark") {
        return saved;
      }
    } catch {
      // Use the device preference if storage is unavailable.
    }

    return window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function updateButton() {
    const button = document.getElementById("theme-toggle");

    if (!button) return;

    const current = root.dataset.theme;
    const isDark = current === "dark";

    button.textContent = isDark ? "☀ Light Mode" : "☾ Dark Mode";
    button.setAttribute(
      "aria-label",
      isDark ? "Switch to light mode" : "Switch to dark mode",
    );
    button.setAttribute("aria-pressed", String(!isDark));
  }

  function setTheme(theme, save = true) {
    root.dataset.theme = theme;
    updateButton();

    if (save) {
      try {
        localStorage.setItem(STORAGE_KEY, theme);
      } catch {
        // Theme still works for the current page.
      }
    }
  }

  // Apply the saved or system-preferred theme immediately.
  setTheme(getPreferredTheme(), false);

  function initializeToggle() {
    // Prevent duplicate buttons.
    if (document.getElementById("theme-toggle")) {
      updateButton();
      return;
    }

    const topbar = document.querySelector(".topbar");

    if (!topbar) return;

    const button = document.createElement("button");

    button.id = "theme-toggle";
    button.type = "button";
    button.className = "theme-toggle";

    button.addEventListener("click", () => {
      const next = root.dataset.theme === "dark" ? "light" : "dark";

      setTheme(next);
    });

    const logoutButton = topbar.querySelector("#logout-button, .logout-button");

    if (logoutButton) {
      logoutButton.before(button);
    } else {
      topbar.appendChild(button);
    }

    updateButton();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initializeToggle);
  } else {
    initializeToggle();
  }
})();
