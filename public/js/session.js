async function initializeSession() {
  try {
    const response = await fetch("/api/auth/get-session", {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (!response.ok) {
      throw new Error("Unable to verify session.");
    }

    const data = await response.json();

    if (!data?.user) {
      window.location.replace("/login.html");
      return;
    }

    const user = data.user;
    const role = user.role || "REPORTER";

    // Check Administrator permission
    const adminResponse = await fetch("/api/admin/me", {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (!adminResponse.ok) {
      throw new Error("Unable to verify administrator permission.");
    }

    const adminData = await adminResponse.json();
    const isAdmin = adminData.is_admin === true;

    // Show signed-in account
    const accountInfo = document.createElement("span");
    accountInfo.textContent = isAdmin
      ? `${user.name} (${role} · ADMIN)`
      : `${user.name} (${role})`;

    // Logout button
    const logoutButton = document.createElement("button");
    logoutButton.textContent = "Log Out";
    logoutButton.className = "secondary-button";

    logoutButton.addEventListener("click", async () => {
      logoutButton.disabled = true;

      try {
        const response = await fetch("/api/auth/sign-out", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          credentials: "same-origin",
          body: JSON.stringify({}),
        });

        const result = await response.json().catch(() => ({}));

        if (!response.ok) {
          throw new Error(
            result.message ||
              result.error ||
              `Logout failed (HTTP ${response.status})`,
          );
        }

        window.location.replace("/login.html");
      } catch (error) {
        console.error("Logout failed:", error);

        alert(error instanceof Error ? error.message : "Unable to log out.");

        logoutButton.disabled = false;
      }
    });

    // Add controls to the topbar
    const topbar = document.querySelector(".topbar");

    if (topbar) {
      const accountArea = document.createElement("div");
      accountArea.className = "account-controls";

      const changePasswordLink = document.createElement("a");
      changePasswordLink.href = "/change-password.html";
      changePasswordLink.className = "secondary-button";
      changePasswordLink.textContent = "Change Password";

      accountArea.append(accountInfo, changePasswordLink, logoutButton);

      topbar.appendChild(accountArea);
    }

    const allowedPages = {
      REPORTER: [
        "/index.html",
        "/tickets.html",
        "/report.html",
        "/scanner.html",
        "/activity-history.html",
      ],
      ANALYST: [
        "/index.html",
        "/risk.html",
        "/priority.html",
        "/activity-history.html",
      ],
      RESPONDER: [
        "/index.html",
        "/investigations.html",
        "/activity-history.html",
      ],
    };

    const rolePages = allowedPages[role];

    if (!rolePages) {
      window.location.replace("/login.html");
      return;
    }

    const allowed = [...rolePages];

    // Administrators can also access User Management
    if (isAdmin) {
      allowed.push("/admin.html");
    }

    // Add User Management link to the sidebar
    const navigation = document.querySelector(".navigation");

    if (navigation && isAdmin) {
      let adminLink = navigation.querySelector('a[href="/admin.html"]');

      if (!adminLink) {
        adminLink = document.createElement("a");
        adminLink.href = "/admin.html";
        adminLink.className = "nav-link";
        adminLink.textContent = "User Management";
        navigation.appendChild(adminLink);
      }
    }

    // FR16: Add Activity History to the navigation.
    // Available to all three authorised user roles.
    const historyNavigation = document.querySelector(".navigation");

    if (historyNavigation) {
      let historyLink = historyNavigation.querySelector(
        'a[href="/activity-history.html"]',
      );

      if (!historyLink) {
        historyLink = document.createElement("a");
        historyLink.href = "/activity-history.html";
        historyLink.className = "nav-link";
        historyLink.textContent = "Activity History";

        historyNavigation.appendChild(historyLink);
      }

      // Highlight the link when the History page is active.
      if (
        window.location.pathname === "/activity-history.html" ||
        window.location.pathname === "/activity-history"
      ) {
        historyLink.classList.add("active");
      }
    }

    // Show only links available to this user
    document.querySelectorAll(".nav-link").forEach((link) => {
      const href = link.getAttribute("href");
      link.hidden = !allowed.includes(href);
    });

    // Handle Cloudflare's extensionless URLs
    const currentPath = window.location.pathname;

    const normalizedPath =
      currentPath === "/"
        ? "/index.html"
        : currentPath.endsWith(".html")
          ? currentPath
          : `${currentPath.replace(/\/$/, "")}.html`;

    // Redirect users away from restricted pages
    if (!allowed.includes(normalizedPath)) {
      window.location.replace("/");
      return;
    }
    // Start inactivity monitoring after authentication and role checks.
    const inactivityScript = document.createElement("script");
    inactivityScript.src = "/js/inactivity.js";
    document.body.appendChild(inactivityScript);
  } catch (error) {
    console.error("Session initialization error:", error);
    document.body.style.visibility = "visible";
    alert("Unable to verify your session. Please refresh or try again.");
  }
}

void initializeSession();
