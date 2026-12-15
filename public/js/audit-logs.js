(() => {
  const searchInput = document.querySelector("#audit-search");
  const refreshButton = document.querySelector("#refresh-audit");
  const message = document.querySelector("#audit-message");
  const tableBody = document.querySelector("#audit-logs-body");

  let auditLogs = [];

  function formatDate(value) {
    if (!value) return "-";

    const timestamp = String(value);

    const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(timestamp)
      ? timestamp.replace(" ", "T") + "Z"
      : timestamp;

    const date = new Date(normalized);

    if (Number.isNaN(date.getTime())) {
      return timestamp;
    }

    return new Intl.DateTimeFormat("en-MY", {
      timeZone: "Asia/Kuala_Lumpur",
      dateStyle: "medium",
      timeStyle: "short",
    }).format(date);
  }

  function displayAuditLogs() {
    const query = searchInput.value.trim().toLowerCase();

    const filtered = auditLogs.filter((log) => {
      const searchable = [
        log.ticket_number,
        log.action,
        String(log.action || "").replaceAll("_", " "),
        log.performed_by,
        log.performed_by_role,
      ]
        .join(" ")
        .toLowerCase();

      return searchable.includes(query);
    });

    tableBody.replaceChildren();

    if (filtered.length === 0) {
      message.textContent =
        auditLogs.length === 0
          ? "No audit events recorded yet."
          : "No matching audit events found.";
      return;
    }

    message.textContent = `Showing ${filtered.length} of ${auditLogs.length} recent audit events.`;

    for (const log of filtered) {
      const row = document.createElement("tr");

      const values = [
        formatDate(log.created_at),
        log.ticket_number || "-",
        String(log.action || "").replaceAll("_", " "),
        log.performed_by
          ? `${log.performed_by} (${log.performed_by_role || "Unknown"})`
          : "System / Unknown",
      ];

      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      }

      tableBody.appendChild(row);
    }
  }

  async function loadAuditLogs() {
    refreshButton.disabled = true;
    message.textContent = "Loading security audit logs...";

    try {
      const response = await fetch("/api/admin/audit-logs", {
        credentials: "same-origin",
        cache: "no-store",
      });

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(
          result.error || `Unable to load audit logs (${response.status})`,
        );
      }

      auditLogs = Array.isArray(result.audit_logs) ? result.audit_logs : [];

      displayAuditLogs();
    } catch (error) {
      console.error("Audit log loading failed:", error);

      auditLogs = [];
      tableBody.replaceChildren();

      message.textContent =
        error instanceof Error
          ? error.message
          : "Unable to load security audit logs.";
    } finally {
      refreshButton.disabled = false;
    }
  }

  searchInput.addEventListener("input", displayAuditLogs);

  refreshButton.addEventListener("click", () => {
    void loadAuditLogs();
  });

  void loadAuditLogs();
})();
