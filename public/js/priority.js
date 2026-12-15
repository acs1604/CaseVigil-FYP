"use strict";

// CaseVigil - Risk Prioritisation
// Analyst-only incident queue interface.

const priorityPageMessage = document.querySelector("#priority-page-message");

const priorityQueueMessage = document.querySelector("#priority-queue-message");

const priorityBody = document.querySelector("#priority-incident-body");

const prioritySort = document.querySelector("#priority-sort");

const prioritySeverityFilter = document.querySelector(
  "#priority-severity-filter",
);

const priorityStatusFilter = document.querySelector("#priority-status-filter");
// FR15: Additional incident filters
const priorityCategoryFilter = document.querySelector(
  "#priority-category-filter",
);

const priorityResponderFilter = document.querySelector(
  "#priority-responder-filter",
);
let priorityIncidents = [];
let priorityRequestNumber = 0;
// FR15: Populate category and responder filters.
function populatePriorityFilters() {
  const selectedCategory = priorityCategoryFilter.value;
  const selectedResponder = priorityResponderFilter.value;

  // Retrieve unique incident categories.
  const categories = [
    ...new Set(
      priorityIncidents.map((incident) => incident.category).filter(Boolean),
    ),
  ].sort();

  priorityCategoryFilter.replaceChildren();

  const allCategories = new Option("All Categories", "ALL");
  priorityCategoryFilter.appendChild(allCategories);

  for (const category of categories) {
    const option = new Option(String(category).replaceAll("_", " "), category);

    priorityCategoryFilter.appendChild(option);
  }

  // Retrieve unique responders from incident assignments.
  const responders = new Map();

  for (const incident of priorityIncidents) {
    if (incident.assigned_responder_id != null) {
      const id = String(incident.assigned_responder_id);

      const name = incident.responder_name || `Responder #${id}`;

      responders.set(id, name);
    }
  }

  priorityResponderFilter.replaceChildren();

  priorityResponderFilter.appendChild(new Option("All Responders", "ALL"));

  priorityResponderFilter.appendChild(new Option("Unassigned", "UNASSIGNED"));

  const sortedResponders = [...responders.entries()].sort((a, b) =>
    a[1].localeCompare(b[1]),
  );

  for (const [id, name] of sortedResponders) {
    priorityResponderFilter.appendChild(new Option(name, id));
  }

  // Preserve selected filters after refreshing or sorting.
  priorityCategoryFilter.value = categories.includes(selectedCategory)
    ? selectedCategory
    : "ALL";

  priorityResponderFilter.value =
    selectedResponder === "ALL" ||
    selectedResponder === "UNASSIGNED" ||
    responders.has(selectedResponder)
      ? selectedResponder
      : "ALL";
}
// Set a summary card value.
function setPriorityStatistic(id, value) {
  const element = document.getElementById(id);

  if (element) {
    element.textContent = String(value ?? 0);
  }
}

// Parse dates returned by Cloudflare D1.
// SQLite datetime strings are interpreted as UTC.
function parsePriorityDate(value) {
  if (!value) return null;

  const input = String(value).trim();

  const normalized = input.replace(" ", "T");

  const date = new Date(
    /(?:Z|[+-]\d{2}:\d{2})$/i.test(normalized) ? normalized : `${normalized}Z`,
  );

  return Number.isNaN(date.getTime()) ? null : date;
}

// Display dates in Malaysian local time.
function formatPriorityDate(value) {
  const date = parsePriorityDate(value);

  if (!date) return "-";

  return new Intl.DateTimeFormat("en-MY", {
    timeZone: "Asia/Kuala_Lumpur",
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

// Calculate the live SLA status.
function getPrioritySLAStatus(incident) {
  const deadline = parsePriorityDate(incident.sla_deadline_at);

  if (!deadline) {
    return "Not Started";
  }

  const resolved = parsePriorityDate(incident.sla_resolved_at);

  if (resolved) {
    return resolved.getTime() <= deadline.getTime()
      ? "SLA Met"
      : "Resolved Late";
  }

  if (["RESOLVED", "CLOSED"].includes(incident.status)) {
    return "Resolution recorded";
  }

  const remainingMs = deadline.getTime() - Date.now();

  const totalMinutes = Math.ceil(Math.abs(remainingMs) / 60000);

  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;

  const duration = `${hours}h ${minutes}m`;

  if (remainingMs < 0) {
    return `Breached - ${duration} overdue`;
  }

  const targetMinutes = Number(incident.sla_target_minutes);

  if (
    Number.isFinite(targetMinutes) &&
    targetMinutes > 0 &&
    remainingMs <= targetMinutes * 60000 * 0.25
  ) {
    return `Approaching - ${duration} remaining`;
  }

  return `Within SLA - ${duration} remaining`;
}

// Use textContent to safely display database values.
function appendPriorityCell(row, value, className = "") {
  const cell = document.createElement("td");

  cell.textContent = String(value ?? "-");

  if (className) {
    cell.className = className;
  }

  row.appendChild(cell);

  return cell;
}

// Display incidents using the current filters.
// The backend has already sorted the complete queue.
function renderPriorityIncidents() {
  priorityBody.replaceChildren();

  // FR15: Read all four filtering criteria.
  const selectedCategory = priorityCategoryFilter.value;
  const selectedSeverity = prioritySeverityFilter.value;
  const selectedStatus = priorityStatusFilter.value;
  const selectedResponder = priorityResponderFilter.value;

  const visible = priorityIncidents.filter((incident) => {
    const category = String(incident.category ?? "");
    const severity = String(incident.confirmed_severity ?? "NOT_ASSESSED");
    const status = String(incident.status ?? "");

    const responderId =
      incident.assigned_responder_id == null
        ? null
        : String(incident.assigned_responder_id);

    const matchesCategory =
      selectedCategory === "ALL" || category === selectedCategory;

    const matchesSeverity =
      selectedSeverity === "ALL" || severity === selectedSeverity;

    const matchesStatus = selectedStatus === "ALL" || status === selectedStatus;

    const matchesResponder =
      selectedResponder === "ALL" ||
      (selectedResponder === "UNASSIGNED" && responderId === null) ||
      responderId === selectedResponder;

    return (
      matchesCategory && matchesSeverity && matchesStatus && matchesResponder
    );
  });

  if (visible.length === 0) {
    priorityQueueMessage.textContent =
      "No incidents match the selected filters.";
    return;
  }

  priorityQueueMessage.textContent =
    `Showing ${visible.length} of ` +
    `${priorityIncidents.length} incident(s).`;

  visible.forEach((incident, index) => {
    const row = document.createElement("tr");

    const severity = String(incident.confirmed_severity ?? "NOT_ASSESSED");

    const slaStatus = getPrioritySLAStatus(incident);

    appendPriorityCell(row, index + 1);

    appendPriorityCell(row, incident.ticket_number);

    appendPriorityCell(row, incident.title);

    const severityCell = appendPriorityCell(
      row,
      severity.replaceAll("_", " "),
      "priority-severity",
    );

    const severityClasses = {
      CRITICAL: "priority-critical",
      HIGH: "priority-high",
      MEDIUM: "priority-medium",
      LOW: "priority-low",
      NOT_ASSESSED: "priority-unassessed",
    };

    if (severityClasses[severity]) {
      severityCell.classList.add(severityClasses[severity]);
    }

    // Display confirmed severity as a coloured badge.
    const severityBadge = document.createElement("span");
    severityBadge.className = "priority-badge";

    severityBadge.classList.add(
      severityClasses[severity] || "priority-unassessed",
    );

    severityBadge.textContent = severity.replaceAll("_", " ");

    severityCell.replaceChildren(severityBadge);

    // Display incident status as a coloured badge.
    const status = String(incident.status ?? "").toUpperCase();

    const statusCell = appendPriorityCell(row, "", "priority-status");

    const statusClasses = {
      SUBMITTED: "status-submitted",
      UNDER_REVIEW: "status-review",
      ASSIGNED: "status-assigned",
      UNDER_INVESTIGATION: "status-investigating",
      RESOLVED: "status-resolved",
      CLOSED: "status-closed",
    };

    const statusBadge = document.createElement("span");
    statusBadge.className = "priority-badge";

    statusBadge.classList.add(statusClasses[status] || "status-submitted");

    statusBadge.textContent = status ? status.replaceAll("_", " ") : "UNKNOWN";

    statusCell.appendChild(statusBadge);

    const deadlineCell = appendPriorityCell(
      row,
      formatPriorityDate(incident.sla_deadline_at),
    );

    if (incident.sla_target_minutes) {
      deadlineCell.title = `SLA target: ${incident.sla_target_minutes} minutes`;
    }

    const slaCell = appendPriorityCell(row, slaStatus);

    if (slaStatus.startsWith("Breached")) {
      slaCell.classList.add("sla-monitor-breached");
    } else if (slaStatus.startsWith("Approaching")) {
      slaCell.classList.add("sla-monitor-warning");
    } else if (slaStatus.startsWith("Within SLA")) {
      slaCell.classList.add("sla-monitor-within");
    }

    // Navigate to the existing Risk Assessment page.
    // Does not claim to automatically select the incident.
    const actionCell = document.createElement("td");

    const link = document.createElement("a");

    link.href = `/risk.html?incident_id=${encodeURIComponent(incident.id)}`;
    link.textContent = "Risk Assessment";
    link.className = "priority-assessment-link";
    link.setAttribute(
      "aria-label",
      `Open Risk Assessments for ticket ${incident.ticket_number}`,
    );

    actionCell.appendChild(link);
    row.appendChild(actionCell);

    priorityBody.appendChild(row);
  });
}

// Request the incident queue from the backend.
async function loadPriorityIncidents() {
  const requestNumber = ++priorityRequestNumber;

  const selectedSort = prioritySort.value;

  priorityPageMessage.textContent = "Loading risk prioritisation data...";

  priorityQueueMessage.textContent =
    "Retrieving incidents from Cloudflare D1...";

  try {
    const response = await fetch(
      `/api/dashboard/priority?sort=${encodeURIComponent(selectedSort)}`,
      {
        credentials: "same-origin",
        cache: "no-store",
      },
    );

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    // Ignore an older response if sorting changed again.
    if (requestNumber !== priorityRequestNumber) {
      return;
    }

    if (!response.ok || !result.success) {
      throw new Error(
        result.error || `Unable to load incidents (${response.status}).`,
      );
    }

    if (!Array.isArray(result.incidents)) {
      throw new Error("Invalid incident queue response.");
    }

    priorityIncidents = result.incidents;
    populatePriorityFilters();
    const summary = result.summary ?? {};

    setPriorityStatistic("priority-critical", summary.critical);

    setPriorityStatistic("priority-high", summary.high);

    setPriorityStatistic("priority-unassessed", summary.unassessed);

    setPriorityStatistic("priority-breached", summary.breached);

    priorityPageMessage.textContent =
      `Risk prioritisation loaded successfully. ` +
      `${priorityIncidents.length} incidents retrieved.`;

    renderPriorityIncidents();
  } catch (error) {
    if (requestNumber !== priorityRequestNumber) {
      return;
    }

    console.error("Risk prioritisation loading failed:", error);

    priorityIncidents = [];

    priorityBody.replaceChildren();

    priorityPageMessage.textContent =
      error instanceof Error
        ? error.message
        : "Unable to load risk prioritisation.";

    priorityQueueMessage.textContent = "Incident queue unavailable.";

    for (const id of [
      "priority-critical",
      "priority-high",
      "priority-unassessed",
      "priority-breached",
    ]) {
      setPriorityStatistic(id, "-");
    }
  }
}

// Changing the sort makes a new backend request.
prioritySort.addEventListener("change", () => {
  void loadPriorityIncidents();
});

// Filtering only changes the currently loaded rows.
prioritySeverityFilter.addEventListener("change", renderPriorityIncidents);

priorityStatusFilter.addEventListener("change", renderPriorityIncidents);
// FR15: Update results when category or responder changes.
priorityCategoryFilter.addEventListener("change", renderPriorityIncidents);

priorityResponderFilter.addEventListener("change", renderPriorityIncidents);
// Refresh SLA countdowns without changing sort order.
setInterval(() => {
  if (document.visibilityState === "visible" && priorityIncidents.length > 0) {
    renderPriorityIncidents();
  }
}, 30000);

// Initial page load.
void loadPriorityIncidents();
