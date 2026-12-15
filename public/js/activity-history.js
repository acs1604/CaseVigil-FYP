"use strict";

// CaseVigil - FR16 Incident Activity History

const historySearch = document.querySelector("#history-search");
const historyStatus = document.querySelector("#history-status");
const historyList = document.querySelector("#history-incident-list");
const historyListMessage = document.querySelector("#history-list-message");

const historyTimeline = document.querySelector("#history-timeline");
const historyTimelineMessage = document.querySelector(
  "#history-timeline-message",
);
const historySelectedTicket = document.querySelector(
  "#history-selected-ticket",
);
const historyRefresh = document.querySelector("#history-refresh");

let historyIncidents = [];
let selectedHistoryIncident = null;
let historyRequestVersion = 0;

const historyActionLabels = {
  INCIDENT_SUBMITTED: "Incident Submitted",
  INCIDENT_REVIEW_STARTED: "Incident Review Started",
  RISK_ASSESSMENT_SAVED: "Risk Assessment Saved",
  INCIDENT_ASSIGNED: "Responder Assigned",
  INVESTIGATION_STARTED: "Investigation Started",
  INVESTIGATION_SAVED: "Investigation Updated",
  INCIDENT_RESOLVED: "Incident Resolved",
  RESOLUTION_SUMMARY_APPROVED: "Resolution Summary Approved",
  INCIDENT_CLOSED: "Incident Closed",
};

// Convert stored UTC timestamps to Malaysian time.
function formatHistoryDate(value) {
  if (!value) return "Date unavailable";

  const normalized = String(value).trim().replace(" ", "T");

  const date = new Date(
    /(?:Z|[+-]\d{2}:\d{2})$/i.test(normalized) ? normalized : `${normalized}Z`,
  );

  if (Number.isNaN(date.getTime())) {
    return "Date unavailable";
  }

  return new Intl.DateTimeFormat("en-MY", {
    timeZone: "Asia/Kuala_Lumpur",
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function formatHistoryText(value) {
  return String(value ?? "").replaceAll("_", " ");
}

// Create a single incident selection button.
function createHistoryIncident(incident) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "history-incident-item";

  if (selectedHistoryIncident?.id === incident.id) {
    button.classList.add("selected");
  }

  button.setAttribute(
    "aria-pressed",
    String(selectedHistoryIncident?.id === incident.id),
  );

  const ticket = document.createElement("strong");
  ticket.textContent = incident.ticket_number;

  const title = document.createElement("span");
  title.className = "history-incident-title";
  title.textContent = incident.title;

  const metadata = document.createElement("span");
  metadata.className = "history-incident-meta";

  metadata.textContent =
    `${formatHistoryText(incident.category)} · ` +
    `${formatHistoryText(incident.status)} · ` +
    formatHistoryDate(incident.created_at);

  button.append(ticket, title, metadata);

  button.addEventListener("click", () => {
    selectHistoryIncident(incident);
  });

  return button;
}

// Apply report search and status filtering.
function renderHistoryIncidents() {
  const search = historySearch.value.trim().toLowerCase();
  const status = historyStatus.value;

  const filtered = historyIncidents.filter((incident) => {
    const searchable = [
      incident.ticket_number,
      incident.title,
      incident.category,
      incident.status,
    ]
      .join(" ")
      .toLowerCase();

    return (
      searchable.includes(search) &&
      (status === "ALL" || incident.status === status)
    );
  });

  historyList.replaceChildren();

  for (const incident of filtered) {
    historyList.appendChild(createHistoryIncident(incident));
  }

  historyListMessage.textContent =
    `Showing ${filtered.length} of ` +
    `${historyIncidents.length} incident(s).`;

  if (filtered.length === 0) {
    const empty = document.createElement("p");
    empty.className = "form-note";

    empty.textContent =
      historyIncidents.length === 0
        ? "No incident reports available for this account."
        : "No incidents match your search or filters.";

    historyList.appendChild(empty);
  }
}

// Build status filter options from authorised incidents.
function populateHistoryStatuses() {
  const statuses = [
    ...new Set(
      historyIncidents.map((incident) => incident.status).filter(Boolean),
    ),
  ].sort();

  historyStatus.replaceChildren(new Option("All Statuses", "ALL"));

  for (const status of statuses) {
    historyStatus.appendChild(new Option(formatHistoryText(status), status));
  }
}

// Reset timeline information.
function clearHistoryTimeline() {
  historyTimeline.replaceChildren();
  historySelectedTicket.textContent = "Select an incident report.";
  historyTimelineMessage.textContent =
    "Select an incident to view its activity history.";
  historyRefresh.disabled = true;
}

// Render a chronological event.
function createHistoryEvent(event, role) {
  const item = document.createElement("article");
  item.className = "incident-timeline-item";

  const marker = document.createElement("span");
  marker.className = "incident-timeline-marker";
  marker.setAttribute("aria-hidden", "true");

  const content = document.createElement("div");
  content.className = "incident-timeline-content";

  const heading = document.createElement("h3");
  heading.className = "incident-timeline-title";

  heading.textContent =
    historyActionLabels[event.action] ||
    formatHistoryText(event.action || "Unknown Activity");

  const metadata = document.createElement("p");
  metadata.className = "incident-timeline-meta";

  const date = formatHistoryDate(event.created_at);

  if (role === "REPORTER") {
    metadata.textContent = date;
  } else {
    const performer = event.performed_by || "System";
    const performerRole = event.performed_by_role
      ? ` (${event.performed_by_role})`
      : "";

    metadata.textContent = `${performer}${performerRole} · ${date}`;
  }

  content.append(heading, metadata);
  item.append(marker, content);

  return item;
}

// Retrieve timeline for the selected authorised incident.
async function loadHistoryTimeline() {
  if (!selectedHistoryIncident) {
    clearHistoryTimeline();
    return;
  }

  const version = ++historyRequestVersion;
  const incident = selectedHistoryIncident;

  historyTimeline.replaceChildren();
  historyRefresh.disabled = true;
  historyTimelineMessage.textContent = "Loading incident activity...";

  try {
    const response = await fetch(
      `/api/incidents/${encodeURIComponent(incident.id)}/timeline`,
      {
        credentials: "same-origin",
        cache: "no-store",
      },
    );

    if (version !== historyRequestVersion) return;

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    if (version !== historyRequestVersion) return;

    if (!response.ok || !result.success) {
      throw new Error(result.error || "Unable to load activity history.");
    }

    if (!Array.isArray(result.events)) {
      throw new Error("Invalid timeline response.");
    }
    const orderedEvents = result.events;

    historyTimeline.replaceChildren();

    // Reporter-specific presentation is supplementary.
    // The server enforces all visibility restrictions.
    for (const event of orderedEvents) {
      historyTimeline.appendChild(
        createHistoryEvent(event, historyCurrentRole),
      );
    }

    historyTimelineMessage.textContent = `${orderedEvents.length} activity event(s) recorded.`;

    if (orderedEvents.length === 0) {
      historyTimelineMessage.textContent =
        "No recorded activity for this incident.";
    }
  } catch (error) {
    if (version !== historyRequestVersion) return;

    console.error("History timeline failed:", error);
    historyTimeline.replaceChildren();

    historyTimelineMessage.textContent =
      error instanceof Error
        ? error.message
        : "Unable to load incident timeline.";
  } finally {
    if (version === historyRequestVersion) {
      historyRefresh.disabled = false;
    }
  }
}

let historyCurrentRole = null;

// Update the selected incident.
function selectHistoryIncident(incident) {
  selectedHistoryIncident = incident;

  historySelectedTicket.textContent = `${incident.ticket_number} — ${incident.title}`;

  renderHistoryIncidents();
  void loadHistoryTimeline();
}

// Retrieve only the reports accessible to the account.
async function loadHistoryIncidents() {
  historySearch.disabled = true;
  historyStatus.disabled = true;
  historyRefresh.disabled = true;

  historyListMessage.textContent = "Loading authorised incident reports...";

  selectedHistoryIncident = null;
  historyIncidents = [];
  historyCurrentRole = null;
  ++historyRequestVersion;

  clearHistoryTimeline();
  historyList.replaceChildren();

  try {
    const response = await fetch("/api/incidents/history-list", {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(result.error || "Unable to retrieve incident reports.");
    }

    if (
      !Array.isArray(result.incidents) ||
      !["REPORTER", "ANALYST", "RESPONDER"].includes(result.role)
    ) {
      throw new Error("Invalid incident history response.");
    }

    historyIncidents = result.incidents;
    historyCurrentRole = result.role;

    populateHistoryStatuses();
    renderHistoryIncidents();
  } catch (error) {
    console.error("Incident history loading failed:", error);

    historyListMessage.textContent =
      error instanceof Error
        ? error.message
        : "Unable to load incident reports.";
  } finally {
    historySearch.disabled = false;
    historyStatus.disabled = false;
  }
}

historySearch.addEventListener("input", renderHistoryIncidents);
historyStatus.addEventListener("change", renderHistoryIncidents);

historyRefresh.addEventListener("click", () => {
  void loadHistoryTimeline();
});

void loadHistoryIncidents();
