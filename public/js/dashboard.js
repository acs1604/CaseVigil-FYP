const dashboardMessage = document.querySelector("#dashboard-message");
const recentContainer = document.querySelector("#recent-incidents");

function setStatistic(id, value) {
  const element = document.getElementById(id);

  if (element) {
    element.textContent = String(value ?? 0);
  }
}

function formatDashboardDate(value) {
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

function parseSLADate(value) {
  if (!value) return null;

  // SQLite CURRENT_TIMESTAMP uses UTC:
  // YYYY-MM-DD HH:MM:SS
  const normalized = String(value).replace(" ", "T");

  const date = new Date(
    /(?:Z|[+-]\d{2}:\d{2})$/.test(normalized) ? normalized : `${normalized}Z`,
  );

  return Number.isNaN(date.getTime()) ? null : date;
}

function formatSLACountdown(incident) {
  const deadline = parseSLADate(incident.sla_deadline_at);
  const started = parseSLADate(incident.sla_started_at);
  const resolved = parseSLADate(incident.sla_resolved_at);

  if (!deadline || !started) {
    return "Not Started";
  }

  if (resolved) {
    return resolved.getTime() <= deadline.getTime()
      ? "SLA Met"
      : "Resolved Late";
  }

  // Prefer the actual incident status to determine
  // whether the SLA is still actively running.
  if (["RESOLVED", "CLOSED"].includes(incident.status)) {
    return "Resolution recorded; SLA timestamp unavailable";
  }

  const remainingMs = deadline.getTime() - Date.now();
  const remainingMinutes = Math.max(
    0,
    Math.ceil(Math.abs(remainingMs) / 60000),
  );

  const hours = Math.floor(remainingMinutes / 60);
  const minutes = remainingMinutes % 60;

  const duration = `${hours}h ${minutes}m`;

  if (remainingMs < 0) {
    return `Breached — overdue ${duration}`;
  }

  const targetMs = Number(incident.sla_target_minutes) * 60000;

  if (
    Number.isFinite(targetMs) &&
    targetMs > 0 &&
    remainingMs <= targetMs * 0.25
  ) {
    return `Approaching — ${duration} remaining`;
  }

  return `Within SLA — ${duration} remaining`;
}

let recentIncidentsCache = [];
let currentDashboardRole = null;

const prioritySort = document.querySelector("#priority-sort");
const priorityControls = document.querySelector("#priority-controls");
const incidentListHeading = document.querySelector("#incident-list-heading");

// Refresh the displayed SLA countdown every 30 seconds.
// The deadline remains unchanged in Cloudflare D1.
function startSLACountdown() {
  setInterval(() => {
    if (
      document.visibilityState === "visible" &&
      recentIncidentsCache.length > 0
    ) {
      displayRecentIncidents(recentIncidentsCache);
    }
  }, 30000);
}

function displayRecentIncidents(incidents) {
  recentContainer.replaceChildren();

  const isAnalyst = currentDashboardRole === "ANALYST";

  if (incidents.length === 0) {
    dashboardMessage.textContent = isAnalyst
      ? "No incidents available for prioritisation."
      : "No incidents reported yet.";
    return;
  }

  if (isAnalyst) {
    const descriptions = {
      risk: "Top five incidents by confirmed severity and SLA urgency.",
      sla: "Top five incidents by nearest SLA deadline.",
      newest: "Five most recently submitted incidents.",
    };

    const selectedSort = prioritySort?.value ?? "risk";

    dashboardMessage.textContent =
      descriptions[selectedSort] ?? descriptions.risk;
  } else {
    dashboardMessage.textContent = "Your five most recent incidents:";
  }

  const table = document.createElement("table");
  table.className = "incident-table";

  const thead = document.createElement("thead");
  const headerRow = document.createElement("tr");

  const headings = [
    "Ticket",
    "Title",
    ...(isAnalyst ? ["Confirmed Severity"] : []),
    "Status",
    "Created",
    "SLA Status",
  ];

  for (const heading of headings) {
    const th = document.createElement("th");
    th.textContent = heading;
    headerRow.appendChild(th);
  }

  thead.appendChild(headerRow);

  const tbody = document.createElement("tbody");

  for (const incident of incidents) {
    const row = document.createElement("tr");

    const severity = incident.confirmed_severity || "NOT_ASSESSED";

    const values = [
      incident.ticket_number,
      incident.title,
      ...(isAnalyst ? [severity.replaceAll("_", " ")] : []),
      String(incident.status || "").replaceAll("_", " "),
      formatDashboardDate(incident.created_at),
      formatSLACountdown(incident),
    ];

    values.forEach((value, index) => {
      const cell = document.createElement("td");
      const text = String(value ?? "-");

      // Confirmed severity: visible to Analysts only.
      if (isAnalyst && index === 2) {
        const badge = document.createElement("span");
        badge.className = "incident-badge";

        const severityClasses = {
          CRITICAL: "severity-critical",
          HIGH: "severity-high",
          MEDIUM: "severity-medium",
          LOW: "severity-low",
          NOT_ASSESSED: "severity-unassessed",
        };

        badge.classList.add(severityClasses[severity] || "severity-unassessed");

        badge.textContent = text;
        cell.appendChild(badge);
      }

      // Incident status: convert plain text to a badge.
      else if (index === (isAnalyst ? 3 : 2)) {
        const badge = document.createElement("span");
        badge.className = "incident-badge";

        const statusClasses = {
          SUBMITTED: "status-submitted",
          UNDER_REVIEW: "status-review",
          ASSIGNED: "status-assigned",
          UNDER_INVESTIGATION: "status-investigating",
          RESOLVED: "status-resolved",
          CLOSED: "status-closed",
        };

        badge.classList.add(
          statusClasses[incident.status] || "status-submitted",
        );

        badge.textContent = text;
        cell.appendChild(badge);
      }

      // SLA: highlight breached and approaching deadlines.
      else if (index === values.length - 1) {
        const indicator = document.createElement("span");
        indicator.className = "incident-sla-indicator";

        if (text.startsWith("Breached")) {
          indicator.classList.add("sla-danger");
        } else if (text.startsWith("Approaching")) {
          indicator.classList.add("sla-warning");
        } else if (text.startsWith("Within SLA") || text === "SLA Met") {
          indicator.classList.add("sla-success");
        } else {
          indicator.classList.add("sla-neutral");
        }

        // Correct any existing incorrectly encoded dash.
        indicator.textContent = text.replace(/\u00e2\u20ac\u201d/g, "\u2014");

        cell.appendChild(indicator);

        if (incident.sla_deadline_at) {
          cell.title = `SLA deadline: ${formatDashboardDate(
            incident.sla_deadline_at,
          )}`;
        }
      }

      // Standard table cells.
      else {
        cell.textContent = text;

        if (index === 0) {
          cell.classList.add("incident-ticket-cell");
        }

        if (index === 1) {
          cell.classList.add("incident-title-cell");
        }
      }

      row.appendChild(cell);
    });

    tbody.appendChild(row);
  }

  table.append(thead, tbody);

  const scroll = document.createElement("div");
  scroll.className = "table-scroll";
  scroll.appendChild(table);

  recentContainer.appendChild(scroll);
}

function renderDistributionChart(containerId, data, categories) {
  const container = document.getElementById(containerId);

  if (!container) return;

  container.replaceChildren();

  const counts = new Map(
    (Array.isArray(data) ? data : []).map((item) => [
      String(item.status ?? item.severity ?? ""),
      Number(item.count) || 0,
    ]),
  );

  const maximum = Math.max(
    1,
    ...categories.map(([key]) => counts.get(key) || 0),
  );

  const total = categories.reduce(
    (sum, [key]) => sum + (counts.get(key) || 0),
    0,
  );

  if (total === 0) {
    const empty = document.createElement("p");
    empty.className = "chart-empty";
    empty.textContent = "No incident data available.";
    container.appendChild(empty);
    return;
  }

  for (const [key, label] of categories) {
    const count = counts.get(key) || 0;

    const row = document.createElement("div");
    row.className = "chart-row";

    const name = document.createElement("span");
    name.className = "chart-label";
    name.textContent = label;

    const track = document.createElement("div");
    track.className = "chart-bar-track";

    const fill = document.createElement("div");
    fill.className = "chart-bar-fill";
    fill.style.width = `${(count / maximum) * 100}%`;

    track.appendChild(fill);

    const value = document.createElement("span");
    value.className = "chart-value";
    value.textContent = String(count);

    row.append(name, track, value);
    container.appendChild(row);
  }
}

function renderStatusDonutChart(containerId, data, categories) {
  const container = document.getElementById(containerId);

  if (!container) return;

  container.replaceChildren();

  const counts = new Map(
    (Array.isArray(data) ? data : []).map((item) => [
      String(item.status ?? ""),
      Math.max(0, Number(item.count) || 0),
    ]),
  );

  const total = categories.reduce(
    (sum, [key]) => sum + (counts.get(key) || 0),
    0,
  );

  if (total === 0) {
    const empty = document.createElement("p");
    empty.className = "chart-empty";
    empty.textContent = "No incident data available.";
    container.appendChild(empty);
    return;
  }

  const colors = [
    "#64748b", // Submitted
    "#3b82f6", // Under Review
    "#8b5cf6", // Assigned
    "#f59e0b", // Investigating
    "#10b981", // Resolved
    "#06b6d4", // Closed
  ];

  const wrapper = document.createElement("div");
  wrapper.className = "status-donut-layout";

  const donut = document.createElement("div");
  donut.className = "status-donut";

  const center = document.createElement("div");
  center.className = "status-donut-center";

  const totalValue = document.createElement("strong");
  totalValue.textContent = String(total);

  const totalLabel = document.createElement("span");
  totalLabel.textContent = "Incidents";

  center.append(totalValue, totalLabel);

  const legend = document.createElement("div");
  legend.className = "status-donut-legend";

  let currentPercentage = 0;
  const segments = [];

  categories.forEach(([key, label], index) => {
    const count = counts.get(key) || 0;
    const percentage = (count / total) * 100;

    if (count > 0) {
      const endPercentage = currentPercentage + percentage;

      segments.push(`${colors[index]} ${currentPercentage}% ${endPercentage}%`);

      currentPercentage = endPercentage;
    }

    const item = document.createElement("div");
    item.className = "status-legend-item";

    const indicator = document.createElement("span");
    indicator.className = "status-legend-indicator";
    indicator.style.backgroundColor = colors[index];

    const name = document.createElement("span");
    name.className = "status-legend-label";
    name.textContent = label;

    const value = document.createElement("strong");
    value.className = "status-legend-value";
    value.textContent = String(count);

    item.append(indicator, name, value);
    legend.appendChild(item);
  });

  donut.style.background = `conic-gradient(${segments.join(", ")})`;
  donut.setAttribute("role", "img");
  donut.setAttribute(
    "aria-label",
    `Incident status distribution. Total ${total} incidents. ` +
      categories
        .map(([key, label]) => `${label}: ${counts.get(key) || 0}`)
        .join(", "),
  );

  donut.appendChild(center);
  wrapper.append(donut, legend);
  container.appendChild(wrapper);
}

function renderIncidentTrendChart(trendData) {
  const container = document.getElementById("incident-trend-chart");
  if (!container) return;

  container.replaceChildren();

  const counts = new Map(
    (Array.isArray(trendData) ? trendData : []).map((item) => [
      item.report_date,
      Number(item.incident_count) || 0,
    ]),
  );

  const days = [];
  const today = new Date();

  // Use UTC dates to match the D1 date('now') query.
  const start = new Date(
    Date.UTC(
      today.getUTCFullYear(),
      today.getUTCMonth(),
      today.getUTCDate() - 29,
    ),
  );

  for (let i = 0; i < 30; i++) {
    const date = new Date(start);
    date.setUTCDate(start.getUTCDate() + i);

    const dateKey = date.toISOString().slice(0, 10);

    days.push({
      date: dateKey,
      count: counts.get(dateKey) || 0,
    });
  }

  const width = 900;
  const height = 190;
  const left = 42;
  const right = 18;
  const top = 14;
  const bottom = 34;

  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;
  const maxCount = Math.max(1, ...days.map((day) => day.count));

  const tickCount = Math.min(4, maxCount);
  const axisMaximum = Math.ceil(maxCount / tickCount) * tickCount;

  const x = (index) => left + (index / (days.length - 1)) * plotWidth;

  const y = (count) => top + plotHeight - (count / axisMaximum) * plotHeight;

  const svgNS = "http://www.w3.org/2000/svg";

  function svgElement(tag, attributes = {}) {
    const element = document.createElementNS(svgNS, tag);

    Object.entries(attributes).forEach(([key, value]) => {
      element.setAttribute(key, String(value));
    });

    return element;
  }

  const svg = svgElement("svg", {
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": "Daily incident reports over the last 30 days",
  });

  // Horizontal grid lines with integer-only Y-axis labels.
  for (let i = 0; i <= tickCount; i++) {
    const value = (axisMaximum / tickCount) * i;
    const lineY = y(value);

    svg.appendChild(
      svgElement("line", {
        x1: left,
        y1: lineY,
        x2: width - right,
        y2: lineY,
        class: "incident-trend-grid",
      }),
    );

    const label = svgElement("text", {
      x: left - 10,
      y: lineY + 4,
      "text-anchor": "end",
      class: "incident-trend-axis",
    });

    label.textContent = String(Math.round(value));
    svg.appendChild(label);
  }

  // Incident trend line.
  const points = days
    .map((day, index) => `${x(index)},${y(day.count)}`)
    .join(" ");

  svg.appendChild(
    svgElement("polyline", {
      points,
      fill: "none",
      stroke: "#38bdf8",
      "stroke-width": 3,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    }),
  );

  // Interactive data points with date and incident count tooltips.
  days.forEach((day, index) => {
    const point = svgElement("circle", {
      cx: x(index),
      cy: y(day.count),
      r: 10,
      fill: "transparent",
      stroke: "none",
      tabindex: 0,
      class: "incident-trend-point",
      "aria-label": `${day.date}: ${day.count} incident${
        day.count === 1 ? "" : "s"
      } reported`,
    });

    const tooltip = svgElement("title");
    tooltip.textContent = `${day.date}\n${day.count} incident${
      day.count === 1 ? "" : "s"
    } reported`;

    point.appendChild(tooltip);
    svg.appendChild(point);

    // Show a visible marker on days with reported incidents.
    if (day.count > 0) {
      const marker = svgElement("circle", {
        cx: x(index),
        cy: y(day.count),
        r: 3.5,
        class: "incident-trend-marker",
        "pointer-events": "none",
      });

      svg.appendChild(marker);
    }
  });

  // Date labels.
  [0, 7, 14, 21, 29].forEach((index) => {
    const label = svgElement("text", {
      x: x(index),
      y: height - 12,
      "text-anchor": index === 0 ? "start" : index === 29 ? "end" : "middle",
      class: "incident-trend-axis",
    });

    label.textContent = days[index].date.slice(5);
    svg.appendChild(label);
  });

  // Summary text.
  const total = days.reduce((sum, day) => sum + day.count, 0);

  const summary = document.createElement("p");
  summary.className = "incident-trend-summary";
  summary.textContent = `${total} incident${total === 1 ? "" : "s"} reported in the last 30 days`;

  container.append(svg, summary);
}

function renderSLAPerformanceChart(sla) {
  const container = document.getElementById("sla-performance-chart");
  if (!container) return;

  container.replaceChildren();

  const metrics = [
    {
      label: "Within SLA",
      value: Number(sla?.within_sla) || 0,
      color: "#3b82f6",
    },
    {
      label: "Approaching",
      value: Number(sla?.approaching_deadline) || 0,
      color: "#f59e0b",
    },
    {
      label: "Breached",
      value: Number(sla?.breached) || 0,
      color: "#ef4444",
    },
    {
      label: "SLA Met",
      value: Number(sla?.met) || 0,
      color: "#10b981",
    },
    {
      label: "Resolved Late",
      value: Number(sla?.resolved_late) || 0,
      color: "#8b5cf6",
    },
  ];

  const maximum = Math.max(1, ...metrics.map((item) => item.value));

  const chart = document.createElement("div");
  chart.className = "sla-chart-bars";

  metrics.forEach((metric) => {
    const row = document.createElement("div");
    row.className = "sla-chart-row";

    const label = document.createElement("span");
    label.className = "sla-chart-label";
    label.textContent = metric.label;

    const track = document.createElement("div");
    track.className = "sla-chart-track";

    const bar = document.createElement("div");
    bar.className = "sla-chart-fill";
    bar.style.width = `${(metric.value / maximum) * 100}%`;
    bar.style.backgroundColor = metric.color;

    track.appendChild(bar);

    const value = document.createElement("strong");
    value.className = "sla-chart-value";
    value.textContent = String(metric.value);

    row.append(label, track, value);
    chart.appendChild(row);
  });

  const completed = metrics[3].value + metrics[4].value;

  const compliance = document.createElement("p");
  compliance.className = "sla-chart-compliance";

  compliance.textContent =
    completed > 0
      ? `Completed-case SLA compliance: ${Math.round(
          (metrics[3].value / completed) * 100,
        )}%`
      : "Completed-case SLA compliance: N/A";

  container.append(chart, compliance);
}

let activeSLARecords = [];
let activeSLATimer = null;

function getActiveSLAStatus(incident) {
  const deadline = parseSLADate(incident.deadline_at);
  if (!deadline) return "Deadline unavailable";

  const remainingMs = deadline.getTime() - Date.now();
  const totalMinutes = Math.ceil(Math.abs(remainingMs) / 60000);

  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  const duration = `${hours}h ${minutes}m`;

  if (remainingMs < 0) {
    return `Breached — ${duration} overdue`;
  }

  const targetMs = Number(incident.target_minutes) * 60000;

  if (
    Number.isFinite(targetMs) &&
    targetMs > 0 &&
    remainingMs <= targetMs * 0.25
  ) {
    return `Approaching — ${duration} remaining`;
  }

  return `Within SLA — ${duration} remaining`;
}

function renderActiveSLAs() {
  const body = document.querySelector("#active-sla-body");
  const message = document.querySelector("#active-sla-message");

  if (!body || !message) return;

  body.replaceChildren();

  if (activeSLARecords.length === 0) {
    message.textContent = "No unresolved incidents with active SLA deadlines.";
    return;
  }

  message.textContent = `${activeSLARecords.length} active SLA incident(s).`;

  for (const incident of activeSLARecords) {
    const row = document.createElement("tr");
    const slaStatus = getActiveSLAStatus(incident);

    const values = [
      incident.ticket_number,
      incident.title,
      incident.severity,
      String(incident.status).replaceAll("_", " "),
      formatDashboardDate(incident.deadline_at),
      slaStatus,
    ];

    values.forEach((value, index) => {
      const cell = document.createElement("td");
      cell.textContent = value ?? "-";

      if (index === 5) {
        if (slaStatus.startsWith("Breached")) {
          cell.className = "sla-monitor-breached";
        } else if (slaStatus.startsWith("Approaching")) {
          cell.className = "sla-monitor-warning";
        } else {
          cell.className = "sla-monitor-within";
        }
      }

      row.appendChild(cell);
    });

    body.appendChild(row);
  }
}

async function loadActiveSLAs() {
  const panel = document.querySelector("#active-sla-panel");
  const message = document.querySelector("#active-sla-message");

  if (!panel) return;

  panel.hidden = false;
  message.textContent = "Loading active SLA records...";

  try {
    const response = await fetch("/api/dashboard/active-slas", {
      credentials: "same-origin",
      cache: "no-store",
    });

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(result.error || "Unable to load active SLAs.");
    }

    activeSLARecords = Array.isArray(result.active_slas)
      ? result.active_slas
      : [];

    renderActiveSLAs();

    // Update visible countdowns every 30 seconds.
    if (activeSLATimer === null) {
      activeSLATimer = setInterval(() => {
        if (document.visibilityState === "visible") {
          renderActiveSLAs();
        }
      }, 30000);
    }
  } catch (error) {
    console.error("Active SLA loading failed:", error);

    message.textContent =
      error instanceof Error
        ? error.message
        : "Unable to load active SLA records.";
  }
}

async function loadDashboard() {
  try {
    const selectedSort = prioritySort?.value ?? "risk";

    const dashboardUrl = `/api/dashboard?sort=${encodeURIComponent(selectedSort)}`;

    const response = await fetch(dashboardUrl, {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    if (!response.ok) {
      throw new Error(
        result.error || `Dashboard request failed (${response.status})`,
      );
    }

    const stats = result.statistics;

    const role = result.role;
    currentDashboardRole = role;

    const isAnalyst = role === "ANALYST";

    if (priorityControls) {
      priorityControls.hidden = !isAnalyst;
    }

    if (incidentListHeading) {
      incidentListHeading.textContent = isAnalyst
        ? "Risk Prioritisation"
        : "Recent Incidents";
    }

    const roleDescriptions = {
      REPORTER: {
        total: "All incidents you reported",
        open: "Your incidents awaiting resolution",
      },
      ANALYST: {
        total: "All organisation incidents",
        open: "All incidents awaiting resolution",
      },
      RESPONDER: {
        total: "Incidents assigned to you",
        open: "Your assigned unresolved incidents",
      },
    };

    const descriptions = roleDescriptions[role];

    if (descriptions) {
      document.querySelector("#total-description").textContent =
        descriptions.total;

      document.querySelector("#open-description").textContent =
        descriptions.open;
    }

    setStatistic("total-incidents", stats.total);
    setStatistic("open-incidents", stats.open);

    // Display SLA performance statistics
    const sla = result.sla_statistics ?? {
      within_sla: 0,
      approaching_deadline: 0,
      breached: 0,
      met: 0,
      resolved_late: 0,
    };

    setStatistic("sla-breached", sla.breached);
    renderSLAPerformanceChart(sla);
    renderIncidentTrendChart(result.incident_trend);
    renderStatusDonutChart("status-chart", result.status_distribution, [
      ["SUBMITTED", "Submitted"],
      ["UNDER_REVIEW", "Under Review"],
      ["ASSIGNED", "Assigned"],
      ["UNDER_INVESTIGATION", "Investigating"],
      ["RESOLVED", "Resolved"],
      ["CLOSED", "Closed"],
    ]);

    renderDistributionChart("severity-chart", result.severity_distribution, [
      ["CRITICAL", "Critical"],
      ["HIGH", "High"],
      ["MEDIUM", "Medium"],
      ["LOW", "Low"],
      ["NOT_ASSESSED", "Not Assessed"],
    ]);
    // Display incident categories using authorised dashboard data.
    const categoryData = Array.isArray(result.category_distribution)
      ? result.category_distribution
      : [];

    const categoryNames = categoryData.map((item) => [
      String(item.category),
      String(item.category)
        .replace(/_/g, " ")
        .toLowerCase()
        .replace(/\b\w/g, (letter) => letter.toUpperCase()),
    ]);

    renderDistributionChart(
      "category-chart",
      categoryData.map((item) => ({
        status: item.category,
        count: item.count,
      })),
      categoryNames,
    );
    recentIncidentsCache = Array.isArray(result.recent_incidents)
      ? result.recent_incidents
      : [];

    displayRecentIncidents(recentIncidentsCache);
    // Only Analysts and Responders can access
    // the dedicated Active SLA Monitor.
    if (role === "ANALYST" || role === "RESPONDER") {
      void loadActiveSLAs();
    } else {
      document.querySelector("#active-sla-panel").hidden = true;
    }
  } catch (error) {
    console.error("Dashboard loading failed:", error);

    dashboardMessage.textContent =
      error instanceof Error ? error.message : "Unable to load dashboard.";

    recentContainer.replaceChildren();
  }
}

if (prioritySort) {
  prioritySort.addEventListener("change", () => {
    if (currentDashboardRole === "ANALYST") {
      dashboardMessage.textContent = "Updating incident priority order...";

      void loadDashboard();
    }
  });
}

void loadDashboard();
startSLACountdown();

// Synchronize active SLA records with Cloudflare D1.
// The existing 30-second timer handles countdown updates.
setInterval(() => {
  if (
    document.visibilityState === "visible" &&
    !document.querySelector("#active-sla-panel")?.hidden
  ) {
    void loadActiveSLAs();
  }
}, 60000);
