const ticketsBody = document.querySelector("#tickets-body");
const searchInput = document.querySelector("#ticket-search");
const refreshButton = document.querySelector("#refresh-tickets");
const ticketDetails = document.querySelector("#ticket-details");

let tickets = [];

function formatCategory(value) {
  return String(value || "")
    .replaceAll("_", " ")
    .toLowerCase()
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function formatDate(value) {
  if (!value) return "-";

  // The current D1 schema uses SQLite UTC timestamps.
  const timestamp = String(value);
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(timestamp)
    ? timestamp.replace(" ", "T") + "Z"
    : timestamp;

  const date = new Date(normalized);

  if (Number.isNaN(date.getTime())) return timestamp;

  return new Intl.DateTimeFormat("en-MY", {
    timeZone: "Asia/Kuala_Lumpur",
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
  }).format(date);
}

function showMessage(message) {
  ticketsBody.replaceChildren();

  const row = document.createElement("tr");
  const cell = document.createElement("td");

  cell.colSpan = 6;
  cell.className = "empty-state";
  cell.textContent = message;

  row.appendChild(cell);
  ticketsBody.appendChild(row);
}

async function loadTicketEvidence(incidentId) {
  const section = document.createElement("section");
  section.className = "ticket-evidence";

  const heading = document.createElement("h3");
  heading.textContent = "Supporting Evidence";

  const message = document.createElement("p");
  message.textContent = "Loading evidence files...";

  const evidenceList = document.createElement("div");
  evidenceList.className = "evidence-list";

  // Additional evidence upload controls
  const uploadArea = document.createElement("div");
  uploadArea.className = "evidence-upload-area";

  const uploadHeading = document.createElement("h4");
  uploadHeading.textContent = "Add Supporting Evidence";

  const uploadDescription = document.createElement("p");
  uploadDescription.textContent =
    "Attach additional evidence to this incident. " +
    "Maximum 5 files per selection, 5 MB per file.";

  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.accept = ".pdf,.png,.jpg,.jpeg,.txt";
  fileInput.multiple = true;
  fileInput.setAttribute("aria-label", "Select additional evidence files");

  const uploadButton = document.createElement("button");
  uploadButton.type = "button";
  uploadButton.className = "secondary-button";
  uploadButton.textContent = "Upload Evidence";

  const uploadMessage = document.createElement("p");
  uploadMessage.className = "form-note";
  uploadMessage.setAttribute("role", "status");

  uploadArea.append(
    uploadHeading,
    uploadDescription,
    fileInput,
    uploadButton,
    uploadMessage,
  );

  // Only display the uploader for an active Reporter incident
  const ticket = tickets.find((item) => Number(item.id) === Number(incidentId));

  const canUpload = ticket && !["RESOLVED", "CLOSED"].includes(ticket.status);

  section.append(heading, message, evidenceList);

  if (canUpload) {
    section.appendChild(uploadArea);
  }

  ticketDetails.appendChild(section);

  // Upload additional evidence to the existing incident
  uploadButton.addEventListener("click", async () => {
    const files = Array.from(fileInput.files || []);

    if (files.length === 0) {
      uploadMessage.textContent = "Please select at least one evidence file.";
      return;
    }

    if (files.length > 5) {
      uploadMessage.textContent = "You can select a maximum of 5 files.";
      return;
    }

    const allowedExtensions = ["pdf", "png", "jpg", "jpeg", "txt"];
    const maxFileSize = 5 * 1024 * 1024;

    // Validate all files before uploading anything
    for (const file of files) {
      const extension = file.name.split(".").pop()?.toLowerCase();

      if (!allowedExtensions.includes(extension)) {
        uploadMessage.textContent = `Unsupported file: ${file.name}`;
        return;
      }

      if (file.size === 0 || file.size > maxFileSize) {
        uploadMessage.textContent = `Invalid size for ${file.name}. Maximum 5 MB per file.`;
        return;
      }
    }

    uploadButton.disabled = true;
    fileInput.disabled = true;

    let successful = 0;
    const failed = [];

    for (let index = 0; index < files.length; index++) {
      const file = files[index];

      uploadButton.textContent = `Uploading ${index + 1}/${files.length}...`;

      uploadMessage.textContent = `Uploading ${file.name} (${index + 1} of ${files.length})...`;

      try {
        const formData = new FormData();
        formData.append("file", file);

        const response = await fetch(`/api/evidence/${incidentId}/upload`, {
          method: "POST",
          credentials: "same-origin",
          body: formData,
        });

        const result = await response.json();

        if (!response.ok || !result.success) {
          throw new Error(
            result.error || `Upload failed (HTTP ${response.status})`,
          );
        }

        successful++;
      } catch (error) {
        failed.push({
          filename: file.name,
          reason: error instanceof Error ? error.message : "Unknown error",
        });
      }
    }

    uploadButton.disabled = false;
    fileInput.disabled = false;
    uploadButton.textContent = "Upload Evidence";

    if (failed.length === 0) {
      fileInput.value = "";
      uploadMessage.textContent = `${successful} evidence file(s) uploaded successfully.`;
    } else {
      uploadMessage.textContent =
        `${successful} uploaded, ${failed.length} failed: ` +
        failed.map((item) => `${item.filename} (${item.reason})`).join("; ");
    }

    // Refresh the evidence list automatically after uploading
    if (section.isConnected && successful > 0) {
      try {
        const refreshResponse = await fetch(`/api/evidence/${incidentId}`, {
          credentials: "same-origin",
          cache: "no-store",
        });

        const refreshResult = await refreshResponse.json();

        if (!refreshResponse.ok || !refreshResult.success) {
          throw new Error("Unable to refresh evidence list.");
        }

        // Rebuild the evidence section using the existing renderer
        if (section.isConnected) {
          section.remove();
          await loadTicketEvidence(incidentId);
        }
      } catch (error) {
        console.error("Evidence refresh failed:", error);

        uploadMessage.textContent +=
          " Upload completed, but the list could not refresh.";
      }
    }
  });

  try {
    const response = await fetch(`/api/evidence/${incidentId}`, {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(result.error || "Unable to load evidence.");
    }

    // Ignore an outdated response if another ticket was opened.
    if (!section.isConnected) {
      return;
    }

    const files = Array.isArray(result.evidence) ? result.evidence : [];

    if (files.length === 0) {
      message.textContent =
        "No shared evidence files attached to this incident.";
      return;
    }

    message.textContent = `${files.length} evidence file(s) attached.`;

    for (const file of files) {
      const fileCard = document.createElement("div");
      fileCard.className = "evidence-item";

      const filename = document.createElement("p");
      filename.textContent = file.original_filename;

      const fileSize = document.createElement("p");
      fileSize.textContent = `Size: ${(file.file_size / 1024).toFixed(2)} KB`;

      const uploaded = document.createElement("p");
      uploaded.textContent = `Uploaded: ${formatDate(file.uploaded_at)}`;

      const visibility = document.createElement("p");
      visibility.textContent = `Visibility: ${file.visibility}`;

      // Evidence action buttons
      const actions = document.createElement("div");
      actions.className = "evidence-actions";

      const downloadButton = document.createElement("button");
      downloadButton.type = "button";
      downloadButton.className = "secondary-button";
      downloadButton.textContent = "Download";

      downloadButton.addEventListener("click", async () => {
        downloadButton.disabled = true;
        downloadButton.textContent = "Downloading...";

        try {
          const response = await fetch(
            `/api/evidence/file/${file.id}/download`,
            {
              credentials: "same-origin",
              cache: "no-store",
            },
          );

          if (!response.ok) {
            const result = await response.json().catch(() => ({}));
            throw new Error(result.error || "Download failed.");
          }

          const blob = await response.blob();
          const url = URL.createObjectURL(blob);

          const link = document.createElement("a");
          link.href = url;
          link.download = file.original_filename;

          document.body.appendChild(link);
          link.click();
          link.remove();

          URL.revokeObjectURL(url);
        } catch (error) {
          alert(
            error instanceof Error
              ? error.message
              : "Unable to download evidence.",
          );
        } finally {
          downloadButton.disabled = false;
          downloadButton.textContent = "Download";
        }
      });

      actions.appendChild(downloadButton);

      // VirusTotal public analysis status
      const virusTotalSection = document.createElement("div");
      virusTotalSection.className = "virustotal-result";

      const virusTotalHeading = document.createElement("strong");
      virusTotalHeading.textContent = "VirusTotal Analysis";

      const virusTotalStatus = document.createElement("p");
      virusTotalStatus.textContent = "Checking analysis status...";

      virusTotalSection.append(virusTotalHeading, virusTotalStatus);

      // Retrieve the status for this evidence file.
      // The backend checks ownership before returning results.
      async function loadVirusTotalStatus() {
        try {
          const response = await fetch(
            `/api/evidence/file/${file.id}/virustotal/submission-status`,
            {
              credentials: "same-origin",
              cache: "no-store",
            },
          );

          // No submission record means this file was not
          // authorized for public VirusTotal submission.
          if (response.status === 404) {
            virusTotalStatus.textContent = "Not submitted for public analysis.";
            return;
          }

          const result = await response.json();

          if (!response.ok || !result.success) {
            throw new Error(result.error || "Unable to retrieve scan status.");
          }

          switch (result.status) {
            case "COMPLETED":
              virusTotalStatus.textContent = "Analysis completed.";

              if (result.scan_status) {
                virusTotalStatus.textContent += ` Result: ${result.scan_status.replaceAll("_", " ")}.`;
              }

              if (result.statistics) {
                virusTotalStatus.textContent +=
                  ` Malicious: ${result.statistics.malicious ?? 0},` +
                  ` Suspicious: ${result.statistics.suspicious ?? 0}.`;
              }
              break;

            case "QUEUED":
              virusTotalStatus.textContent = "Analysis pending at VirusTotal.";
              break;

            case "PENDING":
              virusTotalStatus.textContent =
                "Consent recorded. Submission not started.";
              break;

            case "SUBMITTING":
              virusTotalStatus.textContent = "Submission in progress.";
              break;

            case "FAILED":
              virusTotalStatus.textContent =
                "VirusTotal submission failed or requires review.";
              break;

            default:
              virusTotalStatus.textContent = `Analysis status: ${result.status}`;
          }
        } catch (error) {
          console.error("Unable to load VirusTotal status:", error);

          virusTotalStatus.textContent =
            "VirusTotal status temporarily unavailable.";
        }
      }

      fileCard.append(
        filename,
        fileSize,
        uploaded,
        visibility,
        actions,
        virusTotalSection,
      );

      evidenceList.appendChild(fileCard);

      // Load status after rendering the evidence card.
      void loadVirusTotalStatus();
    }
  } catch (error) {
    console.error("Failed to load evidence:", error);

    if (section.isConnected) {
      message.textContent =
        error instanceof Error ? error.message : "Unable to load evidence.";
    }
  }
}

let reporterSLATimer = null;

function createReporterSLA(ticket) {
  const section = document.createElement("section");
  section.className = "reporter-sla-panel";

  const heading = document.createElement("h3");
  heading.textContent = "Resolution SLA";

  const status = document.createElement("p");
  status.className = "reporter-sla-status";
  status.setAttribute("role", "status");

  const details = document.createElement("div");
  details.className = "reporter-sla-details";

  const timer = document.createElement("p");
  timer.className = "reporter-sla-timer";

  const note = document.createElement("p");
  note.className = "form-note";

  section.append(heading, status, details, timer, note);

  // D1 timestamps are stored in UTC.
  function parseUTC(value) {
    if (!value) return null;

    const text = String(value).replace(" ", "T");

    const normalized = /(?:Z|[+-]\d{2}:\d{2})$/.test(text) ? text : `${text}Z`;

    const date = new Date(normalized);

    return Number.isNaN(date.getTime()) ? null : date;
  }

  const started = parseUTC(ticket.sla_started_at);
  const deadline = parseUTC(ticket.sla_deadline_at);
  const resolved = parseUTC(ticket.sla_resolved_at);

  function formatDuration(milliseconds) {
    const totalMinutes = Math.ceil(Math.abs(milliseconds) / 60000);

    const hours = Math.floor(totalMinutes / 60);
    const minutes = totalMinutes % 60;

    return `${hours}h ${minutes}m`;
  }

  function updateSLA() {
    if (!started || !deadline) {
      status.textContent = "Not Started";
      details.textContent =
        "The Analyst has not confirmed the incident severity.";

      timer.textContent = "";
      note.textContent =
        "The resolution countdown begins after severity confirmation.";
      return;
    }

    const targetMinutes = Number(ticket.sla_target_minutes);

    details.textContent =
      `Severity: ${ticket.sla_severity || "Unknown"} | ` +
      `Target: ${targetMinutes / 60} hours | ` +
      `Deadline: ${formatDate(ticket.sla_deadline_at)}`;

    if (resolved) {
      const met = resolved.getTime() <= deadline.getTime();

      status.textContent = met ? "SLA Met" : "Resolved Late";

      status.className = met
        ? "reporter-sla-status sla-met"
        : "reporter-sla-status sla-breached";

      timer.textContent = `Resolution duration: ${formatDuration(
        resolved.getTime() - started.getTime(),
      )}`;

      note.textContent = `Resolved at: ${formatDate(ticket.sla_resolved_at)}`;

      return;
    }

    if (["RESOLVED", "CLOSED"].includes(ticket.status)) {
      status.textContent = "Resolution Time Unavailable";
      timer.textContent = "";
      note.textContent =
        "The incident is resolved, but its SLA completion time is missing.";
      return;
    }

    const remaining = deadline.getTime() - Date.now();
    const targetMs = targetMinutes * 60000;

    if (remaining < 0) {
      status.textContent = "SLA Breached";
      status.className = "reporter-sla-status sla-breached";

      timer.textContent = `Overdue: ${formatDuration(remaining)}`;
    } else if (
      Number.isFinite(targetMs) &&
      targetMs > 0 &&
      remaining <= targetMs * 0.25
    ) {
      status.textContent = "Approaching Deadline";
      status.className = "reporter-sla-status sla-warning";

      timer.textContent = `Time remaining: ${formatDuration(remaining)}`;
    } else {
      status.textContent = "Within SLA";
      status.className = "reporter-sla-status sla-met";

      timer.textContent = `Time remaining: ${formatDuration(remaining)}`;
    }

    note.textContent =
      "The deadline is based on the Analyst's confirmed severity.";
  }

  updateSLA();

  // Only active SLA records require countdown updates.
  if (
    started &&
    deadline &&
    !resolved &&
    !["RESOLVED", "CLOSED"].includes(ticket.status)
  ) {
    reporterSLATimer = setInterval(() => {
      if (!section.isConnected) {
        clearInterval(reporterSLATimer);
        reporterSLATimer = null;
        return;
      }

      updateSLA();
    }, 30000);
  }

  return section;
}

function createIncidentProgress(status) {
  const stages = [
    ["SUBMITTED", "Submitted"],
    ["UNDER_REVIEW", "Under Review"],
    ["ASSIGNED", "Assigned"],
    ["UNDER_INVESTIGATION", "Investigating"],
    ["RESOLVED", "Resolved"],
    ["CLOSED", "Closed"],
  ];

  const statusMessages = {
    SUBMITTED:
      "Your incident report has been successfully submitted and is awaiting review by the security team.",

    UNDER_REVIEW:
      "A security Analyst is reviewing your incident and assessing its severity and potential impact.",

    ASSIGNED:
      "Your incident has been assigned to the security response team for further investigation.",

    UNDER_INVESTIGATION:
      "The security response team is investigating your incident and working towards a resolution.",

    RESOLVED:
      "The security response team has marked your incident as resolved. A resolution summary will be available once approved.",

    CLOSED:
      "Your incident has been formally closed. You can review the approved resolution information if available.",
  };

  const currentIndex = stages.findIndex(([value]) => value === status);

  const section = document.createElement("section");
  section.className = "incident-progress-horizontal";

  const heading = document.createElement("h3");
  heading.textContent = "Incident Progress";

  const track = document.createElement("div");
  track.className = "progress-track";

  stages.forEach(([value, label], index) => {
    const step = document.createElement("div");
    step.className = "progress-step";

    const circle = document.createElement("span");
    circle.className = "progress-circle";

    circle.textContent = index < currentIndex ? "\u2713" : String(index + 1);

    const text = document.createElement("span");
    text.className = "progress-label";
    text.textContent = label;

    if (index < currentIndex) {
      step.classList.add("completed");
    } else if (index === currentIndex) {
      step.classList.add("current");
      step.setAttribute("aria-current", "step");
    } else {
      step.classList.add("pending");
    }

    step.append(circle, text);
    track.appendChild(step);
  });

  const description = document.createElement("p");
  description.className = "progress-description";

  description.textContent =
    currentIndex >= 0
      ? `Current status: ${stages[currentIndex][1]}`
      : "Current status is unavailable.";

  // Reporter-friendly incident status update
  const updatePanel = document.createElement("div");
  updatePanel.className = "reporter-status-update";

  const updateHeading = document.createElement("h4");
  updateHeading.textContent = "Latest Status Update";

  const updateText = document.createElement("p");
  updateText.textContent =
    statusMessages[status] ||
    "The security team has not provided a status update yet.";

  updatePanel.append(updateHeading, updateText);

  section.append(heading, track, description, updatePanel);

  return section;
}

function displayTickets() {
  const search = searchInput.value.trim().toLowerCase();

  const filtered = tickets.filter((ticket) => {
    const searchable = [
      ticket.ticket_number,
      ticket.title,
      ticket.category,
      ticket.status,
    ]
      .join(" ")
      .toLowerCase();

    return searchable.includes(search);
  });

  ticketsBody.replaceChildren();

  if (filtered.length === 0) {
    showMessage(
      tickets.length === 0
        ? "No incidents reported yet."
        : "No matching tickets found.",
    );
    return;
  }

  for (const ticket of filtered) {
    const row = document.createElement("tr");

    const values = [
      ticket.ticket_number,
      ticket.title,
      formatCategory(ticket.category),
      formatCategory(ticket.status),
      formatDate(ticket.created_at),
    ];

    values.forEach((value, index) => {
      const cell = document.createElement("td");

      if (index === 3) {
        // Status column
        const status = String(ticket.status ?? "").toUpperCase();

        const statusClasses = {
          SUBMITTED: "status-submitted",
          UNDER_REVIEW: "status-review",
          ASSIGNED: "status-assigned",
          UNDER_INVESTIGATION: "status-investigating",
          RESOLVED: "status-resolved",
          CLOSED: "status-closed",
        };

        const badge = document.createElement("span");

        badge.className = "ticket-status-badge";
        badge.classList.add(statusClasses[status] || "status-submitted");

        badge.textContent = value ?? "Unknown";

        cell.appendChild(badge);
      } else {
        cell.textContent = value ?? "-";
      }

      row.appendChild(cell);
    });

    const actionCell = document.createElement("td");
    const detailsButton = document.createElement("button");

    detailsButton.type = "button";
    detailsButton.className = "secondary-button";
    detailsButton.textContent = "Details";

    detailsButton.addEventListener("click", () => {
      ticketDetails.hidden = false;
      ticketDetails.replaceChildren();

      const heading = document.createElement("h3");
      heading.textContent = ticket.ticket_number;

      const title = document.createElement("p");
      title.textContent = `Title: ${ticket.title}`;

      const category = document.createElement("p");
      category.textContent = `Category: ${formatCategory(ticket.category)}`;

      const status = document.createElement("p");
      status.textContent = `Status: ${formatCategory(ticket.status)}`;

      const severity = document.createElement("p");

      severity.textContent = ticket.confirmed_severity
        ? `Confirmed Severity: ${formatCategory(ticket.confirmed_severity)}`
        : "Confirmed Severity: Pending Assessment";

      severity.className = "ticket-severity";

      const created = document.createElement("p");
      created.textContent = `Created: ${formatDate(ticket.created_at)}`;

      ticketDetails.append(heading, title, category, status, severity, created);

      // Stop the previous incident's countdown before switching tickets.
      if (reporterSLATimer !== null) {
        clearInterval(reporterSLATimer);
        reporterSLATimer = null;
      }

      // Display the selected incident's SLA before its progress tracker.
      ticketDetails.appendChild(createReporterSLA(ticket));

      ticketDetails.appendChild(createIncidentProgress(ticket.status));

      // Display the approved resolution summary to the Reporter.
      const publicSummary =
        typeof ticket.public_resolution_summary === "string"
          ? ticket.public_resolution_summary.trim()
          : "";

      if (["RESOLVED", "CLOSED"].includes(ticket.status) && publicSummary) {
        const section = document.createElement("section");
        section.className = "ticket-resolution-summary";

        const heading = document.createElement("h3");
        heading.textContent = "Incident Resolution";

        const status = document.createElement("span");
        status.className = "resolution-approved";
        status.textContent = "Approved";

        const summary = document.createElement("p");
        summary.textContent = publicSummary;

        const header = document.createElement("div");
        header.className = "resolution-summary-header";
        header.append(heading, status);

        section.append(header, summary);
        ticketDetails.appendChild(section);
      }

      void loadTicketEvidence(ticket.id);

      ticketDetails.scrollIntoView({
        behavior: "smooth",
        block: "nearest",
      });
    });

    actionCell.appendChild(detailsButton);
    row.appendChild(actionCell);
    ticketsBody.appendChild(row);
  }
}

async function loadTickets() {
  refreshButton.disabled = true;
  searchInput.disabled = true;
  showMessage("Loading incident records...");
  ticketDetails.hidden = true;

  try {
    const response = await fetch("/api/incidents", {
      credentials: "same-origin",
      cache: "no-store",
    });

    const result = await response.json();

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    if (!response.ok) {
      throw new Error(
        result.error || `Failed to load tickets (${response.status})`,
      );
    }

    tickets = Array.isArray(result.incidents) ? result.incidents : [];

    displayTickets();
  } catch (error) {
    console.error("Failed to load tickets:", error);

    showMessage(
      error instanceof Error ? error.message : "Unable to load tickets.",
    );
  } finally {
    refreshButton.disabled = false;
    searchInput.disabled = false;
  }
}

searchInput.addEventListener("input", displayTickets);
refreshButton.addEventListener("click", loadTickets);

void loadTickets();
