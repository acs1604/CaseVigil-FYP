(() => {
  const searchInput = document.querySelector("#investigation-search");
  const refreshButton = document.querySelector("#refresh-investigations");
  const tableBody = document.querySelector("#investigations-body");
  const incidentSelect = document.querySelector("#investigation-incident");
  const investigationForm = document.querySelector("#investigation-form");
  const startButton = document.querySelector("#start-investigation");
  const startMessage = document.querySelector("#investigation-start-message");
  const saveButton = document.querySelector("#save-investigation");
  const saveNote = investigationForm.querySelector(".form-note");
  const resolveButton = document.querySelector("#resolve-investigation");
  const resolveMessage = document.querySelector("#resolve-message");
  const evidenceFile = document.querySelector("#evidence-file");
  const uploadEvidenceButton = document.querySelector("#upload-evidence");
  const evidenceMessage = document.querySelector("#evidence-message");
  const evidenceListMessage = document.querySelector("#evidence-list-message");
  const evidenceListBody = document.querySelector("#evidence-list-body");
  const editableFields = [
    "root_cause",
    "findings",
    "containment_actions",
    "recovery_actions",
    "resolution_notes",
    "public_resolution_summary",
  ];

  function updateInvestigationEditing(incident) {
    const editable = incident?.status === "UNDER_INVESTIGATION";

    for (const name of editableFields) {
      investigationForm.elements.namedItem(name).disabled = !editable;
    }

    saveButton.disabled = !editable;
    resolveButton.disabled = !editable;

    saveNote.textContent = editable
      ? "Record your findings and save investigation progress."
      : "Start investigating an assigned incident before saving findings.";
  }

  let assignedIncidents = [];
  let investigationSelectionVersion = 0;

  async function loadEvidence(incidentId) {
    evidenceListBody.replaceChildren();
    evidenceListMessage.textContent = "Loading evidence...";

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

      if (!response.ok) {
        throw new Error(result.error || "Unable to load evidence.");
      }

      const evidence = result.evidence ?? [];

      for (const file of evidence) {
        const row = document.createElement("tr");

        const values = [
          file.original_filename,
          file.file_type,
          `${file.file_size} bytes`,
          formatDate(file.uploaded_at),
          file.sha256_hash,
        ];

        for (const value of values) {
          const cell = document.createElement("td");
          cell.textContent = value;
          row.appendChild(cell);
        }

        // Download button
        const actionCell = document.createElement("td");
        const downloadButton = document.createElement("button");

        downloadButton.type = "button";
        downloadButton.className = "secondary-button";
        downloadButton.textContent = "Download";

        downloadButton.addEventListener("click", () => {
          window.location.href = `/api/evidence/file/${encodeURIComponent(file.id)}/download`;
        });

        // VirusTotal hash lookup
        const virusTotalButton = document.createElement("button");
        virusTotalButton.type = "button";
        virusTotalButton.className = "secondary-button";
        virusTotalButton.textContent = "Check VirusTotal";

        const virusTotalResult = document.createElement("p");
        virusTotalResult.className = "form-note";
        virusTotalResult.setAttribute("role", "status");

        virusTotalButton.addEventListener("click", async () => {
          virusTotalButton.disabled = true;
          virusTotalButton.textContent = "Checking...";
          virusTotalResult.textContent =
            "Looking up SHA-256 hash in VirusTotal...";

          try {
            const response = await fetch(
              `/api/evidence/file/${encodeURIComponent(file.id)}/virustotal`,
              {
                credentials: "same-origin",
                cache: "no-store",
              },
            );

            const result = await response.json();

            if (!response.ok || !result.success) {
              throw new Error(result.error || "VirusTotal lookup failed.");
            }

            if (result.status === "NOT_FOUND") {
              virusTotalResult.textContent =
                "Not found in VirusTotal. The file's safety is unknown.";
            } else if (result.status === "NO_ANALYSIS") {
              virusTotalResult.textContent =
                "VirusTotal has no analysis statistics for this hash.";
            } else if (result.statistics) {
              const stats = result.statistics;

              virusTotalResult.textContent =
                `VirusTotal: ${result.status.replaceAll("_", " ")}. ` +
                `Malicious: ${stats.malicious}, ` +
                `Suspicious: ${stats.suspicious}, ` +
                `Harmless: ${stats.harmless}, ` +
                `Undetected: ${stats.undetected}. ` +
                "Zero detections do not guarantee safety.";

              if (result.report_url) {
                const link = document.createElement("a");
                link.href = result.report_url;
                link.textContent = " View VirusTotal report";
                link.target = "_blank";
                link.rel = "noopener noreferrer";

                virusTotalResult.appendChild(link);
              }
            } else {
              virusTotalResult.textContent =
                result.message || "Analysis unavailable.";
            }
          } catch (error) {
            virusTotalResult.textContent =
              error instanceof Error
                ? error.message
                : "Unable to complete VirusTotal lookup.";
          } finally {
            virusTotalButton.disabled = false;
            virusTotalButton.textContent = "Check VirusTotal";
          }
        });

        actionCell.append(downloadButton, virusTotalButton, virusTotalResult);

        row.appendChild(actionCell);

        evidenceListBody.appendChild(row);
      }

      evidenceListMessage.textContent = evidence.length
        ? `${evidence.length} evidence file(s) found.`
        : "No evidence uploaded for this incident.";
    } catch (error) {
      console.error("Unable to load evidence:", error);

      evidenceListMessage.textContent =
        error instanceof Error ? error.message : "Unable to load evidence.";
    }
  }

  function updateEvidenceControls(incident) {
    const canUpload = incident?.status === "UNDER_INVESTIGATION";

    evidenceFile.disabled = !canUpload;
    uploadEvidenceButton.disabled = !canUpload;

    evidenceMessage.textContent = canUpload
      ? "Select an evidence file to upload."
      : "Select an incident and start its investigation before uploading evidence.";
  }

  function formatText(value) {
    return String(value || "-")
      .replaceAll("_", " ")
      .toLowerCase()
      .replace(/\b\w/g, (letter) => letter.toUpperCase());
  }

  function formatDate(value) {
    if (!value) return "-";

    const raw = String(value);
    const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw)
      ? raw.replace(" ", "T") + "Z"
      : raw;

    const date = new Date(normalized);

    if (Number.isNaN(date.getTime())) return raw;

    return new Intl.DateTimeFormat("en-MY", {
      timeZone: "Asia/Kuala_Lumpur",
      dateStyle: "medium",
      timeStyle: "short",
    }).format(date);
  }

  function showMessage(message) {
    tableBody.replaceChildren();

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = 6;
    cell.className = "empty-state";
    cell.textContent = message;

    row.appendChild(cell);
    tableBody.appendChild(row);
  }

  async function selectIncident(incidentId) {
    const version = ++investigationSelectionVersion;

    const incident = assignedIncidents.find(
      (item) => item.id === Number(incidentId),
    );

    if (!incident) {
      updateInvestigationEditing(null);
      updateEvidenceControls(null);

      evidenceListBody.replaceChildren();
      evidenceListMessage.textContent =
        "Select an incident to view its evidence.";
      return;
    }

    incidentSelect.value = String(incident.id);
    void loadEvidence(incident.id);
    // Clear the previous incident's notes before loading new ones
    for (const name of editableFields) {
      investigationForm.elements.namedItem(name).value = "";
    }

    const statusField = investigationForm.elements.namedItem("status");

    if (statusField) {
      statusField.value = incident.status;
    }

    startButton.disabled = incident.status !== "ASSIGNED";

    startMessage.textContent =
      incident.status === "ASSIGNED"
        ? "This incident is ready for investigation."
        : `Current status: ${incident.status.replaceAll("_", " ")}`;

    updateInvestigationEditing(null);
    updateEvidenceControls(null);
    evidenceFile.value = "";

    saveNote.textContent = "Loading saved investigation...";

    investigationForm.scrollIntoView({
      behavior: "smooth",
      block: "start",
    });

    try {
      const response = await fetch(
        `/api/investigations/${incident.id}/latest`,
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

      if (!response.ok) {
        throw new Error(
          result.error || "Unable to retrieve saved investigation.",
        );
      }

      // Ignore old responses when switching incidents quickly
      if (version !== investigationSelectionVersion) return;

      if (result.investigation) {
        const saved = result.investigation;

        for (const name of editableFields) {
          investigationForm.elements.namedItem(name).value = saved[name] ?? "";
        }

        saveNote.textContent =
          "Previous investigation loaded from D1. " +
          "You can update the findings and save again.";
      } else {
        saveNote.textContent =
          "No previous investigation saved for this incident.";
      }

      updateInvestigationEditing(incident);
      updateEvidenceControls(incident);

      resolveMessage.textContent =
        incident.status === "UNDER_INVESTIGATION"
          ? "Save findings and resolution notes before resolving."
          : incident.status === "RESOLVED"
            ? "This incident has already been resolved."
            : "Start the investigation before resolving.";
    } catch (error) {
      if (version !== investigationSelectionVersion) return;

      console.error("Load investigation failed:", error);

      saveNote.textContent =
        error instanceof Error
          ? error.message
          : "Unable to load saved investigation.";

      updateInvestigationEditing(null);
    }
  }

  function renderIncidents() {
    const query = searchInput.value.trim().toLowerCase();

    const filtered = assignedIncidents.filter((incident) =>
      [
        incident.ticket_number,
        incident.title,
        incident.category,
        incident.status,
        incident.severity,
      ]
        .join(" ")
        .toLowerCase()
        .includes(query),
    );

    tableBody.replaceChildren();

    if (filtered.length === 0) {
      showMessage(
        assignedIncidents.length === 0
          ? "No incidents have been assigned to you."
          : "No matching incidents found.",
      );
      return;
    }

    for (const incident of filtered) {
      const row = document.createElement("tr");

      const values = [
        incident.ticket_number,
        incident.title,
        incident.severity || "NOT_ASSESSED",
        incident.status,
        formatDate(incident.updated_at),
      ];

      values.forEach((value, index) => {
        const cell = document.createElement("td");

        if (index === 2 || index === 3) {
          const badge = document.createElement("span");

          const rawValue = String(value ?? "").toUpperCase();
          const displayValue = formatText(rawValue);

          badge.classList.add("investigation-badge");
          badge.textContent = displayValue;

          if (index === 2) {
            // Severity column
            const severityClasses = {
              CRITICAL: "severity-critical",
              HIGH: "severity-high",
              MEDIUM: "severity-medium",
              LOW: "severity-low",
              NOT_ASSESSED: "severity-unassessed",
            };

            badge.classList.add(
              severityClasses[rawValue] || "severity-unassessed",
            );
          } else {
            // Incident status column
            const statusClasses = {
              SUBMITTED: "status-submitted",
              UNDER_REVIEW: "status-review",
              ASSIGNED: "status-assigned",
              UNDER_INVESTIGATION: "status-investigating",
              RESOLVED: "status-resolved",
              CLOSED: "status-closed",
            };

            badge.classList.add(statusClasses[rawValue] || "status-submitted");
          }

          cell.appendChild(badge);
        } else {
          cell.textContent = value ?? "-";
        }

        row.appendChild(cell);
      });

      const actionCell = document.createElement("td");
      const button = document.createElement("button");

      button.type = "button";
      button.className = "secondary-button";
      button.textContent = "Select";

      button.addEventListener("click", () => {
        selectIncident(incident.id);
      });

      actionCell.appendChild(button);
      row.appendChild(actionCell);
      tableBody.appendChild(row);
    }
  }

  async function loadInvestigations() {
    refreshButton.disabled = true;
    searchInput.disabled = true;

    showMessage("Loading assigned incidents...");

    try {
      const response = await fetch("/api/investigations/assigned", {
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
          result.error || `Unable to load investigations (${response.status})`,
        );
      }

      assignedIncidents = Array.isArray(result.incidents)
        ? result.incidents
        : [];

      incidentSelect.replaceChildren();

      const placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = "Select an assigned incident";
      incidentSelect.appendChild(placeholder);

      for (const incident of assignedIncidents) {
        const option = document.createElement("option");
        option.value = String(incident.id);
        option.textContent = `${incident.ticket_number} — ${incident.title}`;

        incidentSelect.appendChild(option);
      }

      incidentSelect.disabled = assignedIncidents.length === 0;

      investigationForm.querySelector(".form-note").textContent =
        "Select an assigned incident to view or update its investigation.";

      renderIncidents();
    } catch (error) {
      console.error("Unable to load investigations:", error);

      showMessage(
        error instanceof Error
          ? error.message
          : "Unable to load investigations.",
      );
    } finally {
      refreshButton.disabled = false;
      searchInput.disabled = false;
    }
  }

  searchInput.addEventListener("input", renderIncidents);
  refreshButton.addEventListener("click", loadInvestigations);

  incidentSelect.addEventListener("change", () => {
    selectIncident(incidentSelect.value);
  });

  startButton.addEventListener("click", async () => {
    const incidentId = Number(incidentSelect.value);

    if (!Number.isSafeInteger(incidentId) || incidentId <= 0) {
      startMessage.textContent = "Select a valid incident.";
      return;
    }

    startButton.disabled = true;
    startMessage.textContent = "Starting investigation...";

    try {
      const response = await fetch(`/api/investigations/${incidentId}/start`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        credentials: "same-origin",
        body: JSON.stringify({}),
      });

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          result.error || `Unable to start investigation (${response.status})`,
        );
      }

      const incident = assignedIncidents.find((item) => item.id === incidentId);

      if (incident) {
        incident.status = result.status;
      }

      updateInvestigationEditing(incident);
      updateEvidenceControls(incident);
      startButton.disabled = true;

      const statusField = investigationForm.elements.namedItem("status");

      if (statusField) {
        statusField.value = result.status;
      }

      renderIncidents();

      startMessage.textContent = `Investigation started successfully. Status: ${result.status}.`;
    } catch (error) {
      console.error("Start investigation failed:", error);

      startMessage.textContent =
        error instanceof Error
          ? error.message
          : "Unable to start investigation.";

      const incident = assignedIncidents.find((item) => item.id === incidentId);

      startButton.disabled = !incident || incident.status !== "ASSIGNED";
    }
  });

  investigationForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const incidentId = Number(incidentSelect.value);

    const incident = assignedIncidents.find((item) => item.id === incidentId);

    if (!incident || incident.status !== "UNDER_INVESTIGATION") {
      saveNote.textContent = "Start investigating an assigned incident first.";
      return;
    }

    const formData = new FormData(investigationForm);

    const payload = {
      root_cause: String(formData.get("root_cause") || ""),
      findings: String(formData.get("findings") || "").trim(),
      containment_actions: String(
        formData.get("containment_actions") || "",
      ).trim(),
      recovery_actions: String(formData.get("recovery_actions") || "").trim(),
      resolution_notes: String(formData.get("resolution_notes") || "").trim(),
      public_resolution_summary: String(
        formData.get("public_resolution_summary") || "",
      ).trim(),
    };

    if (
      !payload.findings &&
      !payload.containment_actions &&
      !payload.recovery_actions &&
      !payload.resolution_notes
    ) {
      saveNote.textContent =
        "Enter at least one investigation note before saving.";
      return;
    }

    saveButton.disabled = true;
    saveButton.textContent = "Saving...";
    saveNote.textContent = "Saving investigation to Cloudflare D1...";

    try {
      const response = await fetch(`/api/investigations/${incidentId}/save`, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.error || `Save failed (${response.status})`);
      }

      saveNote.textContent =
        "Investigation saved successfully to Cloudflare D1.";
    } catch (error) {
      console.error("Investigation save failed:", error);

      saveNote.textContent =
        error instanceof Error
          ? error.message
          : "Unable to save investigation.";
    } finally {
      saveButton.disabled = false;
      saveButton.textContent = "Save Investigation";
    }
  });

  resolveButton.addEventListener("click", async () => {
    const incidentId = Number(incidentSelect.value);

    const incident = assignedIncidents.find((item) => item.id === incidentId);

    if (!incident || incident.status !== "UNDER_INVESTIGATION") {
      resolveMessage.textContent =
        "Only incidents under investigation can be resolved.";
      return;
    }

    const confirmed = window.confirm(
      `Resolve incident ${incident.ticket_number}?\n\n` +
        "Make sure you have already saved your final investigation " +
        "findings and resolution notes.",
    );

    if (!confirmed) return;

    resolveButton.disabled = true;
    saveButton.disabled = true;
    resolveButton.textContent = "Resolving...";
    resolveMessage.textContent = "Resolving incident...";

    try {
      const response = await fetch(
        `/api/investigations/${incidentId}/resolve`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          credentials: "same-origin",
          body: JSON.stringify({}),
        },
      );

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          result.error || `Resolution failed (${response.status})`,
        );
      }

      // Update the selected incident's status locally
      incident.status = result.status;

      const statusField = investigationForm.elements.namedItem("status");

      if (statusField) {
        statusField.value = "RESOLVED";
      }

      // Disable further editing and evidence uploads
      updateInvestigationEditing(incident);
      updateEvidenceControls(incident);
      startButton.disabled = true;

      renderIncidents();

      resolveMessage.textContent = `${result.ticket_number} resolved successfully.`;

      saveNote.textContent =
        "Investigation completed. This record is now read-only.";
    } catch (error) {
      console.error("Resolve incident failed:", error);

      resolveMessage.textContent =
        error instanceof Error ? error.message : "Unable to resolve incident.";

      // Allow retry if the incident is still under investigation
      updateInvestigationEditing(incident);
    } finally {
      resolveButton.textContent = "Resolve Incident";
    }
  });

  uploadEvidenceButton.addEventListener("click", async () => {
    const incidentId = Number(incidentSelect.value);

    const incident = assignedIncidents.find((item) => item.id === incidentId);

    if (!incident || incident.status !== "UNDER_INVESTIGATION") {
      evidenceMessage.textContent =
        "Start investigating an assigned incident first.";
      return;
    }

    const file = evidenceFile.files?.[0];

    if (!file) {
      evidenceMessage.textContent = "Please select an evidence file.";
      return;
    }

    const maxFileSize = 5 * 1024 * 1024;

    if (file.size === 0 || file.size > maxFileSize) {
      evidenceMessage.textContent =
        "Evidence files must be between 1 byte and 5 MB.";
      return;
    }

    const allowedExtensions = ["pdf", "png", "jpg", "jpeg", "txt"];

    const extension = file.name.split(".").pop()?.toLowerCase();

    if (!allowedExtensions.includes(extension)) {
      evidenceMessage.textContent =
        "Unsupported file type. Use PDF, PNG, JPG or TXT.";
      return;
    }

    const formData = new FormData();
    formData.append("file", file);

    uploadEvidenceButton.disabled = true;
    evidenceFile.disabled = true;
    uploadEvidenceButton.textContent = "Uploading...";
    evidenceMessage.textContent = "Uploading evidence to Cloudflare R2...";

    try {
      const response = await fetch(`/api/evidence/${incidentId}/upload`, {
        method: "POST",
        credentials: "same-origin",
        body: formData,
      });

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          result.error || `Evidence upload failed (${response.status})`,
        );
      }

      evidenceMessage.textContent =
        `Evidence uploaded successfully: ${result.filename}. ` +
        `SHA-256: ${result.sha256_hash}`;

      evidenceFile.value = "";

      if (Number(incidentSelect.value) === incidentId) {
        await loadEvidence(incidentId);
      }
    } catch (error) {
      console.error("Evidence upload failed:", error);

      evidenceMessage.textContent =
        error instanceof Error ? error.message : "Unable to upload evidence.";
    } finally {
      uploadEvidenceButton.textContent = "Upload Evidence";

      const currentIncident = assignedIncidents.find(
        (item) => item.id === Number(incidentSelect.value),
      );

      const canUpload = currentIncident?.status === "UNDER_INVESTIGATION";

      evidenceFile.disabled = !canUpload;
      uploadEvidenceButton.disabled = !canUpload;
    }
  });

  void loadInvestigations();
})();
