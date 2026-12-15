const riskForm = document.querySelector("#risk-form");
const riskIncident = document.querySelector("#risk-incident");
const calculateButton = document.querySelector("#risk-calculate");
const riskResult = document.querySelector("#risk-result");
const riskDecision = document.querySelector("#risk-decision");
const riskScore = document.querySelector("#risk-score");
const suggestedSeverity = document.querySelector("#suggested-severity");
const riskFactors = document.querySelector("#risk-factors");
const confirmedSeverity = document.querySelector("#confirmed-severity");
const overrideReason = document.querySelector("#override-reason");
const riskNote = riskForm.querySelector(".form-note");
const saveButton = document.querySelector("#save-risk");
const saveMessage = document.querySelector("#risk-save-message");
const reassessButton = document.querySelector("#reassess-risk");
const startReviewButton = document.querySelector("#start-review");
const reviewMessage = document.querySelector("#review-message");

function updateSuggestedSeverity(severity) {
  const value = String(severity ?? "").toUpperCase();

  suggestedSeverity.textContent = severity ?? "—";

  if (["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(value)) {
    suggestedSeverity.dataset.severity = value;
  } else {
    delete suggestedSeverity.dataset.severity;
  }
}

const factorNames = [
  "asset_criticality",
  "credential_exposure",
  "sensitive_information_exposure",
  "operational_disruption",
  "threat_active",
];

let incidents = [];
let selectionVersion = 0;
let mode = "loading";

function field(name) {
  return riskForm.elements.namedItem(name);
}

function setFormEditable(editable) {
  for (const name of factorNames) {
    field(name).disabled = !editable;
  }
}

function clearResult() {
  riskResult.hidden = true;
  riskDecision.hidden = true;
  riskScore.textContent = "—";
  updateSuggestedSeverity("—");
  riskFactors.replaceChildren();

  confirmedSeverity.value = "LOW";
  overrideReason.value = "";

  saveButton.disabled = true;
  saveButton.textContent = "Save Risk Assessment";
  reassessButton.hidden = true;
}

function setMode(nextMode) {
  mode = nextMode;
  setFormEditable(mode === "editing");

  calculateButton.disabled = mode !== "editing" || !riskIncident.value;

  confirmedSeverity.disabled = mode !== "editing";
  overrideReason.disabled = mode !== "editing";
}

function resetForNewAssessment() {
  clearResult();
  setMode("editing");
  saveMessage.textContent = "Calculate the risk before saving an assessment.";
}

function collectRiskInput() {
  const data = new FormData(riskForm);

  return {
    incident_id: Number(riskIncident.value),
    asset_criticality: String(data.get("asset_criticality")),
    credential_exposure: data.get("credential_exposure") === "true",
    sensitive_information_exposure:
      data.get("sensitive_information_exposure") === "true",
    operational_disruption: data.get("operational_disruption") === "true",
    threat_active: data.get("threat_active") === "true",
  };
}

function showFactors(input) {
  const points = {
    LOW: 0,
    MEDIUM: 10,
    HIGH: 20,
    CRITICAL: 30,
  };

  const factors = [
    `Asset criticality: ${input.asset_criticality} (+${points[input.asset_criticality]})`,
  ];

  if (input.credential_exposure) {
    factors.push("Credential exposure (+20)");
  }

  if (input.sensitive_information_exposure) {
    factors.push("Sensitive information exposure (+20)");
  }

  if (input.operational_disruption) {
    factors.push("Operational disruption (+15)");
  }

  if (input.threat_active) {
    factors.push("Active threat (+15)");
  }

  riskFactors.replaceChildren();

  for (const description of factors) {
    const item = document.createElement("li");
    item.textContent = description;
    riskFactors.appendChild(item);
  }
}

function updateReviewButton() {
  const incident = incidents.find(
    (item) => item.id === Number(riskIncident.value),
  );

  startReviewButton.disabled = !incident || incident.status !== "SUBMITTED";

  reviewMessage.textContent = !incident
    ? "Select an incident."
    : incident.status === "SUBMITTED"
      ? "This incident is ready for review."
      : `Current status: ${incident.status.replaceAll("_", " ")}`;
}

function restoreAssessment(assessment) {
  field("asset_criticality").value = assessment.asset_criticality;

  for (const name of factorNames.slice(1)) {
    field(name).value = Number(assessment[name]) === 1 ? "true" : "false";
  }

  riskScore.textContent = String(assessment.risk_score);
  updateSuggestedSeverity(assessment.suggested_severity);
  confirmedSeverity.value = assessment.confirmed_severity;
  overrideReason.value = assessment.override_reason || "";

  showFactors({
    asset_criticality: assessment.asset_criticality,
    credential_exposure: Number(assessment.credential_exposure) === 1,
    sensitive_information_exposure:
      Number(assessment.sensitive_information_exposure) === 1,
    operational_disruption: Number(assessment.operational_disruption) === 1,
    threat_active: Number(assessment.threat_active) === 1,
  });

  riskResult.hidden = false;
  riskDecision.hidden = false;

  setMode("saved");

  reassessButton.hidden = false;
  saveButton.disabled = true;
  saveButton.textContent = "Assessment Saved";

  riskNote.textContent =
    "A saved assessment has been loaded from Cloudflare D1.";

  saveMessage.textContent =
    "Saved assessment loaded. Choose Reassess Incident to create a new assessment.";
}

function displayOriginalReport(incident) {
  const section = document.querySelector("#incident-report-review");

  if (!section) return;

  if (!incident) {
    section.hidden = true;
    return;
  }

  const fields = {
    "review-ticket": incident.ticket_number,
    "review-title": incident.title,
    "review-category": incident.category,
    "review-status": incident.status,
    "review-date": incident.incident_date,
    "review-asset": incident.affected_asset,
    "review-created": incident.created_at,
    "review-description": incident.description,
    "review-impact": incident.observed_impact,
    "review-actions": incident.actions_taken,
  };

  for (const [id, value] of Object.entries(fields)) {
    const element = document.getElementById(id);

    if (element) {
      element.textContent =
        value === null || value === undefined || String(value).trim() === ""
          ? "Not provided"
          : String(value);
    }
  }

  section.hidden = false;
}

let evidenceRequestVersion = 0;

async function displayAnalystEvidence(incidentId) {
  const section = document.querySelector("#analyst-evidence-review");

  const message = document.querySelector("#analyst-evidence-message");

  const tbody = document.querySelector("#analyst-evidence-body");

  if (!section || !message || !tbody) return;

  const requestVersion = ++evidenceRequestVersion;

  tbody.replaceChildren();

  if (!incidentId) {
    section.hidden = true;
    return;
  }

  section.hidden = false;
  message.textContent = "Loading supporting evidence...";

  function isCurrent() {
    return (
      requestVersion === evidenceRequestVersion &&
      Number(riskIncident.value) === incidentId &&
      section.isConnected
    );
  }

  async function loadVirusTotalResult(file, cell) {
    try {
      // Check whether the file has a public
      // VirusTotal submission record.
      let response = await fetch(
        `/api/evidence/file/${file.id}/virustotal/submission-status`,
        {
          credentials: "same-origin",
          cache: "no-store",
        },
      );

      let result;

      if (response.status === 404) {
        // No public submission exists.
        // Use the existing SHA-256 reputation lookup.
        // This does NOT upload the actual file.
        response = await fetch(`/api/evidence/file/${file.id}/virustotal`, {
          credentials: "same-origin",
          cache: "no-store",
        });

        result = await response.json();

        if (!isCurrent()) return;

        if (!response.ok || !result.success) {
          throw new Error(result.error || "VirusTotal lookup failed");
        }

        if (result.status === "NOT_FOUND") {
          cell.textContent = "No existing VirusTotal report";
          return;
        }

        if (result.status === "NO_ANALYSIS") {
          cell.textContent = "No analysis statistics available";
          return;
        }
      } else {
        result = await response.json();

        if (!isCurrent()) return;

        if (!response.ok || !result.success) {
          throw new Error(
            result.error || "Unable to retrieve VirusTotal status",
          );
        }

        if (result.status === "QUEUED") {
          cell.textContent = "Analysis pending";
          cell.className = "vt-pending";
          return;
        }

        if (result.status === "PENDING") {
          cell.textContent = "Consent recorded; not submitted";
          cell.className = "vt-pending";
          return;
        }

        if (result.status === "SUBMITTING") {
          cell.textContent = "Submitting for analysis";
          cell.className = "vt-pending";
          return;
        }

        if (result.status === "FAILED") {
          cell.textContent = "Submission failed or requires review";
          return;
        }

        if (result.status === "COMPLETED" && !result.statistics) {
          cell.textContent = "Analysis statistics unavailable";
          return;
        }
      }

      const stats = result.statistics;

      if (!stats) {
        cell.textContent = "Analysis statistics unavailable";
        return;
      }

      const malicious = Number(stats.malicious ?? 0);
      const suspicious = Number(stats.suspicious ?? 0);

      if (malicious > 0) {
        cell.className = "vt-malicious";
        cell.textContent = `${malicious} malicious, ${suspicious} suspicious`;
      } else if (suspicious > 0) {
        cell.className = "vt-malicious";
        cell.textContent = `${suspicious} suspicious detections`;
      } else {
        cell.className = "vt-clean";
        cell.textContent = "No antivirus detections";
      }

      // Allow the Analyst to view the source report.
      if (result.report_url) {
        const link = document.createElement("a");
        link.href = result.report_url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "View report";
        link.style.display = "block";
        link.style.marginTop = "6px";

        cell.appendChild(link);
      }
    } catch (error) {
      if (!isCurrent()) return;

      console.error("Analyst VirusTotal lookup:", error);
      cell.textContent = "VirusTotal result unavailable";
    }
  }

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

    if (!isCurrent()) return;

    if (!response.ok || !result.success) {
      throw new Error(result.error || "Unable to load supporting evidence");
    }

    const files = Array.isArray(result.evidence) ? result.evidence : [];

    if (files.length === 0) {
      message.textContent = "No supporting evidence attached to this incident.";
      return;
    }

    message.textContent = `${files.length} evidence file(s) found.`;

    for (const file of files) {
      const row = document.createElement("tr");

      const filenameCell = document.createElement("td");
      filenameCell.textContent = file.original_filename;

      const typeCell = document.createElement("td");
      typeCell.textContent = file.file_type;

      const sizeCell = document.createElement("td");
      sizeCell.textContent = `${(file.file_size / 1024).toFixed(2)} KB`;

      const virusTotalCell = document.createElement("td");
      virusTotalCell.textContent = "Checking VirusTotal...";

      const actionsCell = document.createElement("td");

      const downloadButton = document.createElement("button");
      downloadButton.type = "button";
      downloadButton.className = "secondary-button";
      downloadButton.textContent = "Download";

      downloadButton.addEventListener("click", async () => {
        downloadButton.disabled = true;

        try {
          const downloadResponse = await fetch(
            `/api/evidence/file/${file.id}/download`,
            {
              credentials: "same-origin",
            },
          );

          if (!downloadResponse.ok) {
            throw new Error("Unable to download evidence");
          }

          const blob = await downloadResponse.blob();
          const url = URL.createObjectURL(blob);

          const link = document.createElement("a");
          link.href = url;
          link.download = file.original_filename;

          document.body.appendChild(link);
          link.click();
          link.remove();

          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (error) {
          alert(
            error instanceof Error ? error.message : "Evidence download failed",
          );
        } finally {
          downloadButton.disabled = false;
        }
      });

      actionsCell.appendChild(downloadButton);

      row.append(filenameCell, typeCell, sizeCell, virusTotalCell, actionsCell);

      tbody.appendChild(row);

      // Load each file's result independently.
      void loadVirusTotalResult(file, virusTotalCell);
    }
  } catch (error) {
    if (!isCurrent()) return;

    console.error("Analyst evidence loading:", error);

    message.textContent =
      error instanceof Error
        ? error.message
        : "Unable to load supporting evidence";
  }
}

async function selectIncident() {
  const version = ++selectionVersion;
  const incidentId = Number(riskIncident.value);
  const severityDisplay = document.querySelector("#review-confirmed-severity");

  if (severityDisplay) {
    severityDisplay.textContent = "Not Assessed";
  }
  clearResult();
  setMode("loading");
  updateReviewButton();

  const selectedIncident = incidents.find(
    (incident) => incident.id === incidentId,
  );

  displayOriginalReport(selectedIncident);
  void displayAnalystEvidence(selectedIncident ? incidentId : null);
  if (!incidentId) {
    riskNote.textContent = "Select an incident.";
    return;
  }

  riskNote.textContent = "Checking saved assessments...";

  try {
    const response = await fetch(`/api/risk/assessments/${incidentId}`, {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Unable to load assessment.");
    }

    // Ignore an older response if the Analyst selected another incident.
    if (version !== selectionVersion) return;

    if (result.assessment) {
      restoreAssessment(result.assessment);

      // Display the latest Analyst-confirmed severity.
      if (severityDisplay) {
        severityDisplay.textContent =
          result.assessment.confirmed_severity || "Not Assessed";
      }

      const option = riskIncident.selectedOptions[0];

      if (option) {
        option.textContent =
          option.textContent.replace(
            / — (Not Assessed|Already Assessed)$/,
            "",
          ) + " — Already Assessed";
      }
    } else {
      riskForm.reset();
      riskIncident.value = String(incidentId);

      resetForNewAssessment();

      riskNote.textContent = "No saved assessment. You can calculate risk.";

      const option = riskIncident.selectedOptions[0];
      if (option) {
        option.textContent =
          option.textContent.replace(
            / — (Not Assessed|Already Assessed)$/,
            "",
          ) + " — Not Assessed";
      }
    }
  } catch (error) {
    if (version !== selectionVersion) return;

    riskNote.textContent =
      error instanceof Error ? error.message : "Unable to load assessment.";

    setMode("loading");
  }
}

async function loadRiskIncidents() {
  displayOriginalReport(null);
  void displayAnalystEvidence(null);
  setMode("loading");
  riskIncident.disabled = true;
  riskNote.textContent = "Loading incidents...";

  try {
    const response = await fetch("/api/risk/incidents", {
      credentials: "same-origin",
      cache: "no-store",
    });

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Unable to load incidents.");
    }

    incidents = Array.isArray(result.incidents) ? result.incidents : [];

    riskIncident.replaceChildren();

    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Select an incident";
    riskIncident.appendChild(placeholder);

    for (const incident of incidents) {
      const option = document.createElement("option");
      option.value = String(incident.id);
      option.textContent = `${incident.ticket_number} — ${incident.title}`;
      riskIncident.appendChild(option);
    }

    riskIncident.disabled = incidents.length === 0;

    riskNote.textContent = incidents.length
      ? "Select an incident to view or create its assessment."
      : "No incidents are available for assessment.";

    updateReviewButton();
  } catch (error) {
    riskNote.textContent =
      error instanceof Error ? error.message : "Unable to load incidents.";
  }
}

riskIncident.addEventListener("change", async () => {
  const selectedId = riskIncident.value;

  const url = new URL(window.location.href);

  if (/^[1-9]\d*$/.test(selectedId)) {
    url.searchParams.set("incident_id", selectedId);
  } else {
    url.searchParams.delete("incident_id");
  }

  // Update the address bar without reloading the page.
  window.history.replaceState(null, "", url);

  // Keep the existing incident selection functionality.
  await selectIncident();
});

riskForm.addEventListener("input", (event) => {
  if (mode !== "editing") return;
  if (event.target === riskIncident) return;

  clearResult();
  saveMessage.textContent =
    "Risk factors changed. Calculate again before saving.";
});

riskForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  if (mode !== "editing" || !riskForm.reportValidity()) return;

  const input = collectRiskInput();
  const version = selectionVersion;

  calculateButton.disabled = true;
  riskNote.textContent = "Calculating risk...";

  try {
    const response = await fetch("/api/risk/calculate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(input),
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Risk calculation failed.");
    }

    if (version !== selectionVersion) return;

    riskScore.textContent = String(result.risk_score);
    updateSuggestedSeverity(result.suggested_severity);
    confirmedSeverity.value = result.suggested_severity;
    overrideReason.value = "";

    showFactors(input);

    riskResult.hidden = false;
    riskDecision.hidden = false;

    saveButton.disabled = false;
    saveButton.textContent = "Save Risk Assessment";
    saveMessage.textContent = "Review the severity, then save your assessment.";
    riskNote.textContent = "Risk calculated successfully.";
  } catch (error) {
    if (version === selectionVersion) {
      riskNote.textContent =
        error instanceof Error ? error.message : "Calculation failed.";
    }
  } finally {
    if (version === selectionVersion) {
      calculateButton.disabled = false;
    }
  }
});

saveButton.addEventListener("click", async () => {
  if (mode !== "editing" || saveButton.disabled || riskResult.hidden) {
    return;
  }

  const payload = {
    ...collectRiskInput(),
    confirmed_severity: confirmedSeverity.value,
    override_reason: overrideReason.value.trim(),
  };

  if (
    payload.confirmed_severity !== suggestedSeverity.textContent &&
    !payload.override_reason
  ) {
    saveMessage.textContent =
      "An override reason is required when changing severity.";
    return;
  }

  saveButton.disabled = true;
  saveButton.textContent = "Saving...";
  saveMessage.textContent = "Saving assessment to D1...";

  const version = selectionVersion;

  try {
    const response = await fetch("/api/risk/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(payload),
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Unable to save assessment.");
    }

    if (version !== selectionVersion) return;

    await selectIncident();

    if (mode === "saved") {
      saveMessage.textContent = "Assessment saved and loaded successfully.";
    }
  } catch (error) {
    if (version !== selectionVersion) return;

    saveMessage.textContent =
      error instanceof Error ? error.message : "Save failed.";

    saveButton.disabled = false;
    saveButton.textContent = "Save Risk Assessment";
  }
});

reassessButton.addEventListener("click", () => {
  if (mode !== "saved") return;

  clearResult();
  setMode("editing");

  reassessButton.hidden = true;
  riskNote.textContent =
    "Reassessment mode. Adjust the factors and recalculate.";
  saveMessage.textContent = "The previous assessment remains saved in D1.";
});

startReviewButton.addEventListener("click", async () => {
  const incidentId = Number(riskIncident.value);

  if (!Number.isSafeInteger(incidentId) || incidentId <= 0) return;

  startReviewButton.disabled = true;
  reviewMessage.textContent = "Starting review...";

  try {
    const response = await fetch(`/api/workflow/${incidentId}/start-review`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Unable to start review.");
    }

    const incident = incidents.find((item) => item.id === incidentId);

    if (incident) {
      incident.status = result.status;
    }

    updateReviewButton();
    reviewMessage.textContent = `Review started. Status: ${result.status}`;
  } catch (error) {
    reviewMessage.textContent =
      error instanceof Error ? error.message : "Review failed.";
    updateReviewButton();
  }
});

void loadRiskIncidents().then(async () => {
  // Read the incident ID passed by Risk Prioritisation.
  const params = new URLSearchParams(window.location.search);
  const requestedId = params.get("incident_id");

  // Normal visits to Risk Assessments remain unchanged.
  if (!requestedId) {
    return;
  }

  // Reject invalid incident IDs.
  const incidentId = Number(requestedId);

  if (!/^[1-9]\d*$/.test(requestedId) || !Number.isSafeInteger(incidentId)) {
    riskNote.textContent = "Invalid incident ID in the URL.";
    return;
  }

  // Check whether the incident exists in the loaded dropdown.
  const incidentOption = Array.from(riskIncident.options).find(
    (option) => option.value === String(incidentId),
  );

  if (!incidentOption || incidentOption.disabled) {
    riskNote.textContent =
      "The requested incident is unavailable for risk assessment. " +
      "It may be resolved, closed, or no longer accessible.";
    return;
  }

  // Select the correct incident.
  riskIncident.value = String(incidentId);

  // Reuse the existing risk assessment loading function.
  // This does not automatically start or save an assessment.
  await selectIncident();
});
