
(() => {
  const incidentSelect = document.querySelector("#closure-incident");
  const severityText = document.querySelector("#closure-severity");
  const findingsText = document.querySelector("#closure-findings");
  const notesText = document.querySelector("#closure-notes");
  const publicSummaryText = document.querySelector("#closure-public-summary");
  const approvalStatus = document.querySelector("#summary-approval-status");
  const approveButton = document.querySelector("#approve-summary");
  const approvalMessage = document.querySelector("#summary-approval-message");
  const closeButton = document.querySelector("#close-incident");
  const refreshButton = document.querySelector("#refresh-closure");
  const message = document.querySelector("#closure-message");

  let resolvedIncidents = [];
  let busy = false;


  function resetReview() {
    severityText.textContent = "Severity: —";
    findingsText.textContent = "Select an incident.";
    notesText.textContent = "Select an incident.";

    publicSummaryText.textContent =
      "Select a resolved incident to review its Reporter summary.";

    approvalStatus.textContent = "No summary selected.";
    approvalMessage.textContent = "";

    approveButton.disabled = true;
    closeButton.disabled = true;
  }


  function showSelectedIncident() {
    resetReview();

    const incident = resolvedIncidents.find(
      item => item.id === Number(incidentSelect.value)
    );

    if (!incident) {
      message.textContent = "Select a resolved incident.";
      return;
    }

    severityText.textContent =
      `Confirmed Severity: ${incident.severity || "Not available"}`;

    findingsText.textContent =
      incident.findings || "No investigation findings available.";

    notesText.textContent =
      incident.resolution_notes || "No resolution notes available.";

    const hasSummary =
      Boolean(incident.public_resolution_summary?.trim());

    const isApproved =
      Number(incident.resolution_summary_approved) === 1;

    publicSummaryText.textContent = hasSummary
      ? incident.public_resolution_summary
      : "No Reporter resolution summary has been provided.";

    approvalStatus.textContent = isApproved
      ? "Status: Approved"
      : hasSummary
        ? "Status: Pending Analyst Approval"
        : "Status: Summary Not Available";

    approveButton.disabled =
      busy || !hasSummary || isApproved;

    const complete =
      Boolean(incident.findings?.trim()) &&
      Boolean(incident.resolution_notes?.trim());

    closeButton.disabled = busy || !complete;

    message.textContent = complete
      ? "Review the findings and resolution notes before closing."
      : "This incident has incomplete investigation documentation.";
  }

  async function loadResolvedIncidents() {
    busy = true;
    incidentSelect.disabled = true;
    closeButton.disabled = true;
    refreshButton.disabled = true;
    message.textContent = "Loading resolved incidents...";

    resetReview();

    try {
      const response = await fetch("/api/workflow/resolved", {
        credentials: "same-origin",
        cache: "no-store"
      });

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          result.error || `Unable to load incidents (${response.status})`
        );
      }

      resolvedIncidents = Array.isArray(result.incidents)
        ? result.incidents
        : [];

      incidentSelect.replaceChildren();

      const placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = "Select a resolved incident";
      incidentSelect.appendChild(placeholder);

      for (const incident of resolvedIncidents) {
        const option = document.createElement("option");
        option.value = String(incident.id);
        option.textContent =
          `${incident.ticket_number} — ${incident.title}`;

        incidentSelect.appendChild(option);
      }

      incidentSelect.disabled = resolvedIncidents.length === 0;

      message.textContent = resolvedIncidents.length
        ? `${resolvedIncidents.length} resolved incident(s) awaiting closure.`
        : "No resolved incidents are awaiting closure.";

    } catch (error) {
      console.error("Loading closure queue failed:", error);

      message.textContent =
        error instanceof Error
          ? error.message
          : "Unable to load resolved incidents.";
    } finally {
      busy = false;
      refreshButton.disabled = false;
    }
  }

  incidentSelect.addEventListener("change", showSelectedIncident);

  refreshButton.addEventListener("click", () => {
    void loadResolvedIncidents();
  });

  closeButton.addEventListener("click", async () => {
    if (busy || closeButton.disabled) return;

    const incident = resolvedIncidents.find(
      item => item.id === Number(incidentSelect.value)
    );

    if (!incident) return;

    const confirmed = window.confirm(
      `Close incident ${incident.ticket_number}?\n\n` +
      "Confirm that you have reviewed the investigation outcome."
    );

    if (!confirmed) return;

    busy = true;
    closeButton.disabled = true;
    incidentSelect.disabled = true;
    refreshButton.disabled = true;
    closeButton.textContent = "Closing...";
    message.textContent = "Closing incident...";

    try {
      const response = await fetch(
        `/api/workflow/${incident.id}/close`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({})
        }
      );

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          result.error || `Closure failed (${response.status})`
        );
      }

      await loadResolvedIncidents();

      message.textContent =
        `${result.ticket_number} successfully closed. ` +
        "The incident is now in the CLOSED state.";

    } catch (error) {
      console.error("Incident closure failed:", error);

      message.textContent =
        error instanceof Error
          ? error.message
          : "Unable to close incident.";

      incidentSelect.disabled = resolvedIncidents.length === 0;
      showSelectedIncident();
    } finally {
      busy = false;
      refreshButton.disabled = false;
      closeButton.textContent = "Close Incident";
    }
  });

  approveButton.addEventListener("click", async () => {
    if (busy || approveButton.disabled) return;

    const incident = resolvedIncidents.find(
      item => item.id === Number(incidentSelect.value)
    );

    if (!incident) return;

    const confirmed = window.confirm(
      `Approve the Reporter Resolution Summary for ${incident.ticket_number}?`
    );

    if (!confirmed) return;

    busy = true;
    approveButton.disabled = true;
    closeButton.disabled = true;
    incidentSelect.disabled = true;
    refreshButton.disabled = true;

    approveButton.textContent = "Approving...";
    approvalMessage.textContent = "Approving summary...";

    try {
      const response = await fetch(
        `/api/workflow/${incident.id}/approve-summary`,
        {
          method: "POST",
          credentials: "same-origin"
        }
      );

      if (response.status === 401) {
        window.location.replace("/login.html");
        return;
      }

      const result = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(
          result.error || "Unable to approve summary."
        );
      }

      incident.resolution_summary_approved = 1;

      approvalMessage.textContent =
        "Reporter resolution summary approved successfully.";

    } catch (error) {
      console.error("Summary approval failed:", error);

      approvalMessage.textContent =
        error instanceof Error
          ? error.message
          : "Unable to approve summary.";

    } finally {
      busy = false;
      incidentSelect.disabled = resolvedIncidents.length === 0;
      refreshButton.disabled = false;
      approveButton.textContent = "Approve Reporter Summary";

      showSelectedIncident();

      approvalMessage.textContent =
        incident.resolution_summary_approved === 1
          ? "Reporter resolution summary approved successfully."
          : "Approval was not completed. Check the error or refresh and retry.";
          }
  });

  void loadResolvedIncidents();
})();
