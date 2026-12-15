const assignmentIncident = document.querySelector("#assignment-incident");
const assignmentResponder = document.querySelector("#assignment-responder");
const assignButton = document.querySelector("#assign-responder");
const assignmentMessage = document.querySelector("#assignment-message");

let eligibleIncidents = [];
let responders = [];
let assignmentSelectionVersion = 0;

function addOption(select, value, label) {
  const option = document.createElement("option");
  option.value = String(value);
  option.textContent = label;
  select.appendChild(option);
}

function updateAssignmentButton() {
  assignButton.disabled =
    assignmentIncident.disabled ||
    assignmentResponder.disabled ||
    !assignmentIncident.value ||
    !assignmentResponder.value;
}

async function getJSON(url) {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
  });

  if (response.status === 401) {
    window.location.replace("/login.html");
    throw new Error("Authentication required.");
  }

  const result = await response.json();

  if (!response.ok) {
    throw new Error(result.error || `Request failed (${response.status})`);
  }

  return result;
}

async function loadAssignmentOptions() {
  assignButton.disabled = true;
  assignmentIncident.disabled = true;
  assignmentResponder.disabled = true;
  assignmentMessage.textContent = "Loading incidents and Responders...";

  try {
    const [incidentData, responderData] = await Promise.all([
      getJSON("/api/risk/incidents"),
      getJSON("/api/workflow/responders"),
    ]);

    eligibleIncidents = incidentData.incidents.filter(
      (incident) => incident.status === "UNDER_REVIEW",
    );

    responders = responderData.responders;

    assignmentIncident.replaceChildren();
    assignmentResponder.replaceChildren();

    addOption(assignmentIncident, "", "Select an incident");
    addOption(assignmentResponder, "", "Select a Responder");

    for (const incident of eligibleIncidents) {
      addOption(
        assignmentIncident,
        incident.id,
        `${incident.ticket_number} — ${incident.title}`,
      );
    }

    // Display each Responder's workload and availability.
    for (const responder of responders) {
      const active = Number(responder.active_assignments);
      const maximum = Number(responder.max_assignments);

      const atCapacity = responder.available === false || active >= maximum;

      const option = document.createElement("option");

      option.value = String(responder.id);

      option.textContent = atCapacity
        ? `${responder.full_name} (${active}/${maximum} Active) - Unavailable`
        : `${responder.full_name} (${active}/${maximum} Active) - Available`;

      // Prevent selecting Responders who reached capacity.
      option.disabled = atCapacity;

      assignmentResponder.appendChild(option);
    }

    assignmentIncident.disabled = eligibleIncidents.length === 0;
    const availableResponders = responders.filter(
      (responder) => responder.available === true,
    );

    assignmentResponder.disabled = availableResponders.length === 0;

    assignmentMessage.textContent =
      eligibleIncidents.length === 0
        ? "No incidents are currently under review."
        : availableResponders.length === 0
          ? "All Responders are unavailable or have reached their assignment limit."
          : "Select an incident to check its risk assessment.";
  } catch (error) {
    console.error("Assignment options failed:", error);
    assignmentMessage.textContent =
      error instanceof Error
        ? error.message
        : "Unable to load assignment options.";
  }
}

// Check that the incident has a saved risk assessment
assignmentIncident.addEventListener("change", async () => {
  const version = ++assignmentSelectionVersion;
  const incidentId = Number(assignmentIncident.value);

  assignButton.disabled = true;

  if (!incidentId) {
    assignmentMessage.textContent = "Select an incident.";
    return;
  }

  assignmentMessage.textContent = "Checking risk assessment...";

  try {
    const result = await getJSON(`/api/risk/assessments/${incidentId}`);

    if (version !== assignmentSelectionVersion) return;

    if (!result.assessment) {
      assignmentMessage.textContent =
        "Complete and save a risk assessment before assignment.";
      return;
    }

    assignmentMessage.textContent =
      `Assessment found. Confirmed severity: ` +
      `${result.assessment.confirmed_severity}. ` +
      `Select a Responder to continue.`;

    updateAssignmentButton();
  } catch (error) {
    if (version !== assignmentSelectionVersion) return;

    assignmentMessage.textContent =
      error instanceof Error ? error.message : "Unable to verify assessment.";
  }
});

// Recheck assessment when the Responder selection changes
assignmentResponder.addEventListener("change", () => {
  if (assignmentIncident.value) {
    assignmentIncident.dispatchEvent(new Event("change"));
  } else {
    updateAssignmentButton();
  }
});

// Assign the selected incident
assignButton.addEventListener("click", async () => {
  const incidentId = Number(assignmentIncident.value);
  const responderId = Number(assignmentResponder.value);

  if (
    !Number.isSafeInteger(incidentId) ||
    incidentId <= 0 ||
    !Number.isSafeInteger(responderId) ||
    responderId <= 0
  ) {
    assignmentMessage.textContent = "Select a valid incident and Responder.";
    return;
  }

  assignButton.disabled = true;
  assignmentIncident.disabled = true;
  assignmentResponder.disabled = true;
  assignmentMessage.textContent = "Assigning incident...";

  try {
    const response = await fetch(`/api/workflow/${incidentId}/assign`, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        responder_id: responderId,
      }),
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || `Assignment failed (${response.status})`);
    }

    assignmentMessage.textContent =
      `${result.ticket_number} assigned to ` +
      `${result.responder.name}. Status: ${result.status}.`;

    // Reload eligible incidents so the assigned one disappears.
    await loadAssignmentOptions();

    assignmentMessage.textContent =
      `${result.ticket_number} successfully assigned to ` +
      `${result.responder.name}. Refresh Risk Assessments ` +
      `to see the updated incident status.`;
  } catch (error) {
    console.error("Incident assignment failed:", error);

    assignmentMessage.textContent =
      error instanceof Error ? error.message : "Unable to assign incident.";

    assignmentIncident.disabled = eligibleIncidents.length === 0;
    assignmentResponder.disabled = responders.length === 0;
    assignButton.disabled = true;
  }
});

void loadAssignmentOptions();
