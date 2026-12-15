const incidentForm = document.querySelector("#incident-form");

if (incidentForm) {
  const submitButton = incidentForm.querySelector('button[type="submit"]');

  const formNote = incidentForm.querySelector(".form-note");
  const evidenceInput = incidentForm.querySelector("#incident-evidence");

  const virusTotalConsentList = document.querySelector(
    "#virustotal-consent-list",
  );

  let fileConsents = [];

  function renderVirusTotalConsent() {
    virusTotalConsentList.replaceChildren();
    fileConsents = [];

    const files = Array.from(evidenceInput.files || []);

    if (files.length === 0) {
      return;
    }

    const heading = document.createElement("h3");
    heading.textContent = "VirusTotal Public Analysis Consent";

    virusTotalConsentList.appendChild(heading);

    files.forEach((file, index) => {
      fileConsents.push(false);

      const item = document.createElement("div");
      item.className = "virustotal-consent-item";

      const label = document.createElement("label");

      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = false;

      checkbox.addEventListener("change", () => {
        fileConsents[index] = checkbox.checked;
      });

      const filename = document.createElement("span");
      filename.textContent = `I authorize public VirusTotal submission of ${file.name}`;

      label.append(checkbox, filename);
      item.appendChild(label);

      virusTotalConsentList.appendChild(item);
    });
  }

  evidenceInput.addEventListener("change", renderVirusTotalConsent);

  const MAX_FILE_SIZE = 5 * 1024 * 1024;
  const MAX_FILES = 5;
  const ALLOWED_EXTENSIONS = ["pdf", "png", "jpg", "jpeg", "txt"];

  let createdIncidentId = null;
  let createdTicket = null;

  submitButton.disabled = false;

  formNote.textContent =
    "Describe the incident accurately. Required fields are marked *.";

  function showMessage(message) {
    formNote.textContent = message;
  }

  function validateFiles(files) {
    if (files.length > MAX_FILES) {
      return `You can attach a maximum of ${MAX_FILES} files.`;
    }

    for (const file of files) {
      const extension = file.name.split(".").pop()?.toLowerCase();

      if (!ALLOWED_EXTENSIONS.includes(extension)) {
        return `Unsupported file: ${file.name}. Use PDF, PNG, JPG, JPEG or TXT.`;
      }

      if (file.size === 0 || file.size > MAX_FILE_SIZE) {
        return `Invalid file size: ${file.name}. Maximum 5 MB per file.`;
      }
    }

    return null;
  }

  async function recordVirusTotalConsent(evidenceId) {
    const response = await fetch(
      `/api/evidence/file/${evidenceId}/virustotal/consent`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          public_submission_consent: true,
        }),
      },
    );

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(
        result.error || `VirusTotal consent failed (HTTP ${response.status})`,
      );
    }

    return result;
  }

  async function uploadFile(incidentId, file) {
    const evidenceForm = new FormData();
    evidenceForm.append("file", file);

    const response = await fetch(`/api/evidence/${incidentId}/upload`, {
      method: "POST",
      credentials: "same-origin",
      body: evidenceForm,
    });

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(
        result.error || `Upload failed (HTTP ${response.status})`,
      );
    }

    return result;
  }

  incidentForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    if (!incidentForm.reportValidity()) {
      return;
    }

    // Only create the incident once
    if (createdIncidentId !== null) {
      showMessage(
        `Incident ${createdTicket} has already been created. ` +
          "Do not submit it again.",
      );
      return;
    }

    const files = Array.from(evidenceInput?.files ?? []);
    const validationError = validateFiles(files);

    if (validationError) {
      showMessage(validationError);
      return;
    }

    submitButton.disabled = true;
    submitButton.textContent = "Submitting...";
    showMessage("Saving your incident...");

    const formData = new FormData(incidentForm);

    const incident = {
      title: String(formData.get("title") || "").trim(),
      category: String(formData.get("category") || ""),
      incident_date: String(formData.get("incident_date") || ""),
      affected_asset: String(formData.get("affected_asset") || "").trim(),
      description: String(formData.get("description") || "").trim(),
      observed_impact: String(formData.get("observed_impact") || "").trim(),
      actions_taken: String(formData.get("actions_taken") || "").trim(),
    };

    try {
      // 1. Create the incident in D1
      const response = await fetch("/api/incidents", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        credentials: "same-origin",
        body: JSON.stringify(incident),
      });

      const result = await response.json();

      if (!response.ok) {
        if (response.status === 401) {
          window.location.replace("/login.html");
          return;
        }

        throw new Error(
          result.error ||
            `Incident submission failed (HTTP ${response.status})`,
        );
      }

      // Save the ticket number immediately after successful submission
      createdTicket = result.ticket_number ?? null;

      if (
        !Number.isSafeInteger(Number(result.incident_id)) ||
        Number(result.incident_id) <= 0 ||
        !createdTicket
      ) {
        throw new Error(
          "Incident may have been saved, but its ID was not returned. " +
            "Check My Tickets before submitting again.",
        );
      }

      createdIncidentId = Number(result.incident_id);

      // 2. Upload all selected files, one at a time
      const successfulFiles = [];
      const failedFiles = [];

      for (let index = 0; index < files.length; index++) {
        const file = files[index];

        submitButton.textContent = `Uploading ${index + 1}/${files.length}...`;

        showMessage(
          `Ticket ${createdTicket} created. ` +
            `Uploading ${file.name} (${index + 1}/${files.length})...`,
        );

        try {
          const uploadResult = await uploadFile(createdIncidentId, file);

          successfulFiles.push(file.name);

          // Record public submission consent only for
          // this specific evidence file.
          if (fileConsents[index] === true) {
            const evidenceId = Number(uploadResult.evidence_id);

            if (!Number.isSafeInteger(evidenceId) || evidenceId <= 0) {
              throw new Error(
                "Evidence uploaded, but no valid evidence ID was returned.",
              );
            }

            try {
              // 1. Record explicit consent in Cloudflare D1
              await recordVirusTotalConsent(evidenceId);

              // 2. Automatically request VirusTotal analysis
              // Only runs after consent was recorded successfully.
              const scanResponse = await fetch(
                `/api/evidence/file/${evidenceId}/virustotal/submit`,
                {
                  method: "POST",
                  credentials: "same-origin",
                },
              );

              const scanResult = await scanResponse.json();

              if (!scanResponse.ok || !scanResult.success) {
                throw new Error(
                  scanResult.error ||
                    `VirusTotal submission failed (HTTP ${scanResponse.status})`,
                );
              }

              console.log("VirusTotal submission result:", {
                evidenceId,
                status: scanResult.status,
                message: scanResult.message,
              });

              showMessage(
                `Evidence ${file.name} uploaded. ` +
                  `VirusTotal status: ${scanResult.status}.`,
              );
            } catch (scanError) {
              // The evidence has already been saved to R2.
              // A VirusTotal failure must not invalidate the incident.
              console.error("VirusTotal analysis request failed:", scanError);

              showMessage(
                `Evidence ${file.name} uploaded successfully, ` +
                  "but VirusTotal analysis could not be started. " +
                  "Check the submission status before retrying.",
              );
            }
          }
        } catch (error) {
          failedFiles.push({
            filename: file.name,
            reason:
              error instanceof Error ? error.message : "Unknown upload error",
          });
        }
      }

      // 3. Display the final result
      if (failedFiles.length === 0) {
        showMessage(
          `Incident ${createdTicket} submitted successfully. ` +
            `${successfulFiles.length} evidence file(s) uploaded.`,
        );

        alert(
          `Incident submitted successfully!\n\n` +
            `Ticket: ${createdTicket}\n` +
            `Evidence uploaded: ${successfulFiles.length}`,
        );

        incidentForm.reset();
        createdIncidentId = null;
        createdTicket = null;

        submitButton.disabled = false;
        submitButton.textContent = "Submit Incident";
      } else {
        const failedNames = failedFiles.map((file) => file.filename).join(", ");

        showMessage(
          `Incident ${createdTicket} was created. ` +
            `${successfulFiles.length} file(s) uploaded successfully. ` +
            `${failedFiles.length} file(s) failed: ${failedNames}. ` +
            "Do not resubmit the incident. " +
            "Additional evidence can be uploaded later from My Tickets.",
        );

        submitButton.disabled = true;
        submitButton.textContent = "Incident Created";

        alert(
          `Incident created: ${createdTicket}\n\n` +
            `Successful uploads: ${successfulFiles.length}\n` +
            `Failed uploads: ${failedFiles.length}\n\n` +
            `Do not submit the incident again.`,
        );
      }
    } catch (error) {
      console.error("Incident submission failed:", error);

      const message =
        error instanceof Error ? error.message : "Unable to submit incident.";

      showMessage(message);

      if (createdTicket) {
        // The backend created the incident, so prevent another submission
        submitButton.disabled = true;
        submitButton.textContent = "Incident Created";
      } else {
        // A network failure may have happened after D1 saved the incident.
        // Avoid automatic retries that could create duplicate tickets.
        submitButton.disabled = true;
        submitButton.textContent = "Check My Tickets";
      }
    }
  });
}
