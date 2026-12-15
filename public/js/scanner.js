"use strict";

(() => {
  const $ = (selector) => document.querySelector(selector);
  const form = $("#scanner-form");
  const submitButton = $("#scanner-button");
  const resetButton = $("#scanner-reset");
  const message = $("#scanner-message");
  const results = $("#scanner-results");
  const statusElement = $("#scanner-status");
  const statsElement = $("#scanner-stats");
  const detailsElement = $("#scanner-details");
  const checkAgainButton = $("#scanner-check-again");
  const fileInput = $("#scanner-file");
  const consentInput = $("#scanner-consent");
  const fileInfo = $("#scanner-file-info");
  const tabs = Array.from(document.querySelectorAll(".scanner-tab"));
  const modes = ["file", "ip", "url", "hash"];
  const MAX_FILE_BYTES = 5 * 1024 * 1024;
  const POLL_DELAY_MS = 15000;
  const MAX_AUTO_CHECKS = 8;

  let currentMode = "file";
  let busy = false;
  let operationId = 0;
  let pendingToken = null;
  let pollTimer = null;
  let automaticChecks = 0;

  const fields = {
    malicious: $("#scanner-malicious"),
    suspicious: $("#scanner-suspicious"),
    harmless: $("#scanner-harmless"),
    undetected: $("#scanner-undetected"),
    hash: $("#scanner-result-hash"),
    fileName: $("#scanner-file-name"),
    fileType: $("#scanner-file-type"),
    ip: $("#scanner-result-ip"),
    country: $("#scanner-country"),
    owner: $("#scanner-owner"),
    url: $("#scanner-result-url"),
    title: $("#scanner-result-title"),
    reputation: $("#scanner-reputation"),
    analysisDate: $("#scanner-analysis-date"),
    resultMessage: $("#scanner-result-message"),
    resultKind: $("#scanner-result-kind"),
  };

  const labels = {
    file: "Check File Reputation",
    ip: "Check IP Reputation",
    url: "Check URL Reputation",
    hash: "Check Hash Reputation",
  };

  const statusLabels = {
    NOT_FOUND: "No Existing Report",
    NO_ANALYSIS: "No Analysis Available",
    NO_DETECTIONS: "No Detections Reported",
    SUSPICIOUS_DETECTIONS: "Suspicious Detections",
    MALICIOUS_DETECTIONS: "Malicious Detections",
    CONSENT_REQUIRED: "Consent Required",
    QUEUED: "Analysis In Progress",
    COMPLETED: "Analysis Completed",
  };

  function notify(text, isError = false) {
    message.textContent = text;
    message.classList.toggle("error", isError);
  }

  function setBusy(value) {
    busy = value;
    submitButton.disabled = value;
    resetButton.disabled = value;
    tabs.forEach((tab) => {
      tab.disabled = value;
    });
    submitButton.textContent = value ? "Checking..." : labels[currentMode];
    checkAgainButton.disabled = value;
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    pendingToken = null;
    automaticChecks = 0;
    checkAgainButton.hidden = true;
  }

  function clearResults() {
    results.hidden = true;
    statusElement.textContent = "";
    fields.resultMessage.textContent = "";
    fields.resultKind.textContent = "";
  }

  function chooseMode(mode, focusTab = false) {
    if (busy || !modes.includes(mode)) return;
    operationId += 1;
    stopPolling();
    currentMode = mode;
    tabs.forEach((tab) => {
      const active = tab.dataset.mode === mode;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      if (active && focusTab) tab.focus();
    });
    modes.forEach((item) => {
      $("#scanner-pane-" + item).hidden = item !== mode;
    });
    submitButton.textContent = labels[mode];
    notify("");
    clearResults();
  }

  function formatDate(timestamp) {
    const value = Number(timestamp);
    if (!Number.isFinite(value) || value <= 0) return "Not available";
    return new Date(value * 1000).toLocaleString("en-MY", {
      timeZone: "Asia/Kuala_Lumpur",
      dateStyle: "medium",
      timeStyle: "short",
    });
  }

  function showDetail(name, value) {
    const row = detailsElement.querySelector(`[data-detail="${name}"]`);
    const exists =
      value !== null && value !== undefined && String(value).trim() !== "";
    row.hidden = !exists;
    if (exists) fields[name].textContent = String(value);
  }

  function displayResult(result, mode) {
    results.hidden = false;
    fields.resultKind.textContent = {
      file: "FILE",
      ip: "IP ADDRESS",
      url: "URL",
      hash: "SHA-256",
    }[mode];

    const state =
      result.status === "COMPLETED"
        ? result.scan_status || "NO_ANALYSIS"
        : result.status;
    statusElement.textContent =
      statusLabels[state] || "Analysis Status Unavailable";
    statusElement.className = "scanner-status";
    if (state === "MALICIOUS_DETECTIONS") statusElement.classList.add("danger");
    else if (state === "SUSPICIOUS_DETECTIONS" || state === "CONSENT_REQUIRED")
      statusElement.classList.add("warning");
    else if (state === "NO_DETECTIONS") statusElement.classList.add("clear");

    const stats = result.detections || result.statistics;
    statsElement.hidden = !stats;
    ["malicious", "suspicious", "harmless", "undetected"].forEach((name) => {
      fields[name].textContent = String(stats?.[name] ?? 0);
    });

    showDetail("hash", result.sha256 || null);
    showDetail(
      "fileName",
      result.file_name || (mode === "file" ? fileInput.files?.[0]?.name : null),
    );
    showDetail("fileType", result.file_type || null);
    showDetail(
      "ip",
      mode === "ip"
        ? result.ip || result.ip_address || $("#scanner-ip").value.trim()
        : null,
    );
    showDetail("country", result.country);
    showDetail("owner", result.as_owner || result.owner);
    showDetail(
      "url",
      mode === "url" ? result.url || $("#scanner-url").value.trim() : null,
    );
    showDetail("title", result.title);
    showDetail("reputation", result.reputation);
    showDetail(
      "analysisDate",
      result.last_analysis_date ? formatDate(result.last_analysis_date) : null,
    );

    fields.resultMessage.textContent =
      result.message ||
      "Review detections carefully. No detections does not guarantee safety.";
  }

  async function requestJSON(path, options = {}) {
    const response = await fetch(path, {
      credentials: "same-origin",
      cache: "no-store",
      ...options,
    });
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) {
      throw new Error("Unexpected response from the scanner service.");
    }
    const result = await response.json();
    if (!response.ok || result.success !== true) {
      throw new Error(
        result.error || `Scanner request failed (HTTP ${response.status}).`,
      );
    }
    return result;
  }

  function jsonPOST(path, body) {
    return requestJSON(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  function fileForm(file, consent) {
    const body = new FormData();
    body.append("file", file, file.name);
    body.append("public_submission_consent", consent ? "true" : "false");
    return body;
  }

  async function scanFile() {
    const file = fileInput.files?.[0];
    if (!file) throw new Error("Select a file first.");
    if (file.size < 1 || file.size > MAX_FILE_BYTES) {
      throw new Error("Select a file between 1 byte and 5 MB.");
    }

    // First call only checks the existing SHA-256 report. Even if the
    // checkbox is checked, no contents go to VirusTotal in this step.
    notify("Checking for an existing VirusTotal file report...");
    const existing = await requestJSON("/api/scanner/file/submit", {
      method: "POST",
      body: fileForm(file, false),
    });
    displayResult(existing, "file");

    if (existing.status !== "CONSENT_REQUIRED") {
      notify(
        "File reputation lookup completed. No file uploaded to VirusTotal.",
      );
      return;
    }

    if (!consentInput.checked) {
      notify(
        "No existing report. To request fresh analysis, review and tick the VirusTotal submission consent checkbox.",
      );
      return;
    }

    // Reconfirm before transmission. Avoids accidental public sharing.
    const agreed = window.confirm(
      "No existing VirusTotal report was found. Submit this file to VirusTotal for analysis? VirusTotal may retain and share the file. Do not submit confidential content.",
    );
    if (!agreed) {
      notify("Submission cancelled. No file uploaded to VirusTotal.");
      return;
    }

    notify("Submitting the consented file to VirusTotal...");
    const submitted = await requestJSON("/api/scanner/file/submit", {
      method: "POST",
      body: fileForm(file, true),
    });
    displayResult(submitted, "file");

    if (submitted.status === "QUEUED" && submitted.scan_token) {
      pendingToken = submitted.scan_token;
      automaticChecks = 0;
      checkAgainButton.hidden = false;
      notify(
        "VirusTotal accepted the file. Checking analysis status shortly...",
      );
      schedulePoll();
    } else {
      notify(submitted.message || "File lookup completed.");
    }
  }

  function schedulePoll() {
    if (!pendingToken || automaticChecks >= MAX_AUTO_CHECKS) {
      if (pendingToken)
        notify(
          "Automatic checks paused. Use 'Check Analysis Status' to check again.",
        );
      return;
    }
    if (pollTimer !== null) clearTimeout(pollTimer);
    pollTimer = window.setTimeout(() => {
      pollTimer = null;
      checkFileResult(true);
    }, POLL_DELAY_MS);
  }

  async function checkFileResult(automatic = false) {
    if (!pendingToken || busy) return;
    const token = pendingToken;
    const startedFor = operationId;
    setBusy(true);
    if (!automatic) notify("Checking VirusTotal analysis status...");
    try {
      const result = await jsonPOST("/api/scanner/file/result", {
        scan_token: token,
      });
      if (startedFor !== operationId) return;
      displayResult(result, "file");
      if (result.status === "QUEUED") {
        if (automatic) automaticChecks += 1;
        notify("Analysis is still processing. Results are not available yet.");
      } else if (result.status === "COMPLETED") {
        notify("VirusTotal file analysis completed.");
        stopPolling();
      } else {
        notify(result.message || "Analysis status retrieved.");
      }
    } catch (error) {
      notify(
        error instanceof Error
          ? error.message
          : "Unable to retrieve analysis results.",
        true,
      );
      // Keep token so user can retry manually; no automatic retry on errors.
      automaticChecks = MAX_AUTO_CHECKS;
    } finally {
      setBusy(false);
      if (pendingToken && automaticChecks < MAX_AUTO_CHECKS) schedulePoll();
    }
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => chooseMode(tab.dataset.mode));
    tab.addEventListener("keydown", (event) => {
      if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key))
        return;
      event.preventDefault();
      const index = modes.indexOf(currentMode);
      const next =
        event.key === "Home"
          ? 0
          : event.key === "End"
            ? modes.length - 1
            : (index + (event.key === "ArrowRight" ? 1 : -1) + modes.length) %
              modes.length;
      chooseMode(modes[next], true);
    });
  });

  fileInput.addEventListener("change", () => {
    stopPolling();
    clearResults();
    const file = fileInput.files?.[0];
    fileInfo.textContent = file
      ? `${file.name} (${(file.size / (1024 * 1024)).toFixed(2)} MB). Maximum 5 MB.`
      : "Only select files you own or are authorized to analyze. Never submit confidential files.";
    notify("");
  });

  resetButton.addEventListener("click", () => {
    operationId += 1;
    stopPolling();
    form.reset();
    fileInfo.textContent =
      "Only select files you own or are authorized to analyze. Never submit confidential files.";
    clearResults();
    notify("");
  });

  checkAgainButton.addEventListener("click", () => {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    checkFileResult(false);
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    operationId += 1;
    stopPolling();
    clearResults();
    notify("");
    setBusy(true);
    try {
      if (currentMode === "file") {
        await scanFile();
      } else if (currentMode === "ip") {
        const ip = $("#scanner-ip").value.trim();
        if (!ip || ip.length > 45 || !/^[0-9a-fA-F:.]+$/.test(ip)) {
          throw new Error("Enter a valid IPv4 or IPv6 address.");
        }
        const result = await requestJSON(
          `/api/scanner/ip/${encodeURIComponent(ip)}`,
        );
        displayResult(result, "ip");
        notify("IP reputation lookup completed.");
      } else if (currentMode === "url") {
        const url = $("#scanner-url").value.trim();
        let parsed;
        try {
          parsed = new URL(url);
        } catch {
          throw new Error("Enter a valid URL.");
        }
        if (
          !["http:", "https:"].includes(parsed.protocol) ||
          parsed.username ||
          parsed.password ||
          url.length > 2048
        ) {
          throw new Error(
            "Use an HTTP/HTTPS URL without credentials (maximum 2048 characters).",
          );
        }
        const result = await jsonPOST("/api/scanner/url/lookup", { url });
        displayResult(result, "url");
        notify("URL reputation lookup completed.");
      } else {
        const hash = $("#scanner-hash").value.trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(hash)) {
          throw new Error("Enter a valid 64-character SHA-256 hash.");
        }
        const result = await requestJSON(
          `/api/scanner/hash/${encodeURIComponent(hash)}`,
        );
        displayResult(result, "hash");
        notify("Hash reputation lookup completed.");
      }
    } catch (error) {
      console.error("Scanner request failed:", error);
      notify(
        error instanceof Error ? error.message : "Unable to complete the scan.",
        true,
      );
    } finally {
      setBusy(false);
    }
  });
})();
