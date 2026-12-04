// Encrypted-Traffic Metadata Anomaly Lab - Frontend Dashboard Logic
let scoreChart = null;
let attackChart = null;
let currentFlows = [];
let activeSource = "live"; // strictly "live" or "sample"
let liveScope = "external";
let sampleStreamInterval = null;
let livePollInterval = null;
let livePollMs = 1000;
let lastKnownSensorStatus = null;
let latestExcludedNonExternalCount = 0;
const monitoredFlowIds = new Set();
const DASHBOARD_CLIENT_ID = typeof crypto !== "undefined" && crypto.randomUUID
  ? crypto.randomUUID()
  : `dashboard-${Date.now()}-${Math.random().toString(36).slice(2)}`;
let dashboardPresenceInterval = null;
let dashboardPresenceErrorShown = false;
const isRemoteDashboard = !["localhost", "127.0.0.1", "::1"].includes(window.location.hostname);
let dashboardControlToken = "";
let remoteControlAuthorized = false;
let pendingPhoneControlKey = "";

const pairingKey = new URLSearchParams(window.location.hash.slice(1)).get("control_key");
if (pairingKey) {
  dashboardControlToken = pairingKey;
  history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
}

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return "N/A";
  const b = Number(bytes);
  if (!Number.isFinite(b)) return "N/A";
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

function formatDuration(sec) {
  if (sec === null || sec === undefined) return "N/A";
  const val = Number(sec);
  if (!Number.isFinite(val)) return "N/A";
  if (val < 1) return `${(val * 1000).toFixed(0)} ms`;
  return `${val.toFixed(2)} s`;
}

function formatRelativeAge(seconds) {
  if (seconds === null || seconds === undefined) return "";
  if (seconds < 5) return "just now";
  if (seconds < 60) return `${Math.round(seconds)}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  return `${(seconds / 3600).toFixed(1)}h ago`;
}

function formatShortTime(tsIso) {
  if (!tsIso) return "--";
  // e.g. 2026-12-03T12:15:30.123456Z -> 12:15:30 UTC
  const tPart = String(tsIso).split("T")[1] || tsIso;
  return `${tPart.substring(0, 8)} UTC`;
}

document.addEventListener("DOMContentLoaded", () => {
  startDashboardPresence();
  initDashboard();

  document.getElementById("btn-mode-live").addEventListener("click", () => switchDataSource("live"));
  document.getElementById("btn-mode-sample").addEventListener("click", () => switchDataSource("sample"));
  document.getElementById("btn-switch-sample-inline").addEventListener("click", () => switchDataSource("sample"));

  document.getElementById("btn-generate").addEventListener("click", handleGenerate);
  document.getElementById("btn-generate-report").addEventListener("click", handleGenerateReport);
  document.getElementById("btn-stream-toggle").addEventListener("click", toggleSampleStreaming);
  document.getElementById("btn-scan-live-now").addEventListener("click", (event) => scanLiveDataNow(event.currentTarget));
  document.getElementById("btn-refresh-now").addEventListener("click", (event) => scanLiveDataNow(event.currentTarget));
  document.getElementById("btn-toggle-live-scope").addEventListener("click", toggleLiveScope);
  document.getElementById("btn-reset-live").addEventListener("click", resetLiveReport);
  document.getElementById("btn-sensor-start").addEventListener("click", () => controlBuiltInSensor("start"));
  document.getElementById("btn-sensor-stop").addEventListener("click", () => controlBuiltInSensor("stop"));
  document.getElementById("btn-unlock-remote-controls").addEventListener("click", unlockRemoteControls);
  document.getElementById("btn-scan-control-key-qr").addEventListener("click", () => {
    document.getElementById("phone-control-qr-file").click();
  });
  document.getElementById("phone-control-qr-file").addEventListener("change", handlePhoneControlQrImage);
  document.getElementById("btn-generate-phone-control-key").addEventListener("click", generatePhoneControlKey);
  document.getElementById("btn-copy-phone-control-key").addEventListener("click", copyPhoneControlKey);
  document.getElementById("btn-show-phone-control-qr").addEventListener("click", () => showPhoneControlQr("link"));
  document.getElementById("btn-show-phone-control-key-qr").addEventListener("click", () => showPhoneControlQr("key"));
  document.getElementById("btn-refresh-capture-history").addEventListener("click", refreshCaptureHistory);
  document.getElementById("recent-capture-list").addEventListener("click", (event) => {
    const reportButton = event.target.closest("[data-capture-id]");
    if (reportButton) downloadCaptureReport(reportButton.dataset.captureId, reportButton);
  });
  document.getElementById("live-poll-toggle").addEventListener("change", handlePollRateChange);

  document.getElementById("filter-risk").addEventListener("change", renderFlowTable);
  document.getElementById("filter-review").addEventListener("change", renderFlowTable);
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-overlay").addEventListener("click", (e) => {
    if (e.target.id === "modal-overlay") closeModal();
  });
});

function startDashboardPresence() {
  sendDashboardPresence();
  dashboardPresenceInterval = setInterval(sendDashboardPresence, 5000);
  window.addEventListener("pagehide", () => {
    if (dashboardPresenceInterval) clearInterval(dashboardPresenceInterval);
    const body = new Blob(
      [JSON.stringify({ client_id: DASHBOARD_CLIENT_ID, closed: true })],
      { type: "application/json" }
    );
    if (isRemoteDashboard) {
      if (remoteControlAuthorized) {
        fetch("/api/sensor/dashboard-heartbeat", {
          method: "POST",
          headers: controlRequestHeaders({ "Content-Type": "application/json" }),
          body,
          keepalive: true
        }).catch(() => {});
      }
      return;
    }
    if (!navigator.sendBeacon("/api/sensor/dashboard-heartbeat", body)) {
      fetch("/api/sensor/dashboard-heartbeat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        keepalive: true
      }).catch(() => {});
    }
  });
}

async function sendDashboardPresence() {
  if (isRemoteDashboard && !remoteControlAuthorized) return;
  try {
    const response = await fetch("/api/sensor/dashboard-heartbeat", {
      method: "POST",
      headers: controlRequestHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ client_id: DASHBOARD_CLIENT_ID })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);
    dashboardPresenceErrorShown = false;
  } catch (err) {
    if (!dashboardPresenceErrorShown) {
      logTerminal(`Dashboard presence heartbeat failed: ${err.message}`, "warning");
      dashboardPresenceErrorShown = true;
    }
  }
}

async function initDashboard() {
  logTerminal("Initializing Encrypted-Traffic Metadata Anomaly Lab (Metadata Only)...", "info");
  if (isRemoteDashboard) {
    document.getElementById("remote-control-access").classList.remove("hidden");
    setRemoteControlsEnabled(false);
    if (dashboardControlToken) {
      document.getElementById("sensor-control-message").innerText = "Checking the phone pairing key…";
    }
  } else {
    document.getElementById("phone-control-key-manager").classList.remove("hidden");
  }
  applySourceUI();
  await refreshCurrentView();
  await fetchSensorControllerStatus();
  await refreshCaptureHistory();
  window.setInterval(refreshCaptureHistory, 10000);
  restartLivePollingLoop();
  loadChartLibrary();
  logTerminal(`Lab ready in ${activeSource.toUpperCase()} mode.`, "info");
}

function loadChartLibrary() {
  const script = document.createElement("script");
  script.src = "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js";
  script.async = true;
  script.onload = async () => {
    initCharts();
    await refreshCurrentView();
  };
  script.onerror = () => {
    logTerminal("Chart library unavailable; live data and tables will continue updating.", "warning");
  };
  document.head.appendChild(script);
}

function logTerminal(message, type = "info", extraClass = "") {
  const body = document.getElementById("terminal-body");
  if (!body) return;
  const line = document.createElement("div");
  line.className = `terminal-line ${type}`;
  if (extraClass) line.classList.add(extraClass);
  const timestamp = new Date().toISOString().substring(11, 19);
  line.innerText = `[${timestamp}] ${message}`;
  body.appendChild(line);
  while (body.children.length > 150) {
    body.removeChild(body.firstChild);
  }
  body.scrollTop = body.scrollHeight;
}

function switchDataSource(targetSource) {
  if (targetSource !== "sample" && targetSource !== "live") return;
  if (activeSource === targetSource) return;

  if (targetSource === "live" && sampleStreamInterval) {
    toggleSampleStreaming();
  }

  activeSource = targetSource;
  applySourceUI();
  refreshCurrentView();
  logTerminal(
    targetSource === "live"
      ? "Switched to LIVE ZEEK SENSOR view (synthetic sample data excluded)."
      : "Switched to SAMPLE DATA (Synthetic) view.",
    "info"
  );
}

function applySourceUI() {
  const isLive = activeSource === "live";

  const btnLive = document.getElementById("btn-mode-live");
  const btnSample = document.getElementById("btn-mode-sample");
  btnLive.className = `switcher-btn${isLive ? " active" : ""}`;
  btnSample.className = `switcher-btn${!isLive ? " active-sample" : ""}`;

  const pill = document.getElementById("data-source-badge");
  pill.className = `source-pill ${isLive ? "source-live" : "source-sample"}`;
  pill.innerText = isLive ? "LIVE · ZEEK SENSOR" : "SAMPLE · SYNTHETIC";

  document.getElementById("telemetry-source-text").innerText = isLive
    ? "Live Network Metadata (Zeek)"
    : "Sample Synthetic Dataset (Simulated)";

  document.getElementById("sample-nav-actions").classList.toggle("hidden", isLive);
  document.getElementById("sample-controls").classList.toggle("hidden", isLive);
  document.getElementById("live-controls").classList.toggle("hidden", !isLive);
  document.getElementById("live-local-warning").classList.toggle(
    "hidden",
    !isLive || liveScope !== "all" || latestExcludedNonExternalCount === 0
  );
  updateLiveScopeButton();

  document.getElementById("stat-total-subtext").innerText = isLive
    ? "Live Zeek Connection Metadata"
    : "Synthetic Sample Sessions";
  document.getElementById("chart-model-label").innerText = isLive
    ? "Explainable Rules & Baseline (Live)"
    : "Isolation Forest + Heuristics (Sample)";

  updateEmptyBanner();
  updateLiveVisibilityNotice(currentFlows, latestExcludedNonExternalCount);
}

function updateEmptyBanner() {
  const banner = document.getElementById("live-empty-banner");
  if (!banner) return;
  const shouldShow = activeSource === "live" && currentFlows.length === 0;
  banner.classList.toggle("hidden", !shouldShow);
}

function updateLiveVisibilityNotice(flows, excludedNonExternalCount = 0) {
  const notice = document.getElementById("live-visibility-banner");
  if (!notice) return;

  const noExternalConnections = liveScope === "external"
    && Array.isArray(flows)
    && flows.length === 0
    && excludedNonExternalCount > 0;

  notice.classList.toggle("hidden", activeSource !== "live" || !noExternalConnections);
}

function updateLiveScopeButton() {
  const button = document.getElementById("btn-toggle-live-scope");
  if (!button) return;
  button.classList.toggle("hidden", activeSource !== "live" || latestExcludedNonExternalCount === 0);
  button.setAttribute("aria-pressed", String(liveScope === "all"));
  button.innerText = liveScope === "external"
    ? `Show Local/Private (${latestExcludedNonExternalCount})`
    : "Show External Only";
}

async function toggleLiveScope() {
  if (activeSource !== "live") return;
  const previousScope = liveScope;
  liveScope = liveScope === "external" ? "all" : "external";
  updateLiveScopeButton();
  document.getElementById("live-local-warning").classList.toggle(
    "hidden",
    liveScope !== "all" || latestExcludedNonExternalCount === 0
  );
  const refreshed = await refreshCurrentView();
  if (refreshed.some(success => !success)) {
    liveScope = previousScope;
    updateLiveScopeButton();
    document.getElementById("live-local-warning").classList.toggle(
      "hidden",
      liveScope !== "all" || latestExcludedNonExternalCount === 0
    );
    await refreshCurrentView();
    logTerminal("Could not change Live connection scope; check the backend connection.", "error");
    return;
  }
  logTerminal(
    liveScope === "all"
      ? "Showing all observed Live records, including local/private network traffic."
      : "Showing external-unicast Live records only.",
    "info"
  );
}

function updateSensorTelemetry(sensor) {
  if (!sensor) return;

  const dot = document.getElementById("sensor-dot");
  const statusText = document.getElementById("sensor-status-text");
  const lastRecordEl = document.getElementById("last-record-time");
  const countersEl = document.getElementById("sensor-counters");

  const st = (sensor.status || "WAITING").toUpperCase();
  const stLower = st.toLowerCase();
  dot.className = `status-dot status-${stLower}`;
  statusText.innerText = sensor.label
    ? `${sensor.label} (${sensor.sensor_id || "zeek"})`
    : st;

  if (lastKnownSensorStatus && lastKnownSensorStatus !== st) {
    logTerminal(
      `Sensor status changed: ${lastKnownSensorStatus} -> ${st}`,
      st === "DISCONNECTED" || st === "STALE" ? "warning" : "info"
    );
  }
  lastKnownSensorStatus = st;

  if (sensor.last_record_received_iso) {
    const rel = formatRelativeAge(sensor.seconds_since_last_record);
    const shortIso = sensor.last_record_received_iso.replace("T", " ").replace("Z", " UTC");
    lastRecordEl.innerText = rel ? `${shortIso} (${rel})` : shortIso;
  } else {
    lastRecordEl.innerText = "Never";
  }

  const ingested = sensor.total_ingested ?? 0;
  const dups = sensor.total_duplicates_skipped ?? 0;
  const authNote = sensor.auth_configured ? "Auth Configured" : "Token Unset";
  countersEl.innerText = `${ingested} ingested · ${dups} duplicates · ${authNote}`;
}

async function refreshCurrentView() {
  return Promise.all([fetchStats(), fetchFlows()]);
}

async function scanLiveDataNow(button) {
  if (activeSource !== "live") return;

  if (button.id === "btn-scan-live-now") {
    button.disabled = true;
    button.innerText = "Starting 2-Minute Scan...";
    try {
      const started = await controlBuiltInSensor("scan");
      if (!started) return;
      document.getElementById("live-feed-message").innerText =
        started === "queued"
          ? "Two-minute scan request sent to the laptop agent. Keep this dashboard open while it starts."
          : "Two-minute Live scan started. It will stop automatically; use Stop Sensor to end it early.";
      logTerminal(
        started === "queued"
          ? "Two-minute scan request queued for the laptop agent."
          : "Two-minute Live scan started; it will stop automatically.",
        "info"
      );
    } finally {
      button.disabled = false;
      button.innerText = "Scan Live Now";
    }
    return;
  }

  const buttonLabel = "Refresh Live Feed";
  button.disabled = true;
  button.innerText = "Refreshing Live Feed...";
  try {
    const refreshed = await refreshCurrentView();
    if (refreshed.some(success => !success)) {
      throw new Error("Could not refresh the Live feed. Check the backend connection.");
    }

    const sensorText = document.getElementById("sensor-status-text").innerText;
    const scopeText = liveScope === "all" ? "all observed" : "external";
    document.getElementById("live-feed-message").innerText =
      `Live feed refreshed: ${currentFlows.length} ${scopeText} records shown. ${sensorText}. Capture unchanged.`;
    logTerminal(`Live feed refreshed: ${currentFlows.length} ${scopeText} connection records shown; sensor control unchanged.`, "info");
  } catch (err) {
    document.getElementById("live-feed-message").innerText = `Could not refresh Live feed: ${err.message}`;
    logTerminal(`Live feed refresh failed: ${err.message}`, "error");
  } finally {
    button.disabled = false;
    button.innerText = buttonLabel;
  }
}

async function fetchSensorControllerStatus() {
  const message = document.getElementById("sensor-control-message");
  if (isRemoteDashboard) {
    document.getElementById("remote-control-access").classList.remove("hidden");
    if (!dashboardControlToken) {
      setRemoteControlsEnabled(false);
      message.innerText = "Enter the dashboard control key to manage the host computer's sensor from this phone.";
      return;
    }
  }

  try {
    const response = await fetch("/api/sensor/controller", {
      headers: controlRequestHeaders()
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);
    remoteControlAuthorized = isRemoteDashboard;
    if (remoteControlAuthorized) {
      setRemoteControlsEnabled(true);
      document.getElementById("remote-control-key").value = "";
      sendDashboardPresence();
    }
    updateSensorControllerUI(data);
    if (remoteControlAuthorized) {
      document.getElementById("sensor-control-message").innerText =
        "Phone controls unlocked. This phone is paired until you close or reload this page.";
    }
  } catch (err) {
    if (isRemoteDashboard) {
      remoteControlAuthorized = false;
      setRemoteControlsEnabled(false);
      message.innerText = `Could not unlock remote controls: ${err.message}`;
    } else {
      message.innerText = `Built-in sensor unavailable: ${err.message}`;
      document.getElementById("btn-sensor-start").disabled = true;
    }
  }
}

function controlRequestHeaders(headers = {}) {
  const requestHeaders = { ...headers };
  if (isRemoteDashboard && dashboardControlToken) {
    requestHeaders["X-Dashboard-Control-Token"] = dashboardControlToken;
  }
  return requestHeaders;
}

function setRemoteControlsEnabled(enabled) {
  for (const id of ["btn-sensor-start", "btn-sensor-stop", "btn-scan-live-now", "btn-reset-live"]) {
    document.getElementById(id).disabled = !enabled;
  }
  document.getElementById("btn-unlock-remote-controls").innerText = enabled ? "Controls Unlocked" : "Unlock Controls";
}

async function unlockRemoteControls() {
  const input = document.getElementById("remote-control-key");
  dashboardControlToken = pairingKey || input.value.trim();
  if (!dashboardControlToken) {
    document.getElementById("sensor-control-message").innerText =
      "Enter the DASHBOARD_CONTROL_TOKEN configured in the hosted backend.";
    return;
  }
  await fetchSensorControllerStatus();
}

function extractPhoneControlKey(payload) {
  const scannedValue = String(payload || "").trim();
  if (/^[A-Za-z0-9_-]{16,128}$/.test(scannedValue)) return scannedValue;

  let scannedUrl;
  try {
    scannedUrl = new URL(scannedValue);
  } catch (_) {
    throw new Error("This QR code does not contain a phone control key.");
  }
  if (!["http:", "https:"].includes(scannedUrl.protocol)) {
    throw new Error("This QR code is not a valid dashboard pairing link.");
  }
  const key = new URLSearchParams(scannedUrl.hash.slice(1)).get("control_key") || "";
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(key)) {
    throw new Error("This QR code does not contain a valid phone control key.");
  }
  return key;
}

async function handlePhoneControlQrImage(event) {
  const fileInput = event.currentTarget;
  const scanStatus = document.getElementById("phone-control-qr-scan-status");
  const image = fileInput.files && fileInput.files[0];
  if (!image) return;

  scanStatus.innerText = "Reading QR code on this device…";
  try {
    if (!window.QrScanner) throw new Error("The QR scanner did not load. Refresh the dashboard and try again.");
    const imageUrl = URL.createObjectURL(image);
    let result;
    try {
      const source = new Image();
      source.src = imageUrl;
      await source.decode();
      if (!source.naturalWidth || !source.naturalHeight) throw new Error("The selected file is not a readable image.");
      const shortSide = Math.min(source.naturalWidth, source.naturalHeight);
      const scanRegions = [
        { x: 0, y: 0, width: source.naturalWidth, height: source.naturalHeight },
        ...[0.8, 0.6, 0.45].map((fraction) => {
          const side = shortSide * fraction;
          return {
            x: (source.naturalWidth - side) / 2,
            y: (source.naturalHeight - side) / 2,
            width: side,
            height: side
          };
        })
      ];
      let lastScanError;
      for (const region of scanRegions) {
        const scale = Math.min(1, 1800 / Math.max(region.width, region.height));
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.round(region.width * scale));
        canvas.height = Math.max(1, Math.round(region.height * scale));
        const context = canvas.getContext("2d");
        if (!context) throw new Error("This browser could not prepare the QR image.");
        context.fillStyle = "#fff";
        context.fillRect(0, 0, canvas.width, canvas.height);
        context.drawImage(
          source,
          region.x,
          region.y,
          region.width,
          region.height,
          0,
          0,
          canvas.width,
          canvas.height
        );
        try {
          result = await window.QrScanner.scanImage(canvas, { returnDetailedScanResult: true });
          break;
        } catch (err) {
          lastScanError = err;
          const reason = err && err.message ? err.message : String(err);
          if (!/no qr code found/i.test(reason)) throw err;
        }
      }
      if (!result) throw lastScanError || new Error("No QR code found");
    } finally {
      URL.revokeObjectURL(imageUrl);
    }
    const key = extractPhoneControlKey(result.data);
    document.getElementById("remote-control-key").value = key;
    scanStatus.innerText = "QR scanned and key filled. Tap Unlock Controls to connect.";
  } catch (err) {
    const reason = err && err.message ? err.message : String(err);
    scanStatus.innerText = /no qr code found/i.test(reason)
      ? "No QR detected yet. Center the full QR in the camera, move closer so it fills most of the frame, avoid glare, and scan again."
      : `Could not read phone control QR: ${reason}. Try capturing a clear image of the full QR code.`;
  } finally {
    fileInput.value = "";
  }
}

async function generatePhoneControlKey() {
  const button = document.getElementById("btn-generate-phone-control-key");
  const message = document.getElementById("phone-control-key-message");
  button.disabled = true;
  button.innerText = "Generating…";
  try {
    const response = await fetch("/api/sensor/control-key", { method: "POST" });
    const responseText = await response.text();
    let data = {};
    try {
      data = responseText ? JSON.parse(responseText) : {};
    } catch (_) {
      if (response.status === 404 || response.status === 405) {
        throw new Error("Restart the dashboard backend to enable phone-key generation.");
      }
      throw new Error(`The backend returned a non-JSON response (HTTP ${response.status}).`);
    }
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);
    const keyInput = document.getElementById("generated-phone-control-key");
    keyInput.value = data.control_key;
    pendingPhoneControlKey = data.control_key;
    document.getElementById("phone-control-qr-panel").classList.add("hidden");
    document.getElementById("phone-control-qr").removeAttribute("src");
    keyInput.classList.remove("hidden");
    document.getElementById("btn-copy-phone-control-key").classList.remove("hidden");
    document.getElementById("btn-show-phone-control-qr").classList.remove("hidden");
    document.getElementById("btn-show-phone-control-key-qr").classList.remove("hidden");
    message.innerText = "New key generated. It replaced the previous key; enter this one on your phone.";
    logTerminal("A new phone control key was generated; the previous key is no longer valid.", "info");
  } catch (err) {
    message.innerText = `Could not generate phone control key: ${err.message}`;
    logTerminal(`Phone control key generation failed: ${err.message}`, "error");
  } finally {
    button.disabled = false;
    button.innerText = "Generate New Key";
  }
}

async function showPhoneControlQr(qrType) {
  const buttonId = qrType === "key" ? "btn-show-phone-control-key-qr" : "btn-show-phone-control-qr";
  const button = document.getElementById(buttonId);
  const message = document.getElementById("phone-control-key-message");
  if (!pendingPhoneControlKey) {
    message.innerText = "Generate a new phone control key before showing its QR code.";
    return;
  }
  button.disabled = true;
  try {
    const response = await fetch("/api/sensor/control-key/qr", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ control_key: pendingPhoneControlKey, qr_type: qrType })
    });
    const responseText = await response.text();
    let data = {};
    try {
      data = responseText ? JSON.parse(responseText) : {};
    } catch (_) {
      if (response.status === 404 || response.status === 405) {
        throw new Error("Restart the dashboard backend to enable QR pairing.");
      }
      throw new Error(`The backend returned a non-JSON response (HTTP ${response.status}).`);
    }
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);
    document.getElementById("phone-control-qr").src = data.qr_data_url;
    document.getElementById("phone-control-qr-url").innerText = data.qr_type === "key"
      ? "Simple key QR for the phone dashboard's Scan QR button. It does not open a website when scanned by the camera app."
      : `Scan on the same Wi-Fi to open ${data.dashboard_url} and unlock controls.`;
    document.getElementById("phone-control-qr-panel").classList.remove("hidden");
    message.innerText = data.qr_type === "key"
      ? "Simple key QR generated locally. Use Scan QR on the phone dashboard; generating a new key invalidates this QR."
      : "Link QR generated locally. It contains the current key; generating a new key invalidates this QR.";
  } catch (err) {
    message.innerText = `Could not create phone pairing QR: ${err.message}`;
    logTerminal(`Phone pairing QR generation failed: ${err.message}`, "error");
  } finally {
    button.disabled = false;
  }
}

async function copyPhoneControlKey() {
  const keyInput = document.getElementById("generated-phone-control-key");
  const message = document.getElementById("phone-control-key-message");
  if (!keyInput.value) return;
  try {
    await navigator.clipboard.writeText(keyInput.value);
    message.innerText = "Phone control key copied. Paste it into the phone dashboard.";
  } catch (err) {
    keyInput.focus();
    keyInput.select();
    message.innerText = "Clipboard access is unavailable; the key is selected so you can copy it manually.";
  }
}

function updateSensorControllerUI(state) {
  const startButton = document.getElementById("btn-sensor-start");
  const stopButton = document.getElementById("btn-sensor-stop");
  const message = document.getElementById("sensor-control-message");
  const scanButton = document.getElementById("btn-scan-live-now");
  const supported = Boolean(state.supported);
  const authConfigured = Boolean(state.auth_configured);
  const running = Boolean(state.running);
  const commandPending = Boolean(state.command_pending);
  const agentOffline = isRemoteDashboard && state.agent_connected === false;
  const controlEnabled = !isRemoteDashboard || remoteControlAuthorized;
  const timedScanRunning = state.auto_stop_remaining_seconds != null;
  startButton.disabled = !controlEnabled || !supported || !authConfigured || running || commandPending;
  scanButton.disabled = !controlEnabled || !supported || !authConfigured || timedScanRunning || commandPending;
  stopButton.disabled = !controlEnabled || !running || commandPending;
  scanButton.innerText = timedScanRunning ? "Scan Running" : "Scan Live Now";
  stopButton.classList.toggle("hidden", !running);
  message.innerText = running
    ? state.healthy
      ? state.auto_stop_remaining_seconds != null
        ? `Timed scan running on ${state.interface}. Auto-stops in ${state.auto_stop_remaining_seconds}s.`
        : `Built-in sensor running on ${state.interface} (${state.sensor_id}). It stops automatically when all dashboard tabs close.`
      : "Built-in sensor is partially running; stop it before retrying."
    : state.message
      ? agentOffline
        ? state.message
        : `Built-in sensor: ${state.message}`
      : agentOffline
        ? "Start the laptop sensor agent on your computer, then keep it running while using this dashboard."
      : !authConfigured
        ? "Set ZEEK_INGEST_TOKEN in the backend environment, then restart the backend."
      : supported
        ? "Built-in WSL sensor ready. Start only on a network you are authorized to monitor."
        : "Built-in sensor requires the Windows backend with WSL and Zeek installed.";
}

async function controlBuiltInSensor(action) {
  const startButton = document.getElementById("btn-sensor-start");
  const stopButton = document.getElementById("btn-sensor-stop");
  const message = document.getElementById("sensor-control-message");
  startButton.disabled = true;
  stopButton.disabled = true;
  message.innerText = action === "stop"
    ? "Stopping built-in sensor…"
    : action === "scan"
      ? "Starting two-minute Zeek scan…"
      : "Starting Zeek and forwarder…";

  try {
    const response = await fetch("/api/sensor/control", {
      method: "POST",
      headers: controlRequestHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        action,
        interface: document.getElementById("zeek-interface").value.trim()
      })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);
    if (data.queued) {
      updateSensorControllerUI(data.sensor_controller);
      message.innerText = `${data.message} Keep this dashboard open until the laptop confirms it.`;
      await refreshCaptureHistory();
      logTerminal(`Built-in sensor ${action} request queued for the laptop agent.`, "info");
      return "queued";
    }
    updateSensorControllerUI(data.sensor_controller);
    if (action !== "stop") await refreshCurrentView();
    await refreshCaptureHistory();
    logTerminal(
      action === "stop"
        ? "Built-in Zeek sensor stopped."
        : action === "scan"
          ? `Two-minute Live scan started on ${data.sensor_controller.interface}.`
          : `Built-in Zeek sensor started on ${data.sensor_controller.interface}.`,
      "info"
    );
    return "started";
  } catch (err) {
    message.innerText = action === "scan"
      ? `Could not start timed Live scan: ${err.message}`
      : `Could not ${action} built-in sensor: ${err.message}`;
    startButton.disabled = false;
    stopButton.disabled = false;
    logTerminal(`Built-in sensor ${action} failed: ${err.message}`, "error");
    return false;
  }
}

async function refreshCaptureHistory() {
  const list = document.getElementById("recent-capture-list");
  if (!list) return;
  const refreshButton = document.getElementById("btn-refresh-capture-history");
  if (refreshButton) refreshButton.disabled = true;
  try {
    const response = await fetch("/api/captures");
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);
    if (!Array.isArray(data.captures) || data.captures.length === 0) {
      list.innerHTML = '<span class="telemetry-value">No built-in captures yet. Use Scan Live Now or Start Built-in Sensor.</span>';
      return;
    }

    list.replaceChildren();
    for (const capture of data.captures) {
      const item = document.createElement("article");
      item.className = "recent-capture-item";
      const details = document.createElement("div");
      details.className = "recent-capture-details";
      const title = document.createElement("strong");
      title.textContent = capture.kind || "Zeek capture";
      const summary = document.createElement("span");
      const started = capture.started_at_iso ? new Date(capture.started_at_iso).toLocaleString() : "Time unavailable";
      const state = capture.status === "RUNNING" ? "In progress" : capture.status === "INTERRUPTED" ? "Interrupted" : "Completed";
      const records = capture.records_truncated
        ? `${capture.records_seen} records (${capture.record_count} retained)`
        : `${capture.records_seen} records`;
      summary.textContent = `${started} · ${records} · ${state}`;
      details.append(title, summary);

      const reportButton = document.createElement("button");
      reportButton.type = "button";
      reportButton.className = "btn btn-secondary";
      reportButton.dataset.captureId = capture.id;
      reportButton.textContent = "Get Report";
      item.append(details, reportButton);
      list.appendChild(item);
    }
  } catch (err) {
    list.replaceChildren();
    const message = document.createElement("span");
    message.className = "telemetry-value";
    message.textContent = `Could not load recent captures: ${err.message}`;
    list.appendChild(message);
  } finally {
    if (refreshButton) refreshButton.disabled = false;
  }
}

async function downloadCaptureReport(captureId, button) {
  const originalText = button.textContent;
  button.disabled = true;
  button.textContent = "Preparing…";
  try {
    const response = await fetch(`/api/captures/${encodeURIComponent(captureId)}/report`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || `HTTP ${response.status}`);

    const reportHtml = buildReportHtml("live", data.flow_data, data.stats, data.capture);
    const blob = new Blob([reportHtml], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `metadata-anomaly-report-${data.capture.kind.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${data.capture.id.slice(0, 8)}.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    logTerminal(`Downloaded the ${data.capture.kind} report (${data.capture.records_seen} captured connection records).`, "info");
  } catch (err) {
    logTerminal(`Capture report download failed: ${err.message}`, "error");
    window.alert(`Could not prepare this capture report: ${err.message}`);
  } finally {
    button.disabled = false;
    button.textContent = originalText;
  }
}

async function fetchStats() {
  try {
    const scope = activeSource === "live" ? `&scope=${liveScope}` : "";
    const res = await fetch(`/api/stats?source=${encodeURIComponent(activeSource)}${scope}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    if (data.data_source && data.data_source !== activeSource) return false;

    document.getElementById("stat-total-flows").innerText = data.total_flows;
    document.getElementById("stat-anomaly-count").innerText = data.needs_review_count ?? data.anomaly_count;
    document.getElementById("stat-critical-count").innerText =
      (data.critical_threats || 0) + (data.high_threats || 0);
    document.getElementById("stat-bytes-mb").innerText = `${data.total_bytes_mb} MB`;

    updateSensorTelemetry(data.sensor);
    updateAttackChart(data.attack_breakdown);
    return true;
  } catch (err) {
    markBackendUnreachable(err.message);
    return false;
  }
}

async function fetchFlows() {
  try {
    const fetchLimit = activeSource === "live" ? 1000 : 150;
    const scope = activeSource === "live" ? `&scope=${liveScope}` : "";
    const res = await fetch(`/api/flows?source=${encodeURIComponent(activeSource)}&limit=${fetchLimit}${scope}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    if (data.data_source && data.data_source !== activeSource) return false;

    const fetchedFlows = data.flows || [];
    if (activeSource === "live") {
      if (Number.isFinite(data.non_external_count)) {
        latestExcludedNonExternalCount = data.non_external_count;
      } else if (liveScope === "external" && Number.isFinite(data.excluded_non_external_count)) {
        latestExcludedNonExternalCount = data.excluded_non_external_count;
      }
    }
    currentFlows = fetchedFlows.slice(0, 150);
    updateSensorTelemetry(data.sensor);
    updateEmptyBanner();
    updateLiveVisibilityNotice(currentFlows, latestExcludedNonExternalCount);
    updateLiveScopeButton();
    document.getElementById("live-local-warning").classList.toggle(
      "hidden",
      activeSource !== "live" || liveScope !== "all" || latestExcludedNonExternalCount === 0
    );
    if (activeSource === "live") recordNewLiveConnections(fetchedFlows);
    renderFlowTable();
    updateScoreChart();
    return true;
  } catch (err) {
    markBackendUnreachable(err.message);
    return false;
  }
}

function recordNewLiveConnections(flows) {
  const unseen = [];
  for (const flow of flows) {
    const id = flow.flow_id;
    if (!id || monitoredFlowIds.has(id)) continue;
    monitoredFlowIds.add(id);
    if (monitoredFlowIds.size > 2000) {
      monitoredFlowIds.delete(monitoredFlowIds.values().next().value);
    }
    unseen.push(flow);
  }

  const shown = unseen.slice(0, 10);
  for (const flow of shown) {
    const source = `${flow.src_ip || "?"}${flow.src_port !== null && flow.src_port !== undefined ? `:${flow.src_port}` : ""}`;
    const destination = `${flow.dst_ip || "?"}${flow.dst_port !== null && flow.dst_port !== undefined ? `:${flow.dst_port}` : ""}`;
    const site = flow.site_hostname || "hostname not observed";
    const encryption = flow.encryption_status === "encrypted"
      ? "encrypted observed"
      : flow.encryption_status === "cleartext"
        ? "cleartext HTTP observed"
        : "encryption unknown";
    logTerminal(
      `CAPTURED CONNECTION ${flow.flow_id}: ${source} -> ${destination} | ${site} | ${encryption}`,
      "info",
      "captured-flow-event"
    );
  }
  if (unseen.length > shown.length) {
    logTerminal(
      `${unseen.length - shown.length} additional new connection records received; details are in the connection table.`,
      "info",
      "captured-flow-event"
    );
  }
}

async function resetLiveReport() {
  if (activeSource !== "live") return;
  const confirmed = window.confirm(
    "Clear the current Live Zeek records and reset report totals, charts, and the captured-connection list? This will not stop the sensor, remove saved Recent Activity captures, or delete reports you already downloaded."
  );
  if (!confirmed) return;

  const button = document.getElementById("btn-reset-live");
  button.disabled = true;
  try {
    const response = await fetch("/api/live/reset", {
      method: "POST",
      headers: controlRequestHeaders()
    });
    const responseText = await response.text();
    let data = {};
    try {
      data = responseText ? JSON.parse(responseText) : {};
    } catch (_) {
      if (response.status === 404) {
        throw new Error("This backend is still running an older version without the reset API. Stop and restart the project backend, then refresh this page.");
      }
      throw new Error(`The backend returned a non-JSON response (HTTP ${response.status}). Restart the backend and try again.`);
    }
    if (!response.ok) {
      throw new Error(data.message || `Reset request failed (HTTP ${response.status}).`);
    }

    currentFlows = [];
    monitoredFlowIds.clear();
    document.querySelectorAll(".captured-flow-event").forEach(line => line.remove());
    if (scoreChart) {
      scoreChart.data.datasets.forEach(dataset => { dataset.data = []; });
      scoreChart.update();
    }
    if (attackChart) {
      attackChart.data.labels = ["No Flagged Alerts"];
      attackChart.data.datasets[0].data = [1];
      attackChart.data.datasets[0].backgroundColor = ["#334155"];
      attackChart.update();
    }
    updateEmptyBanner();
    renderFlowTable();
    await refreshCurrentView();
    logTerminal("Live report reset. The sensor is still running; new Zeek connections will appear here.", "warning");
  } catch (err) {
    logTerminal(`Live report reset failed: ${err.message}`, "error");
    window.alert(`Could not reset the live report: ${err.message}`);
  } finally {
    button.disabled = false;
  }
}

function markBackendUnreachable(msg) {
  const dot = document.getElementById("sensor-dot");
  const statusText = document.getElementById("sensor-status-text");
  if (dot && statusText) {
    dot.className = "status-dot status-disconnected";
    statusText.innerText = "Backend Unreachable (preserving view)";
  }
  logTerminal(`Backend request failed (${msg}). Preserving cached dashboard view.`, "warning");
}

async function handleGenerate() {
  const count = parseInt(document.getElementById("num-flows-input").value, 10) || 80;
  const ratio = parseFloat(document.getElementById("anomaly-ratio-input").value) || 0.25;

  logTerminal(`Generating ${count} synthetic sample flows (${Math.round(ratio * 100)}% anomaly ratio)...`, "info");

  try {
    const res = await fetch("/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ num_flows: count, anomaly_ratio: ratio })
    });
    const data = await res.json();
    if (activeSource === "sample") {
      currentFlows = data.flows || [];
      await fetchStats();
      renderFlowTable();
      updateScoreChart();
    }
    logTerminal(`Generated ${currentFlows.length} sample flows.`, "info");
  } catch (err) {
    logTerminal(`Sample generation error: ${err.message}`, "error");
  }
}

async function handleGenerateReport() {
  const source = activeSource;
  const button = document.getElementById("btn-generate-report");
  button.disabled = true;
  button.innerText = "Preparing Report...";

  try {
    const scope = source === "live" ? `&scope=${liveScope}` : "";
    const [flowsResponse, statsResponse] = await Promise.all([
      fetch(`/api/flows?source=${encodeURIComponent(source)}&limit=1000${scope}`),
      fetch(`/api/stats?source=${encodeURIComponent(source)}${scope}`)
    ]);
    if (!flowsResponse.ok) throw new Error(`Flow request failed (HTTP ${flowsResponse.status})`);
    if (!statsResponse.ok) throw new Error(`Stats request failed (HTTP ${statsResponse.status})`);

    const [flowData, stats] = await Promise.all([flowsResponse.json(), statsResponse.json()]);
    if (flowData.data_source !== source || stats.data_source !== source) {
      throw new Error("The selected data source changed while preparing the report. Try again.");
    }

    const reportHtml = buildReportHtml(source, flowData, stats);
    const blob = new Blob([reportHtml], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    link.href = url;
    link.download = `metadata-anomaly-report-${source}-${stamp}.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    logTerminal(`Generated ${source.toUpperCase()} metadata report (${flowData.total_in_session ?? flowData.count ?? 0} connections).`, "info");
  } catch (err) {
    logTerminal(`Report generation failed: ${err.message}`, "error");
    window.alert(`Could not generate the report: ${err.message}`);
  } finally {
    button.disabled = false;
    button.innerText = "Generate Report";
  }
}

function buildReportHtml(source, flowData, stats, capture = null) {
  const sensor = flowData.sensor || stats.sensor || {};
  const flows = Array.isArray(flowData.flows) ? flowData.flows : [];
  const generatedAt = new Date().toISOString();
  const sourceLabel = source === "live" ? "Live Zeek metadata" : "Sample synthetic data";
  const scopeLabel = source === "live"
    ? (flowData.scope === "all" ? "All observed records (includes local/private)" : "External unicast only")
    : "Sample dataset";
  const reportRows = flows.map(flow => {
    const endpoint = `${flow.src_ip || "?"}${flow.src_port !== null && flow.src_port !== undefined ? `:${flow.src_port}` : ""} → ${flow.dst_ip || "?"}${flow.dst_port !== null && flow.dst_port !== undefined ? `:${flow.dst_port}` : ""}`;
    const site = flow.site_hostname || "Hostname not observed";
    const activity = flow.activity_summary || "No application activity details available.";
    const encryptionLabel = flow.encryption_status === "encrypted"
      ? "Encrypted (observed)"
      : flow.encryption_status === "cleartext"
        ? "Cleartext HTTP observed"
        : "Unknown";
    const reasons = Array.isArray(flow.explanations) && flow.explanations.length
      ? flow.explanations.map(reason => `<li>${escapeHtml(reason)}</li>`).join("")
      : "<li>No rule explanation recorded.</li>";
    const status = flow.review_label || (flow.is_anomaly ? "Needs Review" : "Normal");
    return `<tr>
      <td>${escapeHtml(flow.timestamp_iso || "--")}</td>
      <td>${escapeHtml(endpoint)}</td>
      <td>${escapeHtml(site)}<br><small>${escapeHtml(activity)}</small></td>
      <td>${escapeHtml(encryptionLabel)}</td>
      <td>${escapeHtml(flow.network_scope || "Not classified")}</td>
      <td>${escapeHtml(flow.protocol || "Unknown")}</td>
      <td>${escapeHtml(formatDuration(flow.duration))}</td>
      <td>${escapeHtml(formatBytes(flow.bytes_sent))} / ${escapeHtml(formatBytes(flow.bytes_recv))}</td>
      <td>${escapeHtml(status)}${flow.is_anomaly ? " (not a confirmed attack)" : ""}</td>
      <td>${escapeHtml(flow.risk_level || "LOW")}</td>
      <td><ul>${reasons}</ul></td>
    </tr>`;
  }).join("");
  const ruleBreakdown = Object.entries(stats.attack_breakdown || {})
    .map(([name, count]) => `<li>${escapeHtml(name)}: ${escapeHtml(count)}</li>`)
    .join("") || "<li>No flagged rules.</li>";
  const lastRecord = sensor.last_record_received_iso || "Never";
  const emptyLiveMessage = flowData.scope === "all"
    ? "No Live connection records have been received yet."
    : "No externally routable unicast connections were observed. Local, link-local, and multicast network-control records are excluded; use a sensor with visibility of the external connections being demonstrated.";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Metadata Anomaly Report - ${escapeHtml(sourceLabel)}</title>
  <style>
    body{font:14px/1.5 Arial,sans-serif;color:#172033;max-width:1400px;margin:2rem auto;padding:0 1rem}
    h1,h2{color:#0f3656} .meta,.summary{display:flex;flex-wrap:wrap;gap:1rem}
    .card{border:1px solid #cbd5e1;border-radius:6px;padding:.8rem 1rem;min-width:150px}
    table{width:100%;border-collapse:collapse;margin-top:1rem;font-size:12px}
    th,td{border:1px solid #cbd5e1;padding:.45rem;text-align:left;vertical-align:top}
    th{background:#e8eef5} ul{margin:.1rem 0;padding-left:1.2rem}
    .notice{background:#fff7ed;border-left:4px solid #f97316;padding:.8rem}
    .actions{margin:1rem 0} button{padding:.55rem 1rem;cursor:pointer}
    @media print{.actions{display:none}body{margin:0;max-width:none;padding:0}.card{break-inside:avoid}tr{break-inside:avoid}}
  </style>
</head>
<body>
  <div class="actions"><button onclick="window.print()">Print / Save as PDF</button></div>
  <h1>Encrypted Traffic Metadata Anomaly Report</h1>
  <div class="meta">
    <p><strong>Data source:</strong> ${escapeHtml(sourceLabel)}</p>
    <p><strong>Network scope:</strong> ${escapeHtml(scopeLabel)}</p>
    <p><strong>Generated (UTC):</strong> ${escapeHtml(generatedAt)}</p>
    <p><strong>Sensor:</strong> ${escapeHtml(sensor.sensor_id || "N/A")}</p>
    <p><strong>Sensor status:</strong> ${escapeHtml(sensor.label || sensor.status || "N/A")}</p>
    <p><strong>Last record received:</strong> ${escapeHtml(lastRecord)}</p>
    ${capture ? `<p><strong>Capture:</strong> ${escapeHtml(capture.kind)} (${escapeHtml(capture.status)})</p>
    <p><strong>Capture started (UTC):</strong> ${escapeHtml(capture.started_at_iso || "N/A")}</p>
    <p><strong>Capture finished (UTC):</strong> ${escapeHtml(capture.finished_at_iso || "Still running")}</p>
    <p><strong>Sensor interface:</strong> ${escapeHtml(capture.interface || "N/A")}</p>
    ${capture.records_truncated ? `<p><strong>Retention:</strong> ${escapeHtml(capture.record_count)} of ${escapeHtml(capture.records_seen)} records are retained; older records were omitted from this report.</p>` : ""}` : ""}
  </div>
  <p class="notice"><strong>Privacy and interpretation:</strong> This report contains connection metadata only; it does not include packet payloads or decrypted content. “Needs Review” means a rule/baseline deviation was observed and is not confirmation of an attack.</p>
  <h2>Summary</h2>
  <div class="summary">
    <div class="card"><strong>Connections</strong><br>${escapeHtml(stats.total_flows ?? 0)}</div>
    <div class="card"><strong>Needs Review</strong><br>${escapeHtml(stats.needs_review_count ?? stats.anomaly_count ?? 0)}</div>
    <div class="card"><strong>High / Critical</strong><br>${escapeHtml((stats.high_threats || 0) + (stats.critical_threats || 0))}</div>
    <div class="card"><strong>Metadata volume</strong><br>${escapeHtml(stats.total_bytes_mb ?? 0)} MB</div>
    <div class="card"><strong>Report records</strong><br>${escapeHtml(flows.length)} of ${escapeHtml(flowData.total_in_session ?? flows.length)} available</div>
  </div>
  <h2>Flagged Rule Breakdown</h2>
  <ul>${ruleBreakdown}</ul>
  <h2>Connection Findings</h2>
  <table>
    <thead><tr><th>Timestamp</th><th>Source → Destination</th><th>Site / hostname</th><th>Encryption</th><th>Network scope</th><th>Protocol</th><th>Connection duration</th><th>Bytes sent / received</th><th>Review status</th><th>Priority</th><th>Why evaluated / flagged</th></tr></thead>
    <tbody>${reportRows || `<tr><td colspan="11">${source === "live"
      ? emptyLiveMessage
      : "No sample records are available."}</td></tr>`}</tbody>
  </table>
</body>
</html>`;
}

function renderFlowTable() {
  const tbody = document.getElementById("flow-table-body");
  const riskFilter = document.getElementById("filter-risk").value;
  const reviewFilter = document.getElementById("filter-review").value;
  tbody.innerHTML = "";

  const filtered = currentFlows.filter(f => {
    if (riskFilter !== "ALL" && f.risk_level !== riskFilter) return false;
    if (reviewFilter === "NEEDS_REVIEW" && !f.is_anomaly) return false;
    if (reviewFilter === "NORMAL" && f.is_anomaly) return false;
    return true;
  });

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const msg =
      activeSource === "live" && currentFlows.length === 0
        ? latestExcludedNonExternalCount > 0
          ? `Zeek received ${latestExcludedNonExternalCount} local/private connection record(s), hidden by the external-only Live filter. Use a sensor that can observe the websites' external traffic.`
          : "No external Zeek connection metadata is available yet. The Live feed excludes local/private connections; the sensor must observe a globally routable endpoint."
        : "No connections match the active filters.";
    tr.innerHTML = `<td colspan="11" class="empty-state-cell">${escapeHtml(msg)}</td>`;
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach(f => {
    const tr = document.createElement("tr");
    tr.className = "flow-row";
    tr.style.cursor = "pointer";

    let riskBadgeClass = "badge-low";
    if (f.risk_level === "CRITICAL") riskBadgeClass = "badge-critical";
    else if (f.risk_level === "HIGH") riskBadgeClass = "badge-high";
    else if (f.risk_level === "MEDIUM") riskBadgeClass = "badge-medium";

    const reviewBadgeClass = f.is_anomaly ? "badge-review" : "badge-normal";
    const reviewLabel = f.review_label || (f.is_anomaly ? "Needs Review" : "Normal");

    const srcEndpoint = `${f.src_ip || "?"}${f.src_port !== null && f.src_port !== undefined ? `:${f.src_port}` : ""}`;
    const dstEndpoint = `${f.dst_ip || "?"}${f.dst_port !== null && f.dst_port !== undefined ? `:${f.dst_port}` : ""}`;
    const site = f.site_hostname
      ? `<div style="font-size:0.75rem; color:var(--primary-cyan);"><strong>Site:</strong> ${escapeHtml(f.site_hostname)}${f.site_source ? ` <span style="color:var(--text-muted);">(${escapeHtml(f.site_source)})</span>` : ""}</div>`
      : `<div style="font-size:0.75rem; color:var(--text-muted);">Site hostname not observed</div>`;
    const activity = f.activity_summary
      ? `<div style="font-size:0.7rem; color:var(--text-muted);">${escapeHtml(f.activity_summary)}</div>`
      : "";
    const encryptionLabel = f.encryption_status === "encrypted"
      ? "Encrypted (observed)"
      : f.encryption_status === "cleartext"
        ? "Cleartext HTTP observed"
        : "Encryption unknown";
    const encryptionBadgeClass = f.encryption_status === "encrypted"
      ? "badge-normal"
      : f.encryption_status === "cleartext"
        ? "badge-review"
        : "badge-medium";
    const stateBadge = f.conn_state ? ` <span class="mono" style="color:var(--text-muted);">(${escapeHtml(f.conn_state)})</span>` : "";

    const timeStr = f.timestamp_iso
      ? formatShortTime(f.timestamp_iso)
      : (f.timestamp ? new Date(Number(f.timestamp) * 1000).toISOString().substring(11, 19) + " UTC" : "--");
    const durationStr = formatDuration(f.duration);
    const bytesStr = f.bytes_observed === false
      ? "N/A"
      : `${formatBytes(f.bytes_sent)} / ${formatBytes(f.bytes_recv)}`;

    const flagsStr = (f.flags && f.flags.length) ? f.flags.join(", ") : "NORMAL";
    const primaryReason = (f.explanations && f.explanations.length) ? f.explanations[0] : "";

    tr.innerHTML = `
      <td class="mono">${escapeHtml(timeStr)}</td>
      <td class="mono">${escapeHtml(String(f.flow_id || "").substring(0, 14))}</td>
      <td class="mono">${escapeHtml(srcEndpoint)} &rarr; ${escapeHtml(dstEndpoint)}</td>
      <td>${site}<span class="badge ${encryptionBadgeClass}" style="margin-top:0.2rem;">${escapeHtml(encryptionLabel)}</span>${activity}</td>
      <td><span class="badge ${f.network_scope === "external unicast" ? "badge-normal" : "badge-medium"}">${escapeHtml(f.network_scope || "Not classified")}</span></td>
      <td>${escapeHtml(f.protocol || "UNKNOWN")}${stateBadge}</td>
      <td class="mono">${escapeHtml(durationStr)}</td>
      <td class="mono">${escapeHtml(bytesStr)}</td>
      <td class="mono">${Number(f.anomaly_score || 0).toFixed(2)}</td>
      <td>
        <span class="badge ${reviewBadgeClass}">${escapeHtml(reviewLabel)}</span>
        <span class="badge ${riskBadgeClass}" style="margin-left:0.25rem;">${escapeHtml(f.risk_level || "LOW")}</span>
      </td>
      <td style="max-width:320px;">
        <div class="mono" style="font-size:0.75rem; color:${f.is_anomaly ? "#fdba74" : "var(--text-muted)"};">${escapeHtml(flagsStr)}</div>
        <div style="font-size:0.75rem; color:var(--text-muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(primaryReason)}">${escapeHtml(primaryReason)}</div>
      </td>
    `;

    tr.addEventListener("click", () => showFlowDetails(f));
    tbody.appendChild(tr);
  });
}

function initCharts() {
  const ctxScore = document.getElementById("chart-score").getContext("2d");
  scoreChart = new Chart(ctxScore, {
    type: "scatter",
    data: {
      datasets: [
        { label: "Baseline Normal", data: [], backgroundColor: "#10b981", pointRadius: 5 },
        { label: "Needs Review", data: [], backgroundColor: "#f97316", pointRadius: 7 }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: {
          title: { display: true, text: "Log10(Total Bytes + 1)", color: "#9ca3af" },
          grid: { color: "rgba(255,255,255,0.05)" }
        },
        y: {
          title: { display: true, text: "Anomaly Score", color: "#9ca3af" },
          min: 0,
          max: 1,
          grid: { color: "rgba(255,255,255,0.05)" }
        }
      },
      plugins: { legend: { labels: { color: "#f3f4f6" } } }
    }
  });

  const ctxAttack = document.getElementById("chart-attack").getContext("2d");
  attackChart = new Chart(ctxAttack, {
    type: "doughnut",
    data: {
      labels: ["No Flagged Alerts"],
      datasets: [{
        data: [1],
        backgroundColor: ["#334155"]
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom", labels: { color: "#f3f4f6" } } }
    }
  });
}

function updateScoreChart() {
  if (!scoreChart) return;
  const normalPts = [];
  const reviewPts = [];

  currentFlows.forEach(f => {
    const bytes = Number(f.total_bytes || 0);
    const xVal = Number(Math.log10(Math.max(0, bytes) + 1).toFixed(3));
    const pt = { x: xVal, y: Number(f.anomaly_score || 0) };
    if (f.is_anomaly) reviewPts.push(pt);
    else normalPts.push(pt);
  });

  scoreChart.data.datasets[0].data = normalPts;
  scoreChart.data.datasets[1].data = reviewPts;
  scoreChart.update();
}

function updateAttackChart(breakdown) {
  if (!attackChart) return;
  const entries = breakdown ? Object.entries(breakdown) : [];
  if (entries.length === 0) {
    attackChart.data.labels = ["No Flagged Alerts"];
    attackChart.data.datasets[0].data = [1];
    attackChart.data.datasets[0].backgroundColor = ["#334155"];
    attackChart.update();
    return;
  }

  const palette = ["#f97316", "#ef4444", "#8b5cf6", "#06b6d4", "#eab308", "#ec4899", "#3b82f6"];
  attackChart.data.labels = entries.map(([k]) => k);
  attackChart.data.datasets[0].data = entries.map(([, v]) => v);
  attackChart.data.datasets[0].backgroundColor = entries.map((_, i) => palette[i % palette.length]);
  attackChart.update();
}

function toggleSampleStreaming() {
  const btn = document.getElementById("btn-stream-toggle");
  if (sampleStreamInterval) {
    clearInterval(sampleStreamInterval);
    sampleStreamInterval = null;
    btn.innerText = "⚡ Start Sample Stream";
    btn.className = "btn btn-secondary";
    logTerminal("Sample stream simulation paused.", "warning");
  } else {
    btn.innerText = "⏸ Pause Sample Stream";
    btn.className = "btn btn-danger";
    logTerminal("Sample stream simulation active (synthetic data).", "info");

    sampleStreamInterval = setInterval(async () => {
      if (activeSource !== "sample") return;
      const types = ["c2_beaconing", "benign_web", "data_exfiltration", "benign_video"];
      const chosen = types[Math.floor(Math.random() * types.length)];

      try {
        const res = await fetch("/api/simulate_stream", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ traffic_type: chosen })
        });
        const data = await res.json();
        const flow = data.flow;
        currentFlows.unshift(flow);
        renderFlowTable();
        updateScoreChart();

        if (flow.is_anomaly) {
          logTerminal(`SAMPLE ALERT [Needs Review / ${flow.risk_level}] ${flow.flow_id} - ${flow.explanations?.[0] || ""}`, "error");
        } else {
          logTerminal(`Sample flow normal: ${flow.flow_id}`, "info");
        }
      } catch (err) {
        logTerminal(`Sample stream error: ${err.message}`, "error");
      }
    }, 2500);
  }
}

function handlePollRateChange(e) {
  livePollMs = parseInt(e.target.value, 10) || 0;
  restartLivePollingLoop();
  logTerminal(
    livePollMs > 0 ? `Live polling set to every ${livePollMs / 1000}s.` : "Live polling paused.",
    livePollMs > 0 ? "info" : "warning"
  );
}

function restartLivePollingLoop() {
  if (livePollInterval) clearInterval(livePollInterval);
  if (livePollMs <= 0) return;

  livePollInterval = setInterval(async () => {
    if (activeSource === "live") {
      await Promise.all([refreshCurrentView(), fetchSensorControllerStatus()]);
    } else {
      try {
        const res = await fetch("/api/sensor/status");
        if (res.ok) {
          updateSensorTelemetry(await res.json());
        }
        await fetchSensorControllerStatus();
      } catch (_) {
        // Ignore transient status poll errors while in Sample mode
      }
    }
  }, livePollMs);
}

function showFlowDetails(flow) {
  const modal = document.getElementById("modal-overlay");
  const details = document.getElementById("modal-details");

  const explanations = (flow.explanations || [])
    .map(e => `<li style="margin-bottom:0.35rem;">${escapeHtml(e)}</li>`)
    .join("");

  const reviewBadgeClass = flow.is_anomaly ? "badge-review" : "badge-normal";
  const reviewLabel = flow.review_label || (flow.is_anomaly ? "Needs Review" : "Normal");

  const srcStr = `${flow.src_ip || "N/A"}:${flow.src_port ?? "N/A"}`;
  const dstStr = `${flow.dst_ip || "N/A"}:${flow.dst_port ?? "N/A"}`;
  const encryptionLabel = flow.encryption_status === "encrypted"
    ? "Encrypted (TLS/SSH observed)"
    : flow.encryption_status === "cleartext"
      ? "Cleartext HTTP observed"
      : "Unknown from available metadata";
  const missingList = (flow.missing_fields && flow.missing_fields.length)
    ? `<p style="font-size:0.8rem; color:#fde047; margin-top:0.5rem;"><strong>Missing optional Zeek fields:</strong> <span class="mono">${escapeHtml(flow.missing_fields.join(", "))}</span></p>`
    : "";

  details.innerHTML = `
    <h2 style="margin-bottom:0.5rem; font-family:var(--font-heading);">
      Connection Metadata: <span class="mono" style="color:var(--primary-cyan);">${escapeHtml(flow.flow_id)}</span>
    </h2>
    <p style="font-size:0.8rem; color:var(--text-muted); margin-bottom:1.25rem;">
      Source: <strong>${escapeHtml((flow.data_source || activeSource).toUpperCase())}</strong>
      ${flow.timestamp_iso ? ` • Timestamp: <span class="mono">${escapeHtml(flow.timestamp_iso)}</span>` : ""}
      ${flow.sensor_id ? ` • Sensor: <span class="mono">${escapeHtml(flow.sensor_id)}</span>` : ""}
    </p>

    <div style="display:grid; grid-template-columns:1fr 1fr; gap:1rem; margin-bottom:1.5rem;">
      <div style="background:rgba(255,255,255,0.03); padding:1rem; border-radius:8px;">
        <h4 style="color:var(--text-muted); font-size:0.8rem; margin-bottom:0.5rem;">CONNECTION METADATA (NO PAYLOADS)</h4>
        <p class="mono"><strong>Source:</strong> ${escapeHtml(srcStr)}</p>
        <p class="mono"><strong>Destination:</strong> ${escapeHtml(dstStr)}</p>
        <p><strong>Network scope:</strong> ${escapeHtml(flow.network_scope || "Not classified")}</p>
        <p style="font-size:0.8rem; color:var(--text-muted);">Source IP identifies the observed network endpoint, not a person.</p>
        <p><strong>Website / Host:</strong> ${escapeHtml(flow.site_hostname || "Not observed")}${flow.site_source ? ` <span style="color:var(--text-muted);">(${escapeHtml(flow.site_source)})</span>` : ""}</p>
        <p><strong>Encryption:</strong> ${escapeHtml(encryptionLabel)}</p>
        <p><strong>Visible activity:</strong> ${escapeHtml(flow.activity_summary || "Not enough connection metadata to determine.")}</p>
        ${flow.encryption_status === "encrypted" ? `<p style="font-size:0.8rem; color:var(--text-muted);">Encrypted website content and page actions are not visible to this metadata-only dashboard.</p>` : ""}
        ${flow.encryption_status === "cleartext" ? `<p style="font-size:0.8rem; color:var(--text-muted);">Cleartext HTTP was observed. Only host, method, and status are shown; request paths and message bodies are not retained.</p>` : ""}
        <p><strong>Protocol / Service:</strong> ${escapeHtml(flow.protocol || "UNKNOWN")} ${flow.conn_state ? `(state: ${escapeHtml(flow.conn_state)})` : ""}</p>
        <p><strong>Connection duration:</strong> ${escapeHtml(formatDuration(flow.duration))} <span style="font-size:0.8rem; color:var(--text-muted);">(not total time spent viewing the site)</span></p>
        <p><strong>Bytes (Sent / Recv):</strong> ${escapeHtml(formatBytes(flow.bytes_sent))} / ${escapeHtml(formatBytes(flow.bytes_recv))}</p>
        <p><strong>Packets:</strong> ${flow.total_packets ?? "N/A"}</p>
        ${flow.sni ? `<p class="mono"><strong>TLS server name:</strong> ${escapeHtml(flow.sni)}</p>` : ""}
        ${flow.ja3_hash ? `<p class="mono"><strong>JA3:</strong> ${escapeHtml(flow.ja3_hash)}</p>` : ""}
        ${missingList}
      </div>
      <div style="background:rgba(255,255,255,0.03); padding:1rem; border-radius:8px;">
        <h4 style="color:var(--text-muted); font-size:0.8rem; margin-bottom:0.5rem;">EXPLAINABLE ANOMALY EVALUATION</h4>
        <p style="margin-bottom:0.4rem;">
          <strong>Status:</strong>
          <span class="badge ${reviewBadgeClass}">${escapeHtml(reviewLabel)}</span>
        </p>
        <p style="font-size:0.75rem; color:var(--text-muted); margin-bottom:0.6rem;">
          Flagged entries indicate rule or baseline deviations requiring analyst review — not confirmed attacks.
        </p>
        <p><strong>Score:</strong> <span style="color:${flow.is_anomaly ? "#fdba74" : "#6ee7b7"}; font-weight:bold;">${Number(flow.anomaly_score || 0).toFixed(4)}</span></p>
        <p><strong>Severity Tier:</strong> ${escapeHtml(flow.risk_level || "LOW")}</p>
        <p class="mono" style="margin-top:0.4rem;"><strong>Flags:</strong> ${escapeHtml((flow.flags || []).join(", ") || "NONE")}</p>
      </div>
    </div>

    <h3 style="font-size:0.95rem; margin-bottom:0.5rem; color:var(--primary-cyan);">Why This Connection Was Flagged / Evaluated:</h3>
    <ul style="padding-left:1.2rem; color:var(--text-main); font-size:0.875rem;">
      ${explanations || "<li>No explanation recorded.</li>"}
    </ul>
  `;

  modal.classList.add("active");
}

function closeModal() {
  document.getElementById("modal-overlay").classList.remove("active");
}
