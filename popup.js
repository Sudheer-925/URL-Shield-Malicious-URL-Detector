// popup.js
const API_BASE = "http://localhost:8000";

const card        = document.getElementById("status-card");
const label       = document.getElementById("status-label");
const icon        = document.getElementById("status-icon");
const text        = document.getElementById("status-text");
const urlDiv      = document.getElementById("status-url");
const probWrap    = document.getElementById("prob-wrap");
const probPct     = document.getElementById("prob-pct");
const probFill    = document.getElementById("prob-fill");
const confBadge   = document.getElementById("confidence-badge");
const checkBtn    = document.getElementById("check-btn");

function renderResult(result, url) {
  const isEvil = result.label === "malicious";

  card.className  = `status-card ${result.label}`;
  label.className = `status-label ${result.label}`;
  icon.textContent = isEvil ? "⚠️" : "✓";
  text.textContent = isEvil ? "Malicious URL detected!" : "This URL looks safe";
  urlDiv.textContent = url.length > 60 ? url.slice(0, 57) + "…" : url;

  // Probability bar
  const pct = Math.round(result.probability * 100);
  probWrap.style.display = "block";
  probPct.textContent    = `${pct}%`;
  probFill.style.width   = `${pct}%`;
  probFill.className     = `prob-fill ${result.label}`;

  // Confidence badge
  confBadge.textContent = `${result.confidence} confidence`;
  confBadge.className   = `confidence-badge confidence-${result.confidence}`;
}

function setLoading(on) {
  checkBtn.disabled    = on;
  checkBtn.innerHTML   = on ? '<span class="spinner"></span> Checking…' : "Check current URL";
}

async function checkCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) return;

  const url = tab.url;
  if (!url.startsWith("http")) {
    text.textContent   = "Not a web page";
    icon.textContent   = "—";
    urlDiv.textContent = url;
    return;
  }

  setLoading(true);
  try {
    // Check if we already have a cached result from background.js
    const stored = await chrome.storage.session.get(String(tab.id));
    if (stored[tab.id]) {
      renderResult(stored[tab.id], url);
    } else {
      const res    = await fetch(`${API_BASE}/predict`, {
        method : "POST",
        headers: { "Content-Type": "application/json" },
        body   : JSON.stringify({ url }),
      });
      const result = await res.json();
      renderResult(result, url);
    }
  } catch {
    text.textContent   = "API unreachable — is the server running?";
    icon.textContent   = "✗";
    urlDiv.textContent = "Make sure `uvicorn main:app` is running on port 8000";
  } finally {
    setLoading(false);
  }
}

checkBtn.addEventListener("click", checkCurrentTab);
checkCurrentTab();
