// background.js — Service Worker
// Intercepts tab navigations and checks URLs against the local ML API

const API_BASE = "http://localhost:8000";
const CACHE    = {};  // Simple in-memory cache: url -> result

chrome.webNavigation.onCommitted.addListener(async ({ tabId, url, frameId }) => {
  // Only check main frame navigations to http/https
  if (frameId !== 0) return;
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;

  const result = await checkURL(url);
  if (!result) return;

  // Store result for popup
  chrome.storage.session.set({ [tabId]: result });

  // Update badge color
  if (result.label === "malicious") {
    chrome.action.setBadgeText({ text: "!", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#DC2626", tabId });

    // Show a notification for high-confidence threats
    if (result.confidence === "high") {
      chrome.notifications.create(`threat-${tabId}`, {
        type    : "basic",
        iconUrl : "icons/icon48.png",
        title   : "⚠️ Malicious URL Detected",
        message : `This site looks dangerous.\n${url.slice(0, 80)}`,
        priority: 2,
      });
    }
  } else {
    chrome.action.setBadgeText({ text: "", tabId });
  }
});

async function checkURL(url) {
  if (CACHE[url]) return CACHE[url];
  try {
    const response = await fetch(`${API_BASE}/predict`, {
      method : "POST",
      headers: { "Content-Type": "application/json" },
      body   : JSON.stringify({ url }),
    });
    if (!response.ok) return null;
    const data = CACHE[url] = await response.json();
    return data;
  } catch {
    // API unreachable — fail silently, don't block navigation
    return null;
  }
}

// Clear cache periodically (every 10 minutes)
setInterval(() => { Object.keys(CACHE).forEach(k => delete CACHE[k]); }, 600_000);
