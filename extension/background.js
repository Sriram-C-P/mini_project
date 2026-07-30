const API_BASE = "http://localhost:5000";
const BLOCKED_PAGE = chrome.runtime.getURL("blocked.html");
const whitelistedDomains = new Set();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "WHITELIST_DOMAIN" && message.domain) {
    whitelistedDomains.add(message.domain);
    sendResponse({ status: "ok" });
  }
});

function sanitizeUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`;
  } catch (_) {
    return rawUrl;
  }
}

function shouldSkip(url) {
  if (!url) return true;
  const skipProtocols = ["chrome:", "about:", "chrome-extension:", "file:"];
  if (skipProtocols.some(proto => url.startsWith(proto))) return true;

  try {
    const host = new URL(url).hostname;
    if (host === "localhost" || host === "127.0.0.1" || whitelistedDomains.has(host)) {
      return true;
    }
  } catch (_) { return true; }

  return false;
}

async function scanTab(tabId, url) {
  if (shouldSkip(url)) return;

  const cleanUrl = sanitizeUrl(url);
  
  try {
    const res = await fetch(`${API_BASE}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: cleanUrl, fetch_html: true })
    });

    if (!res.ok) return;
    const data = await res.json();

    if (data.is_phishing && data.risk_score >= 60) {
      chrome.action.setBadgeText({ tabId, text: "⚠" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });

      const blockedUrl = `${BLOCKED_PAGE}?url=${encodeURIComponent(data.url)}&risk=${data.risk_score}&conf=${data.confidence}&original=${encodeURIComponent(url)}`;
      chrome.tabs.update(tabId, { url: blockedUrl });
    } else {
      chrome.action.setBadgeText({ tabId, text: "✓" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#22c55e" });
    }
  } catch (_) {
    chrome.action.setBadgeText({ tabId, text: "?" });
  }
}

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0) scanTab(details.tabId, details.url);
});