/* Lumiel Guard MV3 background service worker — updates per-tab badge and containment state locally. */
const tabReports = new Map();
const SEV_RANK = { ALLOW: 0, WARN: 1, BLOCK: 2 };

function updateBadge(tabId, report) {
  const verdict = report.verdict;
  const blocked = Number.isFinite(report.blocked_actions) ? report.blocked_actions : 0;
  const color = (verdict === "BLOCK" || blocked > 0) ? "#dc2626" : verdict === "WARN" ? "#d97706" : "#059669";
  const count = Number.isFinite(report.finding_count) ? report.finding_count : 0;
  const text = blocked > 0
    ? `!${blocked}`
    : (verdict === "ALLOW" ? "OK" : String(count));
  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setBadgeText({ tabId, text });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "LUMIEL_CONTAINMENT_EVENT" && sender && sender.tab && sender.tab.id !== undefined) {
    if (!msg.event || typeof msg.event !== "object") return;
    const tabId = sender.tab.id;
    const existing = tabReports.get(tabId) || {
      verdict: "BLOCK",
      finding_count: 0,
      findings: [],
      tainted: true,
      blocked_actions: 0,
      blocked_events: [],
    };
    const ev = {
      rule: String(msg.event.rule || "browser_containment_block").slice(0, 80),
      reason: String(msg.event.reason || "Blocked action on tainted page.").slice(0, 200),
      action_type: String(msg.event.action_type || "unknown").slice(0, 32),
      target_host: String(msg.event.target_host || "").slice(0, 120),
      severity: "high",
      ts: Number.isFinite(msg.event.ts) ? msg.event.ts : Date.now(),
    };
    const prevBlockedEvents = Array.isArray(existing.blocked_events) ? existing.blocked_events : [];
    const nextBlockedEvents = [...prevBlockedEvents, ev].slice(-30);
    const nextBlockedCount = (Number.isFinite(existing.blocked_actions) ? existing.blocked_actions : 0) + 1;
    const finding = {
      rule: ev.rule,
      severity: "high",
      source: `browser_containment:${ev.action_type}`,
      snippet: `${ev.reason}${ev.target_host ? ` (${ev.target_host})` : ""}`.slice(0, 160),
    };
    const updated = {
      ...existing,
      verdict: "BLOCK",
      tainted: true,
      blocked_actions: nextBlockedCount,
      blocked_events: nextBlockedEvents,
      finding_count: (Number.isFinite(existing.finding_count) ? existing.finding_count : 0) + 1,
      findings: [finding, ...(Array.isArray(existing.findings) ? existing.findings : [])].slice(0, 30),
    };
    tabReports.set(tabId, updated);
    updateBadge(tabId, updated);
    return;
  }

  if (msg && msg.type === "LUMIEL_SCAN_RESULT" && sender && sender.tab && sender.tab.id !== undefined) {
    if (!msg.report || typeof msg.report !== "object") return;
    const verdict = msg.report.verdict in SEV_RANK ? msg.report.verdict : "ALLOW";
    const tabId = sender.tab.id;
    const isMainFrame = sender.frameId === 0 || sender.frameId === undefined;
    const existing = tabReports.get(tabId);
    const prevBlocked = existing && Number.isFinite(existing.blocked_actions) ? existing.blocked_actions : 0;
    const prevBlockedEvents = existing && Array.isArray(existing.blocked_events) ? existing.blocked_events : [];
    const incoming = {
      ...msg.report,
      verdict,
      finding_count: Number.isFinite(msg.report.finding_count) ? msg.report.finding_count : 0,
      findings: Array.isArray(msg.report.findings) ? msg.report.findings : [],
      tainted: Boolean(msg.report.tainted || verdict === "BLOCK" || verdict === "WARN" || (existing && existing.tainted)),
      blocked_actions: Math.max(prevBlocked, Number.isFinite(msg.report.blocked_actions) ? msg.report.blocked_actions : 0),
      blocked_events: prevBlockedEvents,
    };

    if (!isMainFrame && existing) {
      // Never let a lower-severity (e.g. ALLOW) subframe overwrite a BLOCK/WARN main frame
      if (SEV_RANK[incoming.verdict] <= SEV_RANK[existing.verdict]) {
        if (incoming.findings.length > 0 || incoming.tainted !== existing.tainted) {
          const mergedFindings = [...existing.findings, ...incoming.findings].slice(0, 30);
          const updated = {
            ...existing,
            tainted: Boolean(existing.tainted || incoming.tainted),
            finding_count: existing.finding_count + incoming.finding_count,
            findings: mergedFindings,
            blocked_actions: Math.max(prevBlocked, incoming.blocked_actions),
            blocked_events: prevBlockedEvents,
          };
          tabReports.set(tabId, updated);
          updateBadge(tabId, updated);
        }
        return;
      }
      const upgraded = {
        ...existing,
        verdict: incoming.verdict,
        tainted: true,
        finding_count: existing.finding_count + incoming.finding_count,
        findings: [...incoming.findings, ...existing.findings].slice(0, 30),
        blocked_actions: Math.max(prevBlocked, incoming.blocked_actions),
        blocked_events: prevBlockedEvents,
      };
      tabReports.set(tabId, upgraded);
      updateBadge(tabId, upgraded);
      return;
    }

    if (isMainFrame && existing && existing._fromSubframe && SEV_RANK[existing.verdict] > SEV_RANK[incoming.verdict]) {
      const combined = {
        ...incoming,
        verdict: existing.verdict,
        tainted: true,
        finding_count: incoming.finding_count + existing.finding_count,
        findings: [...existing.findings, ...incoming.findings].slice(0, 30),
        blocked_actions: Math.max(prevBlocked, incoming.blocked_actions),
        blocked_events: prevBlockedEvents,
        _fromSubframe: false,
      };
      tabReports.set(tabId, combined);
      updateBadge(tabId, combined);
      return;
    }

    incoming._fromSubframe = !isMainFrame;
    if (prevBlocked > 0) incoming.verdict = "BLOCK";
    tabReports.set(tabId, incoming);
    updateBadge(tabId, incoming);
    return;
  }
  if (msg && msg.type === "LUMIEL_GET_REPORT") {
    sendResponse(tabReports.get(msg.tabId) || null);
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo && changeInfo.status === "loading") {
    tabReports.delete(tabId);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabReports.delete(tabId);
});
