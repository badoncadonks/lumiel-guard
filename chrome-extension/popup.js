let currentReport = null;

function render(report) {
  currentReport = report;
  const badge = document.getElementById("badge");
  const list = document.getElementById("list");
  list.textContent = "";

  if (!report) {
    badge.className = "badge WARN";
    badge.textContent = "NO PAGE DATA";
    return;
  }

  const findings = Array.isArray(report.findings) ? report.findings : [];
  const blockedCount = Number.isFinite(report.blocked_actions) ? report.blocked_actions : 0;
  badge.className = "badge " + report.verdict;
  if (report.verdict === "ALLOW" && blockedCount === 0) {
    badge.textContent = "NOTHING DETECTED (0 findings)";
  } else if (blockedCount > 0) {
    badge.textContent = `${report.verdict} (${report.finding_count ?? findings.length} findings, ${blockedCount} blocked)`;
  } else {
    badge.textContent = `${report.verdict} (${report.finding_count ?? findings.length} findings)`;
  }

  if (!findings.length) {
    const ok = document.createElement("div");
    ok.className = "item";
    ok.textContent = "No known prompt-injection patterns detected on this page (note: not a 100% safety guarantee).";
    list.appendChild(ok);
    return;
  }

  for (const f of findings) {
    const div = document.createElement("div");
    div.className = "item";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = `${f.severity.toUpperCase()} | ${f.rule} | ${f.source}`;
    const body = document.createElement("div");
    body.textContent = f.snippet;
    div.appendChild(meta);
    div.appendChild(body);
    list.appendChild(div);
  }
}

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (chrome.runtime.lastError || !Array.isArray(tabs) || !tabs[0] || tabs[0].id === undefined) {
    render(null);
    return;
  }
  const tab = tabs[0];
  chrome.runtime.sendMessage({ type: "LUMIEL_GET_REPORT", tabId: tab.id }, (rep) => {
    if (chrome.runtime.lastError) {
      render(null);
      return;
    }
    render(rep);
  });

  document.getElementById("rescan-btn").addEventListener("click", () => {
    chrome.tabs.sendMessage(tab.id, { type: "LUMIEL_RESCAN" }, (rep) => {
      if (chrome.runtime.lastError) {
        render(null);
        return;
      }
      render(rep);
    });
  });

  document.getElementById("copy-btn").addEventListener("click", async () => {
    if (!currentReport) return;
    const btn = document.getElementById("copy-btn");
    try {
      await navigator.clipboard.writeText(currentReport.sanitized_text || "");
      btn.textContent = "Copied";
    } catch (_err) {
      btn.textContent = "Copy failed";
    }
  });
});
