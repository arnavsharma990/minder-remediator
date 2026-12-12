/* SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
   SPDX-License-Identifier: Apache-2.0 */

(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="minder-csrf"]').getAttribute("content");
  const state = {
    view: null,
    applied: false,
    results: [],
    applyError: "",
    busy: false,
  };

  const els = {
    statusPill: document.getElementById("status-pill"),
    statusText: document.getElementById("status-text"),
    lede: document.getElementById("lede"),
    metaRuleType: document.getElementById("meta-rule-type"),
    metaRule: document.getElementById("meta-rule"),
    metaRuleRow: document.getElementById("meta-rule-row"),
    metaEntity: document.getElementById("meta-entity"),
    metaAction: document.getElementById("meta-action"),
    metaGenerated: document.getElementById("meta-generated"),
    actions: document.getElementById("actions"),
    actionsSub: document.getElementById("actions-sub"),
    warnings: document.getElementById("warnings"),
    resultsPanel: document.getElementById("results-panel"),
    results: document.getElementById("results"),
    resultBadge: document.getElementById("result-badge"),
    tokenNote: document.getElementById("token-note"),
    applyButton: document.getElementById("apply-button"),
    applyLabel: document.getElementById("apply-label"),
    dockTitle: document.getElementById("dock-title"),
    dockSub: document.getElementById("dock-sub"),
    copyPlan: document.getElementById("copy-plan"),
    downloadPlan: document.getElementById("download-plan"),
    modal: document.getElementById("modal"),
    modalSummary: document.getElementById("modal-summary"),
    modalCancel: document.getElementById("modal-cancel"),
    modalConfirm: document.getElementById("modal-confirm"),
    modalConfirmLabel: document.getElementById("modal-confirm-label"),
    toast: document.getElementById("toast"),
  };

  const icons = {
    pull_request: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="6" cy="5" r="2.1" fill="none" stroke="currentColor" stroke-width="1.4"/><circle cx="18" cy="19" r="2.1" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M6 7.1v5.2A3.7 3.7 0 0 0 9.7 16H15" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><path d="M16 7v9.9M14 9l2-2 2 2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    rest: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8.5 8.5 4 12l4.5 3.5M15.5 8.5 20 12l-4.5 3.5M13.5 5.5l-3 13" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    gh_branch_protection: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.2 19 6v5.1c0 4.2-2.8 7.5-7 9.7-4.2-2.2-7-5.5-7-9.7V6l7-2.8Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="m9 11.7 2.1 2.1L15.3 9.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    noop: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="7.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="m7.2 7.2 9.6 9.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>',
  };

  function escapeHTML(value) {
    return String(value == null ? "" : value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function setStatus(stateName, text) {
    els.statusPill.dataset.state = stateName;
    els.statusText.textContent = text;
  }

  function showToast(message) {
    els.toast.textContent = message;
    els.toast.hidden = false;
    window.clearTimeout(showToast.timer);
    showToast.timer = window.setTimeout(() => { els.toast.hidden = true; }, 2400);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label ? `${label} copied` : "Copied");
    } catch {
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try { document.execCommand("copy"); showToast(label ? `${label} copied` : "Copied"); }
      catch { showToast("Could not copy"); }
      area.remove();
    }
  }

  async function loadPlan() {
    try {
      const response = await fetch("/api/plan", { headers: { Accept: "application/json" } });
      if (!response.ok) throw new Error(await response.text());
      const data = await response.json();
      state.view = data;
      state.applied = Boolean(data.applied);
      state.results = data.results || [];
      state.applyError = data.apply_error || "";
      render();
    } catch (error) {
      setStatus("error", "Plan unavailable");
      els.actions.innerHTML = `<div class="empty">The local server could not load the plan.<br>${escapeHTML(error.message)}</div>`;
      els.lede.textContent = "Rendered plans stay in memory on this machine.";
      els.applyButton.disabled = true;
    }
  }

  function render() {
    const view = state.view;
    if (!view) return;
    const plan = view.plan || {};
    const actions = view.actions || [];

    els.metaRuleType.textContent = plan.rule_type || "—";
    els.metaRule.textContent = plan.rule || "—";
    els.metaRuleRow.hidden = !plan.rule;
    els.metaEntity.textContent = plan.entity || "—";
    els.metaEntity.classList.add("mono");
    els.metaAction.textContent = actionSummary(actions);
    els.metaGenerated.textContent = formatTime(view.generated_at || plan.generated_at);
    els.metaRuleType.classList.remove("skeleton");
    els.metaRule.classList.remove("skeleton");
    els.metaEntity.classList.remove("skeleton");
    els.metaAction.classList.remove("skeleton");

    els.actionsSub.textContent = actions.length === 1
      ? "One rendered action. Review every detail before applying."
      : `${actions.length} rendered actions. Review every detail before applying.`;

    if (state.applied) {
      setStatus(state.applyError ? "error" : "applied", state.applyError ? "Applied with errors" : "Applied");
      els.lede.textContent = state.applyError
        ? "The apply attempt finished with an error. Review the result below before retrying."
        : "This remediation has been applied. The result is recorded below for this session.";
    } else if (!view.can_apply) {
      setStatus("ready", "Review only");
      els.lede.textContent = "This plan is ready to review, but apply is unavailable in this session.";
    } else {
      setStatus("ready", "Ready for review");
      els.lede.textContent = "A side-effect-free plan rendered from your Minder rule type and evaluation result.";
    }

    if (view.warnings && view.warnings.length) {
      els.warnings.hidden = false;
      els.warnings.innerHTML = view.warnings.map((warning) => `
        <div class="warning"><span class="warning-icon">!</span><span>${escapeHTML(warning)}</span></div>
      `).join("");
    } else {
      els.warnings.hidden = true;
      els.warnings.innerHTML = "";
    }

    if (!actions.length) {
      els.actions.innerHTML = `<div class="empty">There is nothing to apply for this evaluation result.</div>`;
    } else {
      els.actions.innerHTML = actions.map(renderAction).join("");
      bindCopies();
    }

    renderTokenNote(view);
    renderResults();
    updateDock();
  }

  function actionSummary(actions) {
    if (!actions.length) return "None";
    if (actions.length === 1) {
      const kind = actions[0].kind;
      if (kind === "pull_request") return "Pull request";
      if (kind === "rest") return "REST request";
      if (kind === "gh_branch_protection") return "Branch protection";
      return "No-op";
    }
    return `${actions.length} actions`;
  }

  function renderAction(action, index) {
    const kind = action.kind || "noop";
    const icon = icons[kind] || icons.noop;
    const kindLabel = kind === "pull_request"
      ? "Pull request"
      : kind === "rest"
        ? "REST request"
        : kind === "gh_branch_protection"
          ? "Branch protection"
          : "No action";
    const chips = [];
    if (kind === "rest" && action.rest) {
      chips.push(`<span class="chip method" data-method="${escapeHTML(action.rest.method)}">${escapeHTML(action.rest.method)}</span>`);
      if (action.rest.external_host) chips.push('<span class="chip">External host</span>');
    }
    if (kind === "pull_request") chips.push('<span class="chip accent">Draft PR</span>');
    if (kind === "gh_branch_protection" && action.branch_protection) {
      chips.push('<span class="chip method" data-method="PUT">PUT</span>');
      chips.push('<span class="chip accent">Merge patch</span>');
    }
    if (action.warnings && action.warnings.length) chips.push(`<span class="chip">${action.warnings.length} warning${action.warnings.length === 1 ? "" : "s"}</span>`);

    let body = "";
    if (kind === "rest" && action.rest) body = renderREST(action.rest);
    if (kind === "pull_request" && action.pull_request) body = renderPR(action.pull_request);
    if (kind === "gh_branch_protection" && action.branch_protection) body = renderBranchProtection(action.branch_protection);
    if (kind === "noop") body = `<div class="block"><p class="pr-body">${escapeHTML(action.summary || "Nothing to remediate for this evaluation result.")}</p></div>`;

    const warnings = (action.warnings || []).map((warning) => `
      <div class="warning"><span class="warning-icon">!</span><span>${escapeHTML(warning)}</span></div>
    `).join("");

    return `
      <article class="action-card" aria-label="${escapeHTML(kindLabel)} ${index + 1}">
        <div class="action-top">
          <div class="kind-icon ${escapeHTML(kind)}">${icon}</div>
          <div class="action-title">
            <p class="action-kicker">${escapeHTML(kindLabel)}</p>
            <p class="action-summary">${escapeHTML(action.summary || "")}</p>
          </div>
          <div class="chips">${chips.join("")}</div>
        </div>
        <div class="action-body">
          ${warnings}
          ${body}
        </div>
      </article>
    `;
  }

  function renderREST(rest) {
    const parsed = splitURL(rest.url || "");
    const headers = rest.headers || {};
    const headerKeys = Object.keys(headers).sort();
    const headerRows = headerKeys.map((key) => `
      <tr><th>${escapeHTML(key)}</th><td class="${headers[key] === "<redacted>" ? "redacted" : ""}">${escapeHTML(headers[key])}</td></tr>
    `).join("");

    const body = rest.body
      ? `<div class="block">
          <div class="block-head">
            <h3 class="block-title">Body</h3>
            <button class="copy-button" type="button" data-copy="${escapeHTML(rest.body)}">Copy</button>
          </div>
          <pre class="code">${escapeHTML(rest.body)}</pre>
        </div>`
      : "";

    const curl = rest.curl
      ? `<div class="block">
          <div class="block-head">
            <h3 class="block-title">Reproduce with curl</h3>
            <button class="copy-button" type="button" data-copy="${escapeHTML(rest.curl)}">Copy</button>
          </div>
          <pre class="code curl">${escapeHTML(rest.curl)}</pre>
        </div>`
      : "";

    return `
      <div class="block">
        <div class="block-head"><h3 class="block-title">Request</h3></div>
        <div class="request-line">
          <span class="chip method" data-method="${escapeHTML(rest.method)}">${escapeHTML(rest.method)}</span>
          <span class="request-url"><span class="host">${escapeHTML(parsed.host)}</span><span class="path">${escapeHTML(parsed.path)}</span></span>
        </div>
      </div>
      ${headerRows ? `<div class="block">
        <div class="block-head"><h3 class="block-title">Headers</h3></div>
        <table class="table"><tbody>${headerRows}</tbody></table>
      </div>` : ""}
      ${body}
      ${curl}
    `;
  }

  function renderPR(pr) {
    const files = (pr.files || []).map((file, index) => renderFile(file, index === 0)).join("");
    const body = pr.body
      ? `<p class="pr-body">${escapeHTML(pr.body)}</p>`
      : "";
    return `
      <div class="block">
        <div class="block-head"><h3 class="block-title">Pull request</h3></div>
        <p class="pr-title">${escapeHTML(pr.title || "")}</p>
        <p class="pr-meta">${escapeHTML(pr.owner)}/${escapeHTML(pr.repo)}</p>
        ${body}
      </div>
      <div class="block">
        <div class="block-head"><h3 class="block-title">Branch</h3></div>
        <div class="branch-flow">
          <span class="branch">${escapeHTML(pr.base_branch)}</span>
          <span class="branch-arrow">←</span>
          <span class="branch head">${escapeHTML(pr.head_branch)}</span>
          <span class="branch-meta">${pr.files.length} file${pr.files.length === 1 ? "" : "s"}</span>
        </div>
      </div>
      <div class="block">
        <div class="block-head"><h3 class="block-title">Files</h3></div>
        <div class="files">${files || '<div class="empty">No file changes rendered.</div>'}</div>
      </div>
    `;
  }

  function renderBranchProtection(protection) {
    const url = protection.url || "/repos/" + encodeURIComponent(protection.owner) + "/" + encodeURIComponent(protection.repo) + "/branches/" + encodeURIComponent(protection.branch) + "/protection";
    return `
      <div class="block">
        <div class="block-head"><h3 class="block-title">Target</h3></div>
        <div class="branch-flow">
          <span class="branch">${escapeHTML(protection.owner)}/${escapeHTML(protection.repo)}</span>
          <span class="branch-arrow">@</span>
          <span class="branch head">${escapeHTML(protection.branch)}</span>
          <span class="branch-meta">GitHub API</span>
        </div>
      </div>
      <div class="block">
        <div class="block-head"><h3 class="block-title">Request</h3></div>
        <div class="request-line">
          <span class="chip method" data-method="PUT">PUT</span>
          <span class="request-url"><span class="path">${escapeHTML(url)}</span></span>
        </div>
        <p class="hint">The merge patch is combined with the branch's current protection settings at apply time.</p>
      </div>
      <div class="block">
        <div class="block-head">
          <h3 class="block-title">Merge patch</h3>
          <button class="copy-button" type="button" data-copy="${escapeHTML(protection.patch)}">Copy</button>
        </div>
        <pre class="code">${escapeHTML(protection.patch)}</pre>
      </div>
    `;
  }

  function renderFile(file, open) {
    const status = file.status || "modified";
    const marker = status === "added" ? "+" : status === "deleted" ? "−" : status === "pending" ? "…" : "~";
    const markerClass = status === "deleted" ? "del" : "";
    const hasDiff = file.lines && file.lines.length;
    const diff = hasDiff ? renderDiff(file) : "";
    const note = file.note ? `<div class="file-note">${escapeHTML(file.note)}</div>` : "";
    return `
      <details class="file" ${open ? "open" : ""}>
        <summary>
          <span class="file-caret">›</span>
          <span class="file-status ${markerClass}">${marker}</span>
          <span class="file-path">${escapeHTML(file.path)}</span>
          <span class="file-stats">
            <span class="plus">+${file.additions || 0}</span>
            <span class="minus">−${file.deletions || 0}</span>
          </span>
        </summary>
        ${note}
        ${diff}
      </details>
    `;
  }

  function renderDiff(file) {
    const lines = file.lines.map((line) => {
      const oldNo = line.type === "add" ? "" : (line.old || "");
      const newNo = line.type === "del" ? "" : (line.new || "");
      const prefix = line.type === "add" ? "+" : line.type === "del" ? "−" : " ";
      return `<div class="diff-line ${escapeHTML(line.type)}"><span class="num">${escapeHTML(oldNo)}</span><span class="num">${escapeHTML(newNo)}</span><span class="text">${escapeHTML(prefix + " " + line.text)}</span></div>`;
    }).join("");
    const more = file.truncated ? '<div class="diff-more">Diff truncated at 500 lines.</div>' : "";
    return `<div class="diff">${lines}${more}</div>`;
  }

  function splitURL(raw) {
    try {
      const parsed = new URL(raw);
      return { host: parsed.origin, path: parsed.pathname + parsed.search };
    } catch {
      return { host: raw, path: "" };
    }
  }

  function renderTokenNote(view) {
    if (view.token_present) {
      els.tokenNote.hidden = true;
      return;
    }
    els.tokenNote.hidden = false;
    els.tokenNote.classList.toggle("warn", !view.can_apply);
    els.tokenNote.textContent = view.can_apply
      ? "No API token detected. REST calls will be sent without an Authorization header."
      : view.apply_blocker || "No API token detected. Apply is unavailable for this remediation.";
  }

  function updateDock() {
    const view = state.view;
    if (!view) return;

    if (state.applied) {
      els.applyButton.disabled = true;
      els.applyLabel.textContent = "Applied";
      els.dockTitle.textContent = state.applyError ? "Applied with errors" : "Remediation applied";
      els.dockSub.textContent = state.applyError
        ? "Review the result. A partial apply may have changed the target."
        : "The result of this session is shown above.";
      return;
    }

    const canApply = Boolean(view.can_apply) && !state.busy;
    els.applyButton.disabled = !canApply;
    els.applyLabel.textContent = state.busy ? "Applying…" : "Apply remediation";
    els.dockTitle.textContent = view.can_apply ? "Ready for review" : "Review only";
    els.dockSub.textContent = view.can_apply
      ? "Applying uses your credentials locally. The plan is not sent to Minder."
      : (view.apply_blocker || "Apply is unavailable in this session.");
  }

  function renderResults() {
    const hasResults = state.results && state.results.length;
    if (!state.applied && !state.applyError && !hasResults) {
      els.resultsPanel.hidden = true;
      return;
    }
    els.resultsPanel.hidden = false;
    const failed = Boolean(state.applyError);
    els.resultBadge.textContent = failed ? "Needs attention" : "Complete";
    els.resultBadge.className = "result-badge" + (failed ? " error" : "");

    let html = "";
    if (state.applyError) {
      html += `<p class="apply-error">${escapeHTML(state.applyError)}</p>`;
    }
    if (hasResults) {
      html += `<div class="results">${state.results.map(renderResult).join("")}</div>`;
    } else if (!state.applyError) {
      html += `<div class="empty">The apply call finished without a result.</div>`;
    }
    els.results.innerHTML = html;
  }

  function renderResult(result) {
    const failed = !result.skipped && result.summary && /error|failed|refus/i.test(result.summary) && !result.details;
    const href = safeHref(result.url);
    const link = href
      ? `<a class="result-link" href="${escapeHTML(href)}" target="_blank" rel="noopener noreferrer">Open ${result.pr_number ? "PR #" + result.pr_number : "link"}</a>`
      : "";
    return `
      <div class="result-row ${failed ? "error" : ""}">
        <span class="result-mark">${result.skipped ? "–" : failed ? "!" : "✓"}</span>
        <div class="result-main">
          <p class="result-title">${escapeHTML(result.summary || "")}</p>
          ${result.details ? `<p class="result-detail">${escapeHTML(result.details)}</p>` : ""}
        </div>
        ${link}
      </div>
    `;
  }

  function safeHref(raw) {
    if (!raw) return "";
    try {
      const parsed = new URL(raw);
      return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.href : "";
    } catch {
      return "";
    }
  }

  function formatTime(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return new Intl.DateTimeFormat(undefined, {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
    }).format(date);
  }

  function bindCopies() {
    document.querySelectorAll("[data-copy]").forEach((button) => {
      button.addEventListener("click", () => copyText(button.getAttribute("data-copy"), "Snippet"));
    });
  }

  function planJSON() {
    return JSON.stringify(state.view && state.view.plan ? state.view.plan : {}, null, 2) + "\n";
  }

  function openModal() {
    if (!state.view || !state.view.can_apply || state.applied) return;
    const actions = state.view.actions || [];
    const summary = actions.map((action) => {
      if (action.pull_request) return `Pull request in ${action.pull_request.owner}/${action.pull_request.repo}`;
      if (action.branch_protection) return `Branch protection in ${action.branch_protection.owner}/${action.branch_protection.repo}@${action.branch_protection.branch}`;
      if (action.rest) return `${action.rest.method} ${action.rest.host}`;
      return action.summary || "No-op";
    }).join(" · ");
    els.modalSummary.textContent = summary || "This plan has no actions.";
    els.modal.hidden = false;
    els.modalCancel.focus();
    document.addEventListener("keydown", onModalKeydown);
  }

  function closeModal() {
    els.modal.hidden = true;
    document.removeEventListener("keydown", onModalKeydown);
    els.applyButton.focus();
  }

  function onModalKeydown(event) {
    if (event.key === "Escape") closeModal();
  }

  async function applyPlan() {
    if (state.busy) return;
    state.busy = true;
    els.modalConfirm.disabled = true;
    els.modalConfirmLabel.textContent = "Applying…";
    updateDock();
    try {
      const response = await fetch("/api/apply", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Minder-CSRF": csrf,
        },
        body: JSON.stringify({ confirm: true }),
      });
      let payload = {};
      try { payload = await response.json(); } catch { /* keep default */ }
      if (!response.ok) {
        throw new Error(payload.error || (typeof payload === "string" ? payload : "Apply failed"));
      }
      state.applied = true;
      state.results = payload.results || [];
      state.applyError = payload.error || "";
      render();
      if (state.applyError) {
        showToast("Apply finished with an error");
      } else {
        showToast("Remediation applied");
      }
    } catch (error) {
      state.applyError = error.message || "Apply failed";
      state.applied = true;
      render();
      showToast("Apply failed");
    } finally {
      state.busy = false;
      els.modalConfirm.disabled = false;
      els.modalConfirmLabel.textContent = "Apply now";
      updateDock();
      closeModal();
    }
  }

  els.applyButton.addEventListener("click", openModal);
  els.modalCancel.addEventListener("click", closeModal);
  els.modalConfirm.addEventListener("click", applyPlan);
  els.modal.addEventListener("click", (event) => {
    if (event.target === els.modal) closeModal();
  });

  els.copyPlan.addEventListener("click", () => copyText(planJSON(), "Plan JSON"));
  els.downloadPlan.addEventListener("click", () => {
    const blob = new Blob([planJSON()], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "minder-plan.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });

  loadPlan();
})();
