(() => {
  const state = {
    token: null,
    identity: null,
    identities: [],
    templates: { domain1: [], domain2: [] },
    profiles: [],
    d1Mode: "template", // "template" | "upload"
    d1File: null,
    d1List: [],
    d1SelectedId: null,
    d2Mode: "template", // "template" | "upload"
    d2File: null,
    d2List: [],
    d2SelectedId: null,
    simulation: {},
  };

  const el = (id) => document.getElementById(id);

  function showToast(msg, kind = "info") {
    const box = el("global-toast");
    box.className = `banner-toast ${kind === "error" ? "error" : kind === "success" ? "success" : ""}`;
    el("global-toast-text").textContent = msg;
    box.classList.remove("hidden");
  }

  el("global-toast-close").addEventListener("click", () => {
    el("global-toast").classList.add("hidden");
  });

  function badgeClass(val) {
    if (!val) return "badge badge-neutral";
    const v = val.toUpperCase();
    if (["APPROVED", "PASS", "READY_FOR_RELEASE", "APPROVED_FOR_RELEASE", "RECEIPT_CONFIRMED", "PURGED", "ALLOWED"].includes(v)) {
      return "badge badge-pass";
    }
    if (["COOLING", "PENDING_PROMOTION", "REDACTION_REQUIRED", "INCONCLUSIVE", "SUSPENDED", "APPROVED_TO_FETCH", "APPROVED_TO_COLLECT"].includes(v)) {
      return "badge badge-warn";
    }
    if (["ANALYSIS_FAILED", "FETCH_FAILED", "REJECTED", "PROMOTION_REJECTED", "RECALLED", "BLOCKED", "DENIED", "FAILED", "TRANSFER_FAILED", "COLLECTION_FAILED"].includes(v)) {
      return "badge badge-fail";
    }
    return "badge badge-neutral";
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.token) {
      headers["Authorization"] = `Bearer ${state.token}`;
    }
    if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(path, { ...options, headers });
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const errJson = await resp.json();
        detail = errJson.detail || JSON.stringify(errJson);
      } catch (_) {}
      throw new Error(detail);
    }
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      return resp.json();
    }
    return resp;
  }

  async function switchPersona(username) {
    const res = await api("/oidc/token", { method: "POST", body: { username } });
    state.token = res.access_token;
    state.identity = res.identity;
    el("oidc-claims-badge").textContent = `sub=${res.identity.sub} | roles=[${res.identity.roles.join(",")}]`;
    await refreshAll();
  }

  async function loadHealth() {
    const h = await api("/health");
    state.simulation = h.simulation || {};
    const storeTag = h.s3_object_lock_enabled ? `${h.storage_backend}+WORM` : h.storage_backend;
    const gl = h.scanners.gitleaks || "gitleaks";
    const pr = (h.scanners.presidio || "Presidio").split(" (")[0];
    el("runtime-health-bar").textContent =
      `Mode: ${h.poc_mode} | Store: ${storeTag} | MFT: ${h.mft_broker || "inert"} | ${h.scanners.clamav.split("/")[0]} | ${h.scanners.yara} | ${gl} | ${pr}`;
  }

  function wireDropzone(dropzoneId, inputId, chipId, onFileSelected) {
    const dz = el(dropzoneId);
    const input = el(inputId);
    const chip = el(chipId);

    const handleFile = (file) => {
      if (!file) return;
      chip.textContent = `${file.name} (${formatBytes(file.size)})`;
      chip.classList.remove("hidden");
      onFileSelected(file);
    };

    input.addEventListener("change", () => {
      if (input.files && input.files[0]) handleFile(input.files[0]);
    });

    ["dragenter", "dragover"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
      });
    });

    dz.addEventListener("drop", (e) => {
      const files = e.dataTransfer?.files;
      if (files && files[0]) handleFile(files[0]);
    });
  }

  // --- Domain 1 Mode & Rendering ---
  function setD1Mode(mode) {
    state.d1Mode = mode;
    el("d1-mode-template").classList.toggle("active", mode === "template");
    el("d1-mode-upload").classList.toggle("active", mode === "upload");
    el("d1-url-fields").classList.toggle("hidden", mode !== "template");
    el("d1-upload-fields").classList.toggle("hidden", mode !== "upload");
    if (mode === "upload") {
      el("d1-expected-sha").value = "";
      if (!el("d1-justification").value) {
        el("d1-justification").value = "Inspect browser-uploaded file in quarantine";
      }
    } else {
      applyD1Template(Number(el("d1-template-select").value || 0));
    }
  }

  function applyD1Template(idx) {
    const tpl = state.templates.domain1[idx];
    if (!tpl) return;
    el("d1-source-url").value = tpl.source_url;
    el("d1-declared-type").value = tpl.declared_type;
    el("d1-expected-sha").value = tpl.expected_sha256 || "";
    el("d1-risk-tier").value = tpl.risk_tier || "tier-3";
    el("d1-justification").value = tpl.justification;
    el("d1-submit-form").dataset.vendorName = tpl.vendor_name || "";
    el("d1-submit-form").dataset.modelCard = tpl.model_card ? JSON.stringify(tpl.model_card) : "";
  }

  function renderD1List() {
    const ul = el("d1-request-list");
    if (!state.d1List.length) {
      ul.innerHTML = `<li class="empty-state" style="padding:20px;">No intake requests yet. Submit a template or upload a file above.</li>`;
      return;
    }
    ul.innerHTML = state.d1List
      .map(
        (r) => `
      <li class="request-item ${r.id === state.d1SelectedId ? "selected" : ""}" data-id="${escapeHtml(r.id)}">
        <div class="req-top">
          <span class="req-id">${escapeHtml(r.id)}</span>
          <span class="${badgeClass(r.state)}">${escapeHtml(r.state)}</span>
        </div>
        <div class="req-meta">${escapeHtml(r.declared_type)} · by ${escapeHtml(r.requester_username)} · ${escapeHtml(r.source_url.split("/").pop())}</div>
      </li>`
      )
      .join("");
    ul.querySelectorAll(".request-item").forEach((li) => {
      li.addEventListener("click", () => selectD1(li.dataset.id));
    });
  }

  async function selectD1(id) {
    state.d1SelectedId = id;
    renderD1List();
    const d = await api(`/requests/${id}`);
    el("d1-detail-state-badge").innerHTML = `<span class="${badgeClass(d.state)}">${escapeHtml(d.state)}</span>`;

    const scansRows = (d.scans || [])
      .map(
        (s) => `
      <tr>
        <td class="mono">${escapeHtml(s.scanner)}</td>
        <td><span class="${badgeClass(s.verdict)}">${escapeHtml(s.verdict)}</span></td>
        <td class="mono">${escapeHtml(s.scanner_version)}<br/><span style="color:var(--ink-muted)">${escapeHtml(s.ruleset_version)}</span></td>
        <td>${escapeHtml(s.summary)}</td>
      </tr>`
      )
      .join("");

    const art = d.artifact;
    const sha = d.artifact_sha256 || "";

    let stepGuide = "";
    if (d.state === "REQUESTED") {
      stepGuide = `<div class="workflow-hint"><strong>Next step:</strong> Switch <em>Active OIDC Session</em> (top right) to <code>approver1</code> and click <strong>Approve Fetch</strong> to pull the file into quarantine and run ClamAV, YARA, Archive Safety, and SBOM/Model checks. (Or click Approve Fetch right now as <code>${escapeHtml(state.identity?.username)}</code> to test the self-approval SoD block!)</div>`;
    } else if (d.state === "COOLING") {
      stepGuide = `<div class="workflow-hint"><strong>Next step:</strong> All static checks passed! Click <strong>Complete Cooling Window</strong>, then <strong>Promote to Approved Bucket</strong> as <code>approver1</code> or <code>analyst1</code>.</div>`;
    }

    el("d1-detail-body").innerHTML = `
      ${stepGuide}
      <dl class="kv-grid">
        <div class="kv-cell"><dt>Request ID</dt><dd class="mono">${escapeHtml(d.id)}</dd></div>
        <div class="kv-cell"><dt>Requestor (OIDC)</dt><dd class="mono">${escapeHtml(d.requester_username)}</dd></div>
        <div class="kv-cell"><dt>Declared Path</dt><dd>${escapeHtml(d.declared_type)} (${escapeHtml(d.risk_tier)})</dd></div>
        <div class="kv-cell"><dt>Canonical SHA-256</dt><dd class="mono">${escapeHtml(sha || "Not yet acquired")}</dd></div>
        <div class="kv-cell"><dt>Quarantine Object</dt><dd class="mono">${escapeHtml(art ? `${art.quarantine_key} (${art.quarantine_version_id})` : "—")}</dd></div>
        <div class="kv-cell"><dt>Approved Object</dt><dd class="mono">${escapeHtml(art && art.approved_key ? `${art.approved_key} (${art.approved_version_id})` : "Blocked / Unpromoted")}</dd></div>
        <div class="kv-cell"><dt>Evidence Bundle Hash</dt><dd class="mono">${escapeHtml(d.evidence_bundle_sha256 || "—")}</dd></div>
        <div class="kv-cell"><dt>Cooling Until</dt><dd class="mono">${escapeHtml(d.cooling_until || "—")}</dd></div>
      </dl>

      <div class="btn-row" style="margin-bottom: 14px;">
        <button class="btn btn-primary" id="act-d1-approve-fetch" ${d.state !== "REQUESTED" ? "disabled" : ""}>
          Approve Fetch (as ${escapeHtml(state.identity?.username)})
        </button>
        <button class="btn" id="act-d1-advance-cool" ${d.state !== "COOLING" ? "disabled" : ""}>
          Complete Cooling Window
        </button>
        <button class="btn btn-primary" id="act-d1-promote" ${!["COOLING", "PENDING_PROMOTION"].includes(d.state) ? "disabled" : ""}>
          Promote to Approved Bucket
        </button>
        <button class="btn" id="act-d1-exception" ${d.state !== "INCONCLUSIVE" ? "disabled" : ""}>
          Grant Time-Bounded Exception (analyst1)
        </button>
        <button class="btn" id="act-d1-download" ${!sha ? "disabled" : ""}>
          Test Consumer Download
        </button>
        <button class="btn btn-danger" id="act-d1-add-ioc" ${d.state !== "APPROVED" ? "disabled" : ""}>
          Flag SHA-256 in Synthetic IOC Feed &amp; Recheck
        </button>
        <button class="btn btn-danger" id="act-d1-recall" ${!["SUSPENDED", "APPROVED"].includes(d.state) ? "disabled" : ""}>
          Recall Artifact (analyst1)
        </button>
      </div>

      <div class="section-divider">Static &amp; Path-Specific Control Verdicts</div>
      ${
        scansRows
          ? `<table class="data-table"><thead><tr><th>Control</th><th>Verdict</th><th>Engine / Ruleset</th><th>Summary</th></tr></thead><tbody>${scansRows}</tbody></table>`
          : `<p style="color:var(--ink-muted); font-size:12.5px;">No scan runs recorded yet (awaiting fetch approval or blocked at fetch policy).</p>`
      }

      <div class="section-divider">Acquisition &amp; Immutable Evidence Bundle JSON</div>
      <pre class="code-drawer">${escapeHtml(JSON.stringify(d.evidence_bundle || (art ? art.acquisition : d), null, 2))}</pre>
    `;

    el("act-d1-approve-fetch")?.addEventListener("click", async () => {
      try {
        await api(`/requests/${id}/approve-fetch`, { method: "POST", body: { reason: "Approved via Workbench" } });
        showToast(`Fetch approved & pipeline executed for ${id}`, "success");
      } catch (e) {
        showToast(`Denied (logged to Audit): ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d1-advance-cool")?.addEventListener("click", async () => {
      try {
        await api(`/requests/${id}/advance-cooling`, { method: "POST", body: { reason: "Demo operator advanced cooling window" } });
        showToast(`Cooling completed -> PENDING_PROMOTION`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });

    el("act-d1-promote")?.addEventListener("click", async () => {
      try {
        await api(`/requests/${id}/promote`, { method: "POST", body: { reason: "Verified scan verdicts & evidence bundle" } });
        showToast(`Artifact promoted to APPROVED repository!`, "success");
      } catch (e) {
        showToast(`Promotion blocked: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d1-exception")?.addEventListener("click", async () => {
      try {
        await api(`/requests/${id}/grant-exception`, {
          method: "POST",
          body: { reason: "Compensating offline review during scanner outage", ttl_hours: 24 },
        });
        showToast(`Time-bounded exception recorded -> PENDING_PROMOTION`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });

    el("act-d1-download")?.addEventListener("click", async () => {
      try {
        const resp = await api(`/artifacts/${sha}/download`);
        const verified = resp.headers.get("X-Verified-SHA256");
        const blob = await resp.blob();
        showToast(`Consumer download succeeded (${blob.size} bytes, live SHA-256 verified: ${verified.slice(0, 16)}...)`, "success");
      } catch (e) {
        showToast(`Consumer download blocked as expected: ${e.message}`, "error");
      }
      await refreshAudit();
    });

    el("act-d1-add-ioc")?.addEventListener("click", async () => {
      try {
        await api("/admin/simulation", { method: "POST", body: { add_ioc_sha256: sha } });
        const rchk = await api("/recheck/run", { method: "POST", body: { reason: "Synthetic IOC compromise check" } });
        showToast(`Stage 11b Recheck flagged ${rchk.suspended.length} artifact(s) -> auto-transitioned to SUSPENDED!`, "success");
      } catch (e) {
        showToast(`Switch to analyst1 or admin1 first: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d1-recall")?.addEventListener("click", async () => {
      try {
        await api(`/artifacts/${sha}/recall`, { method: "POST", body: { reason: "Confirmed synthetic supply-chain compromise" } });
        showToast(`Artifact RECALLED — removed from approved bucket, forensic quarantine retained.`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });
  }

  // --- Domain 2 Mode & Rendering ---
  function setD2Mode(mode) {
    state.d2Mode = mode;
    el("d2-mode-template").classList.toggle("active", mode === "template");
    el("d2-mode-upload").classList.toggle("active", mode === "upload");
    el("d2-fixture-fields").classList.toggle("hidden", mode !== "template");
    el("d2-upload-fields").classList.toggle("hidden", mode !== "upload");
    if (mode === "upload") {
      if (!el("d2-purpose").value) {
        el("d2-purpose").value = "Inspect, redact, and transfer browser-uploaded support file";
      }
    } else {
      applyD2Template(Number(el("d2-template-select").value || 0));
    }
  }

  function applyD2Template(idx) {
    const tpl = state.templates.domain2[idx];
    if (!tpl) return;
    el("d2-source-scope").value = tpl.source_scope;
    el("d2-dest-profile").value = tpl.destination_profile_id;
    el("d2-case-ref").value = tpl.external_case_reference;
    el("d2-purpose").value = tpl.business_purpose;
    el("d2-hold-checkbox").checked = Boolean(tpl.preservation_hold);
  }

  function renderD2List() {
    const ul = el("d2-request-list");
    if (!state.d2List.length) {
      ul.innerHTML = `<li class="empty-state" style="padding:20px;">No data-release requests yet. Submit a scenario or upload a file above.</li>`;
      return;
    }
    ul.innerHTML = state.d2List
      .map(
        (r) => `
      <li class="request-item ${r.id === state.d2SelectedId ? "selected" : ""}" data-id="${escapeHtml(r.id)}">
        <div class="req-top">
          <span class="req-id">${escapeHtml(r.id)}</span>
          <span class="${badgeClass(r.state)}">${escapeHtml(r.state)}</span>
        </div>
        <div class="req-meta">${escapeHtml(r.source_scope.split("/").pop())} → ${escapeHtml(r.destination_profile_id)} (${escapeHtml(r.external_case_reference)})</div>
      </li>`
      )
      .join("");
    ul.querySelectorAll(".request-item").forEach((li) => {
      li.addEventListener("click", () => selectD2(li.dataset.id));
    });
  }

  async function selectD2(id) {
    state.d2SelectedId = id;
    renderD2List();
    const d = await api(`/release/requests/${id}`);
    el("d2-detail-state-badge").innerHTML = `<span class="${badgeClass(d.state)}">${escapeHtml(d.state)}</span>`;

    const currentObj = (d.objects || []).find((o) => o.id === d.current_candidate_id);
    const origObj = (d.objects || []).find((o) => o.candidate_type === "original");

    // Fetch sanitized/clean preview when permitted (redacted or READY_FOR_RELEASE+)
    let sanitizedPreviewHtml = "";
    if (
      currentObj &&
      (currentObj.candidate_type === "redacted" ||
        ["READY_FOR_RELEASE", "APPROVED_FOR_RELEASE", "RECEIPT_CONFIRMED", "PURGED"].includes(d.state))
    ) {
      try {
        const prev = await api(`/release/objects/${currentObj.id}/preview`);
        sanitizedPreviewHtml = `
          <div class="section-divider">Sanitized / Releasable File Content Preview (${escapeHtml(currentObj.id)})</div>
          <pre class="code-drawer">${escapeHtml(prev.preview_text)}</pre>
        `;
      } catch (_) {}
    }

    const findingsRows = (d.findings || [])
      .map(
        (f) => `
      <tr>
        <td class="mono">${escapeHtml(f.release_object_id)}</td>
        <td class="mono">${escapeHtml(f.finding_type)}</td>
        <td><span class="${badgeClass(f.disposition === "block" ? "FAIL" : "COOLING")}">${escapeHtml(f.severity)} (${escapeHtml(f.disposition)})</span></td>
        <td class="mono">${escapeHtml(f.masked_preview)}</td>
        <td class="mono">${escapeHtml(f.value_fingerprint)}</td>
      </tr>`
      )
      .join("");

    const objsRows = (d.objects || [])
      .map(
        (o) => `
      <tr>
        <td class="mono">${escapeHtml(o.id)}</td>
        <td>${escapeHtml(o.candidate_type)}${o.parent_object_id ? ` (from ${escapeHtml(o.parent_object_id)})` : ""}</td>
        <td class="mono">${escapeHtml(o.sha256.slice(0, 20))}...</td>
        <td>${o.preservation_hold ? `<span class="badge badge-warn">ACTIVE HOLD</span>` : "No"}</td>
        <td>${o.purged ? `<span class="badge badge-pass">Purged</span>` : "Staged"}</td>
      </tr>`
      )
      .join("");

    let d2Guide = "";
    if (d.state === "REQUESTED") {
      d2Guide = `<div class="workflow-hint"><strong>Next step:</strong> Switch <em>Active OIDC Session</em> to <code>sourceowner1</code> or <code>approver1</code> and click <strong>1. Approve Collection</strong> to collect &amp; scan the file.</div>`;
    } else if (d.state === "REDACTION_REQUIRED") {
      d2Guide = `<div class="workflow-hint"><strong>Next step:</strong> Sensitive data detected (masked below; raw secrets withheld). Click <strong>2. Create Redacted Derivative</strong> to strip secrets into a new SHA-256 candidate and view the sanitized output!</div>`;
    }

    el("d2-detail-body").innerHTML = `
      ${d2Guide}
      <dl class="kv-grid">
        <div class="kv-cell"><dt>Release ID</dt><dd class="mono">${escapeHtml(d.id)}</dd></div>
        <div class="kv-cell"><dt>Requester</dt><dd class="mono">${escapeHtml(d.requester_username)}</dd></div>
        <div class="kv-cell"><dt>Source Scope</dt><dd class="mono">${escapeHtml(d.source_system)}:${escapeHtml(d.source_scope)}</dd></div>
        <div class="kv-cell"><dt>Bound Destination</dt><dd class="mono">${escapeHtml(d.destination_profile_id)} (${escapeHtml(d.external_case_reference)})</dd></div>
        <div class="kv-cell"><dt>Current Candidate</dt><dd class="mono">${escapeHtml(currentObj ? `${currentObj.id} (${currentObj.candidate_type})` : "—")}</dd></div>
        <div class="kv-cell"><dt>Current Candidate SHA-256</dt><dd class="mono">${escapeHtml(currentObj ? currentObj.sha256 : "—")}</dd></div>
      </dl>

      <div class="btn-row" style="margin-bottom: 14px;">
        <button class="btn btn-primary" id="act-d2-collect" ${d.state !== "REQUESTED" ? "disabled" : ""}>
          1. Approve Collection (sourceowner1 / approver1)
        </button>
        <button class="btn" id="act-d2-redact" ${!["REDACTION_REQUIRED", "READY_FOR_RELEASE"].includes(d.state) ? "disabled" : ""}>
          2. Create Redacted Derivative (New SHA-256)
        </button>
        <button class="btn btn-primary" id="act-d2-approve-rel" ${d.state !== "READY_FOR_RELEASE" ? "disabled" : ""}>
          3. Approve Final Hash &amp; Destination (approver1)
        </button>
        <button class="btn btn-primary" id="act-d2-transfer" ${d.state !== "APPROVED_FOR_RELEASE" ? "disabled" : ""}>
          4. Execute Broker Transfer
        </button>
        <button class="btn btn-danger" id="act-d2-sub-dest" ${d.state !== "APPROVED_FOR_RELEASE" ? "disabled" : ""}>
          Test Destination Substitution Attack
        </button>
        <button class="btn" id="act-d2-purge" ${!currentObj ? "disabled" : ""}>
          5. Run Staging Purge
        </button>
        ${
          origObj && origObj.preservation_hold
            ? `<button class="btn" id="act-d2-release-hold">Release Preservation Hold (${escapeHtml(origObj.id)})</button>`
            : ""
        }
        <button class="btn" id="act-d2-vret-doc">Simulate Vendor Return (.txt -> Inbound Quarantine)</button>
        <button class="btn" id="act-d2-vret-bin">Simulate Vendor Return (.bin -> Spawns Domain 1 Intake)</button>
      </div>

      <div class="section-divider">Candidate Lineage &amp; Preservation Hold Status</div>
      ${
        objsRows
          ? `<table class="data-table"><thead><tr><th>Object ID</th><th>Lineage</th><th>SHA-256</th><th>Legal Hold</th><th>Storage</th></tr></thead><tbody>${objsRows}</tbody></table>`
          : `<p style="color:var(--ink-muted); font-size:12.5px;">Not yet collected from source.</p>`
      }

      <div class="section-divider">Masked DLP &amp; Secrets Inspection Findings (Raw Secrets Never Logged)</div>
      ${
        findingsRows
          ? `<table class="data-table"><thead><tr><th>Object</th><th>Finding Type</th><th>Disposition</th><th>Masked Preview</th><th>Fingerprint</th></tr></thead><tbody>${findingsRows}</tbody></table>`
          : `<p style="color:var(--ink-muted); font-size:12.5px;">0 sensitive findings on inspected candidate(s).</p>`
      }

      ${sanitizedPreviewHtml}

      <div class="section-divider">Transfer Receipts (Proving Transfer != Execution) &amp; Vendor Return Routing</div>
      <pre class="code-drawer">${escapeHtml(JSON.stringify({ transfers: d.transfers, vendor_returns: d.vendor_returns }, null, 2))}</pre>
    `;

    el("act-d2-collect")?.addEventListener("click", async () => {
      try {
        await api(`/release/requests/${id}/approve-collect`, { method: "POST", body: { reason: "Scoped log collection authorized" } });
        showToast(`Collection & offline DLP inspection completed for ${id}`, "success");
      } catch (e) {
        showToast(`Denied: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d2-redact")?.addEventListener("click", async () => {
      try {
        await api(`/release/requests/${id}/redact`, { method: "POST" });
        showToast(`Created sanitized derivative candidate with new SHA-256 & re-inspected -> READY_FOR_RELEASE`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });

    el("act-d2-approve-rel")?.addEventListener("click", async () => {
      try {
        await api(`/release/requests/${id}/approve-release`, {
          method: "POST",
          body: {
            approved_sha256: currentObj.sha256,
            destination_profile_id: d.destination_profile_id,
            reason: `Bound exact SHA-256 ${currentObj.sha256.slice(0, 12)}... to ${d.destination_profile_id}`,
          },
        });
        showToast(`Final release approved (bound to hash + ${d.destination_profile_id})`, "success");
      } catch (e) {
        showToast(`Release approval denied: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d2-transfer")?.addEventListener("click", async () => {
      try {
        await api(`/release/requests/${id}/transfer`, { method: "POST", body: {} });
        showToast(`Transfer completed! Staged mode 0444 (non-executable), receipt verified.`, "success");
      } catch (e) {
        showToast(`Transfer blocked: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d2-sub-dest")?.addEventListener("click", async () => {
      const wrongDest = d.destination_profile_id === "vendor-a-support" ? "test-lab" : "vendor-a-support";
      try {
        await api(`/release/requests/${id}/transfer`, {
          method: "POST",
          body: { override_destination: wrongDest },
        });
      } catch (e) {
        showToast(`Destination substitution blocked as expected: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d2-purge")?.addEventListener("click", async () => {
      try {
        const res = await api(`/release/requests/${id}/purge`, { method: "POST" });
        if (res.status === "PARTIAL_HELD") {
          showToast(`Purge blocked on held original (${res.held_objects.join(", ")}); purged ${res.purged_objects.length} derivative(s).`, "info");
        } else {
          showToast(`Staging bytes purged (${res.purged_objects.length} object(s)); audit evidence retained.`, "success");
        }
      } catch (e) {
        showToast(`Purge error: ${e.message}`, "error");
      }
      await refreshAll();
    });

    el("act-d2-release-hold")?.addEventListener("click", async () => {
      try {
        await api(`/release/objects/${origObj.id}/hold`, {
          method: "POST",
          body: { hold: false, reason_reference: "Incident investigation closed; releasing hold" },
        });
        showToast(`Preservation hold released on ${origObj.id}; staging purge may now proceed.`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });

    el("act-d2-vret-doc")?.addEventListener("click", async () => {
      try {
        const res = await api(`/release/requests/${id}/vendor-return`, {
          method: "POST",
          body: { fixture_filename: "vendor-return-demo.txt", attempt_direct_trust: false },
        });
        showToast(`Ordinary vendor return routed to ${res.routed_path} (ClamAV=${res.inspection_verdict})`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });

    el("act-d2-vret-bin")?.addEventListener("click", async () => {
      try {
        const res = await api(`/release/requests/${id}/vendor-return`, {
          method: "POST",
          body: { fixture_filename: "vendor-return-utility.bin", attempt_direct_trust: false },
        });
        showToast(`Binary vendor return routed to Domain 1 Package Intake -> spawned ${res.spawned_pkg_request_id}!`, "success");
      } catch (e) {
        showToast(e.message, "error");
      }
      await refreshAll();
    });
  }

  // --- Audit & Simulation ---
  async function refreshAudit() {
    const dom = el("audit-domain-filter").value;
    const qs = dom ? `?domain=${encodeURIComponent(dom)}` : "";
    const events = await api(`/audit${qs}`);
    el("audit-table-body").innerHTML = events
      .map(
        (e) => `
      <tr>
        <td class="mono">${escapeHtml(e.created_at.replace("T", " ").slice(0, 19))}</td>
        <td class="mono">${escapeHtml(e.domain)}</td>
        <td class="mono">${escapeHtml(e.entity_id)}</td>
        <td class="mono">${escapeHtml(e.action)}</td>
        <td><span class="${badgeClass(e.outcome)}">${escapeHtml(e.outcome)}</span></td>
        <td class="mono">${escapeHtml(e.previous_state || "—")} → ${escapeHtml(e.new_state || "—")}</td>
        <td class="mono">${escapeHtml(e.actor_username)}<br/><span style="color:var(--ink-muted)">[${escapeHtml(e.actor_roles)}]</span></td>
        <td>${escapeHtml(e.reason)}</td>
      </tr>`
      )
      .join("");

    try {
      const sim = await api("/admin/simulation");
      state.simulation = sim;
      el("sim-status-json").textContent = JSON.stringify(sim, null, 2);
    } catch (_) {}
  }

  async function refreshAll() {
    await loadHealth();
    state.d1List = await api("/requests");
    renderD1List();
    if (state.d1SelectedId && state.d1List.some((x) => x.id === state.d1SelectedId)) {
      await selectD1(state.d1SelectedId);
    } else if (state.d1List.length) {
      await selectD1(state.d1List[0].id);
    }

    state.d2List = await api("/release/requests");
    renderD2List();
    if (state.d2SelectedId && state.d2List.some((x) => x.id === state.d2SelectedId)) {
      await selectD2(state.d2SelectedId);
    } else if (state.d2List.length) {
      await selectD2(state.d2List[0].id);
    }

    await refreshAudit();
  }

  // --- Wire Events ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      const target = btn.dataset.tab;
      ["ingress", "release", "audit"].forEach((t) => {
        el(`view-${t}`).classList.toggle("hidden", t !== target);
      });
    });
  });

  el("oidc-persona-select").addEventListener("change", (ev) => switchPersona(ev.target.value));
  el("d1-mode-template").addEventListener("click", () => setD1Mode("template"));
  el("d1-mode-upload").addEventListener("click", () => setD1Mode("upload"));
  el("d2-mode-template").addEventListener("click", () => setD2Mode("template"));
  el("d2-mode-upload").addEventListener("click", () => setD2Mode("upload"));

  wireDropzone("d1-dropzone", "d1-file-input", "d1-file-chip", (file) => {
    state.d1File = file;
    const lower = file.name.toLowerCase();
    if (lower.endsWith(".safetensors") || lower.endsWith(".pkl") || lower.endsWith(".pt")) {
      el("d1-declared-type").value = "model";
    } else if (lower.endsWith(".exe") || lower.endsWith(".bin") || lower.endsWith(".com")) {
      el("d1-declared-type").value = "proprietary_binary";
    }
  });

  wireDropzone("d2-dropzone", "d2-file-input", "d2-file-chip", (file) => {
    state.d2File = file;
    if (file.name.toLowerCase().endsWith(".ps1") || file.name.toLowerCase().endsWith(".sh")) {
      el("d2-dest-profile").value = "test-lab";
    }
  });

  el("d1-template-select").addEventListener("change", (ev) => applyD1Template(Number(ev.target.value)));
  el("d2-template-select").addEventListener("change", (ev) => applyD2Template(Number(ev.target.value)));

  el("d1-submit-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      let created;
      if (state.d1Mode === "upload") {
        if (!state.d1File) {
          showToast("Please choose or drop a local file first.", "error");
          return;
        }
        const fd = new FormData();
        fd.append("file", state.d1File);
        fd.append("declared_type", el("d1-declared-type").value);
        fd.append("expected_sha256", el("d1-expected-sha").value.trim());
        fd.append("auto_match_sha256", String(el("d1-auto-sha").checked));
        fd.append("risk_tier", el("d1-risk-tier").value);
        fd.append("justification", el("d1-justification").value.trim());
        created = await api("/requests/upload", { method: "POST", body: fd });
        showToast(
          `Uploaded '${created.uploaded_filename}' (${formatBytes(created.uploaded_size_bytes)}, sha256=${created.uploaded_sha256.slice(0, 14)}...) -> ${created.id}. Switch to approver1 to run quarantine checks!`,
          "success"
        );
      } else {
        const srcUrl = el("d1-source-url").value.trim();
        if (!srcUrl) {
          showToast("Source URL is required in URL mode.", "error");
          return;
        }
        const form = ev.currentTarget;
        const modelCard = form.dataset.modelCard ? JSON.parse(form.dataset.modelCard) : null;
        created = await api("/requests", {
          method: "POST",
          body: {
            source_url: srcUrl,
            declared_type: el("d1-declared-type").value,
            expected_sha256: el("d1-expected-sha").value.trim() || null,
            risk_tier: el("d1-risk-tier").value,
            justification: el("d1-justification").value.trim(),
            target_use: "POC Workbench Demonstration",
            vendor_name: form.dataset.vendorName || null,
            model_card: modelCard,
          },
        });
        showToast(
          `Submitted ${created.id} as ${state.identity.username}. Switch to approver1 to approve fetch (or click Approve now to test self-approval block!).`,
          "success"
        );
      }
      state.d1SelectedId = created.id;
      await refreshAll();
    } catch (e) {
      showToast(`Submit rejected: ${e.message}`, "error");
    }
  });

  el("d1-recheck-btn").addEventListener("click", async () => {
    try {
      const res = await api("/recheck/run", { method: "POST", body: { reason: "Manual operator Stage 11b recheck" } });
      showToast(`Checked ${res.checked} approved artifact(s): ${res.clean} clean, ${res.suspended.length} auto-suspended.`, "success");
      await refreshAll();
    } catch (e) {
      showToast(`Recheck denied (switch to analyst1 or admin1): ${e.message}`, "error");
    }
  });

  el("d2-submit-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const hold = el("d2-hold-checkbox").checked;
      let created;
      if (state.d2Mode === "upload") {
        if (!state.d2File) {
          showToast("Please choose or drop a local operational file first.", "error");
          return;
        }
        const fd = new FormData();
        fd.append("file", state.d2File);
        fd.append("destination_profile_id", el("d2-dest-profile").value);
        fd.append("external_case_reference", el("d2-case-ref").value.trim());
        fd.append("business_purpose", el("d2-purpose").value.trim());
        fd.append("preservation_hold", String(hold));
        created = await api("/release/requests/upload", { method: "POST", body: fd });
        showToast(
          `Uploaded '${created.uploaded_filename}' (${formatBytes(created.uploaded_size_bytes)}) -> ${created.id}. Switch to sourceowner1 or approver1 to collect & run DLP checks!`,
          "success"
        );
      } else {
        created = await api("/release/requests", {
          method: "POST",
          body: {
            source_scope: el("d2-source-scope").value,
            destination_profile_id: el("d2-dest-profile").value,
            external_case_reference: el("d2-case-ref").value.trim(),
            business_purpose: el("d2-purpose").value.trim(),
            preservation_hold: hold,
            hold_reason_reference: hold ? `HOLD-${el("d2-case-ref").value.trim()}` : null,
          },
        });
        showToast(`Created release request ${created.id}. Switch to sourceowner1 or approver1 to approve collection.`, "success");
      }
      state.d2SelectedId = created.id;
      await refreshAll();
    } catch (e) {
      showToast(`Release request rejected: ${e.message}`, "error");
    }
  });

  el("d1-refresh-btn").addEventListener("click", refreshAll);
  el("d2-refresh-btn").addEventListener("click", refreshAll);
  el("audit-refresh-btn").addEventListener("click", refreshAudit);
  el("audit-domain-filter").addEventListener("change", refreshAudit);

  el("sim-toggle-clamav").addEventListener("click", async () => {
    try {
      const next = !state.simulation.clamav_outage;
      await api("/admin/simulation", { method: "POST", body: { clamav_outage: next } });
      showToast(`Simulated ClamAV Outage = ${next}`, "info");
      await refreshAll();
    } catch (e) {
      showToast(e.message, "error");
    }
  });

  el("sim-toggle-yara-recall").addEventListener("click", async () => {
    try {
      const next = !state.simulation.recheck_yara_enabled;
      await api("/admin/simulation", { method: "POST", body: { recheck_yara_enabled: next } });
      showToast(`Post-Approval YARA Recall Rule = ${next}`, "info");
      await refreshAll();
    } catch (e) {
      showToast(e.message, "error");
    }
  });

  el("sim-reset-all").addEventListener("click", async () => {
    try {
      await api("/admin/demo/reset", { method: "POST", body: { confirm: "RESET-DEMO", domain: "all" } });
      state.d1SelectedId = null;
      state.d2SelectedId = null;
      showToast("Reset complete: cleared requests, staging buckets, IOC feed, and simulation toggles.", "success");
      await refreshAll();
    } catch (e) {
      showToast(`Reset requires admin1 (platform_admin): ${e.message}`, "error");
    }
  });

  // --- Bootstrap UI ---
  async function init() {
    state.identities = await api("/api/identities");
    const sel = el("oidc-persona-select");
    sel.innerHTML = state.identities
      .map((i) => `<option value="${escapeHtml(i.username)}">${escapeHtml(i.display_name)}</option>`)
      .join("");

    await switchPersona("requester1");

    state.templates = await api("/api/templates");
    el("d1-template-select").innerHTML = state.templates.domain1
      .map((t, idx) => `<option value="${idx}">${escapeHtml(t.label)}</option>`)
      .join("");
    applyD1Template(0);

    state.profiles = await api("/release/profiles");
    el("d2-dest-profile").innerHTML = state.profiles
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.id)} — ${escapeHtml(p.name)}</option>`)
      .join("");

    el("d2-template-select").addEventListener("change", (ev) => applyD2Template(Number(ev.target.value)));
    el("d2-template-select").innerHTML = state.templates.domain2
      .map((t, idx) => `<option value="${idx}">${escapeHtml(t.label)}</option>`)
      .join("");
    applyD2Template(0);
  }

  init().catch((err) => showToast(`Initialization error: ${err.message}`, "error"));
})();
