"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
const labels = {
  overview: ["Overview", "A clear starting point for understanding your cryptographic exposure."],
  scanner: ["Discovery scanner", "Find cryptographic references in a source or configuration archive."],
  inventory: ["Cryptographic inventory", "Review the evidence, context, and assumptions behind each finding."],
  risk: ["Risk assessment", "Prioritize findings using data lifetime, migration effort, and your planning horizon."],
  simulator: ["Threat simulator", "Explore how different lifetimes and planning horizons affect urgency."],
  advisor: ["PQC advisor", "Explore standards-based migration directions for the algorithms you discover."],
  roadmap: ["Migration roadmap", "Turn discovery into a practical sequence of review and migration work."],
  reports: ["Reports & export", "Keep a portable copy of your assessment or print a review-ready report."],
  settings: ["Assumptions & limits", "Set planning assumptions and understand what this prototype can tell you."]
};
const NAV_TITLES = Object.fromEntries(Object.entries(labels).map(([key, value]) => [key, value[0]]));
const COL = { Critical: "risk-critical", High: "risk-high", Medium: "risk-medium", Low: "risk-low", "Needs review": "risk-review", "PQC tracked": "risk-pqc", Excluded: "risk-excluded" };
const MAX_ZIP_BYTES = 10 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES = 400;
const MAX_TEXT_FILES = 300;
const MAX_TEXT_FILE_BYTES = 512 * 1024;
const MAX_TOTAL_TEXT_BYTES = 15 * 1024 * 1024;
const MAX_IMPORT_BYTES = 5 * 1024 * 1024;
const MAX_FINDINGS = 3000;
const TEXT_EXTENSIONS = /\.(py|js|jsx|ts|tsx|java|go|cs|cpp|c|h|hpp|rs|php|rb|swift|kt|scala|sh|bash|conf|config|toml|yaml|yml|json|txt|pem|crt|cer|properties|xml|ini|env|gradle|tf|sql|md)$/i;
const RULES = [
  ["RSA", /\bRSA\b|rsa\.|RSAEncryption/i],
  ["ECDSA", /ECDSA|ecdsa\./i],
  ["ECC", /\bECC\b|\bECDH\b|SECP(?:\d+)?R?\d+|P-(?:256|384|521)|ec\.exchange/i],
  ["AES", /\bAES(?:[-_ ]?\d{3})?\b|aes\.|AesGcm/i],
  ["TLS", /TLSv?1\.[0-3]|ssl_protocols|\bTLS\b/i],
  ["X.509", /BEGIN CERTIFICATE|\.(?:crt|pem|cer)\b|x\.?509/i],
  ["ML-KEM", /ML-KEM|Kyber/i],
  ["ML-DSA", /ML-DSA|Dilithium/i],
  ["SLH-DSA", /SLH-DSA|SPHINCS/i]
];
const ALGORITHMS = {
  RSA: { quantum: true, advice: "The use determines the migration path. RSA encryption or key wrapping generally maps to ML-KEM; RSA signatures generally map to ML-DSA or SLH-DSA." },
  ECC: { quantum: true, advice: "For elliptic-curve key agreement, evaluate ML-KEM. Confirm the operation in code before choosing a replacement." },
  ECDSA: { quantum: true, advice: "Evaluate ML-DSA or SLH-DSA for signatures. Check signature size, performance, and the workflows that verify existing signatures." },
  AES: { quantum: false, advice: "Symmetric encryption is affected differently. Confirm the effective key strength and key-management practices; AES-256 is generally the planning target." },
  TLS: { quantum: true, advice: "Review the negotiated key exchange and certificate chain. A hybrid key exchange can support a staged transition where both endpoints allow it." },
  "X.509": { quantum: true, advice: "Inspect the certificate's public-key and signature algorithms, certificate authority support, and client compatibility before planning a replacement." },
  "ML-KEM": { quantum: false, advice: "This is a post-quantum key-establishment candidate. Confirm the implementation, parameters, validation status, and protocol integration." },
  "ML-DSA": { quantum: false, advice: "This is a post-quantum signature candidate. Confirm parameters, implementation validation, signature sizes, and verifier support." },
  "SLH-DSA": { quantum: false, advice: "This is a stateless hash-based post-quantum signature candidate. Check larger signature sizes and operational fit." }
};
const DEMO = {
  "medivault/auth/login.py": "from cryptography.hazmat.primitives.asymmetric import padding, rsa\nprivate_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)\nrsa_signature = private_key.sign(payload, padding.PSS(...), hashes.SHA256())  # RSA signature",
  "medivault/exchange/record_share.py": "shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)  # patient record agreement\ncurve = ec.SECP256R1()",
  "medivault/consent/sign_consent.py": "signature = ec.ECDSA(hashes.SHA256()).sign(consent_document)",
  "medivault/storage/vault_crypto.py": "cipher = AES-256-GCM(key, nonce)  # encrypted medical records",
  "medivault/config/nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3;",
  "medivault/config/cert_config.yaml": "certificate = load_certificate(\"/etc/medivault/server.pem\")",
  "medivault/poc/pqc_trial.py": "kem = ML-KEM-768()  # controlled interoperability pilot"
};
const state = {
  view: "overview", findings: [], scannedAt: "", projectName: "", sourceFiles: 0,
  horizon: 12, simX: 15, simY: 4,
  filters: { search: "", algorithm: "All algorithms", priority: "All priorities", review: "All review states" },
  scanLog: [], toastTimer: null
};

function timeLabel(date = new Date()) { return new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" }).format(date); }
function formatBytes(bytes) { return bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`; }
function badge(priority) { return `<span class="risk-badge ${COL[priority] || COL["Needs review"]}">${esc(priority)}</span>`; }
function toast(message) {
  const element = $("#toast"); element.textContent = message; element.classList.add("is-visible");
  clearTimeout(state.toastTimer); state.toastTimer = setTimeout(() => element.classList.remove("is-visible"), 3200);
}
function metadataForPath(path) {
  const value = path.toLowerCase();
  if (/auth|login|identity|credential/.test(value)) return { category: "Identity & access", lifetime: 5, migration: 2, criticality: "High" };
  if (/exchange|share|transfer|api/.test(value)) return { category: "Data exchange", lifetime: 15, migration: 4, criticality: "High" };
  if (/consent|signature|signing/.test(value)) return { category: "Signatures & consent", lifetime: 10, migration: 3, criticality: "High" };
  if (/vault|storage|encrypt|database|record/.test(value)) return { category: "Stored records", lifetime: 15, migration: 4, criticality: "High" };
  if (/tls|nginx|proxy|gateway|config/.test(value)) return { category: "Network traffic", lifetime: 5, migration: 2, criticality: "Medium" };
  if (/cert|pki|\.pem|\.crt/.test(value)) return { category: "Certificates & PKI", lifetime: 5, migration: 3, criticality: "Medium" };
  if (/poc|pilot|test|demo/.test(value)) return { category: "Pilot / test", lifetime: 3, migration: 1, criticality: "Low" };
  return { category: "Unclassified", lifetime: 5, migration: 2, criticality: "Medium" };
}
function classify(algorithm, line, file) {
  const lower = `${line} ${file}`.toLowerCase();
  if (algorithm === "RSA") {
    if (/sign\s*\(|signature|verify\s*\(|pss|pkcs.?1v1_5/.test(lower)) return { purpose: "Digital signature", confidence: "High", reviewReason: "Signing or verification use is visible in the evidence." };
    if (/encrypt|decrypt|oaep|wrap|unwrap|key.?exchange/.test(lower)) return { purpose: "Encryption / key wrapping", confidence: "High", reviewReason: "Encryption or key-wrapping use is visible in the evidence." };
    return { purpose: "RSA use unclear", confidence: "Low", reviewReason: "The reference does not show whether RSA is used for signing, encryption, or another purpose." };
  }
  if (algorithm === "ECC") {
    if (/ecdh|exchange\s*\(|shared.?secret|derive.?key/.test(lower)) return { purpose: "Key agreement", confidence: "High", reviewReason: "Key-agreement use is visible in the evidence." };
    return { purpose: "Elliptic-curve use unclear", confidence: "Low", reviewReason: "A curve is referenced, but its operation is not clear from this line." };
  }
  if (algorithm === "ECDSA") return { purpose: "Digital signature", confidence: "High", reviewReason: "The signature algorithm is explicit in the evidence." };
  if (algorithm === "AES") {
    const bits = Number((lower.match(/aes[-_ ]?(128|192|256)|key[_ -]?size\s*[=:]\s*(128|192|256)/i) || []).slice(1).find(Boolean) || 0);
    return bits ? { purpose: `Symmetric encryption · ${bits}-bit`, confidence: "High", keyBits: bits, reviewReason: `The evidence indicates a ${bits}-bit key.` } : { purpose: "Symmetric encryption · key size unknown", confidence: "Low", keyBits: 0, reviewReason: "The reference does not reveal the effective key size." };
  }
  if (algorithm === "TLS") {
    if (/hybrid|ml.?kem|kyber/i.test(lower)) return { purpose: "Transport · PQ/hybrid reference", confidence: "Medium", reviewReason: "A post-quantum or hybrid reference appears, but the negotiated configuration still needs validation." };
    return { purpose: "Transport security", confidence: "Medium", reviewReason: "The TLS version is visible; key exchange, cipher suite, and certificate details need review." };
  }
  if (algorithm === "X.509") return { purpose: "Certificate / PKI", confidence: "Medium", reviewReason: "A certificate reference is visible; its key and signature algorithms were not parsed." };
  return { purpose: "Post-quantum candidate", confidence: "Medium", reviewReason: "A post-quantum algorithm reference was found; verify the implementation and its production role." };
}
function priorityFor(finding) {
  if (finding.reviewStatus === "False positive") return "Excluded";
  if (finding.algorithm.startsWith("ML-") || finding.algorithm === "SLH-DSA") return "PQC tracked";
  if (finding.confidence === "Low") return "Needs review";
  if (finding.algorithm === "AES") {
    if (!finding.keyBits) return "Needs review";
    return finding.keyBits >= 256 ? "Low" : "Medium";
  }
  if (finding.algorithm === "TLS" || finding.algorithm === "X.509") return "Needs review";
  if (!ALGORITHMS[finding.algorithm]?.quantum) return "Needs review";
  if (finding.lifetime + finding.migration >= state.horizon) {
    return finding.criticality === "High" ? "Critical" : finding.criticality === "Medium" ? "High" : "Medium";
  }
  return finding.criticality === "High" ? "Medium" : "Low";
}
function makeFindings(files) {
  const results = []; let sequence = 0;
  for (const [file, text] of Object.entries(files)) {
    const lines = String(text).split(/\r?\n/); const meta = metadataForPath(file);
    lines.forEach((rawLine, lineIndex) => {
      const line = rawLine.trim(); if (!line) return;
      for (const [algorithm, pattern] of RULES) {
        if (!pattern.test(line)) continue;
        const info = classify(algorithm, line, file);
        results.push({
          id: `AQ-${String(++sequence).padStart(4, "0")}`, algorithm, file, line: lineIndex + 1,
          evidence: line.slice(0, 240), purpose: info.purpose, confidence: info.confidence,
          reviewReason: info.reviewReason, keyBits: info.keyBits || 0,
          category: meta.category, lifetime: meta.lifetime, migration: meta.migration,
          criticality: meta.criticality, owner: "", reviewStatus: "Unreviewed"
        });
        if (results.length >= MAX_FINDINGS) return results;
      }
    });
    if (results.length >= MAX_FINDINGS) break;
  }
  return results;
}
function counts() {
  const included = state.findings.filter((finding) => priorityFor(finding) !== "Excluded");
  const tally = (name) => included.filter((finding) => priorityFor(finding) === name).length;
  return { included, critical: tally("Critical"), high: tally("High"), review: tally("Needs review"), pqc: tally("PQC tracked"), algorithms: new Set(included.map((finding) => finding.algorithm)).size };
}
function fmtDate(date) { return new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }).format(date); }
function projectLabel() { return state.projectName || "Current assessment"; }
function summaryCard(label, value, note, color = "blue") { return `<article class="card stat-card accent-${color}"><div class="stat-label">${esc(label)}</div><div class="stat-value">${esc(value)}</div><div class="stat-note">${esc(note)}</div></article>`; }
function emptyState(title, body, action = "scanner") { return `<div class="card empty-state"><div class="empty-state-mark">⌕</div><h2>${esc(title)}</h2><p>${esc(body)}</p><button class="button button-primary" data-navigate="${action}">Start with a sample or scan a ZIP</button></div>`; }
function renderOverview() {
  const c = counts();
  if (!state.findings.length) return `<div class="stack">
    <section class="card hero-card"><div><div class="eyebrow">CRYPTOGRAPHIC DISCOVERY · RISK · MIGRATION</div><h2>Know where cryptography lives before you need to change it.</h2><p>Build a reviewable inventory from source and configuration files. See which references deserve attention and map a path toward post-quantum readiness.</p><div class="hero-actions"><button class="button button-primary" data-navigate="scanner">Scan a project ZIP <span aria-hidden="true">→</span></button><button class="button button-secondary" data-action="demo">Explore sample assessment</button></div></div><div class="hero-art" aria-hidden="true"><svg viewBox="0 0 240 160" fill="none"><path d="M120 10 201 39v51c0 43-37 68-81 82C76 158 39 133 39 90V39l81-29Z" stroke="currentColor" stroke-width="2"/><path d="M120 48a29 29 0 1 0 0 58 29 29 0 0 0 0-58Z" stroke="#6bc8ff" stroke-width="2"/><path d="M120 48c15 12 15 46 0 58m-27-29h54" stroke="#6bc8ff" stroke-width="2"/><circle cx="197" cy="31" r="5" fill="#5bc7bc"/><circle cx="49" cy="112" r="4" fill="#5bc7bc"/></svg></div></section>
    <div class="grid-3"><article class="card"><div class="card-title-row"><h2 class="card-title">Discover</h2><span class="nav-icon">⌕</span></div><p class="card-description">Scan local source and configuration files for common cryptographic references.</p><div class="small muted">Bounded ZIP processing · no files executed</div></article><article class="card"><div class="card-title-row"><h2 class="card-title">Assess</h2><span class="nav-icon">◈</span></div><p class="card-description">Review findings with transparent assumptions about lifetime, migration effort, and business impact.</p><div class="small muted">Owner editable · evidence attached</div></article><article class="card"><div class="card-title-row"><h2 class="card-title">Plan</h2><span class="nav-icon">↗</span></div><p class="card-description">Explore migration directions and carry a portable report into a real discovery program.</p><div class="small muted">JSON · CSV · print-ready report</div></article></div>
    <div class="info-strip"><span class="info-icon">i</span><span>Start with the synthetic MediVault sample to explore the workflow, or scan a ZIP from your device. The sample is fictional and contains no personal or production data.</span></div>
  </div>`;
  const top = [...c.included].filter((finding) => ["Critical", "High", "Needs review"].includes(priorityFor(finding))).sort((a, b) => ["Critical", "High", "Needs review"].indexOf(priorityFor(a)) - ["Critical", "High", "Needs review"].indexOf(priorityFor(b))).slice(0, 4);
  const bucketLabels = ["Critical", "High", "Medium", "Low", "Needs review", "PQC tracked"];
  const distributions = bucketLabels.map((label) => [label, c.included.filter((finding) => priorityFor(finding) === label).length]);
  const max = Math.max(1, ...distributions.map((item) => item[1]));
  const bars = distributions.filter((item) => item[1]).map(([label, value]) => `<div class="progress-row"><span>${esc(label)}</span><progress value="${value}" max="${max}" aria-label="${esc(label)} findings"></progress><b>${value}</b></div>`).join("") || `<p class="small muted">No findings to summarize yet.</p>`;
  return `<div class="stack">
    <section class="card hero-card"><div><div class="eyebrow">${esc(projectLabel().toUpperCase())} · READINESS SNAPSHOT</div><h2>Your discovery is ready for review.</h2><p>${state.findings.length} references across ${state.sourceFiles} source/configuration files. Check the evidence and validate the assumed data context with your system owners.</p><div class="hero-actions"><button class="button button-primary" data-navigate="inventory">Review inventory <span aria-hidden="true">→</span></button><button class="button button-secondary" data-navigate="reports">Export assessment</button></div></div><div class="hero-art" aria-hidden="true"><svg viewBox="0 0 240 160" fill="none"><path d="M120 10 201 39v51c0 43-37 68-81 82C76 158 39 133 39 90V39l81-29Z" stroke="currentColor" stroke-width="2"/><path d="M120 48a29 29 0 1 0 0 58 29 29 0 0 0 0-58Z" stroke="#6bc8ff" stroke-width="2"/><path d="M120 48c15 12 15 46 0 58m-27-29h54" stroke="#6bc8ff" stroke-width="2"/><circle cx="197" cy="31" r="5" fill="#5bc7bc"/></svg></div></section>
    <div class="grid-4">${summaryCard("References found", state.findings.length, `${state.sourceFiles} files inspected`)}${summaryCard("Critical / high", c.critical + c.high, `At a ${state.horizon}-year horizon`, "red")}${summaryCard("Need validation", c.review, "Context or strength unclear", "amber")}${summaryCard("Algorithms seen", c.algorithms, `${c.pqc} PQC candidate reference(s)`, "green")}</div>
    <div class="grid-2"><section class="card"><div class="card-title-row"><h2 class="card-title">Priority overview</h2><button class="link-button" data-navigate="risk">Open assessment →</button></div><div class="progress-list">${bars}</div></section><section class="card"><div class="card-title-row"><h2 class="card-title">First findings to review</h2><span class="muted micro">Top items</span></div><div class="priority-list">${top.map((finding) => `<div class="priority-row">${badge(priorityFor(finding))}<div><strong>${esc(finding.algorithm)} · ${esc(finding.purpose)}</strong><small>${esc(finding.file.split("/").pop())} · ${esc(finding.category)}</small></div><button class="link-button" data-edit="${esc(finding.id)}">Review</button></div>`).join("") || `<p class="small muted">Nothing currently ranks high. Review the inventory to confirm the remaining evidence.</p>`}</div></section></div>
    <div class="info-strip"><span class="info-icon">i</span><span>Priority labels are planning signals, not proof of production exposure. Validate each finding, its data lifetime, and its criticality with the relevant owner.</span></div>
  </div>`;
}
function renderScanner() {
  const sampleLog = state.scanLog.length ? state.scanLog.slice(-8).map((item) => `<div class="log-row"><span class="log-mark">›</span><span>${esc(item)}</span></div>`).join("") : `<p class="small muted">Your latest scan summary will appear here.</p>`;
  return `<div class="grid-2"><section class="card"><div class="card-title-row"><h2 class="card-title">Scan a project archive</h2><span class="risk-badge risk-low">Browser only</span></div><p class="card-description">Choose a ZIP file containing source or configuration text. Files are read in memory and are never uploaded.</p><label class="dropzone" id="dropzone"><input id="zip-input" type="file" accept=".zip,application/zip" aria-label="Choose a ZIP archive"><span><span class="drop-icon">↑</span><strong>Drop a ZIP here, or choose a file</strong><span>Maximum 10 MB · up to 300 text files · source/config formats</span></span></label><div class="scan-state" id="scan-state">${state.findings.length ? `Last scan: ${esc(projectLabel())} · ${state.findings.length} references` : "Ready when you are."}</div><div class="hero-actions spaced-top"><button class="button button-primary" data-action="demo">Load synthetic sample</button><button class="button button-secondary" data-navigate="settings">View scan limits</button></div></section>
  <div class="stack"><section class="card"><div class="card-title-row"><h2 class="card-title">What the scan does</h2></div><div class="step-list"><div class="step-row"><span class="step-number">1</span><div><strong>Inspect supported text files</strong><span>Source, infrastructure, and configuration formats are read from your local ZIP.</span></div></div><div class="step-row"><span class="step-number">2</span><div><strong>Match cryptographic references</strong><span>Evidence includes file, line number, and the matching source line.</span></div></div><div class="step-row"><span class="step-number">3</span><div><strong>Review assumptions</strong><span>Filename clues are only starting estimates. Edit them in the inventory.</span></div></div></div></section><section class="card"><div class="card-title-row"><h2 class="card-title">Scan activity</h2><span class="muted micro">Session only</span></div><div class="scan-log" id="scan-log">${sampleLog}</div></section></div></div>`;
}
function filteredFindings() {
  const search = state.filters.search.trim().toLowerCase();
  return state.findings.filter((finding) => {
    const priority = priorityFor(finding);
    const matchesSearch = !search || `${finding.file} ${finding.algorithm} ${finding.purpose} ${finding.evidence} ${finding.category} ${finding.owner} ${finding.reviewStatus}`.toLowerCase().includes(search);
    return matchesSearch && (state.filters.algorithm === "All algorithms" || state.filters.algorithm === finding.algorithm)
      && (state.filters.priority === "All priorities" || state.filters.priority === priority)
      && (state.filters.review === "All review states" || state.filters.review === finding.reviewStatus);
  });
}
function inventoryRows(findings) {
  if (!findings.length) return `<tr><td colspan="8"><div class="empty-state"><div class="empty-state-mark">⌕</div><h2>No matching findings</h2><p>Try changing the search or filters, or run a scan to populate the inventory.</p></div></td></tr>`;
  return findings.map((finding) => `<tr><td><span class="table-primary">${esc(finding.algorithm)}</span><span class="table-secondary">${esc(finding.purpose)}</span></td><td><span class="table-primary">${esc(finding.file.split("/").pop())}:${finding.line}</span><span class="table-secondary">${esc(finding.file)}</span></td><td><code class="code-evidence" title="${esc(finding.evidence)}">${esc(finding.evidence)}</code></td><td>${esc(finding.category)}</td><td>${finding.lifetime}y + ${finding.migration}y</td><td>${badge(priorityFor(finding))}</td><td><span class="table-primary">${esc(finding.reviewStatus)}</span><span class="table-secondary">${esc(finding.owner || "No owner")}</span></td><td><button class="link-button" data-edit="${esc(finding.id)}">Review</button></td></tr>`).join("");
}
function renderInventory() {
  if (!state.findings.length) return emptyState("Your inventory starts with discovery", "Run the synthetic sample or scan a source archive. Each finding will carry file and line evidence, with assumptions you can edit.", "scanner");
  const algorithms = [...new Set(state.findings.map((finding) => finding.algorithm))].sort();
  const priorities = ["Critical", "High", "Medium", "Low", "Needs review", "PQC tracked", "Excluded"];
  return `<div class="card"><div class="toolbar"><div class="toolbar-left"><input class="field field-search" id="inventory-search" type="search" placeholder="Search file, evidence, algorithm…" value="${esc(state.filters.search)}" aria-label="Search findings"><select class="select-field" id="algorithm-filter" aria-label="Filter by algorithm"><option>All algorithms</option>${algorithms.map((algorithm) => `<option ${state.filters.algorithm === algorithm ? "selected" : ""}>${esc(algorithm)}</option>`).join("")}</select><select class="select-field" id="priority-filter" aria-label="Filter by priority"><option>All priorities</option>${priorities.map((priority) => `<option ${state.filters.priority === priority ? "selected" : ""}>${esc(priority)}</option>`).join("")}</select><select class="select-field" id="review-filter" aria-label="Filter by review status"><option>All review states</option>${["Unreviewed", "Confirmed", "False positive"].map((review) => `<option ${state.filters.review === review ? "selected" : ""}>${review}</option>`).join("")}</select></div><div class="toolbar-right"><span class="filter-count" id="inventory-count">${filteredFindings().length} of ${state.findings.length}</span><button class="button button-secondary button-small" data-action="export-csv">Export CSV</button></div></div>
  <div class="table-wrap"><table class="data-table"><thead><tr><th>Algorithm & use</th><th>Source location</th><th>Evidence</th><th>Data context</th><th>Lifetime + migration</th><th>Priority</th><th>Review status</th><th></th></tr></thead><tbody id="inventory-body">${inventoryRows(filteredFindings())}</tbody></table></div><div class="info-strip inventory-note"><span class="info-icon">i</span><span>Estimates are editable. Review a row to confirm its use, lifetime, migration time, impact, owner, or mark it as a false positive.</span></div></div>`;
}
function renderRisk() {
  if (!state.findings.length) return emptyState("Risk starts with evidence", "Run a scan to see how each finding compares with your chosen threat horizon.", "scanner");
  const visible = [...state.findings].filter((finding) => priorityFor(finding) !== "Excluded").sort((a, b) => ["Critical", "High", "Needs review", "Medium", "Low", "PQC tracked"].indexOf(priorityFor(a)) - ["Critical", "High", "Needs review", "Medium", "Low", "PQC tracked"].indexOf(priorityFor(b)));
  const buckets = ["Critical", "High", "Medium", "Low", "Needs review", "PQC tracked"];
  const summary = buckets.map((priority) => `<div class="summary-pill"><strong>${visible.filter((finding) => priorityFor(finding) === priority).length}</strong><span>${esc(priority)}</span></div>`).join("");
  return `<div class="stack"><section class="card"><div class="card-title-row"><h2 class="card-title">Assessment at a glance</h2><span class="muted small">${state.horizon}-year planning horizon</span></div><div class="report-summary">${summary}</div></section><section class="card"><div class="card-title-row"><h2 class="card-title">Risk register</h2><span class="muted micro">Sorted by planning priority</span></div><p class="card-description">For classical public-key findings, lifetime + migration time at or beyond the horizon signals earlier planning. Unclear evidence, AES strength, TLS configuration, and certificate details need human review.</p><div class="table-wrap"><table class="data-table"><thead><tr><th>Priority</th><th>Algorithm / evidence</th><th>Data context</th><th>Window</th><th>Impact</th><th>Recommended next step</th><th></th></tr></thead><tbody>${visible.map((finding) => `<tr><td>${badge(priorityFor(finding))}</td><td><span class="table-primary">${esc(finding.algorithm)} · ${esc(finding.purpose)}</span><span class="table-secondary">${esc(finding.file.split("/").pop())}:${finding.line}</span></td><td>${esc(finding.category)}</td><td>${finding.lifetime} + ${finding.migration} = ${finding.lifetime + finding.migration}y</td><td>${esc(finding.criticality)}</td><td>${esc(finding.reviewReason)}</td><td><button class="link-button" data-edit="${esc(finding.id)}">Review</button></td></tr>`).join("")}</tbody></table></div></section><div class="info-strip"><span class="info-icon">i</span><span>These labels are a simplified planning model. They do not forecast quantum-computer arrival or prove an exploitable production path.</span></div></div>`;
}
function renderSimulator() {
  const scenarioHit = state.simX + state.simY >= state.horizon;
  const impacted = state.findings.filter((finding) => priorityFor(finding) === "Critical" || priorityFor(finding) === "High").length;
  return `<div class="grid-2"><section class="card"><div class="card-title-row"><h2 class="card-title">Explore a planning scenario</h2></div><p class="card-description">X and Y describe one scenario. The global horizon also updates risk labels throughout the workspace.</p>${rangeControl("Scenario data lifetime", "sim-x", state.simX, 1, 30)}${rangeControl("Scenario migration time", "sim-y", state.simY, 1, 10)}${rangeControl("Planning horizon", "horizon", state.horizon, 3, 30)}<div class="sim-equation"><div class="sim-block"><strong>${state.simX}</strong><small>X · data lifetime</small></div><span class="sim-op">+</span><div class="sim-block"><strong>${state.simY}</strong><small>Y · migration time</small></div><span class="sim-op">vs</span><div class="sim-block"><strong>${state.horizon}</strong><small>Z · planning horizon</small></div></div><div class="sim-result ${scenarioHit ? "is-alert" : ""}">${scenarioHit ? "Plan the assessment and migration work early: X + Y reaches or passes the selected horizon." : "This scenario ends before the selected horizon. Keep monitoring and validate the underlying assumptions."}</div></section><section class="card"><div class="card-title-row"><h2 class="card-title">What changes in this workspace</h2></div><div class="metric-inline"><strong>${impacted}</strong> critical/high finding(s) at this horizon</div><div class="progress-list spaced-top-large">${["Critical", "High", "Medium", "Low", "Needs review"].map((priority) => { const value = state.findings.filter((finding) => priorityFor(finding) === priority).length; return `<div class="progress-row"><span>${esc(priority)}</span><progress value="${value}" max="${Math.max(1, state.findings.length)}" aria-label="${esc(priority)} findings"></progress><b>${value}</b></div>`; }).join("")}</div><p class="card-description spaced-top-large">Changes apply immediately to overview, risk assessment, and export. Finding-specific lifetimes and migration estimates remain individually editable.</p></section></div>`;
}
function rangeControl(label, id, value, min, max) { return `<div class="range-control"><label for="${id}">${esc(label)}</label><output id="${id}-value" for="${id}">${value} years</output><input id="${id}" type="range" min="${min}" max="${max}" value="${value}"></div>`; }
function renderAdvisor() {
  if (!state.findings.length) return emptyState("Recommendations follow discovery", "Scan a project to see migration directions for the algorithms found.", "scanner");
  const algorithms = [...new Set(state.findings.map((finding) => finding.algorithm))];
  return `<div class="stack"><section class="card"><div class="card-title-row"><h2 class="card-title">Migration directions to evaluate</h2><span class="risk-badge risk-pqc">Planning guidance</span></div><p class="card-description">Recommendations are starting points based on the detected algorithm. Confirm the actual operation and system constraints before selecting a replacement.</p>${algorithms.map((algorithm) => { const related = state.findings.filter((finding) => finding.algorithm === algorithm); return `<div class="advice-row"><span class="algorithm-chip">${esc(algorithm)}</span><span class="advice-arrow">→</span><div><span class="target-chip">${algorithm === "RSA" ? "ML-KEM or ML-DSA / SLH-DSA" : algorithm === "ECC" ? "ML-KEM (key agreement)" : algorithm === "ECDSA" ? "ML-DSA / SLH-DSA" : algorithm === "AES" ? "Confirm AES-256 and key management" : algorithm === "TLS" ? "Hybrid key exchange · validate endpoints" : algorithm === "X.509" ? "PQC / hybrid PKI · plan CA support" : "Validate PQC implementation"}</span><p class="advice-copy"><strong>${related.length} reference(s).</strong> ${esc(ALGORITHMS[algorithm].advice)} ${related.some((finding) => finding.confidence === "Low") ? "At least one finding has unclear use or key strength; review it before deciding." : ""}</p></div></div>`; }).join("")}</section><div class="info-strip"><span class="info-icon">i</span><span>NIST PQC algorithm names here identify migration directions. This prototype does not validate cryptographic modules, implementations, or regulatory requirements.</span></div></div>`;
}
function renderRoadmap() {
  if (!state.findings.length) return emptyState("A roadmap needs an inventory", "Run a sample or scan first; the roadmap will use your finding mix to suggest a review sequence.", "scanner");
  const c = counts(); const high = c.critical + c.high;
  const steps = [
    ["Validate discovery evidence", `${state.findings.length} references found. Confirm which are active, production-relevant, and still maintained.`, `${c.review} need context review`],
    ["Assign owners and data context", `Confirm owners and validate the lifetime and impact assumptions for ${state.findings.length} findings.`, `${new Set(state.findings.map((finding) => finding.category)).size} data contexts`],
    ["Prioritize long-lived exposure", `Assess ${high} critical/high priority references against retention and migration timelines.`, `${state.horizon}-year horizon`],
    ["Check platform readiness", `Review crypto libraries, protocols, certificates, vendors, and client compatibility for relevant PQC options.`, `${c.algorithms} algorithm families`],
    ["Pilot hybrid or PQC changes", "Start in a controlled, measurable environment. Test interoperability, performance, and rollback paths.", "Technical validation"],
    ["Maintain the inventory", "Keep crypto dependencies visible through releases, acquisitions, and vendor changes. Rescan after meaningful updates.", "Repeatable process"]
  ];
  return `<div class="grid-2"><section class="card"><div class="card-title-row"><h2 class="card-title">Suggested sequence</h2><span class="muted small">Tailored to ${esc(projectLabel())}</span></div>${steps.map((step, index) => `<div class="roadmap-step"><span class="roadmap-num">${index + 1}</span><div><strong>${esc(step[0])}</strong><p>${esc(step[1])}</p></div><span class="roadmap-count">${esc(step[2])}</span></div>`).join("")}</section><section class="stack"><section class="card"><div class="card-title-row"><h2 class="card-title">Current planning inputs</h2></div><div class="setting-row"><div><strong>Threat horizon</strong><span>Shared by risk, simulator, and reports</span></div><b>${state.horizon} years</b></div><div class="setting-row"><div><strong>High-priority findings</strong><span>Calculated from current assumptions</span></div><b>${high}</b></div><div class="setting-row"><div><strong>Unassigned owners</strong><span>Fill these in during evidence review</span></div><b>${state.findings.filter((finding) => !finding.owner && finding.reviewStatus !== "False positive").length}</b></div></section><section class="info-strip"><span class="info-icon">i</span><span>This is a planning sequence. Project dates, budgets, procurement, and compliance steps need input from your organization.</span></section></section></div>`;
}
function renderReports() {
  if (!state.findings.length) return emptyState("Create an assessment first", "Load the sample or scan a ZIP to export your current findings and assumptions.", "scanner");
  const c = counts();
  return `<div class="stack"><section class="card"><div class="card-title-row"><div><h2 class="card-title">Assessment report</h2><p class="card-description report-subtitle">${esc(projectLabel())} · scanned ${esc(state.scannedAt)}</p></div><button class="button button-primary button-small no-print" data-action="print">Print / save PDF</button></div><div class="report-summary"><div class="summary-pill"><strong>${c.included.length}</strong><span>In-scope findings</span></div><div class="summary-pill"><strong>${c.critical + c.high}</strong><span>Critical / high</span></div><div class="summary-pill"><strong>${c.review}</strong><span>Needs review</span></div><div class="summary-pill"><strong>${state.horizon}y</strong><span>Horizon assumption</span></div></div><div class="info-strip report-note"><span class="info-icon">i</span><span>Finding references are not proof of live usage. Lifetime, migration, and criticality values should be confirmed by system owners. This report is a planning aid.</span></div></section>
  <section class="card no-print"><div class="card-title-row"><h2 class="card-title">Take your data with you</h2></div><p class="card-description">Export the assessment as JSON to preserve review fields, or as CSV for spreadsheet review. The JSON file is AegisQ's simplified assessment format, not a CycloneDX compliant CBOM.</p><div class="hero-actions"><button class="button button-primary" data-action="export-json">Download assessment JSON</button><button class="button button-secondary" data-action="export-csv">Download findings CSV</button><label class="button button-secondary" for="json-input">Import assessment JSON</label><input id="json-input" type="file" accept="application/json,.json" hidden></div></section>
  <section class="card"><div class="card-title-row"><h2 class="card-title">Finding register</h2><button class="link-button no-print" data-navigate="inventory">Open editable inventory →</button></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Algorithm</th><th>Location</th><th>Purpose</th><th>Data context</th><th>Priority</th><th>Review</th></tr></thead><tbody>${state.findings.filter((finding) => priorityFor(finding) !== "Excluded").map((finding) => `<tr><td>${esc(finding.algorithm)}</td><td>${esc(finding.file.split("/").pop())}:${finding.line}</td><td>${esc(finding.purpose)}</td><td>${esc(finding.category)}</td><td>${badge(priorityFor(finding))}</td><td>${esc(finding.reviewStatus)}</td></tr>`).join("")}</tbody></table></div></section></div>`;
}
function renderSettings() {
  return `<div class="grid-2"><section class="card"><div class="card-title-row"><h2 class="card-title">Planning assumptions</h2></div><p class="card-description">Set the horizon used in risk labels and reports. Each finding's lifetime, migration time, and criticality can be edited in its review panel.</p>${rangeControl("Shared planning horizon (Z)", "horizon", state.horizon, 3, 30)}<div class="setting-row"><div><strong>Rule of thumb</strong><span>For classical public-key findings, data lifetime + migration time reaching the horizon raises planning urgency.</span></div><span class="risk-badge risk-medium">X + Y ≥ Z</span></div><div class="setting-row"><div><strong>Per-finding review</strong><span>Values initially use lightweight filename clues and should be confirmed with owners.</span></div><button class="link-button" data-navigate="inventory">Edit inventory →</button></div></section><section class="card"><div class="card-title-row"><h2 class="card-title">Data handling & scan boundaries</h2></div>${[["Local processing", "ZIP contents are processed in memory in this page. There is no scan API or upload endpoint."], ["Session-only state", "Findings are held in memory. Refreshing or closing the page clears the assessment; export JSON to preserve it."], ["Archive limits", "10 MB compressed, 400 archive entries, 300 text files, 512 KB per text file, and 15 MB total extracted text."], ["Not a security audit", "Pattern matches can miss crypto use or flag examples and documentation. No code is executed."], ["Simplified inventory", "The JSON/CSV exports and inventory are planning artifacts; the format is not schema-compliant CycloneDX."]].map(([title, detail]) => `<div class="setting-row"><div><strong>${esc(title)}</strong><span>${esc(detail)}</span></div></div>`).join("")}</section></div>`;
}
function render() {
  const content = $("#page-content"); const [title, description] = labels[state.view];
  $("#page-title").textContent = title; $("#page-description").textContent = description;
  $("#breadcrumb-current").textContent = title; $("#page-eyebrow").textContent = state.findings.length ? `${projectLabel().toUpperCase()} · READINESS WORKSPACE` : "READINESS WORKSPACE";
  $("#heading-meta").textContent = state.scannedAt ? `Last scan · ${state.scannedAt}` : "No assessment loaded";
  $$(".nav-item[data-view]").forEach((button) => button.classList.toggle("is-active", button.dataset.view === state.view));
  const view = { overview: renderOverview, scanner: renderScanner, inventory: renderInventory, risk: renderRisk, simulator: renderSimulator, advisor: renderAdvisor, roadmap: renderRoadmap, reports: renderReports, settings: renderSettings }[state.view];
  content.innerHTML = view();
  bindDropzone();
}
function bindDropzone() {
  const zone = $("#dropzone"); if (!zone) return;
  for (const eventName of ["dragenter", "dragover"]) zone.addEventListener(eventName, (event) => { event.preventDefault(); zone.classList.add("is-over"); });
  for (const eventName of ["dragleave", "drop"]) zone.addEventListener(eventName, (event) => { event.preventDefault(); zone.classList.remove("is-over"); });
  zone.addEventListener("drop", (event) => scanZip(event.dataTransfer?.files?.[0]));
}
function navigate(view) {
  if (!labels[view]) return;
  state.view = view; $("#sidebar").classList.remove("is-open"); $("#scrim").classList.remove("is-visible"); $("#mobile-menu").setAttribute("aria-expanded", "false"); render();
  if (window.matchMedia("(max-width: 760px)").matches) $("#main-content").focus({ preventScroll: true });
}
function openFinding(id) {
  const finding = state.findings.find((candidate) => candidate.id === id); if (!finding) return;
  const dialog = $("#detail-dialog");
  dialog.innerHTML = `<div class="dialog-head"><div><h2 id="dialog-title">Review ${esc(finding.algorithm)} reference</h2><p>${esc(finding.file)} · line ${finding.line} · ${esc(finding.id)}</p></div><button class="icon-close" type="button" data-action="close-dialog" aria-label="Close">×</button></div><form id="finding-form"><div class="dialog-body"><div class="form-group full"><label>Evidence from scanned file</label><div class="evidence-box">${esc(finding.evidence)}</div></div><div class="form-group"><label for="edit-purpose">Use / purpose</label><input id="edit-purpose" name="purpose" maxlength="100" value="${esc(finding.purpose)}" required></div><div class="form-group"><label for="edit-category">Data context</label><input id="edit-category" name="category" maxlength="100" value="${esc(finding.category)}" required></div><div class="form-group"><label for="edit-lifetime">Data lifetime (years)</label><input id="edit-lifetime" name="lifetime" type="number" min="1" max="100" value="${finding.lifetime}" required></div><div class="form-group"><label for="edit-migration">Migration time (years)</label><input id="edit-migration" name="migration" type="number" min="1" max="30" value="${finding.migration}" required></div><div class="form-group"><label for="edit-criticality">Business impact</label><select id="edit-criticality" name="criticality"><option ${finding.criticality === "High" ? "selected" : ""}>High</option><option ${finding.criticality === "Medium" ? "selected" : ""}>Medium</option><option ${finding.criticality === "Low" ? "selected" : ""}>Low</option></select></div><div class="form-group"><label for="edit-owner">Owner</label><input id="edit-owner" name="owner" maxlength="100" value="${esc(finding.owner)}" placeholder="Team or service owner"></div><div class="form-group full"><label for="edit-review">Evidence review status</label><select id="edit-review" name="reviewStatus"><option ${finding.reviewStatus === "Unreviewed" ? "selected" : ""}>Unreviewed</option><option ${finding.reviewStatus === "Confirmed" ? "selected" : ""}>Confirmed</option><option ${finding.reviewStatus === "False positive" ? "selected" : ""}>False positive</option></select></div><div class="form-group full"><label>Scanner confidence note</label><div class="evidence-box">${esc(finding.reviewReason)} Confidence: ${esc(finding.confidence)}.</div></div></div><div class="dialog-actions"><button class="button button-secondary" type="button" data-action="close-dialog">Cancel</button><button class="button button-primary" type="submit">Save review</button></div></form>`;
  $("#finding-form", dialog).addEventListener("submit", (event) => {
    event.preventDefault(); const form = new FormData(event.currentTarget);
    finding.purpose = String(form.get("purpose")).trim(); finding.category = String(form.get("category")).trim();
    finding.lifetime = Number(form.get("lifetime")); finding.migration = Number(form.get("migration"));
    finding.criticality = String(form.get("criticality")); finding.owner = String(form.get("owner")).trim(); finding.reviewStatus = String(form.get("reviewStatus"));
    dialog.close(); render(); toast("Finding review saved for this session.");
  });
  dialog.showModal();
}

function safeZipName(name) {
  if (!name || name.length > 512 || name.startsWith("/") || name.startsWith("\\") || /^[a-z]:/i.test(name) || name.includes("\\") || /[\u0000-\u001f\u007f]/.test(name)) return false;
  return !name.split("/").some((part) => part === "..");
}
function findEocd(view) {
  const start = Math.max(0, view.byteLength - 22 - 65535);
  for (let offset = view.byteLength - 22; offset >= start; offset--) {
    if (view.getUint32(offset, true) === 0x06054b50 && offset + 22 + view.getUint16(offset + 20, true) === view.byteLength) return offset;
  }
  return -1;
}
function parseZip(buffer) {
  const view = new DataView(buffer); const bytes = new Uint8Array(buffer); const decoder = new TextDecoder(); const eocd = findEocd(view);
  if (eocd < 0 || eocd + 22 > view.byteLength) throw new Error("This does not look like a supported ZIP archive.");
  const commentLength = view.getUint16(eocd + 20, true);
  if (eocd + 22 + commentLength !== view.byteLength) throw new Error("The ZIP directory is malformed or incomplete.");
  const disk = view.getUint16(eocd + 4, true); const centralDisk = view.getUint16(eocd + 6, true);
  const diskCount = view.getUint16(eocd + 8, true); const count = view.getUint16(eocd + 10, true);
  const centralSize = view.getUint32(eocd + 12, true); const centralOffset = view.getUint32(eocd + 16, true);
  if (disk !== 0 || centralDisk !== 0 || diskCount !== count || count === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) throw new Error("Multi-volume and ZIP64 archives are not supported.");
  if (count > MAX_ARCHIVE_ENTRIES) throw new Error(`The archive has more than ${MAX_ARCHIVE_ENTRIES} entries.`);
  if (centralOffset + centralSize > eocd || centralOffset + centralSize < centralOffset) throw new Error("The ZIP directory is outside the archive bounds.");
  const entries = []; const dataRanges = []; const entryNames = new Set(); let cursor = centralOffset;
  for (let index = 0; index < count; index++) {
    if (cursor + 46 > centralOffset + centralSize || view.getUint32(cursor, true) !== 0x02014b50) throw new Error("The ZIP directory contains an invalid entry.");
    const flags = view.getUint16(cursor + 8, true); const method = view.getUint16(cursor + 10, true);
    const compressedSize = view.getUint32(cursor + 20, true); const size = view.getUint32(cursor + 24, true);
    const nameLength = view.getUint16(cursor + 28, true); const extraLength = view.getUint16(cursor + 30, true); const entryComment = view.getUint16(cursor + 32, true);
    const startDisk = view.getUint16(cursor + 34, true); const localOffset = view.getUint32(cursor + 42, true);
    const end = cursor + 46 + nameLength + extraLength + entryComment;
    if (end > centralOffset + centralSize || end < cursor || startDisk !== 0 || localOffset + 30 > centralOffset) throw new Error("The ZIP directory contains an invalid entry boundary.");
    const name = decoder.decode(bytes.subarray(cursor + 46, cursor + 46 + nameLength));
    if (!safeZipName(name)) throw new Error(`Unsafe archive path rejected: ${name.slice(0, 80)}`);
    if (flags & 0x2041) throw new Error(`Encrypted ZIP entries are not supported (${name}).`);
    if (flags & ~(0x000e | 0x0800)) throw new Error(`Unsupported ZIP flags were found for ${name}.`);
    if (method !== 0 && method !== 8) throw new Error(`Unsupported compression method for ${name}.`);
    if (view.getUint32(localOffset, true) !== 0x04034b50) throw new Error(`The local file header for ${name} is invalid.`);
    const localFlags = view.getUint16(localOffset + 6, true); const localMethod = view.getUint16(localOffset + 8, true);
    const localCrc = view.getUint32(localOffset + 14, true); const localCompressedSize = view.getUint32(localOffset + 18, true); const localSize = view.getUint32(localOffset + 22, true);
    const localNameLength = view.getUint16(localOffset + 26, true); const localExtraLength = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength; const dataEnd = dataStart + compressedSize;
    if (localFlags !== flags || localMethod !== method || dataStart > centralOffset || dataEnd > centralOffset || dataEnd < dataStart) throw new Error(`The local file data for ${name} is inconsistent.`);
    const localName = decoder.decode(bytes.subarray(localOffset + 30, localOffset + 30 + localNameLength));
    if (localName !== name) throw new Error(`The ZIP entry name is inconsistent (${name}).`);
    if (!(flags & 8) && (localCrc !== view.getUint32(cursor + 16, true) || localCompressedSize !== compressedSize || localSize !== size)) throw new Error(`The local file sizes for ${name} are inconsistent.`);
    if (method === 0 && size !== compressedSize) throw new Error(`The stored size for ${name} is inconsistent.`);
    if (compressedSize === 0xffffffff || size === 0xffffffff || localOffset === 0xffffffff) throw new Error("ZIP64 entry sizes are not supported.");
    if (size > 0 && compressedSize === 0) throw new Error(`Suspicious empty compressed entry rejected for ${name}.`);
    if (!name.endsWith("/")) {
      if (entryNames.has(name)) throw new Error(`Duplicate ZIP entry rejected: ${name}.`);
      entryNames.add(name); entries.push({ name, method, compressedSize, size, crc: view.getUint32(cursor + 16, true), dataStart }); dataRanges.push([localOffset, dataEnd, name]);
    }
    cursor = end;
  }
  if (cursor !== centralOffset + centralSize) throw new Error("The ZIP directory size is inconsistent.");
  dataRanges.sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < dataRanges.length; i++) if (dataRanges[i][0] < dataRanges[i - 1][1]) throw new Error(`Overlapping ZIP entries were found (${dataRanges[i][2]}).`);
  return { entries, bytes };
}
async function inflateTextEntry(entry, bytes) {
  const compressed = bytes.subarray(entry.dataStart, entry.dataStart + entry.compressedSize);
  if (entry.method === 0) {
    if (crc32(compressed) !== entry.crc) throw new Error(`Checksum verification failed for ${entry.name}.`);
    return compressed;
  }
  if (typeof DecompressionStream === "undefined") throw new Error("This browser does not support safe in-browser ZIP decompression. Use a current browser with raw DEFLATE support.");
  let stream;
  try { stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("deflate-raw")); }
  catch { throw new Error("This browser does not support raw DEFLATE ZIP entries. Try a current browser or recreate the ZIP using stored entries."); }
  const reader = stream.getReader(); const chunks = []; let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read(); if (done) break;
      length += value.byteLength;
      if (length > MAX_TEXT_FILE_BYTES || length > entry.size) { await reader.cancel(); throw new Error(`The extracted contents for ${entry.name} exceed the declared safe limit.`); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  if (length !== entry.size) throw new Error(`The extracted size for ${entry.name} does not match its ZIP directory.`);
  const result = new Uint8Array(length); let offset = 0; for (const chunk of chunks) { result.set(chunk, offset); offset += chunk.byteLength; }
  if (crc32(result) !== entry.crc) throw new Error(`Checksum verification failed for ${entry.name}.`);
  return result;
}
const CRC_TABLE = (() => { const table = new Uint32Array(256); for (let n = 0; n < 256; n++) { let value = n; for (let k = 0; k < 8; k++) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1; table[n] = value >>> 0; } return table; })();
function crc32(bytes) { let value = 0xffffffff; for (const byte of bytes) value = CRC_TABLE[(value ^ byte) & 0xff] ^ (value >>> 8); return (value ^ 0xffffffff) >>> 0; }
async function extractTextFiles(buffer) {
  if (buffer.byteLength > MAX_ZIP_BYTES) throw new Error("ZIP files must be 10 MB or smaller.");
  const archive = parseZip(buffer); const files = {}; let extracted = 0; let considered = 0;
  for (const entry of archive.entries) {
    if (!TEXT_EXTENSIONS.test(entry.name)) continue;
    considered++;
    if (considered > MAX_TEXT_FILES) throw new Error(`Only ${MAX_TEXT_FILES} source/config text files can be scanned at once.`);
    if (entry.size > MAX_TEXT_FILE_BYTES) throw new Error(`A supported text file is larger than ${formatBytes(MAX_TEXT_FILE_BYTES)} (${entry.name}).`);
    extracted += entry.size; if (extracted > MAX_TOTAL_TEXT_BYTES) throw new Error(`The archive contains more than ${formatBytes(MAX_TOTAL_TEXT_BYTES)} of supported text.`);
    const content = await inflateTextEntry(entry, archive.bytes);
    if (content.length && content.subarray(0, Math.min(content.length, 8192)).filter((byte) => byte === 0).length > 2) continue;
    files[entry.name] = new TextDecoder("utf-8", { fatal: false }).decode(content).replace(/^\uFEFF/, "");
  }
  if (!Object.keys(files).length) throw new Error("No supported source/config text files were found in this ZIP.");
  return files;
}
function recordScan(files, projectName) {
  state.findings = makeFindings(files); state.scannedAt = timeLabel(); state.projectName = projectName; state.sourceFiles = Object.keys(files).length;
  state.filters = { search: "", algorithm: "All algorithms", priority: "All priorities", review: "All review states" };
  state.scanLog = [`Assessment loaded: ${projectName}`, `${state.sourceFiles} supported text file(s) inspected`, `${state.findings.length} cryptographic reference(s) recorded`, `Planning horizon: ${state.horizon} years`];
  state.view = "overview"; render(); toast(`${state.findings.length} reference(s) found in ${state.sourceFiles} file(s).`);
}
async function scanZip(file) {
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".zip") && file.type !== "application/zip") { toast("Choose a ZIP archive to scan."); return; }
  if (file.size > MAX_ZIP_BYTES) { toast("ZIP files must be 10 MB or smaller."); return; }
  const scanState = $("#scan-state"); if (scanState) scanState.textContent = `Reading ${file.name} in this browser…`;
  try {
    const files = await extractTextFiles(await file.arrayBuffer()); recordScan(files, file.name.replace(/\.zip$/i, "") || "Project ZIP");
  } catch (error) { if (scanState) scanState.textContent = "The scan could not be completed."; toast(error instanceof Error ? error.message : "The ZIP could not be read."); }
}
function download(name, content, type) {
  const blob = new Blob([content], { type }); const url = URL.createObjectURL(blob); const link = document.createElement("a");
  link.href = url; link.download = name; link.hidden = true; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function assessmentObject() {
  return { format: "aegisq-assessment", schemaVersion: 1, project: projectLabel(), scannedAt: state.scannedAt, generatedAt: new Date().toISOString(), assumptions: { threatHorizonYears: state.horizon, simulatorLifetimeYears: state.simX, simulatorMigrationYears: state.simY }, findings: state.findings.map((finding) => ({ ...finding, priority: priorityFor(finding) })), notes: "Simplified AegisQ planning inventory. Not a CycloneDX compliant CBOM." };
}
function exportJSON() { download("aegisq-assessment.json", JSON.stringify(assessmentObject(), null, 2), "application/json"); toast("Assessment JSON downloaded."); }
function csvCell(value) {
  const text = String(value ?? "");
  const safe = /^[\t\r\n ]*[=+\-@]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}
function exportCSV() {
  const headers = ["id", "algorithm", "purpose", "file", "line", "evidence", "category", "lifetime_years", "migration_years", "criticality", "owner", "confidence", "review_status", "priority"];
  const lines = [headers, ...state.findings.map((finding) => [finding.id, finding.algorithm, finding.purpose, finding.file, finding.line, finding.evidence, finding.category, finding.lifetime, finding.migration, finding.criticality, finding.owner, finding.confidence, finding.reviewStatus, priorityFor(finding)])].map((row) => row.map(csvCell).join(","));
  download("aegisq-findings.csv", `\uFEFF${lines.join("\r\n")}`, "text/csv;charset=utf-8"); toast("Findings CSV downloaded.");
}
async function importJSON(file) {
  if (!file) return;
  try {
    if (file.size > MAX_IMPORT_BYTES) throw new Error("Assessment JSON files must be 5 MB or smaller.");
    const data = JSON.parse(await file.text());
    if (data?.format !== "aegisq-assessment" || data?.schemaVersion !== 1 || !Array.isArray(data.findings) || data.findings.length > MAX_FINDINGS) throw new Error("This is not a supported AegisQ assessment export.");
    const numeric = (value, min, max, fallback) => Number.isFinite(Number(value)) ? Math.max(min, Math.min(max, Number(value))) : fallback;
    const findings = data.findings.map((raw, index) => {
      const algorithm = Object.hasOwn(ALGORITHMS, String(raw.algorithm)) ? String(raw.algorithm) : null;
      if (!algorithm || typeof raw.file !== "string" || typeof raw.evidence !== "string") throw new Error(`Finding ${index + 1} is missing supported evidence fields.`);
      const info = classify(algorithm, raw.evidence, raw.file); const meta = metadataForPath(raw.file);
      return { id: typeof raw.id === "string" ? raw.id.slice(0, 40) : `AQ-${String(index + 1).padStart(4, "0")}`, algorithm, file: raw.file.slice(0, 512), line: numeric(raw.line, 1, 1000000, 1), evidence: raw.evidence.slice(0, 240), purpose: typeof raw.purpose === "string" ? raw.purpose.slice(0, 100) : info.purpose, confidence: info.confidence, reviewReason: info.reviewReason, keyBits: info.keyBits || 0, category: typeof raw.category === "string" ? raw.category.slice(0, 100) : meta.category, lifetime: numeric(raw.lifetime, 1, 100, meta.lifetime), migration: numeric(raw.migration, 1, 30, meta.migration), criticality: ["High", "Medium", "Low"].includes(raw.criticality) ? raw.criticality : meta.criticality, owner: typeof raw.owner === "string" ? raw.owner.slice(0, 100) : "", reviewStatus: ["Unreviewed", "Confirmed", "False positive"].includes(raw.reviewStatus) ? raw.reviewStatus : "Unreviewed" };
    });
    state.findings = findings; state.projectName = typeof data.project === "string" ? data.project.slice(0, 100) : "Imported assessment";
    state.filters = { search: "", algorithm: "All algorithms", priority: "All priorities", review: "All review states" };
    state.scannedAt = typeof data.scannedAt === "string" ? data.scannedAt.slice(0, 80) : timeLabel(); state.sourceFiles = new Set(findings.map((finding) => finding.file)).size;
    state.horizon = numeric(data.assumptions?.threatHorizonYears, 3, 30, state.horizon); state.simX = numeric(data.assumptions?.simulatorLifetimeYears, 1, 30, state.simX); state.simY = numeric(data.assumptions?.simulatorMigrationYears, 1, 10, state.simY);
    state.view = "overview"; render(); toast("Assessment imported into this browser session.");
  } catch (error) { toast(error instanceof Error ? error.message : "Could not import this assessment."); }
}
function loadDemo() { recordScan(DEMO, "MediVault · synthetic healthcare sample"); }
function updateRange(target) {
  if (target.id === "horizon") state.horizon = Number(target.value);
  if (target.id === "sim-x") state.simX = Number(target.value);
  if (target.id === "sim-y") state.simY = Number(target.value);
  const output = $(`#${target.id}-value`); if (output) output.textContent = `${target.value} years`;
}
function refreshInventoryTable() {
  const body = $("#inventory-body"); if (!body) return;
  const countElement = $("#inventory-count"); const filtered = filteredFindings();
  body.innerHTML = inventoryRows(filtered); if (countElement) countElement.textContent = `${filtered.length} of ${state.findings.length}`;
}

document.addEventListener("click", (event) => {
  const nav = event.target.closest("[data-view]"); if (nav) { navigate(nav.dataset.view); return; }
  const jump = event.target.closest("[data-navigate]"); if (jump) { if (jump.tagName === "A") event.preventDefault(); navigate(jump.dataset.navigate); return; }
  const finding = event.target.closest("[data-edit]"); if (finding) { openFinding(finding.dataset.edit); return; }
  const action = event.target.closest("[data-action]")?.dataset.action;
  if (action === "demo") loadDemo();
  if (action === "export-json") exportJSON();
  if (action === "export-csv") exportCSV();
  if (action === "print") window.print();
  if (action === "close-dialog") $("#detail-dialog").close();
});
document.addEventListener("input", (event) => {
  const target = event.target;
  if (["horizon", "sim-x", "sim-y"].includes(target.id)) updateRange(target);
  if (target.id === "inventory-search") { state.filters.search = target.value; refreshInventoryTable(); }
});
document.addEventListener("change", (event) => {
  const target = event.target;
  if (target.id === "algorithm-filter") { state.filters.algorithm = target.value; refreshInventoryTable(); }
  if (target.id === "priority-filter") { state.filters.priority = target.value; refreshInventoryTable(); }
  if (target.id === "review-filter") { state.filters.review = target.value; refreshInventoryTable(); }
  if (["horizon", "sim-x", "sim-y"].includes(target.id)) { updateRange(target); render(); }
  if (target.id === "zip-input" && target.files?.[0]) { const file = target.files[0]; target.value = ""; scanZip(file); }
  if (target.id === "json-input" && target.files?.[0]) { const file = target.files[0]; target.value = ""; importJSON(file); }
});
$("#mobile-menu").addEventListener("click", () => {
  const sidebar = $("#sidebar"); const open = sidebar.classList.toggle("is-open"); $("#scrim").classList.toggle("is-visible", open); $("#mobile-menu").setAttribute("aria-expanded", String(open));
});
$("#scrim").addEventListener("click", () => { $("#sidebar").classList.remove("is-open"); $("#scrim").classList.remove("is-visible"); $("#mobile-menu").setAttribute("aria-expanded", "false"); });
$("#detail-dialog").addEventListener("click", (event) => { if (event.target === event.currentTarget) event.currentTarget.close(); });
render();
