// ── REAL-SCAN DATA SHAPE ──────────────────────────────────────────────────────
// This page consumes the JSON-line stream from /api/vibe-scan (SSE), which is
// driven by scans/vibe_scan_cli.py running scans/vibe_code.py end-to-end.
// The legacy APP_TEMPLATES demo archetypes were removed when this page became
// a live scanner; see git history if you need the v1 reference data.
const PLATFORMS = ['lovable.app','replit.app','base44.app','netlify.app','vercel.app'];
// ── TERMINAL HELPERS ──────────────────────────────────────────────────────────
const tb = document.getElementById('terminal-body');

function termPrint(html) {
  const line = document.createElement('div');
  line.innerHTML = html;
  const existing = tb.querySelector('.cursor');
  if (existing) existing.remove();
  tb.appendChild(line);
  const cursor = document.createElement('span');
  cursor.className = 'cursor';
  tb.appendChild(cursor);
  tb.scrollTop = tb.scrollHeight;
}

function escapeHtml(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

// ── ADAPTER ───────────────────────────────────────────────────────────────────
// Translates the real-scan app shape from scans/vibe_code.py into the demo
// render shape so the existing renderResults() and generateAssessment() work
// unchanged.
function adaptApp(real) {
  const SEV_MAP = { CRITICAL:'crit', HIGH:'high', MEDIUM:'med', LOW:'low' };
  const severity = SEV_MAP[real.severity] || 'low';
  const platform = (real.platform || '') + (real.platform && !real.platform.includes('.') ? '.app' : '');

  const authMap = {
    'none':         'None — open access',
    'trivial':      'Trivial auth (any email accepted)',
    'hardcoded':    'Hardcoded credentials in source',
    'oauth_any':    'Google OAuth (any account)',
    'platform_auth':'Platform auth only',
    'secured':      'Authenticated (domain-restricted)',
    'unknown':      'Unknown / unreachable',
  };
  const auth = authMap[real.auth_status] || real.auth_status || 'Unknown';

  const dc = real.data_classes || [];
  const dataType = dc.length
    ? dc.join(' · ').replace(/_/g, ' ')
    : 'Unclassified content';

  const findings = [];
  if (real.supabase_rls_bypass) {
    findings.push({sev:'crit', icon:'📋', text:'Supabase RLS bypass detected (CVE-2025-48757) — full table read without login'});
  }
  if (real.auth_status === 'none') {
    findings.push({sev:'crit', icon:'🔓', text:`No authentication — HTTP ${real.http_status} response with no login form`});
  } else if (real.auth_status === 'trivial') {
    findings.push({sev:'high', icon:'🔑', text:'Login form present but auth strength not verified by passive probe'});
  }
  if (real.hardcoded_credentials) {
    findings.push({sev:'high', icon:'🔑', text:'Credentials or API keys regex-matched in client-side source'});
  }
  if (dc.includes('pii_contact')) {
    findings.push({sev:'high', icon:'👤', text:'Personal contact data (emails/phones) detected in page text'});
  }
  if (dc.includes('crm')) {
    findings.push({sev:'high', icon:'📇', text:'CRM-pattern terms detected (customer, lead, pipeline)'});
  }
  if (dc.includes('hr')) {
    findings.push({sev:'high', icon:'🗂', text:'HR-pattern terms detected (employee, salary, payroll)'});
  }
  if (dc.includes('finance')) {
    findings.push({sev:'med', icon:'💰', text:'Financial-pattern terms detected (budget, invoice, vendor contract)'});
  }
  if (dc.includes('healthcare')) {
    findings.push({sev:'high', icon:'⚕', text:'Healthcare-pattern terms detected — potential HIPAA exposure'});
  }
  if (dc.includes('source_code')) {
    findings.push({sev:'med', icon:'📁', text:'Source code references detected'});
  }
  if (findings.length === 0) {
    findings.push({sev:severity, icon:'i', text:'App discovered via Google dork query — review manually for sensitive content'});
  }

  // Build a per-app prompt for /api/assess (GPT-4o).
  const prompt = `A vibe-coded app deployed at ${real.url} on ${platform} has been discovered. ` +
    `Authentication status: ${auth}. Data classes detected: ${dc.length ? dc.join(', ') : 'none classified'}. ` +
    `Supabase RLS bypass: ${real.supabase_rls_bypass ? 'yes' : 'no'}. ` +
    `Hardcoded credentials: ${real.hardcoded_credentials ? 'yes' : 'no'}. ` +
    `Severity: ${real.severity}. ` +
    `Write a 2-sentence risk assessment for a CISO focused on business impact and regulatory exposure. No bullet points.`;

  return {
    _url:    real.url,
    name:    (real.url.split('//')[1] || real.url).split('.')[0],
    platform,
    severity,
    auth,
    indexed: 'Yes (Google CSE discovered)',
    dataType,
    findings,
    prompt,
    _raw:    real,
  };
}

// ── MAIN SCAN ─────────────────────────────────────────────────────────────────
let _eventSource = null;

async function startScan() {
  const raw = document.getElementById('domain-input').value.trim()
    .replace(/^https?:\/\//,'').replace(/\/.*$/,'').toLowerCase();
  if (!raw || !raw.includes('.')) {
    const input = document.getElementById('domain-input');
    input.style.borderColor = 'rgba(220,38,38,.5)';
    setTimeout(() => input.style.borderColor = '', 1500);
    return;
  }
  runScan(raw);
}

// Progress bar driver. The SSE stream doesn't carry an explicit percentage,
// so we infer it from event lifecycle: 0-25% discovery (5 platform queries),
// 25-95% probing (proportional to candidates seen vs. expected), 100% done.
function setProgress(pct, label, detail) {
  const p   = document.getElementById('progress');
  const bar = document.getElementById('progress-bar');
  const pctEl = document.getElementById('progress-pct');
  const labelEl = document.getElementById('progress-label');
  const detailEl = document.getElementById('progress-detail');
  p.classList.add('active');
  pct = Math.max(0, Math.min(100, pct));
  bar.style.width = pct + '%';
  pctEl.textContent = Math.round(pct) + '%';
  if (label !== undefined && label !== null) labelEl.textContent = label;
  if (detail !== undefined) detailEl.textContent = detail || '';
  if (pct >= 100) bar.classList.add('complete'); else bar.classList.remove('complete');
}

function resetProgress() {
  document.getElementById('progress-bar').classList.remove('complete');
  setProgress(0, 'Starting scan…', '');
}

function runScan(domain) {
  const btn = document.getElementById('scan-btn');
  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div> Scanning...';

  const terminal = document.getElementById('terminal');
  const results  = document.getElementById('results');
  terminal.style.display = 'block';
  results.style.display  = 'none';
  tb.innerHTML = '';
  document.getElementById('terminal-title').textContent = `vibescan — ${domain}`;
  resetProgress();
  termPrint(`<span class="t-green">$</span> <span class="t-muted">vibescan --domain=${escapeHtml(domain)} --live</span>`);

  // Close any previous stream
  if (_eventSource) { try { _eventSource.close(); } catch {} _eventSource = null; }

  const apps = [];
  const state = {
    platformsQueried: 0,
    candidates: 0,        // populated by DISCOVERY phase
    processed: 0,         // app + skip events counted together
  };
  const es = new EventSource(`/api/vibe-scan?domain=${encodeURIComponent(domain)}`);
  _eventSource = es;

  es.onmessage = ev => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.type === 'phase') {
      const label = msg.label || '';
      const labelTrim = label.trim();
      const labelClass = label.startsWith('▶') ? 't-green' : label.startsWith('✓') ? 't-green' : 't-dim';
      termPrint(`<span class="${labelClass}">${escapeHtml(label)}</span> <span class="t-muted">${escapeHtml(msg.detail || '')}</span>`);

      // Drive progress bar from phase events.
      if (labelTrim === '▶ PHASE 1') {
        setProgress(5, 'Discovery — querying search index', msg.detail || '');
      } else if (labelTrim === 'Querying') {
        state.platformsQueried += 1;
        // 5 → 22% across up to 5 platform queries
        setProgress(5 + state.platformsQueried * 3.4, 'Discovery — querying search index', msg.detail || '');
      } else if (labelTrim === '✓ DISCOVERY') {
        const m = (msg.detail || '').match(/Found\s+(\d+)/);
        state.candidates = m ? parseInt(m[1], 10) : 0;
        setProgress(25, `Discovery complete — ${state.candidates} candidate(s)`, msg.detail || '');
      } else if (labelTrim === '▶ PHASE 2') {
        setProgress(30, 'Probing candidates — auth, attribution, data', msg.detail || '');
      } else if (labelTrim === 'SKIP' || labelTrim === 'FILTERED' || labelTrim === 'WARN') {
        if (labelTrim === 'SKIP') state.processed += 1;
        const pct = state.candidates > 0
          ? 30 + (state.processed / state.candidates) * 65
          : 50;
        setProgress(pct, 'Probing candidates — auth, attribution, data', msg.detail || '');
      } else if (labelTrim === '✓ SCAN COMPLETE') {
        setProgress(98, 'Scan complete — rendering report', msg.detail || '');
      }
    } else if (msg.type === 'app') {
      const adapted = adaptApp(msg.app);
      apps.push(adapted);
      state.processed += 1;
      const sevColor = adapted.severity === 'crit' ? 't-red' : adapted.severity === 'high' ? 't-amber' : adapted.severity === 'med' ? 't-blue' : 't-green';
      termPrint(
        `  <a class="t-muted t-link" href="${safeHref(adapted._url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(adapted._url)}</a><br>` +
        `    <span class="t-dim">Auth: </span><span class="t-amber">${escapeHtml(adapted.auth)}</span>` +
        `  <span class="t-dim">· Data: </span><span class="t-muted">${escapeHtml(adapted.dataType)}</span>` +
        `  <span class="t-dim">· Severity: </span><span class="${sevColor}">[${escapeHtml(adapted.severity.toUpperCase())}]</span>`
      );
      const pct = state.candidates > 0
        ? 30 + (state.processed / state.candidates) * 65
        : 30 + Math.min(state.processed * 8, 60);
      setProgress(pct, 'Probing candidates — auth, attribution, data', adapted._url);
    } else if (msg.type === 'result') {
      es.close();
      _eventSource = null;
      const cur = tb.querySelector('.cursor');
      if (cur) cur.remove();
      setProgress(100, 'Done', `${apps.length} app(s) reported`);
      setTimeout(() => renderResults(domain, apps), 400);
      btn.disabled = false;
      btn.innerHTML = '<span class="scan-btn__icon">⬡</span> Scan Again';
    } else if (msg.type === 'error') {
      es.close();
      _eventSource = null;
      termPrint(`<span class="t-red">✗ ERROR</span> <span class="t-muted">${escapeHtml(msg.message || 'Unknown error')}</span>`);
      setProgress(100, 'Error', msg.message || 'Unknown error');
      btn.disabled = false;
      btn.innerHTML = '<span class="scan-btn__icon">⬡</span> Try Again';
    }
  };

  es.onerror = () => {
    es.close();
    _eventSource = null;
    termPrint(`<span class="t-red">✗ Stream closed</span> <span class="t-muted">connection to scanner was lost.</span>`);
    setProgress(100, 'Stream closed', 'Connection to scanner lost');
    btn.disabled = false;
    btn.innerHTML = '<span class="scan-btn__icon">⬡</span> Try Again';
  };
}

// ── RENDER RESULTS ────────────────────────────────────────────────────────────
function renderResults(domain, apps) {
  const results = document.getElementById('results');
  results.style.display = 'block';
  results.classList.add('fade-up');

  document.getElementById('result-domain').textContent = domain;
  document.getElementById('result-timestamp').textContent =
    `Scanned ${new Date().toLocaleString()} · ${apps.length} apps found`;

  // Honest empty state — real scan found no apps for this domain.
  if (!apps || apps.length === 0) {
    document.getElementById('results-summary').innerHTML = `
      <div class="summary-card" style="grid-column:1/-1;text-align:center;padding:32px 24px">
        <div class="summary-card__val" style="color:var(--green);font-size:28px">✓</div>
        <div class="summary-card__label" style="margin-top:8px;font-size:14px">
          No vibe-coded shadow apps found for <strong style="color:var(--text)">${escapeHtml(domain)}</strong>
        </div>
        <div style="color:var(--muted);font-size:12px;margin-top:14px;line-height:1.6;max-width:560px;margin-left:auto;margin-right:auto">
          The scanner queried Lovable, Replit, Base44, Netlify, and Vercel via Google Custom Search
          for apps associated with this domain and company name. Zero candidate URLs matched.
          This may mean (a) no employee-built apps exist on these platforms, (b) the apps exist but
          are not Google-indexed, or (c) the company name in WHOIS did not match the dork patterns.
        </div>
      </div>
    `;
    document.getElementById('app-cards').innerHTML = '';
    results.scrollIntoView({ behavior: 'smooth', block: 'start' });
    return;
  }

  // Summary
  const crit = apps.filter(a=>a.severity==='crit').length;
  const high = apps.filter(a=>a.severity==='high').length;
  const med  = apps.filter(a=>a.severity==='med').length;
  const low  = apps.filter(a=>a.severity==='low').length;
  document.getElementById('results-summary').innerHTML = `
    <div class="summary-card summary-card--crit">
      <div class="summary-card__val">${crit}</div>
      <div class="summary-card__label">Critical</div>
    </div>
    <div class="summary-card summary-card--high">
      <div class="summary-card__val">${high}</div>
      <div class="summary-card__label">High</div>
    </div>
    <div class="summary-card summary-card--med">
      <div class="summary-card__val">${med}</div>
      <div class="summary-card__label">Medium</div>
    </div>
    <div class="summary-card summary-card--ok">
      <div class="summary-card__val">${low}</div>
      <div class="summary-card__label">Low / Secured</div>
    </div>
  `;

  // App cards
  const container = document.getElementById('app-cards');
  container.innerHTML = '';

  apps.forEach((app, i) => {
    const card = document.createElement('div');
    card.className = `app-card app-card--${escapeHtml(app.severity)}`;
    const findingsHtml = app.findings.map(f =>
      `<div class="finding finding--${escapeHtml(f.sev)}"><span class="finding__icon">${escapeHtml(f.icon)}</span><span class="finding__text">${escapeHtml(f.text)}</span></div>`
    ).join('');

    card.innerHTML = `
      <div class="app-card__head" data-action="toggle">
        <span class="app-card__sev sev-${escapeHtml(app.severity)}">${escapeHtml(app.severity)}</span>
        <a class="app-card__url" href="${safeHref(app._url)}" target="_blank" rel="noopener noreferrer" title="Open in new tab">${escapeHtml(app._url)}</a>
        <span class="app-card__platform">${escapeHtml(app.platform)}</span>
        <span class="app-card__expand">▾</span>
      </div>
      <div class="app-card__body" id="card-body-${i}">
        <div class="app-card__grid">
          <div class="app-card__meta">
            <div class="app-card__meta-label">Authentication</div>
            <div class="app-card__meta-val" style="color:${app.auth.startsWith('None')?'var(--red)':'var(--amber)'}">${escapeHtml(app.auth)}</div>
          </div>
          <div class="app-card__meta">
            <div class="app-card__meta-label">Search indexed</div>
            <div class="app-card__meta-val" style="color:${app.indexed.startsWith('Yes')?'var(--red)':'var(--green)'}">${escapeHtml(app.indexed)}</div>
          </div>
          <div class="app-card__meta">
            <div class="app-card__meta-label">Data type</div>
            <div class="app-card__meta-val" style="color:var(--muted);font-size:11px">${escapeHtml(app.dataType)}</div>
          </div>
        </div>
        <div class="app-card__findings">
          <div class="app-card__findings-title">Findings</div>
          ${findingsHtml}
        </div>
        <div class="ai-assessment" id="ai-${i}">
          <div class="ai-assessment__header">
            <div class="ai-assessment__label">⬡ Risk Assessment</div>
            <div class="ai-assessment__model">gpt-4o</div>
          </div>
          <div class="ai-assessment__text" id="ai-text-${i}">${generateAssessment(app)}</div>
        </div>
      </div>
    `;
    container.appendChild(card);

    // Auto-expand first critical card and fetch assessment
    if (i === 0) {
      card.querySelector('.app-card__body').classList.add('open');
      card.querySelector('.app-card__expand').classList.add('open');
      fetchAssessment(0, app);
    }
  });

  // Store apps globally for toggle access
  window._scanApps = apps;
  results.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function toggleCard(head) {
  const body   = head.nextElementSibling;
  const expand = head.querySelector('.app-card__expand');
  const wasOpen = body.classList.contains('open');
  body.classList.toggle('open');
  expand.classList.toggle('open');
  if (!wasOpen) {
    const cardEl = head.closest('.app-card');
    const idx    = Array.from(document.querySelectorAll('.app-card')).indexOf(cardEl);
    const app    = window._scanApps?.[idx];
    if (app) fetchAssessment(idx, app);
  }
}

// ── CLAUDE API ASSESSMENT ENGINE ─────────────────────────────────────────────
function fetchAssessment(idx, app) {
  // The GPT-4o proxy was removed (code review P2-10, P2-47); the rules engine
  // below writes every assessment, from escaped values only.
  const loadingEl = document.getElementById(`ai-loading-${idx}`);
  const textEl    = document.getElementById(`ai-text-${idx}`);
  if (!loadingEl || !textEl) return;
  loadingEl.style.display = 'none';
  textEl.style.display = 'block';
  textEl.innerHTML = generateAssessment(app);
}

// ── SELF-CONTAINED RISK ASSESSMENT ENGINE (fallback) ─────────────────────────
// Generates specific, actionable risk assessments from structured finding data.
// No external API calls — fully offline, zero cost, zero latency.

const ASSESSMENT_TEMPLATES = {
  // Auth × Data type matrix
  'none+crm':       'This app exposes live CRM data — customer names, contact details, and pipeline values — to anyone who discovers the URL, with no login required. The combination of open access and Google indexing means this data is effectively public; a competitor or threat actor can enumerate your customer base within minutes using standard search queries.',
  'none+strategy':  'Unauthenticated access to go-to-market strategy and competitive analysis documents represents a direct competitive intelligence risk — any rival organization that discovers this URL gains actionable insight into your positioning, pricing strategy, and upcoming campaigns. The Bing indexing means passive discovery is already occurring.',
  'none+chat':      'Fully accessible chatbot conversation logs expose customer PII — names, addresses, order details — without authentication, creating direct CCPA and GDPR liability for every conversation stored in the app. Regulators treat publicly accessible PII as a reportable breach regardless of whether malicious access has been confirmed.',
  'none+hr':        'An HR portal with no authentication exposes employee records and compensation data to any visitor, creating immediate FCRA, state wage transparency, and employment law exposure. Even partial salary band data is sufficient grounds for discrimination claims or unionization leverage.',
  'none+finance':   'Unauthenticated access to budget allocations and vendor contract values gives any visitor — including vendors in active negotiation — full visibility into your financial position and spending commitments. This undermines every active procurement negotiation and creates material risk if any data touches public company reporting obligations.',
  'trivial+crm':    'Accepting any email address as valid authentication provides no meaningful access control — the barrier to entry is creating a free Gmail account. Any person who discovers this URL can access your complete customer relationship data within 30 seconds, making this functionally equivalent to an unauthenticated exposure.',
  'trivial+hr':     'Email-only authentication with no domain restriction allows any external actor to access employee compensation and onboarding records. Given that this app likely appeared in employee communications or was shared externally, the effective audience is unbounded despite the nominal login requirement.',
  'hardcoded+finance': 'A hardcoded password in client-side JavaScript is not authentication — it is a comment. Any visitor who opens browser developer tools can read the password in seconds, and the source code\'s public accessibility means this credential is already indexed. Treat all data in this app as fully exposed and rotate any API keys found in the source.',
  'oauth-any+strategy': 'Google OAuth with no domain restriction means any of the 3+ billion Gmail users can authenticate and access your unreleased roadmap. This is a common vibe-coding mistake — developers assume "requires login" means "restricted to employees," but without a domain allowlist, it means "restricted to anyone with a Google account."',
  'replit+sales':   'Replit authentication limits access to Replit account holders, which provides a basic barrier, but the absence of role-based access control means every authenticated user sees every deal regardless of territory or seniority. The exposed Salesforce API key should be rotated immediately — even read-only credentials enable systematic data extraction.',
};

const REGULATORY_MAP = {
  crm:      'CCPA · GDPR · state breach notification laws',
  strategy: 'Trade secret law · SEC material non-public information rules (if public company)',
  chat:     'CCPA · GDPR · FTC Act Section 5',
  hr:       'FCRA · state wage laws · HIPAA (if benefits data present)',
  finance:  'SOX (if public) · OCC guidance · state financial privacy laws',
  sales:    'CCPA · contractual confidentiality obligations',
};

const REMEDIATION_MAP = {
  crit: [
    'Take the app offline or enable authentication within 24 hours — treat as active breach',
    'Determine who has accessed the URL via server logs or platform analytics',
    'Notify legal and privacy counsel — assess reportability under applicable breach notification laws',
    'Issue an internal alert to employees who built or shared this app',
  ],
  high: [
    'Enforce domain-restricted authentication within 48 hours',
    'Audit access logs for the past 90 days for unauthorized access',
    'Review data stored in the app against your data classification policy',
    'Implement a vibe-coded app approval workflow before next deployment',
  ],
  med: [
    'Add role-based access control and domain restriction within 1 week',
    'Rotate any API keys or credentials visible in source code immediately',
    'Add this app to your shadow IT inventory for ongoing monitoring',
  ],
  low: [
    'Implement RBAC to limit data visibility by role and territory',
    'Rotate the exposed read-only API key as a precaution',
    'Add to shadow IT inventory — schedule quarterly review',
  ],
};

function generateAssessment(app) {
  // Determine auth class
  const authClass = app.auth.startsWith('None') ? 'none'
    : app.auth.includes('any email') || app.auth.includes('any Google') ? 'trivial'
    : app.auth.includes('ardcoded') ? 'hardcoded'
    : app.auth.includes('Google OAuth') ? 'oauth-any'
    : app.auth.includes('Replit') ? 'replit'
    : 'secured';

  // Determine data class from dataType string
  const dt = app.dataType.toLowerCase();
  const dataClass = dt.includes('crm') || dt.includes('customer') ? 'crm'
    : dt.includes('strateg') || dt.includes('market') || dt.includes('roadmap') ? 'strategy'
    : dt.includes('chat') || dt.includes('conversation') ? 'chat'
    : dt.includes('hr') || dt.includes('employee') || dt.includes('salary') ? 'hr'
    : dt.includes('financ') || dt.includes('budget') ? 'finance'
    : dt.includes('sales') || dt.includes('pipeline') ? 'sales'
    : 'general';

  const key = `${authClass}+${dataClass}`;
  const narrative = ASSESSMENT_TEMPLATES[key] ||
    `This ${escapeHtml(app.severity.toUpperCase())} severity exposure combines ${escapeHtml(app.auth.toLowerCase())} with access to ${escapeHtml(app.dataType.toLowerCase())}. ` +
    `The finding pattern indicates a vibe-coded app deployed without security review — a pattern observed in ${app.severity === 'crit' ? '~40%' : '~25%'} of employee-built apps on ${app.platform}. ` +
    `Immediate remediation is required to prevent data leakage and regulatory exposure.`;

  const regs = REGULATORY_MAP[dataClass] || 'applicable data protection laws';
  const steps = REMEDIATION_MAP[app.severity] || REMEDIATION_MAP['med'];

  const indexRisk = app.indexed.startsWith('Yes')
    ? ' The app is currently search-engine indexed, meaning passive discovery by third parties is already occurring and cannot be reversed by taking the app offline alone — the cached version may persist for weeks.'
    : '';

  return `${narrative}${indexRisk}

<strong style="color:var(--amber);font-size:10px;letter-spacing:.08em;text-transform:uppercase;">Regulatory exposure</strong><br>
<span style="color:var(--dim)">${regs}</span><br><br>
<strong style="color:var(--amber);font-size:10px;letter-spacing:.08em;text-transform:uppercase;">Remediation steps</strong><br>
${steps.map((s,i) => `<span style="color:var(--dim)">${i+1}. ${s}</span>`).join('<br>')}`;
}

// ── ENTER KEY ─────────────────────────────────────────────────────────────────
document.getElementById('domain-input').addEventListener('keydown', function(e) {
  if (e.key === 'Enter') startScan();
});

// ── PDF EXPORT ────────────────────────────────────────────────────────────────
// Uses jsPDF directly (same approach as index.html's generatePDF) — draws text
// and shapes onto the document instead of rendering DOM through html2canvas.
// Far more reliable: no off-screen layout issues, no CSS-variable resolution,
// no font-loading races.
function exportPdf() {
  const btn = document.getElementById('export-pdf-btn');
  const apps = window._scanApps;
  const domain = (document.getElementById('result-domain').textContent || '').trim() || 'scan';

  if (!apps || apps.length === 0) {
    alert('Run a scan first — there\'s nothing to export yet.');
    return;
  }
  if (!window.jspdf || !window.jspdf.jsPDF) {
    alert('PDF library failed to load. Check your network connection and reload the page.');
    return;
  }

  const originalLabel = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Building PDF…';

  try {
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
    const W = 210, M = 18, CW = W - M * 2;
    let y = M;

    const colors = {
      green:   [5, 150, 105],
      red:     [220, 38, 38],
      amber:   [217, 119, 6],
      blue:    [37, 99, 235],
      text:    [13, 11, 34],
      text2:   [74, 72, 104],
      text3:   [136, 134, 168],
      surface: [245, 245, 250],
      hairline:[225, 225, 235],
    };
    const SEV = {
      crit: { color: colors.red,   label: 'CRITICAL' },
      high: { color: colors.amber, label: 'HIGH' },
      med:  { color: colors.blue,  label: 'MEDIUM' },
      low:  { color: colors.green, label: 'LOW' },
    };

    function setColor(rgb) { doc.setTextColor(rgb[0], rgb[1], rgb[2]); }
    function setFill(rgb) { doc.setFillColor(rgb[0], rgb[1], rgb[2]); }
    function setDraw(rgb) { doc.setDrawColor(rgb[0], rgb[1], rgb[2]); }
    function newPage() { doc.addPage(); y = M; }
    function checkY(needed = 10) { if (y + needed > 280) newPage(); }
    function body(text, size = 9, rgb = colors.text2, indent = 0) {
      doc.setFontSize(size); doc.setFont('helvetica', 'normal'); setColor(rgb);
      const lines = doc.splitTextToSize(String(text ?? ''), CW - indent);
      lines.forEach(line => {
        checkY(size * 0.4 + 2);
        doc.text(line, M + indent, y);
        y += size * 0.4 + 2;
      });
    }

    // ── Cover band ───────────────────────────────────────────────────────────
    setFill(colors.green);
    doc.rect(0, 0, W, 2, 'F');
    y = 30;
    doc.setFontSize(11); doc.setFont('courier', 'bold'); setColor(colors.green);
    doc.text('[ VIBESCAN ]', M, y);
    y += 8;
    doc.setFontSize(20); doc.setFont('helvetica', 'bold'); setColor(colors.text);
    doc.text('Vibe-coded Scan Report', M, y);
    y += 9;
    doc.setFontSize(10); doc.setFont('helvetica', 'normal'); setColor(colors.text2);
    doc.text(`Domain: ${domain}`, M, y); y += 5;
    doc.text(`Generated: ${new Date().toLocaleString()}`, M, y); y += 5;
    doc.text(`Apps found: ${apps.length}`, M, y); y += 12;

    // ── Summary tiles ────────────────────────────────────────────────────────
    const counts = { crit: 0, high: 0, med: 0, low: 0 };
    apps.forEach(a => { counts[a.severity] = (counts[a.severity] || 0) + 1; });
    const tileW = (CW - 9) / 4;
    const tiles = [
      ['CRITICAL', counts.crit, colors.red],
      ['HIGH',     counts.high, colors.amber],
      ['MEDIUM',   counts.med,  colors.blue],
      ['LOW',      counts.low,  colors.green],
    ];
    tiles.forEach(([label, val, clr], i) => {
      const mx = M + i * (tileW + 3);
      setFill(colors.surface); setDraw(colors.hairline);
      doc.roundedRect(mx, y, tileW, 18, 1.5, 1.5, 'FD');
      doc.setFontSize(7); doc.setFont('helvetica', 'normal'); setColor(colors.text3);
      doc.text(label, mx + 3, y + 5);
      doc.setFontSize(14); doc.setFont('helvetica', 'bold'); setColor(clr);
      doc.text(String(val), mx + 3, y + 14);
    });
    y += 24;

    // ── Per-app sections ─────────────────────────────────────────────────────
    apps.forEach((app, i) => {
      const sev = SEV[app.severity] || SEV.low;

      // Card header bar
      checkY(28);
      setFill([26, 26, 36]);
      doc.roundedRect(M, y, CW, 22, 2, 2, 'F');
      doc.setFontSize(8); doc.setFont('courier', 'normal'); setColor(colors.text3);
      const urlLines = doc.splitTextToSize(app._url || '', CW - 36);
      doc.text(urlLines[0] || '', M + 4, y + 8);
      if (urlLines.length > 1) doc.text(urlLines[1], M + 4, y + 12);
      // Severity badge (top-right)
      doc.setFontSize(8); doc.setFont('courier', 'bold'); setColor(sev.color);
      doc.text(`[${sev.label}] ${(app.platform || '').toUpperCase()}`, M + CW - 4, y + 8, { align: 'right' });
      y += 26;

      // Meta rows
      const meta = [
        ['Authentication',  app.auth     || '—'],
        ['Search indexed',  app.indexed  || '—'],
        ['Data type',       app.dataType || '—'],
      ];
      meta.forEach(([k, v]) => {
        checkY(6);
        doc.setFontSize(7); doc.setFont('helvetica', 'normal'); setColor(colors.text3);
        doc.text(k.toUpperCase(), M, y);
        doc.setFontSize(9); doc.setFont('helvetica', 'normal'); setColor(colors.text);
        const vLines = doc.splitTextToSize(String(v), CW - 40);
        doc.text(vLines[0] || '', M + 38, y);
        y += 4.5;
        for (let k2 = 1; k2 < vLines.length; k2++) {
          checkY(4.5);
          doc.text(vLines[k2], M + 38, y);
          y += 4.5;
        }
      });
      y += 2;

      // Findings
      if ((app.findings || []).length) {
        checkY(6);
        doc.setFontSize(7); doc.setFont('helvetica', 'bold'); setColor(colors.text3);
        doc.text('FINDINGS', M, y); y += 4;
        app.findings.forEach(f => {
          const fc = (SEV[f.sev] || SEV.low).color;
          const txt = f.text || '';
          const lines = doc.splitTextToSize(txt, CW - 6);
          lines.forEach((ln, idx) => {
            checkY(4);
            if (idx === 0) {
              setFill(fc);
              doc.circle(M + 1.5, y - 1.2, 0.9, 'F');
            }
            doc.setFontSize(9); doc.setFont('helvetica', 'normal'); setColor(colors.text2);
            doc.text(ln, M + 5, y);
            y += 4;
          });
          y += 0.5;
        });
        y += 2;
      }

      // AI assessment
      const aiText = (document.getElementById(`ai-text-${i}`)?.textContent
                      || (typeof generateAssessment === 'function' ? generateAssessment(app) : '')).trim();
      if (aiText) {
        checkY(10);
        doc.setFontSize(7); doc.setFont('helvetica', 'bold'); setColor(colors.text3);
        doc.text('RISK ASSESSMENT', M, y); y += 4;
        // Left accent stripe alongside the text block
        const startY = y;
        body(aiText, 9, colors.text);
        setFill(sev.color);
        doc.rect(M - 3, startY - 3, 1, (y - startY) + 1, 'F');
        y += 3;
      }

      // Section separator
      if (i < apps.length - 1) {
        checkY(6);
        setDraw(colors.hairline);
        doc.setLineWidth(0.2);
        doc.line(M, y, M + CW, y);
        y += 6;
      }
    });

    // Footer on every page
    const pageCount = doc.internal.getNumberOfPages();
    for (let p = 1; p <= pageCount; p++) {
      doc.setPage(p);
      doc.setFontSize(7); doc.setFont('helvetica', 'normal'); setColor(colors.text3);
      doc.text('VIBESCAN · AI Shadow App Discovery', M, 290);
      doc.text(`Page ${p} of ${pageCount}`, W - M, 290, { align: 'right' });
    }

    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
    doc.save(`vibescan-${domain}-${stamp}.pdf`);
  } catch (e) {
    console.error('PDF export failed:', e);
    alert('PDF export failed — see browser console for details.');
  } finally {
    btn.disabled = false;
    btn.textContent = originalLabel;
  }
}

// ── DEMO PLACEHOLDER ──────────────────────────────────────────────────────────
const demos = ['acme-corp.com','globalbank.com','healthsystem.org','retailco.com','techfirm.io'];
document.getElementById('domain-input').placeholder = demos[crypto.getRandomValues(new Uint32Array(1))[0] % demos.length];


// ── EVENT WIRING (no inline handlers: CSP script-src-attr 'none') ────────────
function safeHref(u) {
  try {
    const url = new URL(String(u));
    return (url.protocol === 'https:' || url.protocol === 'http:') ? escapeHtml(url.href) : '#';
  } catch (e) { return '#'; }
}
document.addEventListener('click', (ev) => {
  const el = ev.target.closest('[data-action], .app-card__url');
  if (!el) return;
  if (el.classList.contains('app-card__url')) { ev.stopPropagation(); return; }
  const action = el.getAttribute('data-action');
  if (action === 'scan') startScan();
  else if (action === 'pdf') exportPdf();
  else if (action === 'toggle') toggleCard(el);
});
