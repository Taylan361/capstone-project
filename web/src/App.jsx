import { useEffect, useMemo, useRef, useState } from 'react';

const SOURCE_SUFFIXES = new Set(['.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.html', '.htm', '.java', '.c', '.cpp', '.cc', '.h', '.hpp', '.json', '.txt']);
const SKIP_DIRECTORIES = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.mypy_cache', '.pytest_cache', 'dist', 'build']);
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024;
const MAX_TOTAL_BYTES = 11 * 1024 * 1024;

function fileSizeLimit(file) {
  return ['package-lock.json', 'npm-shrinkwrap.json'].includes(file.name) ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES;
}

function Icon({ name, size = 18 }) {
  const paths = {
    shield: <><path d="M12 3 20 6v5c0 5-3.4 8.3-8 10-4.6-1.7-8-5-8-10V6l8-3Z"/><path d="m8.5 12 2.2 2.2 4.8-5"/></>,
    grid: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
    scan: <><circle cx="10.8" cy="10.8" r="6.3"/><path d="m16 16 4 4M8 10.8h5.6M10.8 8v5.6"/></>,
    report: <><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/></>,
    folder: <><path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h5l2 2H19a2 2 0 0 1 2 2v8.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z"/></>,
    globe: <><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14.5 14.5 0 0 0 0 18M12 3a14.5 14.5 0 0 1 0 18"/></>,
    git: <><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><path d="M6 8.5v7M18 8.5c0 4.5-12 2.5-12 7"/></>,
    spark: <><path d="m12 3 1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3Z"/></>,
    arrow: <><path d="M5 12h14M13 6l6 6-6 6"/></>,
    lock: <><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3M12 14v3"/></>,
    clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    close: <><path d="m6 6 12 12M18 6 6 18"/></>,
    chevronDown: <path d="m6 9 6 6 6-6"/>,
    chevronRight: <path d="m9 18 6-6-6-6"/>,
    check: <path d="m5 12 4 4L19 6"/>,
  };
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>;
}

function fileIsSupported(file) {
  const path = file.webkitRelativePath || file.name;
  const parts = path.split('/');
  const suffix = `.${file.name.split('.').pop()}`.toLowerCase();
  return !parts.some((part) => SKIP_DIRECTORIES.has(part)) && SOURCE_SUFFIXES.has(suffix);
}

function categoryForFinding(finding) {
  const rule = finding.rule_id || '';
  if (rule === 'PY008' || rule === 'JAVA005' || rule === 'CPP001') return 'DLL & Native Library Injection (CWE-427)';
  if (rule === 'PY007' || rule === 'JS006' || rule === 'JAVA001') return 'Arbitrary File Overwrite & Path Traversal (CWE-22)';
  if (rule === 'PY009' || rule === 'JS007' || rule === 'JAVA006' || rule === 'WEB009') return 'Admin Panel Exposure & Access Control';
  if (rule.startsWith('XFILE')) return 'Cross-File Taint Propagation';
  if (rule === 'PY005' || rule === 'JS003' || rule === 'WEB006') return 'Cross-Site Scripting (XSS)';
  if (rule === 'PY001' || rule === 'PY002' || rule === 'PY003' || rule === 'PY004' || rule === 'JS001' || rule === 'JS002' || rule === 'JS004' || rule === 'JAVA002' || rule === 'JAVA003' || rule === 'JAVA004') {
    return 'Code, SQL & Command Injection';
  }
  if (rule.startsWith('SEC')) return 'Hardcoded Secrets & Credentials';
  if (rule.startsWith('PKG')) return 'Supply-Chain & Lifecycle Scripts';
  return 'Website Headers, TLS, CORS & Hardening';
}

function App() {
  const fileInput = useRef(null);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [hideTestFiles, setHideTestFiles] = useState(false);
  const [groupByCategory, setGroupByCategory] = useState(true);
  const [onlineLookup, setOnlineLookup] = useState(true);
  const [aiConsent, setAiConsent] = useState(true);
  const [aiStatus, setAiStatus] = useState({ configured: false, model: 'deepseek-chat', api_model: 'deepseek-chat', temperature: 0.1 });
  const [aiReviews, setAiReviews] = useState({});
  const [aiDependencyReviews, setAiDependencyReviews] = useState({});
  const [aiTelemetry, setAiTelemetry] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [activeNav, setActiveNav] = useState('Overview');
  const [intakeTab, setIntakeTab] = useState('folder');
  const [githubUrl, setGithubUrl] = useState('');
  const [websiteUrl, setWebsiteUrl] = useState('');
  const [websiteAuthorized, setWebsiteAuthorized] = useState(false);
  const [expandedFindings, setExpandedFindings] = useState({});
  const [expandedDeps, setExpandedDeps] = useState({});
  const [approvedPatches, setApprovedPatches] = useState({});
  const [copiedIndex, setCopiedIndex] = useState(null);

  const findings = report?.findings ?? [];
  const dependencies = report?.dependencies ?? [];
  const posture = report?.posture ?? null;
  const advisoryCount = dependencies.reduce((total, dependency) => total + (dependency.advisory_count ?? dependency.advisories?.length ?? 0), 0);
  const advisorySeverityRank = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

  const orderedDependencies = [...dependencies].sort((left, right) => {
    const leftSeverity = Math.max(0, ...(left.advisories || []).map((advisory) => advisorySeverityRank[advisory.severity] || 0));
    const rightSeverity = Math.max(0, ...(right.advisories || []).map((advisory) => advisorySeverityRank[advisory.severity] || 0));
    const countDifference = (right.advisory_count ?? right.advisories?.length ?? 0) - (left.advisory_count ?? left.advisories?.length ?? 0);
    return rightSeverity - leftSeverity || countDifference || left.name.localeCompare(right.name);
  });

  const scopedFindings = useMemo(
    () => (hideTestFiles ? findings.filter((f) => f.scope_context !== 'test_or_example') : findings),
    [findings, hideTestFiles]
  );

  const counts = useMemo(() => ({
    all: scopedFindings.length,
    high: scopedFindings.filter((finding) => finding.severity === 'high').length,
    medium: scopedFindings.filter((finding) => finding.severity === 'medium').length,
    low: scopedFindings.filter((finding) => finding.severity === 'low' || finding.severity === 'info').length,
    testCount: findings.filter((finding) => finding.scope_context === 'test_or_example').length,
  }), [scopedFindings, findings]);

  const filteredFindings = useMemo(() => {
    const bySev =
      filter === 'all'
        ? scopedFindings
        : filter === 'low'
          ? scopedFindings.filter((finding) => finding.severity === 'low' || finding.severity === 'info')
          : scopedFindings.filter((finding) => finding.severity === filter);
    const q = searchQuery.trim().toLowerCase();
    if (!q) return bySev;
    return bySev.filter((f) =>
      [f.title, f.file, f.rule_id, f.cwe, f.owasp, f.evidence].some((v) => String(v || '').toLowerCase().includes(q))
    );
  }, [scopedFindings, filter, searchQuery]);

  const groupedFindings = useMemo(() => {
    if (!groupByCategory) {
      return [['All Matching Security Findings', filteredFindings]];
    }
    const groups = new Map();
    for (const item of filteredFindings) {
      const cat = categoryForFinding(item);
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat).push(item);
    }
    return Array.from(groups.entries());
  }, [filteredFindings, groupByCategory]);

  const hasAiPatches = Object.keys(aiReviews).length > 0 || Object.keys(aiDependencyReviews).length > 0;

  const pipelineStages = [
    { step: '1. Safe Intake', desc: 'SSRF & Zip-Slip guarded read-only ingestion', done: !!report },
    { step: '2. AST & Cross-File Taint', desc: 'Multi-line Python AST & JS module flow', done: !!report },
    { step: '3. OSV.dev Supply-Chain', desc: onlineLookup ? 'Live npm/PyPI CVE batch lookup' : 'Offline manifest inventory', done: !!report && !!report.online_lookup },
    { step: '4. 20-Pattern Secret Mask', desc: 'Keys, URIs & PEMs redacted locally', done: !!report },
    { step: '5. 4-Gate Sandbox AI Diff', desc: 'Syntax + Re-Scan + Isolated Regression', done: hasAiPatches },
    { step: '6. SARIF 2.1.0 & Audit', desc: 'GitHub CI & OWASP/NIST report ready', done: !!report },
  ];

  useEffect(() => {
    fetch('/api/ai/status')
      .then((response) => response.json())
      .then((status) => setAiStatus(status))
      .catch(() => setAiStatus({ configured: false, model: 'deepseek-chat', api_model: 'deepseek-chat', temperature: 0.1 }));
  }, []);

  function resetScanState() {
    setError('');
    setReport(null);
    setAiReviews({});
    setAiDependencyReviews({});
    setAiTelemetry(null);
    setExpandedFindings({});
    setExpandedDeps({});
    setApprovedPatches({});
  }

  function toggleFinding(idx) {
    setExpandedFindings((prev) => ({ ...prev, [idx]: !prev[idx] }));
  }

  function toggleAllFindings() {
    const anyOpen = Object.values(expandedFindings).some(Boolean);
    if (anyOpen) {
      setExpandedFindings({});
    } else {
      const next = {};
      findings.forEach((_, idx) => { next[idx] = true; });
      setExpandedFindings(next);
    }
  }

  function toggleDep(idx) {
    setExpandedDeps((prev) => ({ ...prev, [idx]: !prev[idx] }));
  }

  async function scanSelectedFolder(event) {
    const selected = Array.from(event.target.files ?? []);
    event.target.value = '';
    resetScanState();
    if (!selected.length) return;

    const eligible = selected.filter(fileIsSupported).filter((file) => file.size <= fileSizeLimit(file));
    const tooLarge = selected.filter(fileIsSupported).filter((file) => file.size > fileSizeLimit(file)).length;
    const totalBytes = eligible.reduce((sum, file) => sum + file.size, 0);
    if (!eligible.length) {
      setError('No supported source or manifest files were found in the selected folder.');
      return;
    }
    if (eligible.length > 1000) {
      setError('Please select a project with no more than 1,000 supported files.');
      return;
    }
    if (totalBytes > MAX_TOTAL_BYTES) {
      setError('The selected text files exceed the 11 MiB local scan limit.');
      return;
    }

    setLoading(true);
    try {
      const files = await Promise.all(eligible.map(async (file) => ({
        path: file.webkitRelativePath || file.name,
        content: await file.text(),
      })));
      const firstPath = files[0]?.path ?? 'Selected project';
      const projectName = firstPath.includes('/') ? firstPath.split('/')[0] : 'Selected project';
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ project: projectName, files, online_lookup: onlineLookup }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || 'The local scanner could not analyze this folder.');
      setReport({ ...payload, uploadedFiles: eligible.length, skippedLargeFiles: tooLarge, scanTime: new Date() });
      setFilter('all');
    } catch (scanError) {
      setError(scanError.message || 'Unable to connect to the local scanner.');
    } finally {
      setLoading(false);
    }
  }

  async function scanGithubRepo(event) {
    event.preventDefault();
    if (!githubUrl.trim()) return;
    resetScanState();
    setLoading(true);
    try {
      const response = await fetch('/api/scan/github', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo_url: githubUrl.trim(), online_lookup: onlineLookup }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || 'Could not scan the GitHub repository.');
      setReport({ ...payload, uploadedFiles: payload.files_scanned, skippedLargeFiles: 0, scanTime: new Date() });
      setFilter('all');
    } catch (scanError) {
      setError(scanError.message || 'GitHub repository scan failed.');
    } finally {
      setLoading(false);
    }
  }

  async function scanWebsitePassive(event) {
    event.preventDefault();
    if (!websiteUrl.trim() || !websiteAuthorized) return;
    resetScanState();
    setLoading(true);
    try {
      const response = await fetch('/api/scan/website', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_url: websiteUrl.trim(), authorized: websiteAuthorized }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || 'Passive website inspection failed.');
      setReport({ ...payload, uploadedFiles: 1, skippedLargeFiles: 0, scanTime: new Date() });
      setFilter('all');
    } catch (scanError) {
      setError(scanError.message || 'Passive website inspection failed.');
    } finally {
      setLoading(false);
    }
  }

  async function requestAiRemediation() {
    if (!report || !aiConsent || !aiStatus.configured) return;
    setError('');
    setAiLoading(true);
    try {
      const response = await fetch('/api/ai/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ findings: findings.slice(0, 20), dependencies }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || 'DeepSeek could not review these findings.');
      const findingMap = Object.fromEntries((payload.reviews || []).filter((review) => review.item_type === 'finding').map((review) => [review.item_index, review]));
      setAiReviews(findingMap);
      setAiDependencyReviews(Object.fromEntries((payload.reviews || []).filter((review) => review.item_type === 'dependency').map((review) => [review.item_index, review])));
      setAiTelemetry(payload.telemetry || null);
      if (Object.keys(findingMap).length > 0) {
        const firstKey = Object.keys(findingMap)[0];
        setExpandedFindings((prev) => ({ ...prev, [firstKey]: true }));
      }
    } catch (aiError) {
      setError(aiError.message || 'Could not connect to DeepSeek.');
    } finally {
      setAiLoading(false);
    }
  }

  function copyApprovedPatch(findingIndex, codeText) {
    if (!approvedPatches[findingIndex] || !codeText) return;
    navigator.clipboard?.writeText(codeText);
    setCopiedIndex(findingIndex);
    setTimeout(() => setCopiedIndex(null), 1800);
  }

  function downloadJsonReport() {
    if (!report) return;
    const exportPayload = {
      ...report,
      ai_telemetry: aiTelemetry,
      ai_finding_reviews: aiReviews,
      ai_dependency_reviews: aiDependencyReviews,
    };
    const blob = new Blob([JSON.stringify(exportPayload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${(report.project || 'aicodeshield').replace(/[^a-zA-Z0-9_-]/g, '_')}-security-report.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  async function downloadSarifReport() {
    if (!report) return;
    setError('');
    try {
      const response = await fetch('/api/export/sarif', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(report),
      });
      const sarifDoc = await response.json();
      if (!response.ok) throw new Error(sarifDoc.error || 'Could not generate SARIF 2.1.0 report.');
      const blob = new Blob([JSON.stringify(sarifDoc, null, 2)], { type: 'application/sarif+json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${(report.project || 'aicodeshield').replace(/[^a-zA-Z0-9_-]/g, '_')}.sarif.json`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (sarifError) {
      setError(sarifError.message || 'SARIF export failed.');
    }
  }

  async function downloadMarkdownAudit() {
    if (!report) return;
    setError('');
    try {
      const response = await fetch('/api/export/markdown', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report, ai_reviews: aiReviews }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Could not generate Executive Audit report.');
      const blob = new Blob([data.markdown], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${(report.project || 'aicodeshield').replace(/[^a-zA-Z0-9_-]/g, '_')}-audit-report.md`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (mdError) {
      setError(mdError.message || 'Audit report export failed.');
    }
  }

  function navigate(label, target) {
    setActiveNav(label);
    document.getElementById(target)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-mark"><Icon name="shield" size={23} /></div>
          <div><div className="brand-name">AICodeShield</div><div className="brand-caption">SECURITY WORKBENCH v0.3</div></div>
        </div>
        <div className="nav-label">NAVIGATION</div>
        <nav className="main-nav" aria-label="Main navigation">
          <button className={`nav-item ${activeNav === 'Overview' ? 'active' : ''}`} onClick={() => navigate('Overview', 'overview')}><Icon name="grid" />Executive Overview</button>
          <button className={`nav-item ${activeNav === 'Project scan' ? 'active' : ''}`} onClick={() => { setActiveNav('Project scan'); fileInput.current?.click(); }}><Icon name="scan" />Select &amp; Scan Folder</button>
          <button className={`nav-item ${activeNav === 'Findings' ? 'active' : ''}`} onClick={() => navigate('Findings', 'findings')}><Icon name="report" />Security Findings <span className="nav-count">{counts.all}</span></button>
          <button className={`nav-item ${activeNav === 'Dependencies' ? 'active' : ''}`} onClick={() => navigate('Dependencies', 'dependencies')}><Icon name="folder" />Supply-Chain (CVE) <span className="nav-count">{dependencies.length}</span></button>
        </nav>

        <div className="sidebar-guide">
          <div className="guide-title">HOW IT WORKS</div>
          <ol className="guide-steps">
            <li><strong>Choose Target:</strong> Scan a local folder, GitHub URL, or authorized website.</li>
            <li><strong>Inspect Flow:</strong> Click any finding title to see its 3-step attack path &amp; OWASP mapping.</li>
            <li><strong>Verify AI Fix:</strong> Generate Red/Green diffs verified in an isolated sandbox before approving.</li>
          </ol>
        </div>

        <div className="sidebar-bottom">
          <div className="local-card">
            <div className="local-card-icon"><Icon name="lock" size={17} /></div>
            <div>
              <strong>Zero-Execution Guarantee</strong>
              <p>Target code &amp; npm hooks are never executed; 20 secret classes are masked locally.</p>
            </div>
          </div>
          <div className="profile-row">
            <div className="avatar">TC</div>
            <div className="profile-text">
              <strong>Taylan Alp Çakı</strong>
              <span>SE 401 Capstone · v0.3</span>
            </div>
            <span className="profile-dot" />
          </div>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace <Icon name="chevronRight" size={14} />
            <span>{report?.project || 'Awaiting Target Selection'}</span>
          </div>
          <div className="topbar-right">
            <span className="privacy-pill"><span className="privacy-dot" />BYOK LOCAL ENGINE · SARIF 2.1.0</span>
            {report && (
              <>
                <button className="button button-secondary btn-sm" onClick={downloadMarkdownAudit} title="Download compliance-ready OWASP/NIST Markdown audit report">
                  <Icon name="report" size={14} /> Audit Report (.md)
                </button>
                <button className="button button-secondary btn-sm" onClick={downloadJsonReport}>
                  <Icon name="report" size={14} /> Export JSON
                </button>
                <button className="button button-primary btn-sm" onClick={downloadSarifReport} title="Download OASIS SARIF 2.1.0 for GitHub Code Scanning CI">
                  <Icon name="report" size={14} /> Export SARIF 2.1.0
                </button>
              </>
            )}
          </div>
        </header>

        <div className="page-wrap">
          {/* LIVE 6-STAGE PIPELINE EXPLAINER STRIP */}
          <section className="pipeline-strip" aria-label="6-stage verification pipeline">
            {pipelineStages.map((st) => (
              <div className={`pipeline-step ${st.done ? 'step-done' : ''}`} key={st.step}>
                <div className="step-head">
                  <span className="step-dot">{st.done ? '✓' : '•'}</span>
                  <strong>{st.step}</strong>
                </div>
                <small>{st.desc}</small>
              </div>
            ))}
          </section>

          {/* 2-CARD ACTION DOCK */}
          <section className="control-dock">
            <div className="dock-card">
              <div className="dock-header">
                <div>
                  <span className="dock-kicker">STEP 1 · TARGET INTAKE</span>
                  <h2>Select Repository or Authorized Endpoint</h2>
                </div>
                <label className="osv-toggle" title="Queries npm, PyPI, and Google OSV.dev (/v1/querybatch) for exact pinned dependency CVEs">
                  <input type="checkbox" checked={onlineLookup} onChange={(e) => setOnlineLookup(e.target.checked)} />
                  <span>OSV.dev CVE Lookup: {onlineLookup ? 'ON' : 'OFF'}</span>
                </label>
              </div>

              <div className="intake-tabs" role="tablist">
                <button type="button" className={`intake-tab ${intakeTab === 'folder' ? 'active' : ''}`} onClick={() => setIntakeTab('folder')}>
                  <Icon name="folder" size={15} /> Local Folder
                </button>
                <button type="button" className={`intake-tab ${intakeTab === 'github' ? 'active' : ''}`} onClick={() => setIntakeTab('github')}>
                  <Icon name="git" size={15} /> GitHub Repo URL
                </button>
                <button type="button" className={`intake-tab ${intakeTab === 'website' ? 'active' : ''}`} onClick={() => setIntakeTab('website')}>
                  <Icon name="globe" size={15} /> Website Security Scan
                </button>
              </div>

              <div className="dock-body">
                {intakeTab === 'folder' && (
                  <div className="folder-action-row">
                    <div className="folder-desc">
                      <strong>Analyze Local Project Directory</strong>
                      <span>Scans Python, JS/TS, Java, C/C++, HTML &amp; manifests for XSS, SQLi, File Overwrite, DLL Injection, Admin routes &amp; CVEs.</span>
                    </div>
                    <button className="button button-primary" onClick={() => fileInput.current?.click()} disabled={loading}>
                      {loading ? <span className="spinner" /> : <Icon name="scan" size={16} />}
                      {loading ? 'Scanning…' : 'Select & Scan Folder'}
                    </button>
                    <input ref={fileInput} className="visually-hidden" type="file" webkitdirectory="" directory="" multiple onChange={scanSelectedFolder} aria-label="Choose a project folder" />
                  </div>
                )}

                {intakeTab === 'github' && (
                  <form className="intake-form" onSubmit={scanGithubRepo}>
                    <input className="intake-input" type="text" placeholder="https://github.com/owner/repository or owner/repo" value={githubUrl} onChange={(e) => setGithubUrl(e.target.value)} required />
                    <button className="button button-primary" type="submit" disabled={loading || !githubUrl.trim()}>
                      {loading ? 'Fetching…' : 'Scan GitHub Repo'}
                    </button>
                    <small className="intake-hint">SSRF &amp; Zip-Slip guarded; ZIP archive extracted strictly in memory (&lt;=15 MiB) with zero script execution.</small>
                  </form>
                )}

                {intakeTab === 'website' && (
                  <form className="intake-form" onSubmit={scanWebsitePassive}>
                    <input className="intake-input" type="text" placeholder="taylanhomes.com or https://taylanhomes.com" value={websiteUrl} onChange={(e) => setWebsiteUrl(e.target.value)} required />
                    <button className="button button-primary" type="submit" disabled={loading || !websiteUrl.trim() || !websiteAuthorized}>
                      {loading ? 'Auditing Domain…' : 'Scan Website Security'}
                    </button>
                    <label className="auth-check">
                      <input type="checkbox" checked={websiteAuthorized} onChange={(e) => setWebsiteAuthorized(e.target.checked)} />
                      <span>I confirm authorization to assess this domain (14-point audit: TLS/SSL, CSP/HSTS/Clickjacking, CORS, Cookies, Leaked Server Versions, Exposed Admin Paths &amp; robots.txt, Forms/Uploads &amp; DOM XSS).</span>
                    </label>
                  </form>
                )}
              </div>
            </div>

            <div className="dock-card ai-dock-card">
              <div className="dock-header">
                <div>
                  <span className="dock-kicker">STEP 2 · 4-GATE SANDBOXED AI REMEDIATION</span>
                  <h2>DeepSeek Red / Green Candidate Patch Engine</h2>
                </div>
                <span className={`ai-badge ${aiStatus.configured ? 'ai-ready' : ''}`}>
                  {aiStatus.configured ? `BYOK: ${aiStatus.api_model || aiStatus.model}` : 'API Key Missing'}
                </span>
              </div>

              <p className="ai-dock-desc">
                Produces side-by-side <strong>Red (Vulnerable)</strong> vs. <strong>Green (Hardened Fix)</strong> code diffs. Every untrusted AI patch is automatically tested across <em>1. Syntax</em>, <em>2. Security Re-Scan</em>, and <em>3. Isolated Sandbox Regression</em> before <em>4. Human Approval</em>.
              </p>

              <div className="ai-dock-Footer">
                <label className="ai-consent">
                  <input type="checkbox" checked={aiConsent} onChange={(e) => setAiConsent(e.target.checked)} />
                  <span>I consent to sending secret-masked (`[REDACTED]`) snippets to DeepSeek API</span>
                </label>
                <button
                  className="button button-primary ai-trigger-btn"
                  onClick={requestAiRemediation}
                  disabled={!report || (!findings.length && !advisoryCount) || !aiConsent || !aiStatus.configured || aiLoading}
                >
                  <Icon name="spark" size={16} />
                  {aiLoading ? 'Running 4-Gate Sandbox…' : Object.keys(aiReviews).length ? 'Refresh AI Patches' : 'Generate & Verify AI Patches'}
                </button>
              </div>

              {aiTelemetry && (
                <div className="telemetry-strip">
                  <span>API Latency: <strong>{aiTelemetry.latency_ms} ms</strong></span>
                  <span>Tokens: <strong>{aiTelemetry.total_tokens}</strong> ({aiTelemetry.prompt_tokens} in / {aiTelemetry.completion_tokens} out)</span>
                  <span>Est. Cost: <strong>${aiTelemetry.estimated_cost_usd} USD</strong></span>
                </div>
              )}
            </div>
          </section>

          {error && (
            <div className="error-banner" role="alert">
              <span>{error}</span>
              <button onClick={() => setError('')} aria-label="Dismiss error"><Icon name="close" size={16} /></button>
            </div>
          )}

          {report?.passive_inspection && (
            <section className="telemetry-strip" style={{ marginBottom: '18px' }} aria-label="Website TLS and surface summary">
              <span>Domain: <strong>{report.passive_inspection.validated_host}</strong></span>
              <span>HTTP Status: <strong>{report.passive_inspection.http_status}</strong></span>
              {report.passive_inspection.tls?.tls_version && (
                <span>TLS: <strong>{report.passive_inspection.tls.tls_version}</strong> ({report.passive_inspection.tls.cipher})</span>
              )}
              {typeof report.passive_inspection.tls?.days_remaining === 'number' && (
                <span>Cert Expiry: <strong>{report.passive_inspection.tls.days_remaining} days left</strong></span>
              )}
              <span>robots.txt: <strong>{report.passive_inspection.robots_txt_checked ? 'Inspected' : 'Absent/404'}</strong></span>
              <span>security.txt: <strong>{report.passive_inspection.security_txt_present ? 'Published' : 'Missing'}</strong></span>
            </section>
          )}

          {/* 5-CARD EXECUTIVE SUMMARY METRICS */}
          <section className="metrics-grid metrics-five" aria-label="Scan summary">
            <article className="metric-card metric-posture">
              <div className="metric-top"><span>SECURITY POSTURE</span><span className="grade-badge">{posture ? `GRADE ${posture.grade}` : '—'}</span></div>
              <div className="metric-value">{posture ? `${posture.score}/100` : '—'}</div>
              <div className="posture-bar-track"><div className="posture-bar-fill" style={{ width: `${posture ? posture.score : 0}%` }} /></div>
              <div className="metric-foot">{posture ? posture.label : 'Weighted by severity & CVEs'}</div>
            </article>
            <article className="metric-card metric-total">
              <div className="metric-top"><span>TOTAL FINDINGS</span><span className="metric-icon"><Icon name="report" /></span></div>
              <div className="metric-value">{report ? counts.all : '—'}</div>
              <div className="metric-foot">{report ? `${report.files_scanned} files scanned (${report.scan_duration_ms ?? 0} ms)` : 'Run a scan to view metrics'}</div>
            </article>
            <article className="metric-card">
              <div className="metric-top"><span>HIGH SEVERITY</span><span className="metric-signal signal-high" /></div>
              <div className="metric-value">{report ? counts.high : '—'}</div>
              <div className="metric-foot"> Exploitable / critical sinks</div>
            </article>
            <article className="metric-card">
              <div className="metric-top"><span>MEDIUM &amp; INFO</span><span className="metric-signal signal-medium" /></div>
              <div className="metric-value">{report ? counts.medium + counts.low : '—'}</div>
              <div className="metric-foot">{report ? `${counts.medium} medium · ${counts.low} low/info` : 'Hardening & passive checks'}</div>
            </article>
            <article className="metric-card">
              <div className="metric-top"><span>SUPPLY-CHAIN CVEs</span><span className="metric-icon"><Icon name="folder" /></span></div>
              <div className="metric-value">{report ? advisoryCount : '—'}</div>
              <div className="metric-foot">{report ? `Across ${dependencies.length} declared packages` : 'Google OSV.dev advisories'}</div>
            </article>
          </section>

          <section className="content-grid">
            <article className="panel findings-panel" id="findings">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker">DETAILED VULNERABILITY &amp; COMPLIANCE EXPLORER</div>
                  <h2>Security Findings (Click Any Row for Attack Flow &amp; AI Patch)</h2>
                  <p>Grouped by threat category for clarity. Click a finding headline to inspect why it is dangerous, its 3-step attack path, and its sandbox-verified fix.</p>
                </div>
                {report && findings.length > 0 && (
                  <div className="heading-controls">
                    <button type="button" className={`chip-toggle ${groupByCategory ? 'active' : ''}`} onClick={() => setGroupByCategory(!groupByCategory)}>
                      {groupByCategory ? 'Grouped View' : 'Flat List'}
                    </button>
                    <button type="button" className="chip-toggle" onClick={toggleAllFindings}>
                      {Object.values(expandedFindings).some(Boolean) ? 'Collapse All' : 'Expand All'}
                    </button>
                  </div>
                )}
              </div>

              {report ? (
                <>
                  <div className="filter-toolbar">
                    <div className="filter-chips-wrap" role="group" aria-label="Filter findings by severity">
                      {[
                        ['all', 'All', counts.all],
                        ['high', 'High', counts.high],
                        ['medium', 'Medium', counts.medium],
                        ['low', 'Low / Info', counts.low],
                      ].map(([value, label, count]) => (
                        <button key={value} className={`filter-chip ${filter === value ? 'selected' : ''}`} onClick={() => setFilter(value)}>
                          {label}<span>{count}</span>
                        </button>
                      ))}
                    </div>

                    <div className="toolbar-right">
                      {counts.testCount > 0 && (
                        <label className="scope-filter-toggle" title="Hide findings located inside tests/, examples/, or docs/ folders">
                          <input type="checkbox" checked={hideTestFiles} onChange={(e) => setHideTestFiles(e.target.checked)} />
                          <span>Hide Test/Example Files ({counts.testCount})</span>
                        </label>
                      )}
                      <input
                        type="search"
                        className="finding-search"
                        placeholder="Search file, rule, CWE, OWASP…"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                      />
                    </div>
                  </div>

                  {filteredFindings.length ? (
                    <div className="finding-groups">
                      {groupedFindings.map(([groupName, groupItems]) => (
                        <div className="finding-group" key={groupName}>
                          <div className="group-header">
                            <strong>{groupName}</strong>
                            <span className="group-count">{groupItems.length} {groupItems.length === 1 ? 'finding' : 'findings'}</span>
                          </div>

                          <div className="finding-list">
                            {groupItems.map((finding, idx) => {
                              const findingIndex = findings.indexOf(finding);
                              const isExpanded = !!expandedFindings[findingIndex];
                              const aiReview = aiReviews[findingIndex];
                              const pv = aiReview?.patch_validation;
                              const isTestScope = finding.scope_context === 'test_or_example';

                              return (
                                <article className={`finding-card ${isExpanded ? 'is-open' : ''}`} key={`${finding.rule_id}-${finding.file}-${finding.line}-${idx}`}>
                                  <button type="button" className="finding-summary-bar" onClick={() => toggleFinding(findingIndex)}>
                                    <span className={`severity-pill label-${finding.severity}`}>{finding.severity}</span>
                                    <div className="summary-title-wrap">
                                      <strong className="summary-title">{finding.title}</strong>
                                      <span className="summary-meta">
                                        <code>{finding.file}:{finding.line}</code>
                                        <span>·</span>
                                        <span>{finding.rule_id}</span>
                                        {finding.cwe && <><span>·</span><code>{finding.cwe}</code></>}
                                        {finding.owasp && <span className="owasp-chip">{finding.owasp}</span>}
                                        {isTestScope && <span className="scope-chip">Test/Example Fixture</span>}
                                        {finding.taint_trace && <span className="taint-chip">Taint Flow Trace</span>}
                                      </span>
                                    </div>
                                    <div className="summary-right">
                                      {aiReview && (
                                        <span className="ai-ready-pill">
                                          {pv?.accepted_for_review ? '✓ Sandbox Verified' : 'AI Diff Ready'}
                                        </span>
                                      )}
                                      <span className="expand-label">{isExpanded ? 'Hide' : 'Explain'}</span>
                                      <span className={`chevron-icon ${isExpanded ? 'rotated' : ''}`}>
                                        <Icon name="chevronDown" size={16} />
                                      </span>
                                    </div>
                                  </button>

                                  {isExpanded && (
                                    <div className="finding-details-body">
                                      {/* SECTION A: PLAIN-ENGLISH EXPLANATION & 3-STEP ATTACK FLOW */}
                                      <div className="explainer-card">
                                        <div className="explainer-top">
                                          <span className="detail-label">WHY IS THIS DANGEROUS? (PLAIN-ENGLISH IMPACT)</span>
                                          <div className="compliance-tags">
                                            {finding.owasp && <span>OWASP: {finding.owasp}</span>}
                                            {finding.cwe && <span>MITRE: {finding.cwe}</span>}
                                            {finding.nist_ssdf && <span>NIST SSDF: {finding.nist_ssdf}</span>}
                                          </div>
                                        </div>
                                        <p className="why-dangerous-text">{finding.why_dangerous}</p>

                                        {Array.isArray(finding.attack_flow) && finding.attack_flow.length > 0 && (
                                          <div className="attack-flow-grid">
                                            {finding.attack_flow.map((stepText, sIdx) => (
                                              <div className="attack-step-box" key={sIdx}>
                                                <span>{stepText}</span>
                                              </div>
                                            ))}
                                          </div>
                                        )}
                                      </div>

                                      {/* SECTION B: TAINT TRACE & REDACTED CODE EVIDENCE */}
                                      {finding.taint_trace && (
                                        <div className="taint-trace-banner">
                                          <strong>MULTI-LINE / CROSS-FILE TAINT TRACE:</strong> <code>{finding.taint_trace}</code>
                                        </div>
                                      )}

                                      <div className="detail-grid">
                                        <div className="detail-box">
                                          <span className="detail-label">DETECTED SOURCE LINE ({finding.file}:{finding.line} — SECRETS REDACTED)</span>
                                          <div className="finding-evidence">{finding.evidence}</div>
                                        </div>
                                        <div className="detail-box">
                                          <span className="detail-label">HOW TO FIX IT ({finding.confidence.toUpperCase()} CONFIDENCE)</span>
                                          <p className="static-remediation">{finding.remediation}</p>
                                        </div>
                                      </div>

                                      {/* SECTION C: DEEPSEEK DIFF + 4-GATE SANDBOX PROOF */}
                                      {aiReview ? (
                                        <div className="ai-review">
                                          <div className="ai-review-heading">
                                            <strong>DeepSeek Contextual Analysis &amp; 4-Gate Candidate Patch</strong>
                                            <span>{aiReview.priority} priority</span>
                                            {aiReview.cwe !== 'unknown' && <code>{aiReview.cwe}</code>}
                                            <span className="untrusted-badge">UNTRUSTED AI CANDIDATE</span>
                                          </div>

                                          {aiReview.explanation && <p className="ai-explanation">{aiReview.explanation}</p>}

                                          {aiReview.vulnerable_red && aiReview.hardened_green && (
                                            <div className="diff-container">
                                              <div className="diff-box diff-red">
                                                <div className="diff-header">[-] Vulnerable Code (Red)</div>
                                                <pre><code>{aiReview.vulnerable_red}</code></pre>
                                              </div>
                                              <div className="diff-box diff-green">
                                                <div className="diff-header">[+] Hardened Candidate Code (Green)</div>
                                                <pre><code>{aiReview.hardened_green}</code></pre>
                                              </div>
                                            </div>
                                          )}

                                          {pv?.sandbox_proof && (
                                            <div className="sandbox-proof-box">
                                              <strong>ISOLATED SANDBOX VERIFICATION PROOF (GATE 3):</strong>
                                              <span>{pv.sandbox_proof}</span>
                                            </div>
                                          )}

                                          {aiReview.remediation && (
                                            <div className="ai-remediation-note">
                                              <span>IMPLEMENTATION GUIDANCE</span>
                                              {aiReview.remediation}
                                            </div>
                                          )}

                                          {pv && (
                                            <div className="patch-validation-bar">
                                              <div className="validation-badges">
                                                <span className={`v-badge ${pv.syntax_valid ? 'v-pass' : 'v-fail'}`} title={pv.syntax_detail || ''}>
                                                  Gate 1 · Syntax: {pv.syntax_valid ? 'PASS' : 'FAIL'}
                                                </span>
                                                <span className={`v-badge ${pv.security_rescan_passed ? 'v-pass' : 'v-fail'}`}>
                                                  Gate 2 · Re-Scan: {pv.security_rescan_passed ? 'PASS (0)' : 'FAIL'}
                                                </span>
                                                <span className={`v-badge ${pv.regression_test_passed ? 'v-pass' : 'v-fail'}`} title={pv.regression_detail || ''}>
                                                  Gate 3 · Sandbox Regression: {pv.regression_test_passed ? 'PASS' : 'FAIL'}
                                                </span>
                                              </div>
                                              <div className="human-gate">
                                                <label className="human-approve-label">
                                                  <input
                                                    type="checkbox"
                                                    checked={!!approvedPatches[findingIndex]}
                                                    onChange={(e) => setApprovedPatches((prev) => ({ ...prev, [findingIndex]: e.target.checked }))}
                                                  />
                                                  <span>Gate 4 · Human review approved</span>
                                                </label>
                                                <button
                                                  type="button"
                                                  className="button button-primary copy-patch-btn"
                                                  disabled={!approvedPatches[findingIndex] || !pv.accepted_for_review}
                                                  onClick={() => copyApprovedPatch(findingIndex, aiReview.hardened_green)}
                                                >
                                                  {copiedIndex === findingIndex ? '✓ Copied!' : 'Copy Approved Patch'}
                                                </button>
                                              </div>
                                            </div>
                                          )}
                                        </div>
                                      ) : (
                                        <div className="ai-prompt-hint">
                                          <span>Want an automated code fix? Click <strong>&ldquo;Generate &amp; Verify AI Patches&rdquo;</strong> in Step 2 above to generate a 4-gate sandbox-tested Red/Green diff.</span>
                                        </div>
                                      )}
                                    </div>
                                  )}
                                </article>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="empty-findings">
                      <div className="empty-icon"><Icon name="check" size={20} /></div>
                      <strong>No findings match the current filter</strong>
                      <span>Clear the search box or adjust severity / test-fixture filters to see all items.</span>
                    </div>
                  )}
                </>
              ) : (
                <div className="scan-empty">
                  <div className="scan-empty-art">
                    <div className="scan-center"><Icon name="shield" size={29} /></div>
                  </div>
                  <strong>Ready to analyze your project</strong>
                  <span>Use Step 1 above to select a local folder (e.g., `acikli-site`), enter a public GitHub repository URL, or inspect an authorized website.</span>
                  <button className="text-button" onClick={() => fileInput.current?.click()}>Select Local Folder <Icon name="arrow" size={15} /></button>
                </div>
              )}

              {report && (
                <div className="panel-foot">
                  <Icon name="clock" size={14} />
                  Scanned at {report.scanTime.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                  <span className="foot-separator">·</span>
                  {report.uploadedFiles} files ({report.scan_duration_ms ?? 0} ms)
                  <span className="foot-separator">·</span>
                  Engine v{report.scanner_version}
                </div>
              )}
            </article>

            <div className="right-column">
              <article className="panel project-panel">
                <div className="panel-heading compact-heading">
                  <div>
                    <div className="panel-kicker">TARGET TELEMETRY</div>
                    <h2>{report?.project || 'No Target Selected'}</h2>
                  </div>
                  <span className={`project-status ${report ? 'status-complete' : ''}`}>
                    <span />{report ? 'Analyzed' : 'Idle'}
                  </span>
                </div>
                {report ? (
                  <div className="project-stats">
                    <div><span>Intake Mode</span><strong>{report.intake_mode || 'local_folder'}</strong></div>
                    <div><span>Posture Score</span><strong>{posture ? `${posture.score}/100 (${posture.grade})` : 'N/A'}</strong></div>
                    <div><span>Files Analyzed</span><strong>{report.files_scanned}</strong></div>
                    <div><span>Static Scan Time</span><strong>{report.scan_duration_ms ?? 0} ms</strong></div>
                    <div><span>Declared Packages</span><strong>{dependencies.length}</strong></div>
                  </div>
                ) : (
                  <div className="project-placeholder">
                    <Icon name="folder" size={17} />
                    <span>Target telemetry and posture score appear after scanning.</span>
                  </div>
                )}
              </article>

              <article className="panel dependencies-panel" id="dependencies">
                <div className="panel-heading compact-heading">
                  <div>
                    <div className="panel-kicker">SUPPLY-CHAIN AUDIT (GOOGLE OSV.DEV)</div>
                    <h2>Dependencies &amp; CVEs</h2>
                  </div>
                  <span className="inventory-badge">{report?.online_lookup ? 'OSV VERIFIED' : 'INVENTORY'}</span>
                </div>

                {dependencies.length ? (
                  <div className="dependency-list">
                    {orderedDependencies.slice(0, 12).map((dependency, index) => {
                      const hasVuln = (dependency.advisory_count ?? 0) > 0;
                      const isDepOpen = !!expandedDeps[index];
                      const aiDep = aiDependencyReviews[dependencies.indexOf(dependency)];

                      return (
                        <div className={`dep-card ${hasVuln ? 'dep-vulnerable' : ''}`} key={`${dependency.name}-${index}`}>
                          <button type="button" className="dep-summary-row" onClick={() => toggleDep(index)}>
                            <div className="package-glyph">{dependency.name.slice(0, 1).toUpperCase()}</div>
                            <div className="dep-name-wrap">
                              <strong>{dependency.name}</strong>
                              <span>{dependency.declared_version || 'unpinned'} · {dependency.manifest}</span>
                            </div>
                            <div className="dep-badges">
                              {hasVuln ? (
                                <span className="dep-badge-Red">{dependency.advisory_count} CVE</span>
                              ) : dependency.advisory_status === 'checked_no_known_advisories' ? (
                                <span className="dep-badge-green">Clean</span>
                              ) : (
                                <span className="dep-badge-muted">Inventory</span>
                              )}
                              <span className={`chevron-icon ${isDepOpen ? 'rotated' : ''}`}>
                                <Icon name="chevronDown" size={14} />
                              </span>
                            </div>
                          </button>

                          {isDepOpen && (
                            <div className="dep-details">
                              {dependency.latest_version && (
                                <div className="dep-meta-line">
                                  Latest Registry Version: <code>{dependency.latest_version}</code> ({dependency.version_status === 'update_available' ? 'Upgrade Available' : 'Up-to-date'})
                                </div>
                              )}
                              {dependency.advisories?.length ? (
                                dependency.advisories.map((advisory) => (
                                  <div className="advisory-item" key={advisory.id}>
                                    <span className={`advisory-severity advisory-${advisory.severity}`}>{advisory.severity}</span>
                                    <strong>{advisory.id}</strong>
                                    {advisory.aliases?.find((a) => a.startsWith('CVE-')) && (
                                      <span>{advisory.aliases.find((a) => a.startsWith('CVE-'))}</span>
                                    )}
                                    <p>{advisory.summary}</p>
                                    {advisory.fixed_versions?.length > 0 && (
                                      <p className="fixed-ver">Patched in version(s): <strong>{advisory.fixed_versions.join(', ')}</strong></p>
                                    )}
                                  </div>
                                ))
                              ) : (
                                <div className="dep-clean-note">No known OSV advisories found for this exact pinned version.</div>
                              )}
                              {aiDep && (
                                <div className="ai-dependency-review">
                                  <strong>DeepSeek Upgrade Guidance</strong>
                                  <p>{aiDep.explanation}</p>
                                  {aiDep.remediation && <div><span>ACTION:</span> {aiDep.remediation}</div>}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="dependency-empty">
                    {report ? 'No supported dependency manifest found.' : 'Scan a repository to audit npm & PyPI packages.'}
                  </div>
                )}
              </article>
            </div>
          </section>

          <footer className="page-footer">
            <span>AICODESHIELD v0.3 <span className="footer-separator">/</span> SE 401 GRADUATION PROJECT</span>
            <span>OWASP Top 10 &amp; NIST SSDF Mapped · 4-Gate Isolated Sandbox · SARIF 2.1.0 CI Ready</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;
