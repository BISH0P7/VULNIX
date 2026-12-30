import { useEffect, useMemo, useRef, useState } from "react";
import type { InputHTMLAttributes } from "react";
import { Activity, AlertCircle, AlertTriangle, ArrowDownToLine, ArrowUpRight, Check, ChevronDown, CircleHelp, Code2, FileArchive, FileCode2, FileSearch, FolderOpen, Github, HardDrive, KeyRound, LoaderCircle, LockKeyhole, Menu, Play, Search, ShieldCheck, UploadCloud, X } from "lucide-react";
import { scanFiles, scanGitHubRepository, queryOsv, toSarif } from "../scanner";
import type { Finding, Severity } from "../types";

type View = "overview" | "findings" | "rules" | "settings";
const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];
const fmt = (n: number) => new Intl.NumberFormat().format(n);
function download(name: string, data: unknown) {
  const blob = new Blob([typeof data === "string" ? data : JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = name; a.click(); URL.revokeObjectURL(url);
}
export default function App() {
  const inputRef = useRef<HTMLInputElement>(null);
  const [view, setView] = useState<View>("overview");
  const [showSplash, setShowSplash] = useState(true);
  useEffect(() => { const timer = window.setTimeout(() => setShowSplash(false), 1900); return () => window.clearTimeout(timer); }, []);
  const [files, setFiles] = useState<File[]>([]);
  const [githubUrl, setGithubUrl] = useState("");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<{ stage: string; current: number; total: number; percent: number; message: string } | null>(null);
  const [scanComplete, setScanComplete] = useState(false);
  const [scanSource, setScanSource] = useState("");
  const [online, setOnline] = useState(false);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState("");
  const [scanMeta, setScanMeta] = useState<{ files: number; skipped: number; duration: number } | null>(null);
  const [mobileNav, setMobileNav] = useState(false);
  const counts = useMemo(() => Object.fromEntries(severityOrder.map(s => [s, findings.filter(f => f.severity === s).length])) as Record<Severity, number>, [findings]);
  const filtered = useMemo(() => findings.filter(f => (filter === "all" || f.severity === filter) && (f.title + f.file + f.ruleId + f.description).toLowerCase().includes(query.toLowerCase())), [findings, filter, query]);
  const suggestions = useMemo(() => {
    const priority = [...findings].sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));
    const seen = new Set<string>();
    return priority.filter(f => { const key = f.ruleId + "|" + f.remediation; if (seen.has(key)) return false; seen.add(key); return true; }).slice(0, 3);
  }, [findings]);
  const startScan = async () => {
    if (!files.length) { inputRef.current?.click(); return; }
    setScanning(true); setScanComplete(false); setScanSource("Local project"); setError(""); setSelected(null);
    setScanProgress({ stage: "analysis", current: 0, total: files.length, percent: 0, message: "Preparing local files…" });
    try {
      const result = await scanFiles(files, p => setScanProgress({ ...p }));
      let all = result.findings;
      if (online) all = [...all, ...await queryOsv(files)];
      setFindings(all); setScanMeta({ files: result.filesScanned, skipped: result.skippedFiles, duration: result.durationMs }); setView("overview");
      setScanProgress({ stage: "complete", current: result.filesScanned, total: result.filesScanned, percent: 100, message: "Analysis complete" });
      setScanComplete(true);
    } catch (e) { setError(e instanceof Error ? e.message : "Scan failed. Try again."); setScanProgress(null); }
    finally { setScanning(false); }
  };

  const startGitHubScan = async () => {
    if (!githubUrl.trim()) { setError("Paste a GitHub repository link first."); return; }
    setScanning(true); setScanComplete(false); setScanSource("GitHub repository"); setError(""); setSelected(null);
    setScanProgress({ stage: "repository", current: 0, total: 0, percent: 3, message: "Connecting to GitHub…" });
    try {
      const result = await scanGitHubRepository(githubUrl, p => setScanProgress({ ...p }));
      let all = result.findings;
      if (online) all = [...all, ...await queryOsv(result.files)];
      setFiles(result.files); setFindings(all);
      setScanMeta({ files: result.filesScanned, skipped: result.skippedFiles, duration: result.durationMs });
      setView("overview");
      setScanProgress({ stage: "complete", current: result.filesScanned, total: result.filesScanned, percent: 100, message: "Repository analysis complete" });
      setScanComplete(true);
    } catch (e) { setError(e instanceof Error ? e.message : "GitHub repository scan failed."); setScanProgress(null); }
    finally { setScanning(false); }
  };
  const addFiles = (list: FileList | null) => { if (list) { setFiles(Array.from(list)); setError(""); } };
  const nav: Array<{ id: View; label: string; icon: typeof Activity }> = [{ id: "overview", label: "Overview", icon: Activity }, { id: "findings", label: "Findings", icon: AlertTriangle }, { id: "rules", label: "Detection rules", icon: Code2 }, { id: "settings", label: "Settings", icon: HardDrive }];
  return <>{showSplash && <div className="splash-screen" role="status" aria-label="Loading VULNIX"><div className="splash-orbit"/><div className="splash-orbit splash-orbit-two"/><img src="/vulnix-logo.svg" alt="" className="splash-logo"/><strong>VULNIX</strong><span>SECURITY, WITHOUT THE NOISE</span><div className="splash-progress"><i/></div></div>}
  {scanning && scanProgress && <div className="scan-overlay" role="status" aria-live="polite"><div className="scan-dialog"><div className="scan-visual"><div className="scan-ring scan-ring-one"/><div className="scan-ring scan-ring-two"/><div className="scan-core"><ShieldCheck size={31}/></div></div><span className="scan-kicker">VULNIX SECURITY ENGINE</span><h2>Scanning in progress</h2><p>{scanProgress.message}</p><div className="scan-progress-track"><i style={{ width: scanProgress.percent + "%" }}/></div><div className="scan-progress-meta"><span>{scanProgress.current ? scanProgress.current + " / " + scanProgress.total + " files" : "Preparing scan"}</span><strong>{scanProgress.percent}%</strong></div><small>Read-only analysis · Source code is not uploaded</small></div></div>}
  {scanComplete && scanProgress && <div className="scan-overlay scan-complete-overlay" role="dialog" aria-modal="true" aria-labelledby="scan-complete-title"><div className="scan-dialog scan-done"><div className="complete-mark"><Check size={34}/></div><span className="scan-kicker">VULNIX SECURITY ENGINE</span><h2 id="scan-complete-title">Scan complete</h2><p>{scanSource} has been analysed successfully.</p><div className="complete-stats"><div><strong>{fmt(scanProgress.current)}</strong><span>Files scanned</span></div><div><strong>{fmt(findings.length)}</strong><span>Findings</span></div></div><button className="button button-primary complete-action" onClick={() => { setScanComplete(false); setScanProgress(null); setView("findings"); }}>Review findings <ArrowUpRight size={15}/></button><button className="complete-dismiss" onClick={() => { setScanComplete(false); setScanProgress(null); }}>Close</button></div></div>}
  <div className="shell">
    <aside className={"sidebar " + (mobileNav ? "mobile-open" : "")}>
      <div className="brand"><div className="brand-mark"><img src="/vulnix-logo.svg" alt="VULNIX logo"/></div><div><strong>VULNIX</strong><span>SECURITY WORKBENCH</span></div><button className="icon-button mobile-close" onClick={() => setMobileNav(false)}><X size={18}/></button></div>
      <div className="workspace"><span className="eyebrow">WORKSPACE</span><div className="workspace-row"><div className="repo-icon"><Code2 size={17}/></div><div><strong>{files.length ? files.length + " selected files" : "Local workspace"}</strong><span>{files.length ? "Ready to scan" : "No project loaded"}</span></div><ChevronDown size={15}/></div></div>
      <span className="eyebrow nav-label">WORKSPACE</span>
      <nav>{nav.map(item => <button key={item.id} className={"nav-item " + (view === item.id ? "active" : "")} onClick={() => { setView(item.id); setMobileNav(false); }}><item.icon size={17}/>{item.label}{item.id === "findings" && findings.length > 0 && <span className="nav-count">{findings.length}</span>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="local-note"><LockKeyhole size={16}/><div><strong>Local-first scanning</strong><span>Source files stay on this device.</span></div></div><div className="version"><span>VULNIX</span><span>APP 0.1.0</span></div></div>
    </aside>
    {mobileNav && <button className="scrim" onClick={() => setMobileNav(false)} aria-label="Close navigation"/>}
    <main className="main">
      <header className="topbar"><div className="top-left"><button className="icon-button menu-button" onClick={() => setMobileNav(true)}><Menu size={19}/></button><span className="crumb">Workbench</span><span className="slash">/</span><strong>{nav.find(x => x.id === view)?.label}</strong></div><div className="top-actions"><span className="secure-status"><span/> SCANNER READY</span><button className="button button-quiet" onClick={() => inputRef.current?.click()}><FolderOpen size={16}/> Open project</button></div></header>
      <input ref={inputRef} type="file" multiple className="hidden-input" onChange={e => addFiles(e.target.files)} {...({ webkitdirectory: "", directory: "" } as InputHTMLAttributes<HTMLInputElement>)}/>
      <div className="content">
        {view === "overview" && <>
          <div className="page-heading"><div><div className="eyebrow">SECURITY POSTURE / LOCAL ANALYSIS</div><h1>Security overview</h1><p>Inspect your codebase for exposed credentials and risky configurations.</p></div><button className="button button-primary" onClick={startScan} disabled={scanning}>{scanning ? <LoaderCircle className="spin" size={16}/> : <Play size={16} fill="currentColor"/>}{scanning ? "Scanning…" : "Run security scan"}</button></div>
          <section className="dropzone" onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); setFiles(Array.from(e.dataTransfer.files)); }}><div className="drop-icon"><UploadCloud size={22}/></div><div className="drop-copy"><strong>{files.length ? files.length + " files ready for analysis" : "Select a project to inspect"}</strong><span>Choose a folder, source files, or a ZIP archive. Files are analysed locally.</span></div><button className="button button-outline" onClick={() => inputRef.current?.click()}><FolderOpen size={16}/> Browse files</button></section>
          <section className="github-import panel">
            <div className="github-import-copy"><div className="github-import-icon"><Github size={19}/></div><div><strong>Scan a GitHub repository</strong><span>Paste a public repository URL. VULNIX reads source files without cloning or running the project.</span></div></div>
            <div className="github-import-controls"><input aria-label="GitHub repository URL" value={githubUrl} onChange={e => setGithubUrl(e.target.value)} onKeyDown={e => { if (e.key === "Enter") void startGitHubScan(); }} placeholder="https://github.com/owner/repository"/><button className="button button-outline" onClick={() => void startGitHubScan()} disabled={scanning || !githubUrl.trim()}>{scanning ? <LoaderCircle className="spin" size={15}/> : <Github size={15}/>} Scan repository</button></div>
            <small className="github-import-note">Public repositories only · Up to 250 files and 15 MB per scan · Private repositories can be scanned using ZIP upload.</small>
          </section>
          {error && <div className="error-banner"><AlertCircle size={17}/>{error}<button onClick={() => setError("")}><X size={15}/></button></div>}
          <div className="section-head"><div><h2>Findings summary</h2><p>{scanMeta ? "Latest scan · " + scanMeta.files + " files · " + (scanMeta.duration / 1000).toFixed(2) + "s" : "Results from your latest scan"}</p></div><button className="text-button" onClick={() => setView("findings")}>View all findings <ArrowUpRight size={14}/></button></div>
          <div className="metrics">
            <div className="metric-card metric-total"><div className="metric-label">Total findings <AlertCircle size={16}/></div><div className="metric-value">{fmt(findings.length)}</div><div className="metric-foot">{scanMeta ? "Across " + scanMeta.files + " scanned files" : "No scan has been run yet"}</div></div>
            {severityOrder.slice(0, 4).map(s => <div className="metric-card" key={s}><div className="metric-label">{s} <span className={"severity-dot " + s}/></div><div className="metric-value">{fmt(counts[s])}</div><div className="metric-foot">{s === "critical" ? "Immediate attention" : s === "high" ? "Prioritise remediation" : s === "medium" ? "Review recommended" : "Informational"}</div></div>)}
          </div>
          <div className="lower-grid"><section className="panel"><div className="panel-heading"><div><h2>Recent findings</h2><p>Highest-priority issues first</p></div><button className="icon-button" onClick={() => setView("findings")}><ArrowUpRight size={17}/></button></div>{findings.length ? <div className="finding-list">{[...findings].sort((a,b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)).slice(0,5).map(f => <button className="finding-row" key={f.id} onClick={() => { setSelected(f); setView("findings"); }}><span className={"finding-symbol " + f.severity}><AlertTriangle size={15}/></span><span className="finding-main"><strong>{f.title}</strong><small>{f.file}:{f.line}</small></span><span className={"severity-pill " + f.severity}>{f.severity}</span><ArrowUpRight size={14} className="muted-icon"/></button>)}</div> : <div className="empty-state"><div className="empty-icon"><ShieldCheck size={24}/></div><strong>Your workspace is clear</strong><span>Load a project and run a scan to see real results here.</span></div>}</section>
            <section className="panel scan-panel"><div className="panel-heading"><div><h2>Scan configuration</h2><p>Choose what to include</p></div><div className="config-icon"><Activity size={18}/></div></div><div className="config-row"><div className="config-symbol"><KeyRound size={17}/></div><div><strong>Secret detection</strong><span>Tokens, keys and credentials</span></div><span className="enabled">ON</span></div><div className="config-row"><div className="config-symbol"><FileCode2 size={17}/></div><div><strong>Configuration audit</strong><span>Docker and GitHub Actions</span></div><span className="enabled">ON</span></div><div className="config-row"><div className="config-symbol"><FileArchive size={17}/></div><div><strong>Dependency advisories</strong><span>OSV database · network request</span></div><button className={"toggle " + (online ? "on" : "")} onClick={() => setOnline(!online)} aria-label="Toggle OSV dependency checks"><span/></button></div><div className="privacy-callout"><LockKeyhole size={15}/><span>Online checks send package names and versions to OSV. Source files are never uploaded.</span></div></section></div>

          <section className="panel recommendations-panel"><div className="panel-heading"><div><h2>Suggested next actions</h2><p>{suggestions.length ? "Practical fixes based on detected findings" : "Recommendations appear after a scan finds issues"}</p></div><div className="config-icon"><Check size={17}/></div></div>{suggestions.length ? <div className="recommendation-list">{suggestions.map((item, index) => <button className="recommendation-row" key={item.id} onClick={() => { setSelected(item); setView("findings"); }}><span className="recommendation-index">{String(index + 1).padStart(2, "0")}</span><span className="recommendation-copy"><strong>{item.remediation}</strong><small>{item.title} · {item.file}:{item.line}</small></span><ArrowUpRight size={15}/></button>)}</div> : <div className="recommendation-empty"><ShieldCheck size={17}/><span>No scan-based actions yet. Run a scan to receive specific remediation suggestions.</span></div>}</section>
          <div className="footnote"><ShieldCheck size={14}/> VULNIX is a read-only scanner. Findings are signals for review, not proof of exploitability.</div>
        </>}
        {view === "findings" && <><div className="page-heading"><div><div className="eyebrow">ANALYSIS / RESULTS</div><h1>Findings</h1><p>Review, prioritise and export detected issues.</p></div><div className="export-actions"><button className="button button-outline" disabled={!findings.length} onClick={() => download("vulnix-findings.json", findings)}><ArrowDownToLine size={15}/> JSON</button><button className="button button-outline" disabled={!findings.length} onClick={() => download("vulnix-results.sarif", toSarif(findings))}><ArrowDownToLine size={15}/> SARIF</button></div></div><div className="filters"><div className="search-box"><Search size={16}/><input placeholder="Search findings…" value={query} onChange={e => setQuery(e.target.value)}/></div><select value={filter} onChange={e => setFilter(e.target.value as Severity | "all")}><option value="all">All severities</option>{severityOrder.map(s => <option key={s} value={s}>{s[0].toUpperCase()+s.slice(1)}</option>)}</select><span className="result-count">{filtered.length} results</span></div><div className="findings-layout"><section className="panel findings-table">{filtered.length ? filtered.map(f => <button key={f.id} className={"table-finding " + (selected?.id === f.id ? "selected" : "")} onClick={() => setSelected(f)}><span className={"severity-bar " + f.severity}/><span className="finding-main"><strong>{f.title}</strong><small>{f.file}:{f.line} · {f.ruleId}</small></span><span className={"severity-pill " + f.severity}>{f.severity}</span></button>) : <div className="empty-state"><div className="empty-icon"><FileSearch size={23}/></div><strong>{findings.length ? "No matching findings" : "No findings to display"}</strong><span>{findings.length ? "Try changing your search or severity filter." : "Run a scan to populate this report."}</span></div>}</section>{selected && <section className="panel detail-panel"><div className="panel-heading"><div><span className={"severity-pill " + selected.severity}>{selected.severity}</span><h2>{selected.title}</h2></div><button className="icon-button" onClick={() => setSelected(null)}><X size={17}/></button></div><div className="detail-field"><label>LOCATION</label><code>{selected.file}:{selected.line}</code></div><div className="detail-field"><label>RULE</label><code>{selected.ruleId}</code></div><div className="detail-field"><label>DESCRIPTION</label><p>{selected.description}</p></div><div className="detail-field"><label>REDACTED EVIDENCE</label><pre>{selected.evidence}</pre></div><div className="remediation"><strong><Check size={15}/> Recommended remediation</strong><p>{selected.remediation}</p></div></section>}</div></>}
        {view === "rules" && <><div className="page-heading"><div><div className="eyebrow">ENGINE / COVERAGE</div><h1>Detection rules</h1><p>Transparent checks included in this build.</p></div></div><div className="rules-grid">{[{name:"Secret detection",desc:"Private keys, AWS access key IDs, GitHub tokens, Slack tokens and likely hard-coded credentials.",ids:"VULNIX-SECRET-*",icon:KeyRound},{name:"Docker security",desc:"Latest image tags, root execution, remote ADD, secrets in ARG/ENV and missing USER instructions.",ids:"VULNIX-DOCKER-*",icon:FileCode2},{name:"GitHub Actions",desc:"Missing token permissions, tag-pinned actions, pull_request_target and likely event-data shell injection.",ids:"VULNIX-GHA-*",icon:Github},{name:"Dependency advisories",desc:"Opt-in OSV batch lookups for supported Python and npm lock/manifest files.",ids:"VULNIX-OSV-*",icon:Activity}].map(rule => <div className="panel rule-card" key={rule.name}><div className="rule-icon"><rule.icon size={19}/></div><h2>{rule.name}</h2><p>{rule.desc}</p><code>{rule.ids}</code></div>)}</div><div className="notice"><CircleHelp size={17}/><p>Static analysis has limitations. Unsupported manifests, binary files, generated folders and files over 1.5 MB are skipped. Heuristic checks may produce false positives or miss issues.</p></div></>}
        {view === "settings" && <><div className="page-heading"><div><div className="eyebrow">PREFERENCES / PRIVACY</div><h1>Settings</h1><p>Control how VULNIX handles your project data.</p></div></div><section className="panel settings-panel"><div className="settings-row"><div className="settings-icon"><LockKeyhole size={18}/></div><div><strong>Local-first processing</strong><span>Selected files are processed in this app. No source code is uploaded.</span></div><span className="enabled">ALWAYS ON</span></div><div className="settings-row"><div className="settings-icon"><Activity size={18}/></div><div><strong>OSV advisory lookups</strong><span>Optional network lookups send package coordinates to OSV.</span></div><button className={"toggle " + (online ? "on" : "")} onClick={() => setOnline(!online)}><span/></button></div><div className="settings-row"><div className="settings-icon"><HardDrive size={18}/></div><div><strong>Clear current workspace</strong><span>Remove selected files and scan results from this session.</span></div><button className="button button-outline button-danger" onClick={() => { setFiles([]); setFindings([]); setScanMeta(null); setSelected(null); }}>Clear data</button></div></section><div className="about-card"><div className="brand-mark"><img src="/vulnix-logo.svg" alt="VULNIX logo"/></div><div><strong>VULNIX Security Workbench</strong><span>Version 0.1.0 · Open source · MIT License</span></div><a href="https://github.com/BISH0P7/VULNIX" target="_blank" rel="noreferrer">Source code <ArrowUpRight size={14}/></a></div></>}
      </div>
    </main>
  </div></>;
}