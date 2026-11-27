import { useMemo, useRef, useState } from "react";
import { Shield, ShieldAlert, UploadCloud, FileArchive, ScanSearch, Download, RefreshCw, AlertTriangle, CheckCircle2, FileText, LockKeyhole } from "lucide-react";
import { scanJar, sha256 } from "./scanner.js";
import { rebuildJar } from "./cleaner.js";

const rank = { critical: 4, high: 3, medium: 2, low: 1 };
const formatBytes = value => {
  if (!value) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 3);
  return (value / Math.pow(1024, index)).toFixed(2) + " " + units[index];
};

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url; link.download = filename; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 20000);
}

export default function App() {
  const input = useRef(null);
  const [file, setFile] = useState(null);
  const [scan, setScan] = useState(null);
  const [hash, setHash] = useState("");
  const [progress, setProgress] = useState(null);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState([]);
  const [rebuilt, setRebuilt] = useState(null);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [dragging, setDragging] = useState(false);

  const groups = useMemo(() => {
    if (!scan) return [];
    const map = new Map();
    for (const item of scan.findings) {
      const path = item.path || "Archive-level finding";
      if (!map.has(path)) map.set(path, []);
      map.get(path).push(item);
    }
    return Array.from(map, ([path, findings]) => ({
      path, findings,
      severity: findings.reduce((best, item) => rank[item.severity] > rank[best] ? item.severity : best, "low")
    })).sort((a, b) => rank[b.severity] - rank[a.severity]);
  }, [scan]);

  const visible = groups.filter(group => group.path.toLowerCase().includes(query.toLowerCase()));
  const safeSelectable = groups.filter(group =>
    group.path !== "fabric.mod.json" &&
    group.path !== "META-INF/MANIFEST.MF" &&
    !group.path.startsWith("Archive-level")
  );

  async function analyze(nextFile) {
    if (!nextFile) return;
    if (!nextFile.name.toLowerCase().endsWith(".jar")) return setError("Only .jar files are supported.");
    if (nextFile.size > 96 * 1024 * 1024) return setError("Maximum file size is 96 MB.");
    setBusy(true); setError(""); setFile(nextFile); setScan(null); setRebuilt(null); setSelected([]);
    try {
      const result = await scanJar(nextFile, setProgress);
      setScan(result);
      setHash(await sha256(nextFile));
    } catch (e) {
      setError(e.message || "Analysis failed.");
    } finally {
      setBusy(false); setProgress(null);
    }
  }

  function toggle(path) {
    setSelected(current => current.includes(path) ? current.filter(x => x !== path) : [...current, path]);
  }

  function chooseHighRisk() {
    setSelected(safeSelectable.filter(group => group.findings.some(x => x.severity === "critical" || x.severity === "high")).map(x => x.path));
  }

  async function clean() {
    if (!scan || !selected.length) return;
    const confirmed = window.confirm("Quarantine " + selected.length + " selected archive entries and rebuild the JAR? This can break legitimate mod features. Continue only if you reviewed every selected item.");
    if (!confirmed) return;
    setBusy(true); setError(""); setRebuilt(null);
    try {
      const result = await rebuildJar(scan, selected);
      result.hash = await sha256(result.blob);
      setRebuilt(result);
    } catch (e) {
      setError(e.message || "Rebuild failed.");
    } finally {
      setBusy(false);
    }
  }

  function exportReport() {
    if (!scan) return;
    const report = {
      tool: "PRIME X JAR Security Cleaner",
      version: "1.0.0",
      disclaimer: "Static heuristic analysis only. No verdict guarantees safety.",
      file: scan.fileName, sha256: hash, scannedAt: scan.scannedAt,
      metadata: scan.metadata, counts: scan.counts, findings: scan.findings,
      rebuild: rebuilt ? { removed: rebuilt.removed, removedSignatures: rebuilt.signatures, sha256: rebuilt.hash, verified: rebuilt.verified, warning: rebuilt.warning } : null
    };
    saveBlob(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }), "prime-x-scan-report.json");
  }

  function reset() {
    setFile(null); setScan(null); setHash(""); setSelected([]); setRebuilt(null); setError(""); setQuery("");
    if (input.current) input.current.value = "";
  }

  return <div className="app-shell">
    <header className="topbar">
      <a className="brand" href="#"><span className="brand-mark"><Shield size={21}/></span><span>PRIME X<small>JAR SECURITY</small></span></a>
      <div className="top-meta"><span className="local-pill"><i/> LOCAL ANALYSIS</span><a href="https://github.com/PrimeX-TRG/RAT-SCANER-AND-CLEANER" target="_blank" rel="noreferrer">GitHub ↗</a></div>
    </header>

    <main className="main">
      <section className="hero">
        <div className="eyebrow"><span/> MINECRAFT MOD SECURITY TOOLKIT</div>
        <h1>Inspect the code.<br/><em>Protect your client.</em></h1>
        <p>Analyze Java archives locally, review suspicious indicators, and quarantine selected entries before rebuilding.</p>
      </section>

      <section className="privacy-note"><LockKeyhole size={17}/><span><b>Local-first:</b> your JAR is processed in this browser. It is not sent to a scanning server.</span></section>

      <section className={"dropzone " + (busy ? "busy" : "")} onDragOver={e => { e.preventDefault(); setError(""); setProgress(null); }} onDragEnter={e => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={e => { e.preventDefault(); setDragging(false); analyze(e.dataTransfer.files[0]); }} onClick={() => !busy && input.current?.click()} data-active={dragging}>
        <input ref={input} type="file" accept=".jar,application/java-archive" hidden onChange={e => analyze(e.target.files?.[0])}/>
        <div className="upload-icon"><UploadCloud size={28}/></div>
        <h2>{busy ? "Analyzing archive…" : file ? file.name : "Drop a Minecraft JAR here"}</h2>
        <p>{busy && progress ? (progress.current + " / " + progress.total + " · " + progress.name) : "or click to browse your files"}</p>
        <span className="file-limit">JAR ONLY · MAX 96 MB · NO SERVER UPLOAD</span>
        {busy && <div className="progress-track"><span style={{width: progress?.total ? (progress.current / progress.total * 100) + "%" : "8%"}}/></div>}
      </section>

      {error && <div className="error-box"><AlertTriangle size={18}/>{error}</div>}

      {scan && <div className="results">
        <section className="summary-card">
          <div className="summary-head">
            <div className="verdict-icon"><ShieldAlert size={25}/></div>
            <div><span className="section-kicker">STATIC ANALYSIS VERDICT</span><h2>{scan.counts.critical || scan.counts.high ? "Suspicious indicators found" : "No high-risk indicators found"}</h2><p>This is a heuristic result, not a malware certification.</p></div>
            <button className="icon-button" onClick={reset} title="New scan"><RefreshCw size={18}/></button>
          </div>
          <div className="stats-grid">
            <div><strong>{scan.metadata.entries}</strong><span>Archive entries</span></div>
            <div><strong>{scan.metadata.classes}</strong><span>Java classes</span></div>
            <div><strong>{scan.findings.length}</strong><span>Findings</span></div>
            <div><strong>{formatBytes(scan.fileSize)}</strong><span>File size</span></div>
          </div>
          <div className="severity-row">
            {["critical","high","medium","low"].map(level => <div className={"severity " + level} key={level}><b>{scan.counts[level]}</b><span>{level}</span></div>)}
          </div>
          <div className="hash-line"><span>SHA-256</span><code>{hash}</code></div>
        </section>

        <section className="findings-section">
          <div className="section-title"><div><span className="section-kicker">EVIDENCE REVIEW</span><h2>Findings <small>{scan.findings.length}</small></h2></div><button className="secondary-button" onClick={exportReport}><FileText size={16}/> Export report</button></div>
          <div className="toolbar"><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Filter by file path…"/><button className="text-button" onClick={chooseHighRisk}>Select high-risk files</button><button className="text-button" onClick={() => setSelected([])}>Clear</button></div>
          {visible.length === 0 ? <div className="empty-state">No findings match this filter.</div> : visible.map(group => <article className="finding" key={group.path}>
            <div className="finding-top"><span className={"severity-tag " + group.severity}>{group.severity}</span><code>{group.path}</code></div>
            {group.findings.map((item, index) => <div className="finding-detail" key={item.id + index}><b>{item.title}</b><p>{item.matches.join(" · ")}</p></div>)}
            <label className="select-row"><input type="checkbox" disabled={group.path === "fabric.mod.json" || group.path === "META-INF/MANIFEST.MF" || group.path.startsWith("Archive-level")} checked={selected.includes(group.path)} onChange={() => toggle(group.path)}/> Include this archive entry in quarantine</label>
          </article>)}
          <div className="clean-actions"><div><b>{selected.length} entries selected</b><span>Review the evidence before approving removal.</span></div><button className="danger-button" disabled={!selected.length || busy} onClick={clean}><ScanSearch size={17}/> Quarantine & rebuild</button></div>
        </section>

        {rebuilt && <section className="rebuilt-card">
          <div className="success-title"><CheckCircle2 size={22}/><div><b>Archive rebuilt and integrity check passed</b><span>This does not certify the remaining code as safe.</span></div></div>
          <div className="rebuild-meta"><span>Removed entries: <b>{rebuilt.removed.length}</b></span><span>Remaining entries: <b>{rebuilt.remainingEntries}</b></span><span>Fabric metadata: <b>{rebuilt.fabricMetadataPresent ? "Present" : "Not found"}</b></span></div>
          <p className="warning-text"><AlertTriangle size={16}/>{rebuilt.warning}</p>
          <code className="output-hash">SHA-256: {rebuilt.hash}</code>
          <button className="primary-button" onClick={() => saveBlob(rebuilt.blob, file.name.replace(/\.jar$/i, "") + "-prime-x-quarantined.jar")}><Download size={18}/> Download rebuilt JAR</button>
        </section>}

        <div className="disclaimer"><AlertTriangle size={17}/><p><b>Important:</b> Static scanning cannot inspect every runtime behavior or unpack every custom payload. APIs such as networking, encryption, file access, and process execution may be legitimate in mods. Removing a class can break dependencies, mixins, or startup. Test only in an isolated environment and prefer an official verified build.</p></div>
      </div>}

      <footer><span>PRIME X · JAR SECURITY CLEANER</span><span>LOCAL-FIRST · OPEN SOURCE</span></footer>
    </main>
  </div>;
}
