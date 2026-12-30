import { unzipSync } from "fflate";
import type { Finding, ScanSummary, Severity } from "./types";

const MAX_FILE = 1_500_000;
const MAX_FILES = 12_000;
const MAX_GITHUB_FILES = 250;
const MAX_GITHUB_TOTAL_BYTES = 15_000_000;
const SKIP = new Set([".git", ".svn", ".hg", "node_modules", "vendor", "dist", "build", ".venv", "venv", "coverage"]);
const SECRET_RULES: Array<{ id: string; title: string; severity: Severity; regex: RegExp; remediation: string }> = [
  { id: "VULNIX-SECRET-PRIVATE-KEY", title: "Private key material", severity: "critical", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, remediation: "Remove the key from source control, rotate it, and use a secret manager." },
  { id: "VULNIX-SECRET-AWS", title: "AWS access key identifier", severity: "high", regex: /\bAKIA[0-9A-Z]{16}\b/g, remediation: "Revoke or rotate the exposed AWS key." },
  { id: "VULNIX-SECRET-GITHUB", title: "GitHub token", severity: "critical", regex: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, remediation: "Revoke the token and issue a least-privilege replacement." },
  { id: "VULNIX-SECRET-SLACK", title: "Slack token", severity: "high", regex: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g, remediation: "Revoke the token and store its replacement outside source control." },
  { id: "VULNIX-SECRET-GENERIC", title: "Possible hard-coded credential", severity: "high", regex: /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret[_-]?key)\b\s*[:=]\s*(['"])[^'"]{12,}\1/gi, remediation: "Verify whether the value is a credential; rotate it and load it from a secret manager." }
];
const ignored = (path: string) => path.split("/").some(part => SKIP.has(part)) || path.startsWith("__MACOSX/");
const safeEvidence = (line: string) => {
  let value = line.trim();
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    value = value.replace(rule.regex, "[REDACTED]");
  }
  value = value.replace(/((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret[_-]?key)\s*[:=]\s*['"])[^'"]+(['"])/gi, "$1[REDACTED]$2");
  return value.slice(0, 180);
};
const makeFinding = (ruleId: string, title: string, severity: Severity, file: string, line: number, evidence: string, remediation: string, description = title): Finding => ({
  id: [ruleId, file, line].join(":"), ruleId, title, severity, confidence: "high", file, line,
  evidence: safeEvidence(evidence), description, remediation
});

function scanText(path: string, text: string): Finding[] {
  const out: Finding[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      if (rule.regex.test(line)) out.push(makeFinding(rule.id, rule.title, rule.severity, path, index + 1, line, rule.remediation));
    }
  });
  const docker = /(^|\/)Dockerfile(?:\.[^/]*)?$/i.test(path);
  const workflow = /^\.github\/workflows\/.*\.ya?ml$/i.test(path);
  if (docker) {
    const active = lines.map((line, i) => ({ line: line.trim(), n: i + 1 })).filter(x => x.line && !x.line.startsWith("#"));
    if (!active.some(x => /^USER\s+/i.test(x.line))) out.push(makeFinding("VULNIX-DOCKER-NO-USER", "No USER instruction found", "medium", path, active.at(-1)?.n ?? 1, "No USER instruction", "Create a dedicated non-root user and switch to it before the runtime command."));
    active.forEach(({ line, n }) => {
      if (/^FROM\s+[^\s]+:latest(?:\s|$)/i.test(line)) out.push(makeFinding("VULNIX-DOCKER-LATEST", "Unpinned latest base image", "medium", path, n, "FROM image:latest", "Pin the image to a reviewed version or immutable digest."));
      if (/^USER\s+root(?:\s|$)/i.test(line)) out.push(makeFinding("VULNIX-DOCKER-ROOT", "Container explicitly runs as root", "high", path, n, "USER root", "Run the application as a dedicated non-root user."));
      if (/^ADD\s+https?:\/\//i.test(line)) out.push(makeFinding("VULNIX-DOCKER-REMOTE-ADD", "Remote URL used with ADD", "medium", path, n, "ADD https://…", "Download and verify artifacts in a separate controlled build step."));
      if (/^(ARG|ENV)\s+[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|API_KEY)[A-Z0-9_]*\s*=/i.test(line)) out.push(makeFinding("VULNIX-DOCKER-SECRET-ARG", "Possible secret in Docker ARG/ENV", "high", path, n, line, "Do not bake credentials into image layers; inject them at runtime."));
    });
  }
  if (workflow) {
    const hasPermissions = lines.some(line => /^permissions\s*:/i.test(line.trim()));
    if (!hasPermissions) out.push(makeFinding("VULNIX-GHA-NO-PERMISSIONS", "No explicit workflow token permissions", "medium", path, 1, "No top-level permissions block detected", "Declare least-privilege workflow permissions."));
    lines.forEach((line, i) => {
      if (/^\s*(?:-\s*)?uses:\s*[^\s]+@(?:main|master|v?\d+)\s*$/i.test(line)) out.push(makeFinding("VULNIX-GHA-UNPINNED-ACTION", "GitHub Action is not pinned to a commit SHA", "medium", path, i + 1, line, "Pin third-party actions to a verified full commit SHA."));
      if (/\bpull_request_target\b/i.test(line)) out.push(makeFinding("VULNIX-GHA-PR-TARGET", "Privileged pull_request_target workflow", "high", path, i + 1, "pull_request_target:", "Do not execute untrusted pull-request code in privileged workflows."));
      if (/\$\{\{\s*github\.event\.(?:issue|comment|pull_request)/i.test(line) && lines.slice(Math.max(0, i - 3), i + 1).some(x => /\brun\s*:/i.test(x))) out.push(makeFinding("VULNIX-GHA-SCRIPT-INJECTION", "Possible untrusted event data in shell", "high", path, i + 1, "[untrusted GitHub event expression]", "Pass event data through environment variables; never interpolate it into shell source."));
    });
  }
  if (/^(package-lock\.json|npm-shrinkwrap\.json)$/.test(path.split("/").at(-1) ?? "")) {
    try {
      const data = JSON.parse(text) as { packages?: Record<string, { name?: string; version?: string }>; dependencies?: Record<string, { version?: string }> };
      const packages = data.packages ?? {};
      Object.entries(packages).forEach(([location, item]) => {
        if (!location || !item.version) return;
        const name = item.name ?? location.split("node_modules/").at(-1) ?? location;
        out.push(makeFinding("VULNIX-INVENTORY-NPM", "Dependency inventoried", "info", path, 1, name + "@" + item.version, "Review this dependency against a trusted advisory database.", name + "@" + item.version));
      });
      if (!Object.keys(packages).length) Object.entries(data.dependencies ?? {}).forEach(([name, item]) => item.version && out.push(makeFinding("VULNIX-INVENTORY-NPM", "Dependency inventoried", "info", path, 1, name + "@" + item.version, "Review this dependency against a trusted advisory database.", name + "@" + item.version)));
    } catch { /* malformed lockfiles are not executed */ }
  }
  return out;
}

export type ScanProgress = { stage: "repository" | "download" | "analysis" | "complete"; current: number; total: number; percent: number; message: string };
export type ScanProgressCallback = (progress: ScanProgress) => void;

export async function scanFiles(input: FileList | File[], onProgress?: ScanProgressCallback): Promise<ScanSummary> {
  const started = performance.now();
  const selected = Array.from(input);
  const files: Array<{ path: string; file?: File; data?: Uint8Array }> = [];
  let skippedFiles = 0;
  for (const file of selected) {
    const path = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    if (ignored(path) || file.size > MAX_FILE || file.size === 0) { skippedFiles++; continue; }
    if (path.toLowerCase().endsWith(".zip")) {
      try {
        const archive = unzipSync(new Uint8Array(await file.arrayBuffer()));
        for (const [name, data] of Object.entries(archive)) {
          if (ignored(name) || name.endsWith("/") || data.length > MAX_FILE || data.includes(0)) { skippedFiles++; continue; }
          files.push({ path: name, data });
          if (files.length >= MAX_FILES) break;
        }
      } catch { skippedFiles++; }
    } else files.push({ path, file });
    if (files.length >= MAX_FILES) break;
  }
  const findings: Finding[] = [];
  let filesScanned = 0;
  for (const item of files) {
    try {
      const bytes = item.data ?? new Uint8Array(await item.file!.arrayBuffer());
      if (bytes.includes(0)) { skippedFiles++; continue; }
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      findings.push(...scanText(item.path, text));
      filesScanned++;
    } catch { skippedFiles++; }
    onProgress?.({ stage: "analysis", current: filesScanned + skippedFiles, total: files.length, percent: files.length ? Math.min(99, Math.round(((filesScanned + skippedFiles) / files.length) * 100)) : 0, message: "Analysing source files…" });
  }
  return { filesScanned, skippedFiles, durationMs: Math.round(performance.now() - started), findings };
}


export type GitHubRepositoryScan = ScanSummary & { repository: string; branch: string; files: File[] };

/** Fetches public repository files and scans them locally; it never clones or executes code. */
export async function scanGitHubRepository(input: string, onProgress?: ScanProgressCallback): Promise<GitHubRepositoryScan> {
  let url: URL;
  try { url = new URL(input.trim()); } catch { throw new Error("Enter a valid GitHub repository URL."); }
  if (url.protocol !== "https:" || url.hostname.toLowerCase() !== "github.com") throw new Error("Only https://github.com repository links are supported.");
  const parts = url.pathname.split("/").filter(Boolean);
  if (parts.length < 2) throw new Error("Use a repository link such as https://github.com/owner/repository.");
  const owner = parts[0], repo = parts[1].replace(/\.git$/i, "");
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) throw new Error("That GitHub repository link is not valid.");
  const api = "https://api.github.com/repos/" + encodeURIComponent(owner) + "/" + encodeURIComponent(repo);
  onProgress?.({ stage: "repository", current: 0, total: 0, percent: 4, message: "Checking repository details…" });
  const metadataResponse = await fetch(api, { headers: { Accept: "application/vnd.github+json" } });
  if (metadataResponse.status === 404) throw new Error("Repository not found or private. Public repositories are supported; use ZIP for private repositories.");
  if (metadataResponse.status === 403 || metadataResponse.status === 429) throw new Error("GitHub API rate limit reached. Wait a little and try again.");
  if (!metadataResponse.ok) throw new Error("GitHub repository lookup failed (" + metadataResponse.status + ").");
  const metadata = await metadataResponse.json() as { default_branch?: string; full_name?: string };
  if (!metadata.default_branch) throw new Error("GitHub did not return a default branch.");
  onProgress?.({ stage: "repository", current: 0, total: 0, percent: 10, message: "Reading repository file tree…" });
  const branchResponse = await fetch(api + "/commits/" + metadata.default_branch.split("/").map(encodeURIComponent).join("/"), { headers: { Accept: "application/vnd.github+json" } });
  if (!branchResponse.ok) throw new Error("Could not resolve the default branch (" + branchResponse.status + ").");
  const branchData = await branchResponse.json() as { commit?: { tree?: { sha?: string } } };
  const treeSha = branchData.commit?.tree?.sha;
  if (!treeSha) throw new Error("GitHub did not return the default branch tree.");
  const treeResponse = await fetch(api + "/git/trees/" + encodeURIComponent(treeSha) + "?recursive=1", { headers: { Accept: "application/vnd.github+json" } });
  if (treeResponse.status === 403 || treeResponse.status === 429) throw new Error("GitHub API rate limit reached while reading the repository.");
  if (!treeResponse.ok) throw new Error("Could not read repository file tree (" + treeResponse.status + ").");
  const tree = await treeResponse.json() as { truncated?: boolean; tree?: Array<{ path: string; type: string; size?: number }> };
  if (tree.truncated) throw new Error("GitHub reports that this repository's file tree is too large. Scan a smaller ZIP directory instead.");
  const candidates = (tree.tree ?? []).filter(item => item.type === "blob" && !ignored(item.path) && (item.size ?? 0) > 0 && (item.size ?? 0) <= MAX_FILE && !/\.(?:png|jpe?g|gif|webp|ico|pdf|zip|gz|7z|rar|exe|dll|so|dylib|class|jar|woff2?|ttf|mp[34]|mp4)$/i.test(item.path));
  if (!candidates.length) throw new Error("No supported source files were found in this repository.");
  const selected = candidates.slice(0, MAX_GITHUB_FILES);
  const downloaded: File[] = [];
  let cursor = 0, totalBytes = 0, completed = 0;
  const worker = async () => {
    while (true) {
      const index = cursor++;
      if (index >= selected.length) return;
      const item = selected[index];
      try {
        if (totalBytes < MAX_GITHUB_TOTAL_BYTES) {
        const rawUrl = "https://raw.githubusercontent.com/" + encodeURIComponent(owner) + "/" + encodeURIComponent(repo) + "/" + metadata.default_branch.split("/").map(encodeURIComponent).join("/") + "/" + item.path.split("/").map(encodeURIComponent).join("/");
        const response = await fetch(rawUrl);
        if (response.ok) {
          const buffer = await response.arrayBuffer();
          if (buffer.byteLength && buffer.byteLength <= MAX_FILE && totalBytes + buffer.byteLength <= MAX_GITHUB_TOTAL_BYTES) {
            const bytes = new Uint8Array(buffer);
            if (!bytes.includes(0)) {
              totalBytes += bytes.byteLength;
              const file = new File([bytes], item.path.split("/").at(-1) ?? "source", { type: "text/plain" });
              Object.defineProperty(file, "webkitRelativePath", { value: item.path });
              downloaded.push(file);
            }
          }
        }
        }
      } catch { /* inaccessible or transiently unavailable files are skipped */ }
      completed++;
      onProgress?.({ stage: "download", current: completed, total: selected.length, percent: 12 + Math.round((completed / selected.length) * 58), message: "Retrieving repository source files…" });
    }
  };
  await Promise.all(Array.from({ length: Math.min(6, selected.length) }, () => worker()));
  if (!downloaded.length) throw new Error("No repository files could be downloaded. Check that the repository is public and try again.");
  onProgress?.({ stage: "analysis", current: 0, total: downloaded.length, percent: 72, message: "Starting local security analysis…" });
  const summary = await scanFiles(downloaded, p => onProgress?.({ ...p, percent: 72 + Math.round(p.percent * 0.27), message: "Analysing repository source files…" }));
  onProgress?.({ stage: "complete", current: summary.filesScanned, total: summary.filesScanned, percent: 100, message: "Repository analysis complete" });
  return { ...summary, repository: metadata.full_name ?? owner + "/" + repo, branch: metadata.default_branch, files: downloaded };
}

export async function queryOsv(files: FileList | File[]): Promise<Finding[]> {
  const inventory: Array<{ name: string; version: string; ecosystem: string; source: string }> = [];
  for (const file of Array.from(files)) {
    const name = file.name;
    if (file.size > MAX_FILE || !(name === "package-lock.json" || name === "poetry.lock" || name === "requirements.txt" || name === "pyproject.toml")) continue;
    const text = await file.text();
    try {
      if (name === "package-lock.json") {
        const data = JSON.parse(text) as { packages?: Record<string, { name?: string; version?: string }> };
        Object.entries(data.packages ?? {}).forEach(([loc, item]) => { if (loc && item.version) inventory.push({ name: item.name ?? loc.split("node_modules/").at(-1) ?? loc, version: item.version, ecosystem: "npm", source: name }); });
      } else if (name === "poetry.lock") {
        const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
        blocks.forEach(block => { const n = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1]; const v = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1]; if (n && v) inventory.push({ name: n, version: v, ecosystem: "PyPI", source: name }); });
      } else {
        const lines = name === "pyproject.toml" ? text.match(/^\s*[A-Za-z0-9_.-]+\s*==\s*[A-Za-z0-9_.+-]+/gm) ?? [] : text.split(/\r?\n/);
        lines.forEach(line => { const m = line.trim().match(/^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)/); if (m) inventory.push({ name: m[1], version: m[2], ecosystem: "PyPI", source: name }); });
      }
    } catch { /* malformed manifests are skipped */ }
  }
  if (!inventory.length) return [];
  const response = await fetch("https://api.osv.dev/v1/querybatch", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ queries: inventory.map(x => ({ package: { name: x.name, ecosystem: x.ecosystem }, version: x.version })) }) });
  if (!response.ok) throw new Error("OSV request failed (" + response.status + ")");
  const data = await response.json() as { results?: Array<{ vulns?: Array<{ id: string; summary?: string; aliases?: string[] }> }> };
  const results: Finding[] = [];
  (data.results ?? []).forEach((result, i) => (result.vulns ?? []).forEach(v => results.push(makeFinding("VULNIX-OSV-" + v.id, v.id, "high", inventory[i].source, 1, inventory[i].name + "@" + inventory[i].version, "Upgrade to a fixed version and review the advisory.", v.summary ?? "Known vulnerability reported by OSV."))));
  return results;
}

export function toSarif(findings: Finding[]) {
  const rules = [...new Map(findings.map(f => [f.ruleId, { id: f.ruleId, shortDescription: { text: f.title } }])).values()];
  return { $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0", runs: [{ tool: { driver: { name: "VULNIX", version: "0.1.0", rules } }, results: findings.map(f => ({ ruleId: f.ruleId, level: f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note", message: { text: f.title }, locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line } } }], properties: { severity: f.severity, evidence: f.evidence, remediation: f.remediation } })) }] };
}