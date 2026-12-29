export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Finding = {
  id: string; ruleId: string; title: string; severity: Severity; confidence: "high" | "medium" | "low";
  file: string; line: number; evidence: string; description: string; remediation: string;
};
export type ScanSummary = { filesScanned: number; skippedFiles: number; durationMs: number; findings: Finding[] };