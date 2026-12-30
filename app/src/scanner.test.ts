import { describe, expect, it } from "vitest";
import { scanFiles, scanGitHubRepository, toSarif } from "./scanner";
describe("VULNIX browser scanner", () => {
  it("detects and redacts credentials", async () => {
    const file = new File(['const api_key = "super-secret-value-12345";'], "src/config.ts");
    const result = await scanFiles([file]);
    expect(result.findings.some(x => x.ruleId === "VULNIX-SECRET-GENERIC")).toBe(true);
    expect(JSON.stringify(result)).not.toContain("super-secret-value-12345");
  });
  it("checks Docker and workflow configuration", async () => {
    const files = [new File(["FROM alpine:latest\nUSER root"], "Dockerfile"), new File(["on: pull_request_target"], ".github/workflows/test.yml")];
    const result = await scanFiles(files);
    expect(result.findings.some(x => x.ruleId === "VULNIX-DOCKER-LATEST")).toBe(true);
    expect(result.findings.some(x => x.ruleId === "VULNIX-GHA-PR-TARGET")).toBe(true);
  });
  it("exports SARIF 2.1.0", () => {
    const sarif = toSarif([]);
    expect(sarif.version).toBe("2.1.0");
  });
});

describe("GitHub repository scanning", () => {
  it("rejects non-GitHub and private repository links before downloading source", async () => {
    await expect(scanGitHubRepository("https://example.com/owner/repo")).rejects.toThrow("Only https://github.com");
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response("", { status: 404 });
    try { await expect(scanGitHubRepository("https://github.com/acme/private-repo")).rejects.toThrow("Public repositories are supported"); }
    finally { globalThis.fetch = originalFetch; }
  });

  it("downloads and scans files from a public GitHub repository", async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/repos/acme/demo")) return new Response(JSON.stringify({ default_branch: "main", full_name: "acme/demo" }), { status: 200 });
      if (url.endsWith("/commits/main")) return new Response(JSON.stringify({ commit: { tree: { sha: "tree-sha" } } }), { status: 200 });
      if (url.includes("/git/trees/tree-sha?recursive=1")) return new Response(JSON.stringify({ tree: [{ path: "src/config.ts", type: "blob", size: 48 }] }), { status: 200 });
      if (url.includes("raw.githubusercontent.com/acme/demo/main/src/config.ts")) return new Response('const api_key = "example-not-a-real-secret-123";', { status: 200 });
      return new Response("", { status: 404 });
    };
    try {
      const progress: number[] = [];
      const result = await scanGitHubRepository("https://github.com/acme/demo", p => progress.push(p.percent));
      expect(result.repository).toBe("acme/demo");
      expect(result.filesScanned).toBe(1);
      expect(result.findings.some(f => f.ruleId === "VULNIX-SECRET-GENERIC")).toBe(true);
      expect(progress.at(-1)).toBe(100);
    } finally { globalThis.fetch = originalFetch; }
  });
  it("reports progress while scanning local files", async () => {
    const updates: number[] = [];
    const file = new File(['const password = "not-a-real-secret-12345";'], "config.ts");
    const result = await scanFiles([file], progress => updates.push(progress.percent));
    expect(result.filesScanned).toBe(1);
    expect(updates.at(-1)).toBeGreaterThan(0);
  });
});
