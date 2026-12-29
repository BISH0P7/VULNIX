import { describe, expect, it } from "vitest";
import { scanFiles, toSarif } from "./scanner";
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