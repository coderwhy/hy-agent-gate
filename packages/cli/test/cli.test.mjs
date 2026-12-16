import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";

describe("@hy-agent-gate/cli", () => {
  it("prints help text cleanly with zero dependencies", () => {
    const cliPath = path.resolve(import.meta.dirname, "../bin/hy-agent-gate.mjs");
    const out = execFileSync(process.execPath, [cliPath, "--help"], { encoding: "utf8" });
    assert.match(out, /hy-agent-gate CLI v0\.1\.0/);
    assert.match(out, /ci-token/);
    assert.match(out, /mcp/);
  });
});
