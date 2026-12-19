import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { polyVitePlugin } from "../src/index.js";

test("vite-plugin-poly emits CycloneDX SBOM and enforces license gate", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vite-plugin-poly-"));
  try {
    fs.writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({ name: "demo-vite-app", dependencies: { picocolors: "^1.1.0" } }),
    );
    fs.writeFileSync(
      path.join(tmpDir, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: { "node_modules/picocolors": { version: "1.1.1", license: "ISC" } },
      }),
    );

    let capturedTotal = -1;
    const plugin = polyVitePlugin({
      offline: true,
      onAudit(report) {
        capturedTotal = report.licenses?.totalPackages ?? 0;
      },
    });

    plugin.configResolved?.({ root: tmpDir, build: { outDir: "dist" } });
    await plugin.buildStart?.();
    await plugin.closeBundle?.();

    assert.equal(capturedTotal, 1);
    const sbomPath = path.join(tmpDir, "dist", "sbom.cdx.json");
    assert.ok(fs.existsSync(sbomPath));
    const sbom = JSON.parse(fs.readFileSync(sbomPath, "utf-8")) as {
      bomFormat: string;
      components: Array<{ name: string; licenses: Array<{ license: { id: string } }> }>;
    };
    assert.equal(sbom.bomFormat, "CycloneDX");
    assert.equal(sbom.components[0]?.name, "picocolors");
    assert.equal(sbom.components[0]?.licenses[0]?.license.id, "ISC");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("vite-plugin-poly blocks Vite build when denied copyleft license is present", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vite-plugin-poly-deny-"));
  try {
    fs.writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({ name: "gpl-vite-app", dependencies: { "gpl-pkg": "1.0.0" } }),
    );
    fs.writeFileSync(
      path.join(tmpDir, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: { "node_modules/gpl-pkg": { version: "1.0.0", license: "GPL-3.0" } },
      }),
    );

    const plugin = polyVitePlugin({ offline: true, denyLicenses: ["GPL-3.0"] });
    plugin.configResolved?.({ root: tmpDir, build: { outDir: "dist" } });

    await assert.rejects(
      async () => plugin.buildStart?.(),
      /Denied license\(s\) detected: gpl-pkg@1\.0\.0 \(GPL-3\.0\)/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
