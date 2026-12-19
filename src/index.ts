import fs from "node:fs";
import path from "node:path";
import type { VulnerabilitySeverity } from "@ritualdev-lab/poly/compliance";
import {
  auditWorkspace,
  generateSbom,
  scanWorkspace,
  type WorkspaceAuditResult,
} from "@ritualdev-lab/poly/sdk";

export interface VitePolyPluginOptions {
  /** Workspace root to scan (defaults to Vite's resolved `root`). */
  workspaceDir?: string;
  /** Emit CycloneDX or SPDX SBOM into Vite's output directory (default: true). */
  emitSbom?: boolean;
  /** SBOM format: "cyclonedx" or "spdx" (default: "cyclonedx"). */
  sbomFormat?: "cyclonedx" | "spdx";
  /** Output filename relative to Vite's `build.outDir` (default: "sbom.cdx.json" / "sbom.spdx.json"). */
  sbomFileName?: string;
  /** Run OSV vulnerability & license audit during `buildStart` (default: true). */
  audit?: boolean;
  /** Fail Vite build when CVEs >= threshold are found (default: undefined / warn only). */
  failOnSeverity?: VulnerabilitySeverity;
  /** Fail Vite build if any dependency uses a denied license (default: ["AGPL-3.0", "GPL-3.0"]). */
  denyLicenses?: string[];
  /** Warn on weak-copyleft licenses (default: ["LGPL-3.0", "MPL-2.0"]). */
  warnLicenses?: string[];
  /** Fail Vite build on denied licenses (default: true when `audit` is true). */
  failOnDeniedLicense?: boolean;
  /** Stay 100% offline with zero outbound OSV/registry requests (default: false). */
  offline?: boolean;
  /** Optional callback receiving the structured poly audit report. */
  onAudit?: (report: WorkspaceAuditResult) => void;
}

export interface MinimalVitePlugin {
  name: string;
  apply?: "build" | "serve";
  configResolved?: (config: { root: string; build?: { outDir?: string } }) => void;
  buildStart?: () => Promise<void>;
  closeBundle?: () => Promise<void>;
}

/**
 * Vite plugin backed by `@ritualdev-lab/poly`:
 * - Discovers polyglot workspace dependencies across 60+ ecosystems (`npm`, `pypi`, `cargo`, `go`, `buf`, `clib`, etc.)
 * - Audits dependencies against OSV.dev and checks SPDX license compliance during Vite builds
 * - Emits a CycloneDX 1.5 or SPDX 2.3 SBOM into `build.outDir`
 */
export function polyVitePlugin(options: VitePolyPluginOptions = {}): MinimalVitePlugin {
  const emitSbom = options.emitSbom ?? true;
  const sbomFormat = options.sbomFormat ?? "cyclonedx";
  const auditEnabled = options.audit ?? true;
  const failOnDeniedLicense = options.failOnDeniedLicense ?? true;

  let rootDir = options.workspaceDir ? path.resolve(options.workspaceDir) : process.cwd();
  let outDir = path.join(rootDir, "dist");

  return {
    name: "vite-plugin-poly",
    apply: "build",

    configResolved(config) {
      rootDir = options.workspaceDir
        ? path.resolve(options.workspaceDir)
        : path.resolve(config.root);
      const configuredOut = config.build?.outDir ?? "dist";
      outDir = path.isAbsolute(configuredOut)
        ? configuredOut
        : path.resolve(config.root, configuredOut);
    },

    async buildStart() {
      const scan = await scanWorkspace(rootDir);
      if (scan.totalDependencies === 0) return;

      if (!auditEnabled) return;

      const report = await auditWorkspace(rootDir, {
        failOn: options.failOnSeverity,
        offline: options.offline,
        includeLicenses: true,
        denyLicenses: options.denyLicenses,
        warnLicenses: options.warnLicenses,
      });

      options.onAudit?.(report);

      if (report.licenses && !report.licenses.isCompliant && failOnDeniedLicense) {
        const deniedList = report.licenses.deniedPackages
          .map((p) => `${p.packageName}@${p.version} (${p.license})`)
          .join(", ");
        throw new Error(`[vite-plugin-poly] Denied license(s) detected: ${deniedList}`);
      }

      if (options.failOnSeverity && report.hasFailure) {
        throw new Error(
          `[vite-plugin-poly] Found ${report.totalFindings} CVE(s) meeting threshold '${options.failOnSeverity}'.`,
        );
      }
    },

    async closeBundle() {
      if (!emitSbom) return;
      const defaultName = sbomFormat === "spdx" ? "sbom.spdx.json" : "sbom.cdx.json";
      const fileName = options.sbomFileName ?? defaultName;
      const targetPath = path.resolve(outDir, fileName);

      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      await generateSbom(rootDir, {
        format: sbomFormat,
        output: targetPath,
        offline: options.offline,
      });
    },
  };
}

export default polyVitePlugin;
