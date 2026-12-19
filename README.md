# `@ritualdev-lab/vite-plugin-poly`

[![npm](https://img.shields.io/npm/v/@ritualdev-lab/vite-plugin-poly.svg?style=flat-square&color=cb3837)](https://www.npmjs.com/package/@ritualdev-lab/vite-plugin-poly)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

Vite plugin powered by [`@ritualdev-lab/poly`](https://www.npmjs.com/package/@ritualdev-lab/poly) for build-time polyglot CycloneDX/SPDX SBOM emission, OSV.dev CVE gates, and SPDX license compliance across 60+ ecosystems (`npm`, `pypi`, `cargo`, `go`, `buf`, `clib`, etc.).

## Installation

```bash
npm install -D @ritualdev-lab/vite-plugin-poly
```

## Usage (`vite.config.ts`)

```ts
import { defineConfig } from "vite";
import { polyVitePlugin } from "@ritualdev-lab/vite-plugin-poly";

export default defineConfig({
  plugins: [
    polyVitePlugin({
      emitSbom: true,
      sbomFormat: "cyclonedx",
      failOnSeverity: "CRITICAL",
      denyLicenses: ["AGPL-3.0", "GPL-3.0"],
    }),
  ],
});
```

On `vite build`, this plugin:

1. Discovers workspace dependencies (`npm`, `PyPI`, `Cargo`, `Go`, `Buf`, `clib`, `Docker`, `Terraform`, etc.) via `scanWorkspace`.
2. Runs OSV.dev CVE & SPDX license compliance checks via `auditWorkspace` before bundling finishes.
3. Emits `dist/sbom.cdx.json` (or `dist/sbom.spdx.json`) via `generateSbom`.
