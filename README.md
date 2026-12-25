<p align="left"><img src="assets/icon.png" width="96" alt="Autopatch icon"></p>

# NullRoute — Offline Binary Telemetry Auditor & Hex Patcher

A client-side, offline web app (React + Vite + TypeScript) that scans executables and directories for embedded telemetry domains, patches binaries in place with byte-length preservation, and generates Hosts-file and Firewall block rules.

## Features

- Binary/directory scanner (`src/utils/binaryScanner.ts`) with a built-in telemetry signature database (`src/data/telemetryDatabase.ts`).
- Scanner report view and a signature database browser.
- Hex inspector for examining and patching binaries.
- Blocker generators (`src/utils/blockerGenerators.ts`) producing Hosts and Firewall rules, shown in the Hosts/Firewall view.

## Run

```bash
npm install
npm run dev     # vite --port=3000 --host=0.0.0.0
```

`npm run build` produces the Vite production build; `npm run preview` previews it; `npm run lint` type-checks with `tsc`. See `.env.example` for environment variables.

**Mirrors:** [GitHub](https://github.com/testednation/Autopatch) · [GitLab](https://gitlab.com/ibay770/autopatch) · [GitFlic](https://gitflic.ru/project/ibay770/autopatch)
