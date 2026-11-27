# PRIME X — JAR Security Cleaner

A local-first browser application for static inspection of Minecraft Java archives (JAR), evidence review, manual quarantine, and archive rebuilding.

## Features

- Browser-local JAR inspection; files are not uploaded to a server.
- Java class constant-pool string inspection.
- Heuristic indicators for credential access, process execution, dynamic class loading, cryptography, network APIs, native loading, and filesystem access.
- Fabric metadata validation.
- Manual per-entry quarantine approval.
- Rebuilt archive CRC/integrity re-open check.
- SHA-256 fingerprints and JSON report export.
- Responsive dark UI.

## Requirements

- Node.js 20 or newer
- npm

## Run locally

```bash
npm install
npm run dev
```

Open the local URL printed by Vite (normally http://localhost:5173).

## Production build

```bash
npm run build
npm run preview
```

The production site is generated in `dist/`.

## Deployment

Import this repository into Vercel or another static hosting provider. Use:

- Build command: `npm run build`
- Output directory: `dist`
- Install command: `npm install`

No backend or environment variables are required.

## Important security limitations

This is a **static heuristic analyzer**, not a full malware sandbox or antivirus engine. It does not execute JAR files, emulate Minecraft, unpack every custom encrypted payload, or prove that an archive is safe.

Finding a Java API such as networking, encryption, filesystem access, or process execution is not by itself proof of malware. Legitimate mods and libraries may use these APIs.

Quarantine removes the exact archive entries selected by the operator. It can break classes, mixins, dependencies, or startup. The app does not automatically identify every dependency or guarantee that a rebuilt mod works. Review evidence before approving removal, keep the original archive, and test only in an isolated environment.

Changing a signed JAR invalidates its original signature; signature files are removed during rebuild. A successful ZIP integrity check is not a malware-clean verdict.

For suspected credential theft, do not run the JAR. Prefer an official verified release from the mod author and secure any accounts that may have been exposed.

## Privacy

All analysis and rebuild operations run in the user's browser. The app has no upload endpoint, telemetry, account system, or remote scan API. The Google Fonts import in the stylesheet can make a request to Google Fonts; remove the import for fully offline operation.

## License

MIT
