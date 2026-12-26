# Changelog

All notable changes to `legends-a2ui` are documented in this file.

## 0.2.0 - 2026-12-26

- Re-pinned vendored `a2ui-project/a2ui` (`google/A2UI`) specification files to commit `dcc9f1820f6daacb2b8cd78ef2aa630c7f517651` (`2026-12-24`) across all 13 drifted upstream schemas and docs, plus newly vendored A2UI MCP Extension v1.0 (`v1_0/extensions/mcp/docs/a2ui_extension_specification.md`), MCP Catalog v1 (`catalogs/mcp/v1/catalog.json`), and URL Security Policy (`proposals/url_security_policy.md`) for 31 SHA-256-verified Apache-2.0 files.
- Implemented official A2UI URL Security Policy engine (`legends_a2ui/url_policy.py`) covering baseline character/host/IPv4/IPv6/port/data-URI checks, `PermissiveUrlSecurityPolicy`, `AllowlistUrlSecurityPolicy` (exact/wildcard/port/HTTPS-only/rewrite), `apply_url_security_policy`, and safe `redact_url` logging; wired baseline checks into `validate_media_url`, `validate_open_url`, and v0.9/v0.9.1 `createSurface.theme.iconUrl`.
- Closed v1.0 validator gaps: added strict `action` envelope validation (`additionalProperties: false`, required fields, optional `catalogId`/`userMessage`/`metadata.extensions` UAX #31 keys), rejected `@`-prefixed reserved system functions (such as `@index`) in `callAgentFunction.callFunction`, enforced v1.0 `error` target XOR (`surfaceId` vs `functionCallId`), added `MAX_EXPANDED_NODES` (`10,000`) template expansion guard, validated component `@metadata.extensions`, and restored v0.9.1 `List.listStyle` parity via the refreshed catalog.
- Exposed `x-a2ui-url-context` property annotations and function `deprecated` / `x-deprecated-reason` metadata in `spec_registry.py` and `catalog` lookups; expanded `docs-lookup` to search MCP Extension, MCP Catalog, and URL Security Policy docs.
- Updated `scaffold` to target `@a2ui/web_core@^0.19.1`, `@a2ui/markdown-it@^0.2.7`, `@a2ui/react@^0.17.3`, and `@a2ui/lit@^0.17.3`, added `a2ui-choicepicker { width: 100%; }` in `a2uiTheme.css` for `@a2ui/web_core >=0.18.0`, and hardened `a2uiSecurity.ts`.
- Upgraded `doctor --project` with per-package npm version floors (`@a2ui/web_core 0.19.0`, `@a2ui/react 0.17.0`, `@a2ui/lit 0.17.0`, `@a2ui/angular 0.20.0`, `@a2ui/markdown-it 0.2.7`) plus mixed renderer/core version drift detection, and extended `doctor --live` to probe `@a2ui/web_core` and `@a2ui/lit`.
- Added executable upstream conformance test vectors (`tests/fixtures/conformance/*.json` and `tests/test_conformance_vectors.py`) covering v1.0 wire envelopes and all 35 upstream URL Security Policy conformance test groups (311 assertions), plus refreshed `docs/AGENT-RECIPE.md`, `references/sources.md`, `wiki/`, and `knowledge/a2ui/pack.json`.

## 0.1.1 - 2026-12-02

- Add canonical `Agent setup (via \`cto-legends\`)` README marker, sync vendored `cto-legends` router skill pin (`ff90a8bd2348`), and standardize release artifact checksums.

## 0.1.0 - 2026-11-25

- Initial release of `legends-a2ui` (`0.1.0`) built strictly on Python 3.11+ standard library (`dependencies = []`).
- Vendored and SHA-256 pinned all 28 upstream `a2ui-project/a2ui` (`google/A2UI`) specification schemas, catalogs, `versions.json`, `LICENSE`, and protocol docs at commit `92c0ed6eccb499fe22fba49cb8185b058442c56a` (Apache-2.0).
- Implemented all 11 CLI subcommands: `doctor`, `validate`, `normalize`, `compose`, `project`, `preview`, `scaffold`, `catalog`, `docs-lookup`, `knowledge-pack`, and `resources`, plus `--version`.
- Added preview-first (`planSha256` -> `--apply --confirm-plan <sha256>`) write safety, CWE-22/59/79/400/918 protections, Windows Controlled Folder Access path refusal, and EDR Laws 1-6 guardrails.
- Authored 7 operational engineering runbooks under `wiki/` and mirrored them with `references/sources.md` and `templates/surface-receipt.md` into the attachable `legends.knowledge-pack/v1` Empire pack at `knowledge/a2ui/pack.json` (9 files verified against `legends-empire`).
- Added evergreen `README.md`, `AGENTS.md`, `docs/AGENT-RECIPE.md`, `CAPABILITIES.md`, `docs/EMPIRE.md`, `docs/RELEASE-READINESS.md`, `docs/catalog-entry.candidate.json`, house typography banner (`assets/banner.png`, `banner.webp`, `preview.png`), `1280x640` social preview (`assets/social-preview.png`), 7 outlined `r1` SVG cards (`scripts/render_cards.py`), and `assets/manifest.json`.
- Added hermetic `unittest` suite, cross-OS CI matrix (`.github/workflows/checks.yml`), packaged wheel resource smoke check, and offline release gate (`scripts/check_release.py`).
