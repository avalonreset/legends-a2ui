# Pinned Upstream Sources and Verification Ledger

Every protocol rule, schema check, URL security policy baseline, and catalog lookup in `legends-a2ui` is anchored to pinned upstream sources audited on `2026-12-24`.

## 1. Upstream A2UI Repository Pin

- **Canonical Repository:** `https://github.com/a2ui-project/a2ui` (canonical redirect from `https://github.com/google/A2UI`)
- **Default Branch:** `main`
- **Pinned Commit SHA:** `dcc9f1820f6daacb2b8cd78ef2aa630c7f517651` (`2026-12-24T22:47:41Z`)
- **Upstream License:** Apache-2.0 (`vendor/a2ui-spec/LICENSE`, `vendor/a2ui-spec/NOTICE`, `THIRD_PARTY_NOTICES.md`)
- **Vendored File Manifest:** `vendor/a2ui-spec/manifest.json` (31 SHA-256-pinned files across `v1.0`, `v0.9.1`, `v0.9`, `v0.8`, MCP Extension v1.0, MCP Catalog v1, URL Security Policy, `versions.json`, and `LICENSE`)
- **Offline Verification Command:** `legends-a2ui doctor --json`

## 2. Verified Live `a2ui.org` Endpoints

| Endpoint | Status | Role |
| :--- | :--- | :--- |
| `https://a2ui.org/llms.txt` | HTTP 200 | Official machine-readable documentation index |
| `https://a2ui.org/specification/versions.json` | HTTP 200 | Authoritative protocol version lifecycle (`v1.0` current, `v0.9.1`/`v0.9` previous, `v0.8` deprecated; no `v0.10`) |
| `https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json` | HTTP 200 | Canonical v1.0 Basic Catalog URI and schema (`18` components, `14` functions, `x-a2ui-url-context: "media"` marks) |
| `https://a2ui.org/specification/v1_0/json/agent_to_renderer.json` | HTTP 200 | v1.0 Agent-to-Renderer envelope schema |
| `https://a2ui.org/specification/v1_0/json/renderer_to_agent.json` | HTTP 200 | v1.0 Renderer-to-Agent envelope schema (`action` `additionalProperties: false`, `callAgentFunction` `^[^@]`, `error` XOR) |
| `https://a2ui.org/specification/v1_0/json/common_types.json` | HTTP 200 | v1.0 shared primitives (`ComponentId` UAX #31, `DataBinding`, `FunctionCall`, `Action`, `ChildList`, `Extensions`) |
| `https://a2ui.org/specification/v0_9/catalogs/basic/catalog.json` | HTTP 200 | Canonical v0.9 / v0.9.1 Basic Catalog URI (`List.listStyle` restored in v0.9.1; `theme.iconUrl` marked `x-a2ui-url-context: "media"`) |
| `https://a2ui.org/specification/v0_8/standard_catalog_definition.json` | HTTP 200 | Canonical v0.8 Standard Catalog URI |
| `https://a2ui.org/specification/v0_9/basic_catalog.json` | **HTTP 404** | **Deprecated draft URI trap; flagged by `validate` and `doctor --project`** |

## 3. Official Package Baselines (2026-12-24)

### npm (`registry.npmjs.org`)

| Package | Audited Latest | License | Notes |
| :--- | :--- | :--- | :--- |
| `@a2ui/web_core` | `0.19.1` | Apache-2.0 | Core `MessageProcessor`, `basicCatalog`, URL policy, `MAX_EXPANDED_NODES=10,000`, `null` expression literal |
| `@a2ui/react` | `0.17.3` | Apache-2.0 | React 17/18/19, Node `>=18.0.0`, Lit-free import path, `data-a2ui-id`, `web_core ^0.19.1` |
| `@a2ui/lit` | `0.17.3` | Apache-2.0 | Lit Web Components renderer (`web_core ^0.19.1`, `markdown-it ^0.2.7`) |
| `@a2ui/angular` | `0.20.1` | Apache-2.0 | Angular renderer (`<a2ui-surface>` / `<a2ui-component-host>`, universal components) |
| `@a2ui/markdown-it` | `0.2.7` | Apache-2.0 | Markdown renderer plugin for `Text` (`dompurify ^3.5.0`, peer `web_core ^0.19.0`) |
| `@a2ui/agent` | `0.4.1` | Apache-2.0 | TypeScript Agent SDK (`web_core ^0.19.0`) |
| `@a2ui/catalog-mcp` | `0.3.2` | Apache-2.0 | MCP Apps catalog (`McpApp`, `callMcpTool`, `transformData`; pairs with `@a2ui/sandbox`) |
| `@a2ui/sandbox` | `0.1.1` | Apache-2.0 | Standalone double-iframe MCP App sandbox |
| `@a2ui/catalog-foundation` | `0.1.0` | Apache-2.0 | Lit-free standard Web Components Foundation Catalog (`v1`, 26 components, 31 functions) |

### PyPI (`pypi.org`) and Official CLI

| Package / Tool | Audited Latest | License | Notes |
| :--- | :--- | :--- | :--- |
| `a2ui-core` | `0.10.0` | Apache-2.0 | Python `>=3.10`, `x-a2ui-url-context`, `MAX_EXPANDED_NODES=10,000`, `action.catalogId`, `add_catalog` propagation |
| `a2ui-agent-sdk` | `0.15.0` | Apache-2.0 | Python `>=3.10`, requires `a2ui-core>=0.10.0,<0.11.0`, return-typed `FunctionCall`, non-empty `Tabs.tabs` |
| `a2ui-adk` | `0.5.0` | Apache-2.0 | Python `>=3.10`, `assume_unknown_surfaces` on part/event converters |
| `a2ui-a2a` | `0.5.0` | Apache-2.0 | Python `>=3.10`, `a2a-sdk` 1.x + 0.3 support |
| `a2ui-agent-experimental` | `0.2.1` | Apache-2.0 | Experimental: `DecisionBlock` -> A2UI v1.0 synthesis kernel |
| `a2ui` Dart CLI (`cli-v0.8.0`) | `cli-v0.8.0` | Apache-2.0 | Optional second-opinion `a2ui lint` and schema codegen (`cli-v0.7.0` fixed `@`-mixin linting) |

Note: `legends-a2ui` itself has **zero third-party pip dependencies** (`dependencies = []`, Python 3.11+ standard library only). The package versions above are tracked for host project drift detection (`legends-a2ui doctor --project <dir> --live`).

## 4. `cto-legends` Router Provenance

- **Router Repository:** `avalonreset/cto-legends`
- **Pinned Commit:** `ff90a8bd234866f4dadd93405d58e67fa3ab82d7` (`.legends-router-pin`, `docs/router-provenance.json`)
- **Vendored Router Copy:** `skills/cto-legends/SKILL.md` (SHA-256 `843ecc65238478541ff0a965814c772e1073d8e7631858bd4146dce67a9a81a1`, 10,225 bytes)
