# Security, Validation, and EDR Guardrails

A2UI payloads are agent-generated JSON rendered into operator interfaces. `legends-a2ui` enforces fail-closed validation, URL protocol allowlists, DoS bounds, secret-leak refusal, static HTML XSS/CSP hardening, and endpoint safety rules across every subcommand.

## 1. Official A2UI URL Security Policy (`media`, `navigation`, `embed`)

Derived from `vendor/a2ui-spec/proposals/url_security_policy.md` and `vendor/a2ui-spec/catalogs/basic/v1/basic_catalog_implementation_guide.md`, and enforced in `legends_a2ui/url_policy.py`, `spec_registry.py`, `validator.py`, `preview_html.py`, and scaffolded `a2uiSecurity.ts`:

### Media URLs (`x-a2ui-url-context: "media"` on `Image.url`, `Video.url`, `Video.posterUrl`, `AudioPlayer.url`, and v0.9/v0.9.1 `theme.iconUrl`)

1. **Control, whitespace, format, and backslash block:** Rejects ASCII C0/DEL (`U+0000..U+001F`, `U+007F`), C1 controls (`U+0080..U+009F`), ASCII spaces, any Unicode `White_Space`, any Unicode format character (`Cf`, including BOM `U+FEFF`), and any backslash (`\`) anywhere in the URL.
2. **Protocol-relative and host hygiene:** Rejects `//host`, userinfo (`@` in authority), non-ASCII or percent-encoded non-ASCII hosts (require Punycode), malformed or leading-zero ports (except `:0`), shorthand numeric IPv4 (`127.1`), zoned IPv6 literals, and WHATWG forbidden host characters.
3. **Strict scheme allowlist:** Permits ONLY:
   - `https://` and `http://` with valid normalized ASCII hostname, strict 4-part dotted-decimal IPv4, or bracketed RFC 4291 IPv6 literal (without zone ID).
   - Safe `data:` URLs containing `,` before any `#` whose RFC 9110 `type/subtype` is `image/*` (excluding `image/svg+xml`), `audio/*`, or `video/*` (unless opted in via `allowedMediaDataTypes`).
   - Single-slash relative paths (`/assets/img.png`) in validator/scaffold checks (or relative paths under `PermissiveUrlSecurityPolicy`).
4. **Denied schemes:** `javascript:`, `vbscript:`, `file:`, `content:`, `blob:`, `ftp:`, and any other unapproved scheme fail with `UNSAFE_MEDIA_URL`.

### Interactive Links (`navigation` context: `openUrl` action function)

1. Same character, protocol-relative, host, port, and `@` userinfo refusal.
2. Permits ONLY `https://`, `http://`, `mailto:` (containing `@`), and `tel:` (non-empty). Relative URLs are blocked unless explicitly opted in via `allowRelative: ["navigation"]`.
3. Rejects `javascript:`, `data:`, `vbscript:`, `file:`, and unapproved schemes with `UNSAFE_OPEN_URL`.

### Host Allowlist Policy & Safe URL Redaction (`legends_a2ui.url_policy`)

`AllowlistUrlSecurityPolicy` adds per-context (`media`, `navigation`, `embed`) host allowlists (exact hosts, `*.domain` wildcards, IPv4, bracketed IPv6, optional `:port`), defaults to HTTPS-only and fail-closed on omitted contexts, supports optional post-check `rewrite` hooks (re-checked against baseline), and `redact_url()` strips userinfo, path, query, fragment, and `data:` payloads for safe `URL_BLOCKED` logging.

Validator checks inspect literal strings, `dataModel`-resolved `@path` pointers (including `ChildList` template relative paths and `updateDataModel` mutations across nested objects and arrays), `formatString` URL expressions, and v0.9/v0.9.1 `createSurface.theme.iconUrl`.

## 2. CWE-400 Resource, Graph, and Regex Bounds

Every `validate` and `normalize` call bounds untrusted input before deep processing:
- **`--max-bytes`** (default `1048576` = 1 MiB): Enforced before JSON parsing (`MAX_BYTES_EXCEEDED`).
- **`--max-depth`** (default `64`): Checked with a linear bracket/brace pre-scan prior to `json.loads` plus an iterative object depth walk (`MAX_DEPTH_EXCEEDED`), preventing stack exhaustion.
- **`--max-components`** (default `500`): Caps components per surface (`MAX_COMPONENTS_EXCEEDED`).
- **`--max-expanded-nodes`** (optional, e.g. `10000` / `DEFAULT_MAX_EXPANDED_NODES`): Opt-in cap on expanded `ChildList` template nodes (`MAX_NODES_EXCEEDED`), aligned with `@a2ui/web_core 0.19.0` and `a2ui-core 0.10.0`.
- **Iterative cycle detection:** Uses an iterative 3-color DFS over the component reference graph (`COMPONENT_CYCLE`), avoiding Python recursion limits and blocking infinite UI render loops.
- **Graph integrity:** Enforces `id: "root"`, unique component IDs, valid UAX #31 IDs, non-dangling child/tab/modal refs (`DANGLING_COMPONENT_REF`), orphan warnings (`ORPHAN_COMPONENT`), reserved `Surface` rejection (`RESERVED_COMPONENT_SURFACE`), and `weight` placement only under `Row`/`Column` (`INVALID_WEIGHT_PARENT`).
- **ReDoS-safe `regex` check rules:** Rejects patterns over 256 characters (`REGEX_TOO_LONG`) or containing nested quantifiers, alternation quantifiers, lookbehinds, or non-portable Unicode property escapes (`UNSAFE_REGEX`).

## 3. Fail-Closed Secret-Token Leak Scan

`validate`, `normalize`, `compose`, and `project` scan all strings and keys iteratively before emitting output (`SECRET_LEAK`). Detected credential shapes are refused without echoing the secret value:
- Stripe live, restricted, and webhook keys (`sk_live_*`, `rk_live_*`, `whsec_*`)
- GitHub personal/OAuth/app tokens and fine-grained PATs (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`, `github_pat_*`)
- OpenAI and Anthropic API keys (`sk-proj-*`, `sk-svcacct-*`, `sk-ant-*`)
- PEM private key headers (`BEGIN ... PRIVATE KEY`, including `RSA`, `OPENSSH`, `EC`, `DSA`, `ENCRYPTED`, and `PGP`)
- AWS access key IDs (`AKIA*`, temporary `ASIA*`) and `AWS_SECRET_ACCESS_KEY` assignments
- Slack tokens (`xox[baprs]-*`) and Google API keys (`AIza*`)
- Bearer JWT headers and raw three-segment JWT strings

## 4. Static HTML Preview Hardening (CWE-79 & CSP)

`legends-a2ui preview` produces a single self-contained HTML5 file with:
- **Strict Content Security Policy:** `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src https: http: data:; media-src https: http: data:;` (zero external scripts, fonts, CDNs, or XHR/fetch destinations).
- **Safe JSON embedding:** Serializes with `ensure_ascii=True` and `allow_nan=False`, escaping `<`, `>`, and `&` with RFC 8259 JSON Unicode escapes (`\u003c`, `\u003e`, `\u0026`) inside `<script type="application/json" id="a2ui-payload">` to block script-tag breakout while keeping embedded JSON strictly RFC 8259 compliant.
- **Safe Markdown subset:** HTML-escapes all raw tags in `Text` before applying heading, list, code, bold, italic, and `isSafeOpenUrl`-filtered link formatting.

## 5. Filesystem, Network, and EDR Laws 1-6

1. **Law 1 (Zero hidden shell wrappers):** Never spawn hidden consoles, execution-policy bypass wrappers, or obfuscated shell launchers.
2. **Law 2 (Zero browser profile or OS credential reads):** Never inspect browser profile databases, cookies, saved login files, or OS credential stores. `doctor --project` skips all `.env*` files.
3. **Law 3 (Zero secret echo):** Never print raw tokens, API keys, or private keys to stdout, stderr, previews, or receipts.
4. **Law 4 (Preview-first disk mutations & CWE-22/CWE-59/CFA):** Every file-writing command computes `planSha256` and requires `--apply --confirm-plan <planSha256>` (plus `--overwrite` for existing files). `net_safety.py` enforces symlink/reparse chain refusal via `os.lstat`, base-directory containment, Windows Controlled Folder Access folder refusal, and atomic `O_CREAT|O_EXCL` writes.
5. **Law 5 (Zero localhost preview daemons):** `legends-a2ui preview` writes a static `file://` HTML document and NEVER binds a local HTTP server or launches a browser process.
6. **Law 6 (100% Doc-to-CLI parity & CWE-918 SSRF guard):** Documentation matches `legends_a2ui/cli.py` 1:1. Optional `doctor --live` uses HTTPS-only TLS 1.2+ connections pinned to verified public IPs against the strict 4-host allowlist (`registry.npmjs.org`, `pypi.org`, `api.github.com`, `a2ui.org`).
