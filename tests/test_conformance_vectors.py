"""Executable upstream A2UI v1.0 conformance vectors, URL security policy suite, and v0.2.0 regressions."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from urllib.parse import quote

from legends_a2ui.docs_lookup import query_catalog, search_docs
from legends_a2ui.doctor import inspect_project, probe_live_upstream
from legends_a2ui.normalizer import normalize_payload
from legends_a2ui.scaffolder import VALID_TARGETS, VALID_THEMES, build_scaffold_files
from legends_a2ui.spec_registry import (
    CANONICAL_V09_CATALOG_ID,
    CANONICAL_V1_CATALOG_ID,
    load_catalog_spec,
)
from legends_a2ui.url_policy import (
    AllowlistUrlSecurityPolicy,
    PermissiveUrlSecurityPolicy,
    UrlSecurityPolicy,
    apply_url_security_policy,
    parse_allowlist_entry,
    redact_url,
)
from legends_a2ui.validator import DEFAULT_MAX_EXPANDED_NODES, validate_payload

CONFORMANCE_DIR = Path(__file__).resolve().parent / "fixtures" / "conformance"


def _make_prefix_rewriter(prefix: str):
    def _rewrite(url: str) -> str:
        if url.lower().startswith(("http://", "https://")):
            return prefix + quote(url, safe="-_.!~*'()")
        return url

    return _rewrite


def _wrap_update_components_as_surface(msg: dict) -> list[dict]:
    """Attach a minimal createSurface + root container so standalone component vectors test component schemas."""
    uc = msg["updateComponents"]
    sid = uc["surfaceId"]
    comps = list(uc["components"])
    child_ids = [c["id"] for c in comps if isinstance(c, dict) and isinstance(c.get("id"), str)]
    wrapped_comps = [
        {"id": "root", "component": "Column", "children": child_ids},
        *comps,
    ]
    return [
        {
            "version": "1.0",
            "createSurface": {
                "surfaceId": sid,
                "catalogId": CANONICAL_V1_CATALOG_ID,
            },
        },
        {
            "version": "1.0",
            "updateComponents": {
                "surfaceId": sid,
                "components": wrapped_comps,
            },
        },
    ]


class TestUpstreamConformanceVectors(unittest.TestCase):
    def test_url_security_policy_full_conformance_suite(self) -> None:
        """Execute all 35 official upstream URL Security Policy conformance groups (311 assertions)."""
        fixture = json.loads(
            (CONFORMANCE_DIR / "url_security_policy_cases.json").read_text(encoding="utf-8")
        )
        total_assertions = 0
        for case in fixture["cases"]:
            action = case["action"]
            name = case["name"]
            if action == "url_policy_entries":
                for step in case["steps"]:
                    total_assertions += 1
                    try:
                        parse_allowlist_entry(step["entry"])
                        valid = True
                    except ValueError:
                        valid = False
                    self.assertEqual(
                        valid,
                        step["valid"],
                        f"{name}: entry={step['entry']!r} expected valid={step['valid']}",
                    )
            elif action == "url_redact":
                for step in case["steps"]:
                    total_assertions += 1
                    self.assertEqual(
                        redact_url(step["url"]),
                        step["expect"],
                        f"{name}: url={step['url']!r}",
                    )
            elif action == "url_policy_check":
                p = case["policy"]
                if p["type"] == "permissive":
                    policy: UrlSecurityPolicy = PermissiveUrlSecurityPolicy(
                        allowed_media_data_types=p.get("allowedMediaDataTypes"),
                        allow_relative=p.get("allowRelative"),
                    )
                else:
                    rewrite = {
                        ctx: _make_prefix_rewriter(spec["prefix"])
                        for ctx, spec in p.get("rewrite", {}).items()
                    } or None
                    policy = AllowlistUrlSecurityPolicy(
                        media=p.get("media"),
                        navigation=p.get("navigation"),
                        embed=p.get("embed"),
                        allow_http=p.get("allowHttp"),
                        allow_relative=p.get("allowRelative"),
                        allowed_media_data_types=p.get("allowedMediaDataTypes"),
                        rewrite=rewrite,
                    )
                for step in case["steps"]:
                    total_assertions += 1
                    got = apply_url_security_policy(step["url"], step["context"], policy)
                    self.assertEqual(
                        got,
                        step["expect"],
                        f"{name}: ctx={step['context']!r} url={step['url']!r}",
                    )
        self.assertGreaterEqual(total_assertions, 311)

    def test_url_policy_construction_and_custom_policy_baseline_guard(self) -> None:
        """Policy constructors reject invalid opt-ins and custom policies cannot widen baseline."""
        with self.assertRaises(ValueError):
            PermissiveUrlSecurityPolicy(allow_relative=["embed"])
        with self.assertRaises(ValueError):
            AllowlistUrlSecurityPolicy(allow_relative=["embed"])
        with self.assertRaises(ValueError):
            PermissiveUrlSecurityPolicy(allowed_media_data_types=["not-a-media-type"])
        with self.assertRaises(ValueError):
            AllowlistUrlSecurityPolicy(allowed_media_data_types=["image/svg#frag"])

        class _HostileCustomPolicy(UrlSecurityPolicy):
            def sanitize(self, url: str, context: str) -> str | None:
                return "javascript:alert(1)"

        self.assertIsNone(
            apply_url_security_policy("https://example.com/a.png", "media", _HostileCustomPolicy())
        )
        self.assertIsNone(
            apply_url_security_policy("javascript:alert(1)", "media", _HostileCustomPolicy())
        )

    def test_upstream_renderer_messages_and_function_response_vectors(self) -> None:
        """Execute upstream renderer_messages.json and function_response.json vectors against validator."""
        for fname in ("renderer_messages.json", "function_response.json"):
            fixture = json.loads((CONFORMANCE_DIR / fname).read_text(encoding="utf-8"))
            for case in fixture["tests"]:
                res = validate_payload(json.dumps(case["data"]), version="1.0", strict=True)
                self.assertEqual(
                    res["ok"],
                    case["valid"],
                    f"{fname} -> {case['description']}: errors={res['errors']}, warnings={res['warnings']}",
                )

    def test_upstream_call_agent_and_renderer_function_vectors(self) -> None:
        """Execute call_agent_function_message.json and call_function_message.json invalid/reserved checks."""
        agent_fixture = json.loads(
            (CONFORMANCE_DIR / "call_agent_function_message.json").read_text(encoding="utf-8")
        )
        for case in agent_fixture["tests"]:
            if not case["valid"]:
                res = validate_payload(json.dumps(case["data"]), version="1.0", strict=True)
                self.assertFalse(res["ok"], f"Expected invalid: {case['description']}")

        # Reserved @-prefixed agent function calls must emit RESERVED_AGENT_FUNCTION
        for reserved_name in ("@index", "@custom"):
            payload = {
                "version": "1.0",
                "callAgentFunction": {
                    "surfaceId": "main",
                    "functionCallId": "fc_reserved",
                    "callFunction": {"@call": reserved_name, "args": {}},
                },
            }
            res = validate_payload(json.dumps(payload), version="1.0", strict=True)
            self.assertFalse(res["ok"])
            self.assertIn("RESERVED_AGENT_FUNCTION", {e["code"] for e in res["errors"]})

        # Valid custom-catalog callAgentFunction passes strict validation
        valid_agent_call = {
            "version": "1.0",
            "callAgentFunction": {
                "surfaceId": "main",
                "functionCallId": "fc_ok",
                "callFunction": {
                    "@call": "pingAgent",
                    "catalogId": "https://example.com/catalogs/custom/v1/catalog.json",
                    "args": {"ping": True},
                },
            },
        }
        res_ok = validate_payload(json.dumps(valid_agent_call), version="1.0", strict=True)
        self.assertTrue(res_ok["ok"], res_ok["errors"])

        renderer_fixture = json.loads(
            (CONFORMANCE_DIR / "call_function_message.json").read_text(encoding="utf-8")
        )
        for case in renderer_fixture["tests"]:
            if not case["valid"] and "nested object in a single value" not in case["description"]:
                res = validate_payload(json.dumps(case["data"]), version="1.0", strict=True)
                self.assertFalse(res["ok"], f"Expected invalid: {case['description']}")

        # Basic Catalog callRendererFunction missing required function arg fails fail-closed
        missing_arg_call = {
            "version": "1.0",
            "callRendererFunction": {
                "functionCallId": "fc_missing_arg",
                "callFunction": {
                    "@call": "regex",
                    "catalogId": CANONICAL_V1_CATALOG_ID,
                    "args": {"value": "abc"},
                },
            },
        }
        res_ma = validate_payload(json.dumps(missing_arg_call), version="1.0", strict=True)
        self.assertFalse(res_ma["ok"])
        self.assertIn("MISSING_REQUIRED_FUNCTION_ARG", {e["code"] for e in res_ma["errors"]})

    def test_upstream_component_vectors_icon_tabs_text(self) -> None:
        """Execute icon_checks.json, tabs_checks.json, and text_variants.json against strict v1.0."""
        for fname in ("icon_checks.json", "tabs_checks.json", "text_variants.json"):
            fixture = json.loads((CONFORMANCE_DIR / fname).read_text(encoding="utf-8"))
            for case in fixture["tests"]:
                wrapped = _wrap_update_components_as_surface(case["data"])
                res = validate_payload(json.dumps(wrapped), version="1.0", strict=True)
                self.assertEqual(
                    res["ok"],
                    case["valid"],
                    f"{fname} -> {case['description']}: errors={res['errors']}, warnings={res['warnings']}",
                )


class TestStage2Regressions(unittest.TestCase):
    def test_v1_action_envelope_validation_and_optional_catalog_id(self) -> None:
        """v1.0 action enforces required fields, optional catalogId, and additionalProperties: false."""
        valid_with_cat = {
            "version": "1.0",
            "action": {
                "name": "submit",
                "surfaceId": "main",
                "sourceComponentId": "btn_submit",
                "catalogId": "https://example.com/catalogs/custom.json",
                "timestamp": "2026-12-26T00:00:00Z",
                "context": {"approved": True},
            },
        }
        self.assertTrue(validate_payload(json.dumps(valid_with_cat), version="1.0", strict=True)["ok"])

        # Unknown property must fail fail-closed
        extra_prop = json.loads(json.dumps(valid_with_cat))
        extra_prop["action"]["bogus"] = 123
        res_extra = validate_payload(json.dumps(extra_prop), version="1.0", strict=True)
        self.assertFalse(res_extra["ok"])
        self.assertIn("UNKNOWN_ENVELOPE_FIELD", {e["code"] for e in res_extra["errors"]})

        # Missing required fields must fail fail-closed
        missing = {"version": "1.0", "action": {"bogus": 123}}
        res_missing = validate_payload(json.dumps(missing), version="1.0", strict=True)
        self.assertFalse(res_missing["ok"])
        codes = {e["code"] for e in res_missing["errors"]}
        self.assertIn("MISSING_ACTION_FIELD", codes)
        self.assertIn("UNKNOWN_ENVELOPE_FIELD", codes)

    def test_v091_list_style_accepted_and_normalized_to_v1(self) -> None:
        """v0.9.1 restores List.listStyle while normalize cleanly strips it when upgrading to v1.0."""
        v091_payload = [
            {
                "version": "0.9.1",
                "createSurface": {
                    "surfaceId": "s_list",
                    "catalogId": CANONICAL_V09_CATALOG_ID,
                },
            },
            {
                "version": "0.9.1",
                "updateComponents": {
                    "surfaceId": "s_list",
                    "components": [
                        {
                            "id": "root",
                            "component": "List",
                            "listStyle": "ordered",
                            "children": ["item_1"],
                        },
                        {"id": "item_1", "component": "Text", "text": "Step 1"},
                    ],
                },
            },
        ]
        res = validate_payload(json.dumps(v091_payload), version="0.9.1", strict=True)
        self.assertTrue(res["ok"], f"v0.9.1 List.listStyle rejected: {res['errors']}")

        norm = normalize_payload(json.dumps(v091_payload), fmt="json")
        self.assertTrue(norm["ok"], norm["validation"])
        self.assertIn(
            "stripped v0.9/v0.9.1 List.listStyle (not in v1.0 Basic Catalog)",
            norm["changesApplied"],
        )

    def test_v09_theme_icon_url_security_policy(self) -> None:
        """v0.9 and v0.9.1 createSurface.theme.iconUrl is validated as a media URL."""
        for ver in ("0.9", "0.9.1"):
            bad = [
                {
                    "version": ver,
                    "createSurface": {
                        "surfaceId": "s_theme",
                        "catalogId": CANONICAL_V09_CATALOG_ID,
                        "theme": {"iconUrl": "javascript:alert(1)"},
                    },
                },
                {
                    "version": ver,
                    "updateComponents": {
                        "surfaceId": "s_theme",
                        "components": [{"id": "root", "component": "Text", "text": "Hi"}],
                    },
                },
            ]
            res = validate_payload(json.dumps(bad), version=ver, strict=True)
            self.assertFalse(res["ok"])
            self.assertIn("UNSAFE_MEDIA_URL", {e["code"] for e in res["errors"]})

            good = json.loads(json.dumps(bad))
            good[0]["createSurface"]["theme"]["iconUrl"] = "https://cdn.example.com/icon.png"
            res_ok = validate_payload(json.dumps(good), version=ver, strict=True)
            self.assertTrue(res_ok["ok"], res_ok["errors"])

    def test_max_expanded_nodes_cap(self) -> None:
        """ChildList template expansion exceeding DEFAULT_MAX_EXPANDED_NODES (10,000) fails with MAX_NODES_EXCEEDED."""
        payload = {
            "version": "1.0",
            "createSurface": {
                "surfaceId": "big_list",
                "catalogId": CANONICAL_V1_CATALOG_ID,
                "components": [
                    {"id": "root", "component": "List", "children": {"componentId": "row_t", "path": "/items"}},
                    {"id": "row_t", "component": "Text", "text": "row"},
                ],
                "dataModel": {"items": [1] * (DEFAULT_MAX_EXPANDED_NODES + 5)},
            },
        }
        res = validate_payload(
            json.dumps(payload),
            version="1.0",
            strict=True,
            max_expanded_nodes=DEFAULT_MAX_EXPANDED_NODES,
        )
        self.assertFalse(res["ok"])
        self.assertIn("MAX_NODES_EXCEEDED", {e["code"] for e in res["errors"]})

        # Within cap passes cleanly
        small = json.loads(json.dumps(payload))
        small["createSurface"]["dataModel"]["items"] = [1] * 50
        res_ok = validate_payload(
            json.dumps(small),
            version="1.0",
            strict=True,
            max_expanded_nodes=DEFAULT_MAX_EXPANDED_NODES,
        )
        self.assertTrue(res_ok["ok"], res_ok["errors"])

    def test_catalog_url_context_metadata_and_new_vendor_docs_lookup(self) -> None:
        """Catalog exposes x-a2ui-url-context metadata and docs-lookup finds MCP Extension and URL Policy."""
        v1_spec = load_catalog_spec("1.0")
        self.assertEqual(v1_spec["urlContextProperties"]["Image"]["url"], "media")
        self.assertEqual(v1_spec["urlContextProperties"]["Video"]["url"], "media")
        self.assertEqual(v1_spec["urlContextProperties"]["Video"]["posterUrl"], "media")
        self.assertEqual(v1_spec["urlContextProperties"]["AudioPlayer"]["url"], "media")

        img = query_catalog(version="1.0", component="Image")["component"]
        self.assertEqual(img["properties"]["url"]["x-a2ui-url-context"], "media")

        v091_spec = load_catalog_spec("0.9.1")
        self.assertEqual(v091_spec["themeUrlContexts"].get("iconUrl"), "media")

        dl_policy = search_docs("x-a2ui-url-context AllowlistUrlSecurityPolicy", version="1.0", limit=5)
        self.assertTrue(dl_policy["ok"])
        self.assertTrue(
            any("url_security_policy.md" in r["path"] for r in dl_policy["results"]),
            dl_policy["results"],
        )

        dl_mcp = search_docs("McpApp callMcpTool", version="1.0", limit=5)
        self.assertTrue(dl_mcp["ok"])
        self.assertTrue(
            any("mcp/" in r["path"] for r in dl_mcp["results"]),
            dl_mcp["results"],
        )

    def test_scaffolder_v019_pins_choicepicker_css_and_doctor_drift_rules(self) -> None:
        """Scaffolder emits 0.19.1/0.17.3/0.2.7 pins + ChoicePicker width; doctor detects 0.16 drift and mixed versions."""
        for target in VALID_TARGETS:
            for theme in VALID_THEMES:
                with tempfile.TemporaryDirectory() as tmp:
                    files = {
                        p.name: data.decode("utf-8")
                        for p, data in build_scaffold_files(Path(tmp), target=target, theme=theme)
                    }
                    self.assertIn("a2ui-choicepicker {\n  width: 100%;\n}", files["a2uiTheme.css"])
                    self.assertIn("@a2ui/web_core@^0.19.1", files["README-INTEGRATION.md"])
                    self.assertIn("@a2ui/markdown-it@^0.2.7", files["README-INTEGRATION.md"])
                    if target == "react":
                        self.assertIn("@a2ui/react@^0.17.3", files["README-INTEGRATION.md"])
                    if target == "lit":
                        self.assertIn("@a2ui/lit@^0.17.3", files["README-INTEGRATION.md"])

        # Doctor flags 0.16.x drift AND mixed react 0.17.3 + web_core 0.18.0
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "package.json").write_text(
                json.dumps(
                    {
                        "dependencies": {
                            "@a2ui/react": "^0.17.3",
                            "@a2ui/web_core": "^0.18.0",
                            "@a2ui/lit": "^0.16.0",
                        }
                    }
                ),
                encoding="utf-8",
            )
            info = inspect_project(proj)
            joined = "\n".join(info["warnings"])
            self.assertIn("@a2ui/web_core", joined)
            self.assertIn("@a2ui/lit", joined)
            self.assertIn("Mixed renderer/core versions", joined)

        # Doctor stays clean on current 0.19.1 / 0.17.3 / 0.2.7 baseline
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "package.json").write_text(
                json.dumps(
                    {
                        "dependencies": {
                            "@a2ui/web_core": "^0.19.1",
                            "@a2ui/react": "^0.17.3",
                            "@a2ui/lit": "^0.17.3",
                            "@a2ui/markdown-it": "^0.2.7",
                        }
                    }
                ),
                encoding="utf-8",
            )
            info_ok = inspect_project(proj)
            self.assertEqual(info_ok["warnings"], [])

        # Mocked probe_live_upstream returns web_core and lit alongside react and pypi
        fake_map = {
            "https://registry.npmjs.org/@a2ui/react": {"dist-tags": {"latest": "0.17.3"}},
            "https://registry.npmjs.org/@a2ui/web_core": {"dist-tags": {"latest": "0.19.1"}},
            "https://registry.npmjs.org/@a2ui/lit": {"dist-tags": {"latest": "0.17.3"}},
            "https://pypi.org/pypi/a2ui-core/json": {"info": {"version": "0.10.0"}},
            "https://api.github.com/repos/a2ui-project/a2ui/commits/main": {"sha": "dcc9f1820f6daacb2b8cd78ef2aa630c7f517651"},
        }
        with mock.patch("legends_a2ui.doctor.safe_https_get_json", side_effect=lambda u: fake_map[u]):
            live = probe_live_upstream()
        self.assertEqual(live["npmA2uiReactLatest"], "0.17.3")
        self.assertEqual(live["npmA2uiWebCoreLatest"], "0.19.1")
        self.assertEqual(live["npmA2uiLitLatest"], "0.17.3")
        self.assertEqual(live["pypiA2uiCoreLatest"], "0.10.0")
        self.assertTrue(live["specCommitMatchesHead"])


if __name__ == "__main__":
    unittest.main()
