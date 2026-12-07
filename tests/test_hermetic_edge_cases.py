"""Hermetic edge-case tests for parser, validator, composer, projector, catalog, and docs lookup.

All tests run fully offline with no network access and no filesystem writes.
They pin fail-closed behavior at input boundaries that the CLI normally
guards with argparse choices, so direct API callers get the same guarantees.
"""
from __future__ import annotations

import json
from pathlib import Path
import tomllib
import unittest

from legends_a2ui import __version__
from legends_a2ui.composer import compose_surface
from legends_a2ui.docs_lookup import query_catalog, search_docs
from legends_a2ui.normalizer import normalize_payload
from legends_a2ui.parser import extract_markdown_a2ui_blocks, loads_strict_json, parse_payload
from legends_a2ui.projector import project_json_to_surface
from legends_a2ui.resources import resolve_resources
from legends_a2ui.validator import validate_payload

V1_SURFACE = json.dumps(
    [
        {
            "version": "1.0",
            "createSurface": {
                "surfaceId": "s",
                "catalogId": (
                    "https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json"
                ),
                "components": [
                    {"id": "root", "component": "Column", "children": []}
                ],
                "dataModel": {},
            },
        }
    ]
)


class TestHermeticEdgeCases(unittest.TestCase):
    def test_strict_json_rejects_nonstandard_and_enforces_bounds(self) -> None:
        for raw in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
            with self.assertRaises(ValueError, msg=raw):
                loads_strict_json(raw)
        for raw in ("", "   \n\t ", '{"a":1,}'):
            with self.assertRaises(ValueError, msg=repr(raw)):
                loads_strict_json(raw)
        self.assertEqual(loads_strict_json("42"), 42)
        self.assertEqual(loads_strict_json('"hello"'), "hello")
        self.assertIsNone(loads_strict_json("null"))
        # Depth and byte bounds are inclusive at the limit and fail one past it.
        self.assertEqual(loads_strict_json("[[[[1]]]]", max_depth=4), [[[[1]]]])
        with self.assertRaises(ValueError):
            loads_strict_json("[[[[1]]]]", max_depth=3)
        with self.assertRaises(ValueError):
            loads_strict_json('{"a":"xxxxxx"}', max_bytes=5)

    def test_parse_payload_empty_scalar_and_wrapper_negatives(self) -> None:
        for raw in ("", "   "):
            res = parse_payload(raw)
            self.assertFalse(res["ok"])
            self.assertEqual(res["errors"][0]["code"], "EMPTY_PAYLOAD")
        res = parse_payload("42")
        self.assertFalse(res["ok"])
        self.assertEqual(res["errors"][0]["code"], "INVALID_STRUCTURE")
        self.assertIn("object or array", res["errors"][0]["message"])
        res = parse_payload("[1,2]")
        self.assertFalse(res["ok"])
        self.assertIn("non-object elements", res["errors"][0]["message"])
        res = parse_payload('{"messages":[1]}')
        self.assertFalse(res["ok"])
        self.assertIn("non-object elements", res["errors"][0]["message"])
        # Blank lines inside JSONL streams are tolerated.
        jsonl = (
            '{"version":"v1.0","createSurface":{"id":"s"}}\n\n'
            '{"version":"v1.0","deleteSurface":{"id":"s"}}'
        )
        res = parse_payload(jsonl)
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(len(res["blocks"][0]["messages"]), 2)
        self.assertEqual(res["blocks"][0]["format"], "jsonl")

    def test_parse_markdown_fence_edges(self) -> None:
        res = parse_payload("hello world", extract_markdown=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["blockCount"], 0)
        self.assertEqual(res["errors"][0]["code"], "NO_A2UI_BLOCKS")
        res = parse_payload('```a2ui\n{"version":"v1.0"}\n', extract_markdown=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["errors"][0]["code"], "UNCLOSED_FENCE")
        # Tilde fences extract like backtick fences; other languages are ignored.
        blocks = extract_markdown_a2ui_blocks('~~~a2ui\n{"x":1}\n~~~\n')
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["fenceLang"], "a2ui")
        blocks = extract_markdown_a2ui_blocks('```a2ui extra\n{"x":1}\n```\n')
        self.assertEqual(len(blocks), 1)
        self.assertEqual(extract_markdown_a2ui_blocks('```json\n{"x":1}\n```\n'), [])

    def test_validate_version_and_bounds_fail_closed(self) -> None:
        self.assertTrue(validate_payload(V1_SURFACE, version="auto")["ok"])
        self.assertTrue(validate_payload(V1_SURFACE, version="v1.0")["ok"])
        for bad_version in ("9.9", ""):
            res = validate_payload(V1_SURFACE, version=bad_version)
            self.assertFalse(res["ok"], bad_version)
            self.assertEqual(res["errors"][0]["code"], "INVALID_MESSAGE_ENVELOPE")
        # An empty message list has no envelope to check, so it stays valid.
        self.assertTrue(validate_payload("[]", version="9.9")["ok"])
        exact = len(V1_SURFACE.encode("utf-8"))
        self.assertTrue(validate_payload(V1_SURFACE, max_bytes=exact)["ok"])
        res = validate_payload(V1_SURFACE, max_bytes=10)
        self.assertFalse(res["ok"])
        self.assertEqual(res["errors"][0]["code"], "MAX_BYTES_EXCEEDED")
        fenced = "```a2ui\n" + V1_SURFACE + "\n```"
        self.assertFalse(validate_payload(fenced, extract_markdown=False)["ok"])
        self.assertTrue(validate_payload(fenced, extract_markdown=True)["ok"])
        empty_sid = json.dumps(
            [
                {
                    "version": "1.0",
                    "createSurface": {
                        "surfaceId": "",
                        "catalogId": (
                            "https://a2ui.org/specification/v1_0/"
                            "catalogs/basic/catalog.json"
                        ),
                        "components": [
                            {"id": "root", "component": "Column", "children": []}
                        ],
                    },
                }
            ]
        )
        res = validate_payload(empty_sid)
        self.assertFalse(res["ok"])
        self.assertEqual(res["errors"][0]["code"], "MISSING_SURFACE_ID")

    def test_compose_and_normalize_error_contracts(self) -> None:
        res = compose_surface("no-such")
        self.assertFalse(res["ok"])
        self.assertIn("Unknown template", res["error"])
        self.assertIsNone(res["payload"])
        res = compose_surface("ship-call", surface_id="")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["surfaceId"], "surface_ship_call")
        with self.assertRaises(ValueError):
            compose_surface("ship-call", fmt="yaml")
        res = normalize_payload(V1_SURFACE, target_version="9.9")
        self.assertFalse(res["ok"])
        self.assertEqual(
            res["validation"]["errors"][0]["code"], "UNSUPPORTED_TARGET_VERSION"
        )
        res = normalize_payload("")
        self.assertFalse(res["ok"])
        self.assertEqual(res["validation"]["errors"][0]["code"], "EMPTY_PAYLOAD")
        with self.assertRaises(ValueError):
            normalize_payload(V1_SURFACE, fmt="yaml")

    def test_projector_error_and_degenerate_inputs(self) -> None:
        res = project_json_to_surface("{}", preset="nope")
        self.assertFalse(res["ok"])
        self.assertIn("Unknown preset", res["error"])
        with self.assertRaises(ValueError):
            project_json_to_surface("{}", fmt="yaml")
        res = project_json_to_surface("{}")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["preset"], "data-briefing")
        # Non-object roots still project to a valid surface instead of crashing.
        for raw in ("[1,2,3]", "null"):
            res = project_json_to_surface(raw, fmt="json")
            self.assertTrue(res["ok"], f"{raw}: {res.get('error')}")
            check = validate_payload(
                res["formatted"], version="1.0", strict=True
            )
            self.assertTrue(check["ok"], check["errors"])

    def test_catalog_lookup_edges(self) -> None:
        with self.assertRaises(ValueError):
            query_catalog(version="9.9", list_all=True)
        res = query_catalog(version="1.0", component="NoSuchThing")
        self.assertFalse(res["ok"])
        self.assertIn("TextField", res["availableComponents"])
        res = query_catalog(version="1.0", function="NoSuchFn")
        self.assertFalse(res["ok"])
        self.assertIn("openUrl", res["availableFunctions"])
        # Component lookup is case-insensitive and returns canonical casing.
        res = query_catalog(version="1.0", component="textfield")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["component"]["name"], "TextField")
        # An empty component name falls back to the full listing.
        res = query_catalog(version="1.0", component="")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["componentCount"], 18)
        # When both selectors are given, the component wins.
        res = query_catalog(
            version="1.0", component="Text", function="openUrl"
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["component"]["name"], "Text")
        self.assertNotIn("function", res)

    def test_docs_lookup_query_and_limit_edges(self) -> None:
        for query in ("", "   "):
            res = search_docs(query, version="1.0", limit=5)
            self.assertFalse(res["ok"])
            self.assertEqual(res["results"], [])
        res = search_docs("Text", version="1.0", limit=1)
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(res["results"]), 1)
        self.assertGreaterEqual(res["totalMatches"], 1)
        # Zero and negative limits clamp to a single result, never crash.
        for limit in (0, -5):
            res = search_docs("Text", version="1.0", limit=limit)
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(res["results"]), 1)

    def test_resources_resolve_and_version_metadata_agree(self) -> None:
        resolved = resolve_resources()
        for key in ("root", "recipe", "pack_manifest", "vendor_manifest", "wiki"):
            self.assertTrue(Path(str(resolved[key])).exists(), key)
        root = Path(str(resolved["root"]))
        version_text = (root / "VERSION").read_text(
            encoding="utf-8-sig"
        ).strip()
        self.assertEqual(version_text, __version__)

    def test_source_pyproject_metadata_agrees_with_package(self) -> None:
        resolved = resolve_resources()
        pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
        if not pyproject_path.is_file():
            if resolved.get("source") == "checkout":
                self.fail(
                    f"missing pyproject.toml in source checkout: {pyproject_path}"
                )
            self.skipTest(
                "pyproject.toml is not present outside a source checkout; "
                "installed-wheel version is checked via mirrored VERSION"
            )
        with pyproject_path.open("rb") as handle:
            pyproject = tomllib.load(handle)
        self.assertEqual(pyproject["project"]["version"], __version__)
        self.assertEqual(pyproject["project"]["dependencies"], [])


if __name__ == "__main__":
    unittest.main()
