"""Official A2UI URL Security Policy engine (baseline, allowlist, rewrite, and redaction)."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Any, Callable, Iterable
import unicodedata

VALID_URL_CONTEXTS = frozenset({"media", "navigation", "embed"})
VALID_CATALOG_URL_CONTEXTS = frozenset({"media", "navigation", "embed", "none"})
URL_CONTEXT_TIE_BREAK_ORDER: dict[str, int] = {
    "none": 0,
    "media": 1,
    "navigation": 2,
    "embed": 3,
}

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)
_RFC9110_MEDIA_TYPE_RE = re.compile(
    r"^[!$%&'*+\-.^_`|~0-9A-Za-z]+/[!$%&'*+\-.^_`|~0-9A-Za-z]+$"
)
_WHATWG_FORBIDDEN_HOST_CHARS = frozenset(" #%/:<>?@[\\]^|")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_KNOWN_REDACT_SCHEMES = frozenset({"javascript", "vbscript", "file", "blob", "ftp", "mailto", "tel"})
_NUMERIC_HEX_LABEL_RE = re.compile(r"^0[xX][0-9a-fA-F]*$")

DEFAULT_MAX_NON_DATA_URL_LEN = 16_384
DEFAULT_MAX_DATA_MEDIA_URL_LEN = 1_048_576


def has_unsafe_url_chars(url: str) -> bool:
    """Return True if url contains controls, whitespace, Unicode Cf format chars, or backslash."""
    for ch in url:
        code = ord(ch)
        if code <= 0x1F or (0x7F <= code <= 0x9F) or ch == " " or ch == "\\":
            return True
        if ch.isspace() or unicodedata.category(ch) == "Cf":
            return True
    return False


def _percent_decode_ascii(raw: str) -> str | None:
    """Strictly percent-decode raw host bytes; reject malformed % escapes or non-ASCII bytes."""
    if "%" not in raw:
        return raw if raw.isascii() else None
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "%":
            if i + 2 >= n or raw[i + 1] not in _HEX_DIGITS or raw[i + 2] not in _HEX_DIGITS:
                return None
            byte_val = int(raw[i + 1 : i + 3], 16)
            if byte_val >= 0x80:
                return None
            out.append(byte_val)
            i += 3
        else:
            code = ord(ch)
            if code >= 0x80:
                return None
            out.append(code)
            i += 1
    return out.decode("ascii")


def _parse_port(raw_port: str) -> int | None:
    """Parse ASCII port 0..65535 with no leading zeros (except '0')."""
    if not raw_port or not raw_port.isascii() or not raw_port.isdigit():
        return None
    if len(raw_port) > 1 and raw_port[0] == "0":
        return None
    val = int(raw_port)
    if val > 65535:
        return None
    return val


def _format_ipv6_whatwg(addr: ipaddress.IPv6Address) -> str:
    """Format an IPv6Address in WHATWG compressed pure-hex form (e.g. ::ffff:7f00:1)."""
    packed = addr.packed
    groups = [(packed[i] << 8) | packed[i + 1] for i in range(0, 16, 2)]
    best_start = -1
    best_len = 0
    cur_start = -1
    cur_len = 0
    for idx, val in enumerate(groups):
        if val == 0:
            if cur_start == -1:
                cur_start = idx
                cur_len = 1
            else:
                cur_len += 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_start = -1
            cur_len = 0
    if best_len < 2:
        return ":".join(f"{g:x}" for g in groups)
    left = ":".join(f"{g:x}" for g in groups[:best_start])
    right = ":".join(f"{g:x}" for g in groups[best_start + best_len :])
    return f"{left}::{right}"


def _is_strict_ipv4_labels(labels: list[str]) -> bool:
    if len(labels) != 4:
        return False
    for lbl in labels:
        if not lbl or not lbl.isascii() or not lbl.isdigit():
            return False
        if len(lbl) > 1 and lbl[0] == "0":
            return False
        if int(lbl) > 255:
            return False
    return True


def _is_numeric_last_label(label: str) -> bool:
    if not label:
        return False
    if label.isascii() and label.isdigit():
        return True
    return bool(_NUMERIC_HEX_LABEL_RE.match(label))


def _normalize_hostname(raw_host: str, *, allow_percent_decode: bool, allow_trailing_dot: bool) -> tuple[str, bool] | None:
    """Validate and normalize an ASCII hostname or dotted-decimal IPv4.

    Returns (normalized_host, is_ipv4) or None if invalid.
    """
    if not raw_host:
        return None
    if allow_percent_decode:
        decoded = _percent_decode_ascii(raw_host)
        if decoded is None:
            return None
    else:
        if "%" in raw_host or not raw_host.isascii():
            return None
        decoded = raw_host

    for ch in decoded:
        code = ord(ch)
        if code <= 0x1F or code >= 0x7F or ch in _WHATWG_FORBIDDEN_HOST_CHARS:
            return None

    host = decoded.lower()
    if host.endswith("."):
        if not allow_trailing_dot:
            return None
        host = host[:-1]
    if not host:
        return None

    labels = host.split(".")
    if any(not lbl for lbl in labels):
        return None

    if _is_numeric_last_label(labels[-1]):
        if not _is_strict_ipv4_labels(labels):
            return None
        return host, True
    return host, False


def _parse_http_authority(rest: str, scheme: str) -> tuple[str, int, bool] | None:
    """Parse http(s) authority after 'scheme:'.

    Returns (normalized_host, effective_port, has_explicit_port) or None if invalid.
    """
    if not rest.startswith("//"):
        return None
    after = rest[2:]
    cut = len(after)
    for sep in ("/", "?", "#"):
        idx = after.find(sep)
        if idx != -1 and idx < cut:
            cut = idx
    authority = after[:cut]
    if not authority or "@" in authority:
        return None

    default_port = 443 if scheme == "https" else 80
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            return None
        raw_ipv6 = authority[1:close_idx]
        if not raw_ipv6 or "%" in raw_ipv6 or not raw_ipv6.isascii():
            return None
        try:
            addr = ipaddress.IPv6Address(raw_ipv6)
        except ValueError:
            return None
        norm_host = f"[{_format_ipv6_whatwg(addr)}]"
        tail = authority[close_idx + 1 :]
        if not tail:
            return norm_host, default_port, False
        if not tail.startswith(":"):
            return None
        port = _parse_port(tail[1:])
        if port is None:
            return None
        return norm_host, port, True

    if ":" in authority:
        raw_host, raw_port = authority.rsplit(":", 1)
        if ":" in raw_host:
            return None
        port = _parse_port(raw_port)
        if port is None:
            return None
        has_explicit_port = True
    else:
        raw_host = authority
        port = default_port
        has_explicit_port = False

    norm = _normalize_hostname(raw_host, allow_percent_decode=True, allow_trailing_dot=True)
    if norm is None:
        return None
    return norm[0], port, has_explicit_port


def _parse_data_media_type(rest: str) -> str | None:
    """Validate data: URL structure (',' before any '#') and return lowercase RFC 9110 type/subtype."""
    comma_idx = rest.find(",")
    if comma_idx == -1:
        return None
    hash_idx = rest.find("#")
    if hash_idx != -1 and hash_idx < comma_idx:
        return None
    header = rest[:comma_idx]
    semi_idx = header.find(";")
    media_type = header if semi_idx == -1 else header[:semi_idx]
    if not _RFC9110_MEDIA_TYPE_RE.match(media_type):
        return None
    return media_type.lower()


def _validate_media_type_token(raw: Any) -> str:
    if not isinstance(raw, str) or not _RFC9110_MEDIA_TYPE_RE.match(raw):
        raise ValueError(f"Invalid media type token for allowedMediaDataTypes: {raw!r}")
    return raw.lower()


def _validate_allow_relative(contexts: Iterable[str] | None) -> frozenset[str]:
    if not contexts:
        return frozenset()
    out: set[str] = set()
    for ctx in contexts:
        if ctx not in {"media", "navigation"}:
            raise ValueError(
                f"Invalid allowRelative context {ctx!r}; only 'media' and 'navigation' are permitted."
            )
        out.add(ctx)
    return frozenset(out)


def _validate_context_set(contexts: Iterable[str] | None, *, label: str) -> frozenset[str]:
    if not contexts:
        return frozenset()
    out: set[str] = set()
    for ctx in contexts:
        if ctx not in VALID_URL_CONTEXTS:
            raise ValueError(f"Invalid {label} context {ctx!r}; expected one of media, navigation, embed.")
        out.add(ctx)
    return frozenset(out)


@dataclass(frozen=True)
class _HostEntry:
    kind: str  # "exact" | "wildcard" | "ipv6"
    host: str  # normalized lowercase host, wildcard suffix (e.g. "example.com"), or "[::1]"
    port: int | None


def parse_allowlist_entry(raw_entry: str) -> _HostEntry:
    """Validate and compile a single AllowlistUrlSecurityPolicy host entry."""
    if not isinstance(raw_entry, str) or not raw_entry:
        raise ValueError(f"Invalid allowlist entry: {raw_entry!r}")
    if has_unsafe_url_chars(raw_entry) or not raw_entry.isascii():
        raise ValueError(f"Allowlist entry must be ASCII without controls/whitespace: {raw_entry!r}")
    if "%" in raw_entry or "@" in raw_entry or "/" in raw_entry or "?" in raw_entry or "#" in raw_entry:
        raise ValueError(f"Invalid allowlist entry: {raw_entry!r}")

    if raw_entry.startswith("["):
        close_idx = raw_entry.find("]")
        if close_idx == -1:
            raise ValueError(f"Malformed IPv6 allowlist entry: {raw_entry!r}")
        raw_ipv6 = raw_entry[1:close_idx]
        if not raw_ipv6 or "%" in raw_ipv6:
            raise ValueError(f"Malformed IPv6 allowlist entry: {raw_entry!r}")
        try:
            addr = ipaddress.IPv6Address(raw_ipv6)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv6 allowlist entry: {raw_entry!r}") from exc
        norm_ipv6 = f"[{_format_ipv6_whatwg(addr)}]"
        tail = raw_entry[close_idx + 1 :]
        port: int | None = None
        if tail:
            if not tail.startswith(":"):
                raise ValueError(f"Invalid IPv6 allowlist entry suffix: {raw_entry!r}")
            port = _parse_port(tail[1:])
            if port is None:
                raise ValueError(f"Invalid port in allowlist entry: {raw_entry!r}")
        return _HostEntry(kind="ipv6", host=norm_ipv6, port=port)

    port = None
    host_part = raw_entry
    if ":" in raw_entry:
        host_part, raw_port = raw_entry.rsplit(":", 1)
        if ":" in host_part:
            raise ValueError(f"Invalid allowlist entry (unbracketed IPv6 or extra colon): {raw_entry!r}")
        port = _parse_port(raw_port)
        if port is None:
            raise ValueError(f"Invalid port in allowlist entry: {raw_entry!r}")

    if host_part.startswith("*."):
        suffix_raw = host_part[2:]
        if "*" in suffix_raw or suffix_raw.startswith("[") or suffix_raw.endswith("]"):
            raise ValueError(f"Invalid wildcard allowlist entry: {raw_entry!r}")
        norm = _normalize_hostname(suffix_raw, allow_percent_decode=False, allow_trailing_dot=False)
        if norm is None:
            raise ValueError(f"Invalid wildcard allowlist entry: {raw_entry!r}")
        norm_suffix, is_ipv4 = norm
        if is_ipv4 or len(norm_suffix.split(".")) < 2:
            raise ValueError(f"Wildcard allowlist entry requires at least two DNS labels: {raw_entry!r}")
        return _HostEntry(kind="wildcard", host=norm_suffix, port=port)

    if "*" in host_part:
        raise ValueError(f"Bare or mid-label wildcard disallowed in allowlist entry: {raw_entry!r}")

    norm = _normalize_hostname(host_part, allow_percent_decode=False, allow_trailing_dot=False)
    if norm is None:
        raise ValueError(f"Invalid hostname allowlist entry: {raw_entry!r}")
    return _HostEntry(kind="exact", host=norm[0], port=port)


def _entry_matches(entry: _HostEntry, host: str, effective_port: int) -> bool:
    if entry.port is not None and entry.port != effective_port:
        return False
    if entry.kind in {"exact", "ipv6"}:
        return host == entry.host
    # wildcard: matches subdomains at any depth, NOT the suffix itself
    return host.endswith("." + entry.host) and len(host) > len(entry.host) + 1


def check_baseline_url(
    raw_url: str,
    context: str,
    *,
    allowed_media_data_types: frozenset[str] = frozenset(),
    allow_relative: frozenset[str] = frozenset(),
    require_leading_slash_relative: bool = False,
    enforce_length_bounds: bool = False,
) -> tuple[bool, str | None, dict[str, Any] | None]:
    """Run the official A2UI URL Security Policy baseline check.

    Returns (ok, reason, parsed_info) where parsed_info describes the scheme/host/port.
    """
    if context not in VALID_URL_CONTEXTS:
        return False, f"Unknown URL context: {context!r}.", None
    if not isinstance(raw_url, str) or not raw_url:
        return False, "URL must be a non-empty string.", None
    if enforce_length_bounds:
        if len(raw_url) > DEFAULT_MAX_NON_DATA_URL_LEN:
            if len(raw_url) > DEFAULT_MAX_DATA_MEDIA_URL_LEN:
                return False, f"URL exceeds maximum length ({DEFAULT_MAX_DATA_MEDIA_URL_LEN} chars).", None
            if raw_url[:5].lower() != "data:":
                return False, f"URL exceeds maximum length ({DEFAULT_MAX_NON_DATA_URL_LEN} chars).", None
    if has_unsafe_url_chars(raw_url):
        return False, "URL contains disallowed control, whitespace, format, or backslash characters.", None
    if raw_url.startswith("//"):
        return False, "Protocol-relative URLs (//host) are disallowed.", None

    scheme_match = _SCHEME_RE.match(raw_url)
    if not scheme_match:
        # Relative URL
        if context == "media":
            if require_leading_slash_relative and not raw_url.startswith("/"):
                return False, "Media URL must use http:, https:, data:, or a single-slash relative path (/...).", None
            return True, None, {"kind": "relative", "scheme": None}
        if context == "navigation" and "navigation" in allow_relative:
            return True, None, {"kind": "relative", "scheme": None}
        return False, f"Relative URLs are disallowed in '{context}' context.", None

    scheme = scheme_match.group(1).lower()
    rest = scheme_match.group(2)

    if scheme in {"http", "https"}:
        parsed_auth = _parse_http_authority(rest, scheme)
        if parsed_auth is None:
            return False, f"Malformed {scheme}: URL authority, host, userinfo, or port.", None
        host, port, has_explicit_port = parsed_auth
        return True, None, {
            "kind": "http",
            "scheme": scheme,
            "host": host,
            "port": port,
            "hasExplicitPort": has_explicit_port,
        }

    if scheme == "data":
        if context != "media":
            return False, f"data: URLs are disallowed in '{context}' context.", None
        media_type = _parse_data_media_type(rest)
        if media_type is None:
            return False, "Malformed data: URL (requires RFC 9110 type/subtype and ',' before any '#').", None
        if media_type in allowed_media_data_types:
            return True, None, {"kind": "data", "scheme": "data", "mediaType": media_type}
        if media_type == "image/svg+xml":
            return False, "data:image/svg+xml is blocked by baseline policy unless opted in.", None
        major = media_type.split("/", 1)[0]
        if major in {"image", "audio", "video"}:
            return True, None, {"kind": "data", "scheme": "data", "mediaType": media_type}
        return False, f"Disallowed data: media type '{media_type}'.", None

    if scheme in {"mailto", "tel"}:
        if context != "navigation":
            return False, f"{scheme}: URLs are only allowed in 'navigation' context.", None
        return True, None, {"kind": scheme, "scheme": scheme}

    return False, f"Disallowed URL scheme '{scheme}:' in '{context}' context.", None


class UrlSecurityPolicy:
    """Base contract for A2UI URL security policies."""

    allowed_media_data_types: frozenset[str] = frozenset()
    allow_relative: frozenset[str] = frozenset()

    def sanitize(self, url: str, context: str) -> str | None:  # pragma: no cover
        raise NotImplementedError


class PermissiveUrlSecurityPolicy(UrlSecurityPolicy):
    """Default A2UI policy allowing every URL permitted by the built-in baseline."""

    def __init__(
        self,
        *,
        allowed_media_data_types: Iterable[str] | None = None,
        allow_relative: Iterable[str] | None = None,
    ) -> None:
        self.allowed_media_data_types = frozenset(
            _validate_media_type_token(t) for t in (allowed_media_data_types or ())
        )
        self.allow_relative = _validate_allow_relative(allow_relative)

    def sanitize(self, url: str, context: str) -> str | None:
        ok, _reason, _info = check_baseline_url(
            url,
            context,
            allowed_media_data_types=self.allowed_media_data_types,
            allow_relative=self.allow_relative,
        )
        return url if ok else None


class AllowlistUrlSecurityPolicy(UrlSecurityPolicy):
    """Host-allowlist A2UI URL security policy (HTTPS-only and fail-closed by default)."""

    def __init__(
        self,
        *,
        media: Iterable[str] | None = None,
        navigation: Iterable[str] | None = None,
        embed: Iterable[str] | None = None,
        allow_http: Iterable[str] | None = None,
        allow_relative: Iterable[str] | None = None,
        allowed_media_data_types: Iterable[str] | None = None,
        rewrite: dict[str, Callable[[str], str | None]] | None = None,
    ) -> None:
        self.allowed_media_data_types = frozenset(
            _validate_media_type_token(t) for t in (allowed_media_data_types or ())
        )
        self.allow_relative = _validate_allow_relative(allow_relative)
        self.allow_http = _validate_context_set(allow_http, label="allowHttp")
        self._entries: dict[str, tuple[_HostEntry, ...]] = {
            "media": tuple(parse_allowlist_entry(e) for e in (media or ())),
            "navigation": tuple(parse_allowlist_entry(e) for e in (navigation or ())),
            "embed": tuple(parse_allowlist_entry(e) for e in (embed or ())),
        }
        self._rewrite: dict[str, Callable[[str], str | None]] = {}
        if rewrite:
            for ctx, fn in rewrite.items():
                if ctx not in VALID_URL_CONTEXTS:
                    raise ValueError(f"Invalid rewrite context: {ctx!r}")
                self._rewrite[ctx] = fn

    def sanitize(self, url: str, context: str) -> str | None:
        ok, _reason, info = check_baseline_url(
            url,
            context,
            allowed_media_data_types=self.allowed_media_data_types,
            allow_relative=self.allow_relative,
        )
        if not ok or info is None:
            return None

        kind = info["kind"]
        if kind == "relative":
            if context not in self.allow_relative:
                return None
        elif kind == "http":
            scheme = info["scheme"]
            if scheme == "http" and context not in self.allow_http:
                return None
            entries = self._entries.get(context, ())
            if not any(_entry_matches(entry, info["host"], info["port"]) for entry in entries):
                return None
        # data:, mailto:, tel: have no host and already passed baseline for their context

        rewriter = self._rewrite.get(context)
        if rewriter is not None:
            try:
                rewritten = rewriter(url)
            except Exception:
                return None
            if not isinstance(rewritten, str) or not rewritten:
                return None
            return rewritten
        return url


def apply_url_security_policy(
    url: str,
    context: str,
    policy: UrlSecurityPolicy | None = None,
) -> str | None:
    """Central enforcement wrapper: baseline -> policy -> baseline on rewritten URL."""
    active_policy = policy if policy is not None else PermissiveUrlSecurityPolicy()
    allowed_types = frozenset(
        _validate_media_type_token(t)
        for t in getattr(active_policy, "allowed_media_data_types", ())
    )
    allow_rel = _validate_allow_relative(getattr(active_policy, "allow_relative", ()))

    ok, _reason, _info = check_baseline_url(
        url,
        context,
        allowed_media_data_types=allowed_types,
        allow_relative=allow_rel,
    )
    if not ok:
        return None

    try:
        result = active_policy.sanitize(url, context)
    except Exception:
        return None
    if not isinstance(result, str) or not result:
        return None

    if result != url:
        ok2, _reason2, _info2 = check_baseline_url(
            result,
            context,
            allowed_media_data_types=allowed_types,
            allow_relative=allow_rel,
        )
        if not ok2:
            return None
    return result


def redact_url(raw_url: str) -> str:
    """Redact a URL for safe URL_BLOCKED logging per official A2UI URL Security Policy."""
    if not isinstance(raw_url, str) or not raw_url:
        return "relative"
    if raw_url.startswith("//"):
        return "relative"
    scheme_match = _SCHEME_RE.match(raw_url)
    if not scheme_match:
        return "relative"

    scheme = scheme_match.group(1).lower()
    rest = scheme_match.group(2)

    if scheme in {"http", "https"}:
        if has_unsafe_url_chars(raw_url):
            return f"{scheme}:"
        parsed = _parse_http_authority(rest, scheme)
        if parsed is None:
            return f"{scheme}:"
        host, port, has_explicit_port = parsed
        default_port = 443 if scheme == "https" else 80
        if has_explicit_port and port != default_port:
            return f"{scheme}://{host}:{port}"
        return f"{scheme}://{host}"

    if scheme == "data":
        if has_unsafe_url_chars(raw_url):
            return "data:"
        media_type = _parse_data_media_type(rest)
        if media_type is None:
            return "data:"
        return f"data:{media_type}"

    if scheme in _KNOWN_REDACT_SCHEMES:
        return f"{scheme}:"

    return "other:"
