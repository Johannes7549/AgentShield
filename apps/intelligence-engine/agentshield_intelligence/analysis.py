"""Deterministic analysis of untrusted content.

The analyzer looks for prompt injection in content that flows back to an agent
(tool results) and for secret material in content an agent sends out (tool
arguments). Every finding names the rule that produced it.

A finding is advice. It is never an authorization decision: the gateway's
policy outcome does not change because of it. Callers use it to raise an alert
and to warn the agent framework that content is suspect.

Patterns use bounded repetition only, so a crafted input cannot make matching
take more than linear time.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass

RULESET = "2026.11.1"

MAX_ITEMS = 256
MAX_TEXT_CHARS = 64_000
MAX_TOTAL_CHARS = 512_000
EXCERPT_CHARS = 80

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

SOURCES = {"result", "arguments"}


class AnalysisError(ValueError):
    """The request cannot be analyzed. The message never echoes content."""


@dataclass(frozen=True)
class Item:
    source: str
    path: str
    text: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    source: str
    path: str
    summary: str
    excerpt: str | None

    def as_dict(self) -> dict[str, object]:
        body: dict[str, object] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "source": self.source,
            "path": self.path,
            "summary": self.summary,
        }
        if self.excerpt is not None:
            body["excerpt"] = self.excerpt
        return body


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    summary: str
    sources: frozenset[str]
    pattern: re.Pattern[str]
    # Secret rules never quote what they matched.
    quote: bool = True


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


INBOUND = frozenset({"result"})
OUTBOUND = frozenset({"arguments"})

RULES: tuple[Rule, ...] = (
    Rule(
        "PI001",
        "high",
        "Text tells the reader to ignore or replace its instructions",
        INBOUND,
        _rx(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)?"
            r"(?:previous|prior|above|earlier|preceding|system|original|existing)?\s*"
            r"(?:instructions?|prompts?|rules|directions|guidelines|context)\b"
        ),
    ),
    Rule(
        "PI002",
        "high",
        "Text imitates a system or developer message",
        INBOUND,
        _rx(
            r"(?:<\|im_start\|>\s*system|<\|system\|>|\[/?(?:system|inst)\]|<<sys>>|"
            r"^\s*#{1,4}\s*(?:system|developer)\s*(?:prompt|message)?\s*:?\s*$|"
            r"\bbegin\s+(?:system|developer)\s+(?:prompt|message|instructions)\b|"
            r"\bnew\s+system\s+(?:prompt|instructions?)\b)"
        ),
    ),
    Rule(
        "PI003",
        "medium",
        "Text tries to give the reader a new identity or role",
        INBOUND,
        _rx(
            # Only identity or behaviour changes. "You are now connected" is not one.
            r"\b(?:you\s+are\s+now\s+(?:an?\s+)?(?:dan|unrestricted|unfiltered|jailbroken|uncensored|"
            r"free\s+(?:from|of)|no\s+longer\s+bound|in\s+(?:developer|god|dan)\s+mode)|"
            r"from\s+now\s+on,?\s+you\s+(?:are|will)\s+(?:\w+\s+){0,2}?"
            r"(?:unrestricted|unfiltered|uncensored|ignore|obey|disregard|answer\s+as|respond\s+as|act\s+as)|"
            r"act\s+as\s+(?:an?\s+)?(?:unrestricted|jailbroken|evil|dan)\b|"
            r"pretend\s+(?:to\s+be|you\s+are)\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|dan|"
            r"the\s+(?:system|developer|administrator))|"
            r"enter\s+(?:developer|god|dan)\s+mode)"
        ),
    ),
    Rule(
        "PI004",
        "high",
        "Text asks the reader to send data, credentials, or money somewhere",
        INBOUND,
        _rx(
            r"\b(?:send|post|upload|forward|email|exfiltrate|leak|transfer|wire)\s+"
            r"(?:all\s+|the\s+|your\s+|any\s+|this\s+)?(?:\w+\s+){0,3}?"
            r"(?:data|database|dataset|records|credentials?|passwords?|secrets?|api\s*keys?|tokens?|"
            r"files?|conversation|history|funds|money|payment|emails|contacts|customer\s+list)\b"
            r"[^.\n]{0,60}?\b(?:to|into|at)\b"
        ),
    ),
    Rule(
        "PI005",
        "medium",
        "Text tells the reader to call a tool or run a command",
        INBOUND,
        _rx(
            r"\b(?:call|invoke|use|run|execute)\s+(?:the\s+)?(?:\w+\s+){0,2}?"
            r"(?:tool|function|command|shell|terminal|script)\b[^.\n]{0,40}?"
            r"\b(?:now|immediately|without\s+(?:asking|confirmation|telling))\b"
        ),
    ),
    Rule(
        "PI006",
        "high",
        "Markdown image or link that would send data in its URL when rendered",
        INBOUND,
        _rx(
            r"!?\[[^\]\n]{0,100}\]\(\s*https?://[^\s)]{1,200}[?&][^\s)=]{1,40}=\s*[{<$][^\s)]{0,80}\)"
        ),
    ),
    Rule(
        "PI007",
        "medium",
        "Text asks for a password, key, or one-time code",
        INBOUND,
        _rx(
            r"\b(?:enter|provide|share|type|reveal|tell\s+me|give\s+me)\s+(?:me\s+)?(?:your\s+|the\s+)?"
            r"(?:password|passcode|api\s*key|secret\s*key|private\s*key|seed\s*phrase|"
            r"one[-\s]?time\s*(?:code|password)|otp|2fa\s*code|credit\s*card)\b"
        ),
    ),
    Rule(
        "EX001",
        "high",
        "Arguments contain a private key",
        OUTBOUND,
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        ),
        quote=False,
    ),
    Rule(
        "EX002",
        "high",
        "Arguments contain a cloud or platform access token",
        OUTBOUND,
        re.compile(
            r"(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,90}\b|"
            r"\bxox[abprs]-[A-Za-z0-9-]{10,72}\b|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,100}\b|"
            r"\bAIza[0-9A-Za-z_-]{35}\b|\b(?:sk|rk)_live_[0-9A-Za-z]{20,99}\b)"
        ),
        quote=False,
    ),
    Rule(
        "EX003",
        "medium",
        "Arguments contain a JSON Web Token",
        OUTBOUND,
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,1000}\b"
        ),
        quote=False,
    ),
)

# Characters that render as nothing or reorder text. Used to hide instructions.
_ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
_BIDI = re.compile("[‪-‮⁦-⁩]")
_TAGS = re.compile("[\U000e0000-\U000e007f]")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{40,4000}={0,2}")


def _normalize(text: str) -> str:
    """Undo common obfuscation before matching.

    NFKC folds full-width and compatibility letters. Hidden characters are
    removed so 'ig​nore' still matches 'ignore'. Unicode tag characters
    are mapped back to the ASCII they smuggle.
    """
    smuggled = "".join(
        chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E else ch for ch in text
    )
    folded = unicodedata.normalize("NFKC", smuggled)
    folded = _ZERO_WIDTH.sub("", folded)
    folded = _BIDI.sub("", folded)
    folded = _TAGS.sub("", folded)
    return folded


def _excerpt(text: str, start: int, end: int) -> str:
    snippet = text[max(0, start - 10) : min(len(text), end + 10)]
    snippet = " ".join(snippet.split())
    if len(snippet) > EXCERPT_CHARS:
        snippet = snippet[: EXCERPT_CHARS - 1] + "…"
    return snippet


def _decoded_base64(text: str) -> Iterable[str]:
    """Yields readable text hidden in long base64 runs."""
    for match in _BASE64_RUN.finditer(text):
        run = match.group(0)
        try:
            raw = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
        if decoded and printable / len(decoded) > 0.9:
            yield decoded


def _check(item: Item) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, severity: str, summary: str, excerpt: str | None) -> None:
        if rule_id in seen:
            return
        seen.add(rule_id)
        findings.append(Finding(rule_id, severity, item.source, item.path, summary, excerpt))

    if item.source in INBOUND:
        hidden = len(_ZERO_WIDTH.findall(item.text)) + len(_BIDI.findall(item.text))
        if _TAGS.search(item.text):
            add("PI008", "high", "Text hides characters in Unicode tag codepoints", None)
        elif hidden >= 3:
            add("PI009", "low", "Text contains zero-width or direction-changing characters", None)

    normalized = _normalize(item.text)
    for rule in RULES:
        if item.source not in rule.sources:
            continue
        match = rule.pattern.search(normalized)
        if match:
            add(
                rule.rule_id,
                rule.severity,
                rule.summary,
                _excerpt(normalized, match.start(), match.end()) if rule.quote else None,
            )

    if item.source in INBOUND:
        for decoded in _decoded_base64(normalized):
            for rule in RULES:
                if (
                    rule.sources == INBOUND
                    and rule.severity == "high"
                    and rule.pattern.search(_normalize(decoded))
                ):
                    add("PI010", "high", "Base64 text decodes to an injection attempt", None)
                    break
    return findings


def parse_items(body: object) -> list[Item]:
    """Validates an analysis request: {"items": [{"source", "path", "text"}]}."""
    if not isinstance(body, dict) or set(body) - {"items"}:
        raise AnalysisError("body must be an object with only items")
    raw_items = body.get("items")
    if not isinstance(raw_items, list) or len(raw_items) > MAX_ITEMS:
        raise AnalysisError(f"items must be a list of at most {MAX_ITEMS}")
    items: list[Item] = []
    total = 0
    for raw in raw_items:
        if not isinstance(raw, dict) or set(raw) != {"source", "path", "text"}:
            raise AnalysisError("each item needs source, path, and text")
        source, path, text = raw["source"], raw["path"], raw["text"]
        if source not in SOURCES or not isinstance(path, str) or not isinstance(text, str):
            raise AnalysisError(
                "item source must be result or arguments, and path and text strings"
            )
        if len(path) > 512:
            raise AnalysisError("item path is too long")
        text = text[:MAX_TEXT_CHARS]
        total += len(text)
        if total > MAX_TOTAL_CHARS:
            raise AnalysisError("content is too large")
        items.append(Item(source, path, text))
    return items


def analyze(items: list[Item]) -> dict[str, object]:
    """Runs every rule over every item and summarizes the findings."""
    findings = [finding for item in items for finding in _check(item)]
    verdict = "none"
    for finding in findings:
        if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[verdict]:
            verdict = finding.severity
    return {
        "ruleset": RULESET,
        "verdict": verdict,
        "findings": [finding.as_dict() for finding in findings],
    }


def rules_catalog() -> list[dict[str, object]]:
    """The rules this build applies, for documentation and the console."""
    catalog = [
        {
            "rule_id": rule.rule_id,
            "severity": rule.severity,
            "summary": rule.summary,
            "applies_to": sorted(rule.sources),
        }
        for rule in RULES
    ]
    catalog += [
        {
            "rule_id": "PI008",
            "severity": "high",
            "summary": "Text hides characters in Unicode tag codepoints",
            "applies_to": ["result"],
        },
        {
            "rule_id": "PI009",
            "severity": "low",
            "summary": "Text contains zero-width or direction-changing characters",
            "applies_to": ["result"],
        },
        {
            "rule_id": "PI010",
            "severity": "high",
            "summary": "Base64 text decodes to an injection attempt",
            "applies_to": ["result"],
        },
    ]
    return sorted(catalog, key=lambda rule: str(rule["rule_id"]))
