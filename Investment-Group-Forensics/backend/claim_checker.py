"""Suspicious Investment Claim Checker for Investment Group Forensics.

Takes parsed WhatsApp/Telegram chat records (matching the output format of
`chat_parser.py`: `list[dict]` with keys `"timestamp"`, `"sender"`, and
`"message"`) or webpage text blocks and uses rule-based regular expressions
with sentence- and paragraph-level context analysis to flag suspicious claims
such as guaranteed returns, risk-free pitches, unrealistic short-term profits,
and urgency/pressure tactics.

Context exclusions (disclaimers, warnings, negations, skeptical questions, and
quoted attributions/testimonials) are strictly scoped to the individual
sentence or quoted span so they can never suppress unrelated suspicious
investment claims elsewhere in the same paragraph or webpage.

Duplicate-claim categories within a record are counted once (with
case-insensitive phrase deduplication and at most one combo bonus) so repeated
claims cannot artificially inflate risk scores.

No external APIs or third-party packages are required. Pandas DataFrames are
also supported via duck typing (`.to_dict(orient="records")`).

Run directly (`python3 backend/claim_checker.py`) to run the built-in tests on
a fictional Investment Group Forensics dataset and print a readable summary.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
import re
from typing import Any


@dataclass(frozen=True)
class ClaimRule:
    """A single rule-based detector for suspicious investment language."""

    category: str
    weight: int
    reason: str
    patterns: tuple[re.Pattern[str], ...]


def _compile_patterns(*raw_patterns: str) -> tuple[re.Pattern[str], ...]:
    """Compile case-insensitive regular expressions for a rule."""
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in raw_patterns)


# ---------------------------------------------------------------------------
# Rule definitions (keyword and regex matching — no external APIs)
# ---------------------------------------------------------------------------

CLAIM_RULES: tuple[ClaimRule, ...] = (
    ClaimRule(
        category="guaranteed_returns",
        weight=3,
        reason="Promises guaranteed or assured investment returns, which regulated markets cannot guarantee.",
        patterns=_compile_patterns(
            r"\bguaranteed?\s+(?:(?:\+?\d+(?:\.\d+)?\s*%|\w+)\s+){0,2}(?:return|profit|payout|income|gain|roi)s?\b",
            r"\b(?:we\s+)?guarantee\s+(?:(?:\+?\d+(?:\.\d+)?\s*%|\w+)\s+){0,3}(?:return|profit|payout|income|gain|roi)s?\b",
            r"\bassured\s+(?:(?:\+?\d+(?:\.\d+)?\s*%|\w+)\s+){0,2}(?:return|profit|payout|income|gain|roi)s?\b",
            r"\b(?:returns?|profits?|payouts?|income|gains?)\s+(?:is|are)\s+(?:fully\s+|100\s*%\s*)?(?:guaranteed|assured)\b",
            r"\b100\s*%\s*(?:guaranteed?|assured|sure\s*shot)\b",
        ),
    ),
    ClaimRule(
        category="risk_free_investment",
        weight=3,
        reason="Claims an investment is risk-free or has zero risk, hiding real market downside.",
        patterns=_compile_patterns(
            r"\brisk[\s-]?free\b",
            r"\bzero[\s-]?risk\b",
            r"\bno[\s-]?risk\b",
            r"\b100\s*%\s*safe\s+(?:investment|return|profit|trading|capital)\b",
            r"\bzero\s+chance\s+of\s+loss\b",
            r"\bcapital\s+(?:is\s+)?100\s*%\s*(?:safe|protected|guaranteed?)\b",
        ),
    ),
    ClaimRule(
        category="double_your_money",
        weight=3,
        reason="Promises to multiply or double money rapidly, a common hallmark of investment scams.",
        patterns=_compile_patterns(
            r"\bdouble\s+(?:your|the)\s+(?:money|investment|capital|deposit|funds|portfolio)\b",
            r"\btriple\s+(?:your|the)\s+(?:money|investment|capital|deposit|funds|portfolio)\b",
            r"\b(?:money|investment|profit|capital|deposit)s?\s+(?:will\s+)?doubl(?:e|ed)\b",
            r"\b(?:2|3|4|5|10)x\s+(?:your\s+)?(?:money|return|investment|capital|profit)s?\b",
            r"\bmake\s+(?:2|3|4|5|10)x\b",
        ),
    ),
    ClaimRule(
        category="fixed_periodic_profit",
        weight=2,
        reason="Promises fixed or assured daily/weekly/monthly profits regardless of market conditions.",
        patterns=_compile_patterns(
            r"\bfixed\s+(?:daily|weekly|monthly)\s+(?:return|profit|payout|income|gain|interest)s?\b",
            r"\b(?:guaranteed?|assured)\s+(?:daily|weekly|monthly)\s+(?:return|profit|payout|income|gain)s?\b",
            r"\bsteady\s+\d+(?:\.\d+)?\s*%\s*(?:every\s+|per\s+)?(?:day|daily|week|weekly|month|monthly)\b",
            r"\b(?:return|profit|payout|income)s?\s+(?:every|each)\s+(?:day|week|month)\s+guaranteed?\b",
        ),
    ),
    ClaimRule(
        category="unrealistic_profit_percentage",
        weight=2,
        reason="Quotes unusually high profit/return percentage claims.",
        patterns=_compile_patterns(
            r"\+?\b(?:[3-9]\d|\d{3,})(?:\.\d+)?\s*%\s*(?:profit|return|roi|gain|payout|yield|upside)s?\b",
            r"\b(?:earn|get|make|target|profit|return|roi|gain|payout|yield)s?\s*(?:of\s+|up\s+to\s+|at\s+least\s+|[:\-]\s*)?\+?(?:[3-9]\d|\d{3,})(?:\.\d+)?\s*%",
        ),
    ),
    ClaimRule(
        category="urgency_tactic",
        weight=1,
        reason="Uses urgency or scarcity language to pressure people into acting quickly without verification.",
        patterns=_compile_patterns(
            r"\blimited\s+(?:seats?|spots?|slots?|offer|time)(?:\s+(?:available|left|remaining|only|opportunity|offer))?\b",
            r"\bonly\s+\d+\s+(?:seats?|spots?|slots?)\s+(?:left|remaining)\b",
            r"\b(?:seats?|spots?|slots?)\s+(?:are\s+)?filling\s+fast\b",
            r"\bact\s+(?:now|fast|immediately|before)\b",
            r"\boffer\s+(?:expires|ends|closes)\s+(?:today|tonight|soon|now)\b",
            r"\b(?:expires?|ends?|closes?)\s+(?:today|tonight)\b",
            r"\blast\s+(?:chance|call)(?:\s+to\s+(?:invest|join|book|enter|register))?\b",
            r"\bfinal\s+call\b",
            r"\bhurry\s*(?:up|now)?\b",
            r"\bdo\s*not\s+miss\b|\bdon't\s+miss\b",
            r"\bnow\s+or\s+never\b",
        ),
    ),
)

# Generic calls to action that must NOT independently trigger urgency findings or raise severity.
GENERIC_CTA_RE = re.compile(
    r"^\s*(?:join\s+(?:now|today|us|free)|click\s+here|learn\s+more|sign\s+up(?:\s+now)?|"
    r"register\s+now|get\s+started|read\s+more|view\s+details|apply\s+now|buy\s+now|start\s+now)"
    r"[\s!.»→]*$",
    re.IGNORECASE,
)

_EXPLICIT_SCARCITY_RE = re.compile(
    r"\b(?:"
    r"limited\s+(?:slots?|seats?|spots?|time\s+(?:opportunity|offer|deal|window)|access)|"
    r"only\s+\d+\s+(?:slots?|seats?|spots?)\s+(?:left|remaining)|"
    r"(?:slots?|seats?|spots?)\s+(?:are\s+)?filling\s+fast|"
    r"last\s+(?:chance|call)\s+to\s+(?:invest|join|register|enter)"
    r")\b",
    re.IGNORECASE,
)

_NON_INVESTMENT_EVENT_RE = re.compile(
    r"\b(?:webinar|workshop|seminar|meetup|livestream|q&a|conference)\b",
    re.IGNORECASE,
)

_INVESTMENT_PRESSURE_CONTEXT_RE = re.compile(
    r"\b(?:invest\w*|opportunity|return\w*|profit\w*|payout\w*|capital|fund\w*|trading|crypto|vip|scheme|pool|deposit)\b",
    re.IGNORECASE,
)

_STRONG_DEADLINE_FOMO_RE = re.compile(
    r"\b(?:"
    r"before\s+(?:this|the)\s+opportunity\s+(?:disappears|ends|closes)|"
    r"before\s+it(?:'s|\s+is)\s+too\s+late|"
    r"now\s+or\s+never|"
    r"don['’]?t\s+miss\s+out|do\s+not\s+miss\s+out|"
    r"last\s+chance|final\s+call|"
    r"act\s+immediately"
    r")\b",
    re.IGNORECASE,
)


def is_generic_cta_only(text: str) -> bool:
    """Return True if text is solely a generic CTA button/link label (e.g. 'JOIN NOW')."""
    if not isinstance(text, str):
        return False
    return bool(GENERIC_CTA_RE.match(text.strip()))


def classify_urgency_severity(
    segments: list[str] | str,
    *,
    has_other_claims: bool = False,
) -> tuple[str, int]:
    """Classify urgency/scarcity severity and claim-detector weight from non-CTA evidence.

    Distinctions:
    - Generic CTAs only (e.g. "JOIN NOW", "Click here") -> ("None", 0)
    - Mild promotional urgency (e.g. webinar seat notice) -> ("Low", 1)
    - Explicit investment scarcity or time pressure (e.g. "Limited slots available",
      "Limited time opportunity") -> ("Medium", 2)
    - Strong deadline/FOMO pressure combined with explicit scarcity and repeated
      high-pressure investment tactics (3+ distinct high-pressure signals or
      paired with return/risk claims and deadline threats) -> ("High", 3)
    """
    if isinstance(segments, str):
        segment_list = [s.strip() for s in _split_context_segments(segments) if s.strip()]
    else:
        segment_list = [s.strip() for s in segments if isinstance(s, str) and s.strip()]

    meaningful = [s for s in segment_list if not is_generic_cta_only(s)]
    if not meaningful:
        return "None", 0

    joined = "\n".join(meaningful)
    has_event_only_context = (
        bool(_NON_INVESTMENT_EVENT_RE.search(joined))
        and not bool(_INVESTMENT_PRESSURE_CONTEXT_RE.search(joined))
    )
    has_explicit_scarcity = bool(_EXPLICIT_SCARCITY_RE.search(joined)) and not has_event_only_context
    has_invest_context = bool(_INVESTMENT_PRESSURE_CONTEXT_RE.search(joined)) or (
        bool(re.search(r"\b(?:slots?|limited\s+time)\b", joined, re.IGNORECASE)) and not has_event_only_context
    )
    fomo_hits = sum(1 for s in meaningful if _STRONG_DEADLINE_FOMO_RE.search(s))
    scarcity_hits = sum(1 for s in meaningful if _EXPLICIT_SCARCITY_RE.search(s) and not _NON_INVESTMENT_EVENT_RE.search(s))

    if has_explicit_scarcity and has_invest_context:
        if (fomo_hits >= 2) or (fomo_hits >= 1 and scarcity_hits >= 2 and has_other_claims):
            return "High", 3
        return "Medium", 2

    if fomo_hits >= 2 and has_invest_context:
        return "Medium", 2

    return "Low", 1

_RULES_BY_CATEGORY: dict[str, ClaimRule] = {rule.category: rule for rule in CLAIM_RULES}

# Regex helpers for detecting high returns promised within unrealistic short timeframes.
_PERCENT_RE = re.compile(r"\+?\b(?P<pct>\d+(?:\.\d+)?)\s*%")
_RETURN_CONTEXT_RE = re.compile(
    r"\b(?:profit|return|roi|gain|payout|yield|earn|make|target|bonus|upside|double|triple|multiply)\w*\b",
    re.IGNORECASE,
)
_TIMEFRAME_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    # (tier_name, regex, minimum percentage considered unrealistic for this timeframe)
    (
        "ultra_short",
        re.compile(
            r"\b(?:overnight|same\s+day|today|tonight|within\s+(?:an?\s+)?hour|"
            r"(?:in|within)\s+(?:[1-9]|[1-6]\d|7[0-2])\s*(?:hr|hrs|hour|hours)|"
            r"(?:in|within)\s+[1-3]\s*(?:day|days)|daily|per\s+day|every\s+day)\b",
            re.IGNORECASE,
        ),
        10.0,
    ),
    (
        "short",
        re.compile(
            r"\b(?:(?:in|within)\s+(?:[4-9]|1[0-4])\s*(?:day|days)|"
            r"(?:in|within)\s+(?:a|1|2)\s*(?:week|weeks)|weekly|per\s+week|every\s+week)\b",
            re.IGNORECASE,
        ),
        15.0,
    ),
    (
        "monthly",
        re.compile(
            r"\b(?:(?:in|within)\s+(?:1[5-9]|2\d|3[01])\s*(?:day|days)|"
            r"(?:in|within)\s+(?:a|1)\s*month|monthly|per\s+month|every\s+month)\b",
            re.IGNORECASE,
        ),
        25.0,
    ),
)

# ---------------------------------------------------------------------------
# Sentence / paragraph-level context exclusion patterns
# ---------------------------------------------------------------------------

_WARNING_RE = re.compile(
    r"\b(?:(?:never|don['’]?t|do not)\s+(?:trust|believe|fall for)|beware of)\s+"
    r"(?:(?:any|anyone|these|those|the|a|an|who|of|promis\w+)\s+){0,4}"
    r"(?:guaranteed|assured|risk[\s-]?free|zero[\s-]?risk)"
    r"(?:\s+(?:returns?|profits?|schemes?|tips?|offers?))?",
    re.IGNORECASE,
)

_DISCLAIMER_RE = re.compile(
    r"\b(?:disclaimer\s*:|"
    r"subject\s+to\s+market\s+risks?|"
    r"past\s+performance\s+(?:is\s+not|does\s+not|may\s+not)\s+(?:guarantee|indicate|ensure)|"
    r"not\s+(?:a\s+)?(?:financial|investment)\s+advice|"
    r"for\s+(?:educational|informational)\s+purposes?\s+only|"
    r"no\s+guarantee\s+of\s+(?:returns?|profits?|results?)|"
    r"(?:can|could|may)\s+not\s+guarantee|"
    r"cannot\s+guarantee|"
    r"does\s+not\s+guarantee|"
    r"do\s+not\s+guarantee)\b",
    re.IGNORECASE,
)

_QUESTION_RE = re.compile(
    r"^\s*(?:is|are|am|do|does|did|can|could|would|will|should|has|have|"
    r"what|which|who|why|how)\b",
    re.IGNORECASE,
)

_SKEPTICISM_RE = re.compile(
    r"\b(?:scam|legit|legitimate|verify|verified|verify this|really|true|"
    r"truth|skeptic|suspicious|beware|warning|fake|questionable)\b",
    re.IGNORECASE,
)

_NEGATION_RE = re.compile(
    r"\b(?:not|never|no)\s+(?:a\s+)?(?:risk[\s-]?free|guaranteed?|assured|safe)"
    r"|(?:isn['’]?t|aren['’]?t|doesn['’]?t|won['’]?t)\s+(?:risk[\s-]?free|guaranteed?|assured|safe)",
    re.IGNORECASE,
)

# Match genuine quoted spans only — never apostrophes inside contractions (don't, it's, sir's).
_QUOTED_SPAN_RE = re.compile(
    r"(?<!\w)(?:[\"“][^\"”]+[\"”]|['‘][^'’]{4,}['’])(?!\w)"
)

_QUOTED_ATTRIBUTION_RE = re.compile(
    r"\b(?:claims?|claimed|says?|said|reported|rumor|rumour|alleged|allegedly|"
    r"according\s+to|testimonial|review|member\s+quote|customer\s+quote|"
    r"fictional|fabricated|synthetic|illustrative|demo|he|she|they|someone)\b",
    re.IGNORECASE,
)

# Explicit fictional/demo/test disclaimer statements scoped strictly to their own sentence.
_FICTIONAL_DISCLAIMER_RE = re.compile(
    r"\b(?:"
    r"fictional\s+(?:test|demo|demonstration|sample|example)\s+(?:page|site|website|content|data|scenario)|"
    r"no\s+real\s+(?:investments?|financial\s+services?|funds?|money|accounts?|returns?|offers?)|"
    r"(?:all|these|the)\s+(?:investment\s+)?claims?(?:\s+and\s+testimonials?)?\s+(?:are|is)\s+(?:fictional|fabricated|fake|synthetic|invented|made[\s-]?up)|"
    r"(?:all|these|the)\s+testimonials?\s+(?:are|is)\s+(?:fictional|fabricated|fake|synthetic|invented|made[\s-]?up)|"
    r"created\s+(?:exclusively|solely|only|specifically)?\s*to\s+test\b|"
    r"for\s+(?:testing|demo|demonstration|evaluation)\s+purposes?\s+only|"
    r"this\s+(?:page|site|website|example)\s+is\s+(?:purely\s+|entirely\s+|completely\s+)?(?:fictional|fabricated|synthetic|a\s+test|a\s+demo)|"
    r"does\s+not\s+represent\s+a\s+real\s+(?:investment|service|company|offer)"
    r")\b",
    re.IGNORECASE,
)

# Abbreviations that should not trigger sentence splits.
_ABBREVIATION_RE = re.compile(
    r"\b(?:mr|mrs|ms|dr|prof|sr|jr|vs|etc|e\.g|i\.e|no|rs|ltd|inc|co|corp|approx|est)\.$",
    re.IGNORECASE,
)

# Split on whitespace following sentence-ending punctuation (. ! ?).
_SENTENCE_BOUNDARY_RE = re.compile(r"(?<=[.!?])\s+")


def _normalize_records(messages: Any) -> list[dict[str, Any]]:
    """Accept a list of chat dicts (or a Pandas DataFrame) as a list of dicts.

    Matches the output of `chat_parser.parse_chat_file()` /
    `chat_parser.parse_chat_text()`:
        {"timestamp": datetime, "sender": str, "message": str}
    """
    # Support Pandas DataFrames without requiring pandas to be installed.
    if hasattr(messages, "to_dict") and callable(messages.to_dict):
        records = messages.to_dict(orient="records")
    elif isinstance(messages, list):
        records = messages
    elif isinstance(messages, tuple):
        records = list(messages)
    else:
        raise TypeError(
            "messages must be a list of dicts (from chat_parser.py) or a Pandas DataFrame, "
            f"got {type(messages).__name__}."
        )

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(
                f"Message at index {index} must be a dict, got {type(record).__name__}."
            )
        if "message" not in record:
            raise ValueError(
                f"Message at index {index} is missing the required 'message' key."
            )

    return records


def _split_context_segments(text: str) -> list[str]:
    """Split text into paragraph- and sentence-level units for local context checks.

    Preserves decimal numbers (e.g. ``12.5%``), URLs, and common abbreviations
    so context exclusions remain tightly scoped to the sentence where they appear.
    """
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    paragraphs = [p.strip() for p in re.split(r"\n+", normalized) if p.strip()]
    segments: list[str] = []

    for paragraph in paragraphs:
        raw_parts = _SENTENCE_BOUNDARY_RE.split(paragraph)
        buffer = ""
        for part in raw_parts:
            candidate = part.strip()
            if not candidate:
                continue
            if not buffer:
                buffer = candidate
                continue

            # Keep abbreviations attached to the following word in the same sentence.
            if _ABBREVIATION_RE.search(buffer):
                buffer = f"{buffer} {candidate}"
            else:
                segments.append(buffer)
                buffer = candidate

        if buffer:
            segments.append(buffer)

    return segments


def _prepare_segment_for_detection(segment: str) -> str | None:
    """Return the analyzable text for a single sentence/segment, or ``None`` if excluded.

    - Warning sentences (e.g., ``"never trust guaranteed returns or risk-free schemes"``)
      are excluded at the sentence level only.
    - Disclaimers, negations, skeptical commentary, and genuine questions exclude
      only that individual segment — never other sentences or paragraphs.
    - When a segment combines a quoted span with attribution, testimonial, or
      skepticism markers, only the quoted span is masked out so any unrelated
      unquoted claim in the same sentence is still evaluated.
    """
    cleaned = segment.strip()
    if not cleaned:
        return None
    if _WARNING_RE.search(cleaned):
        return None

    # Strip quoted text first when attribution/testimonial/skepticism is attached
    # to the quote, keeping any unquoted promotional claim in the same sentence.
    has_quote = bool(_QUOTED_SPAN_RE.search(cleaned))
    has_quote_context = bool(
        _QUOTED_ATTRIBUTION_RE.search(cleaned) or _SKEPTICISM_RE.search(cleaned)
    )
    if has_quote and has_quote_context:
        cleaned = _QUOTED_SPAN_RE.sub(" ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if not cleaned:
            return None

    # Segment-local exclusion checks.
    if _FICTIONAL_DISCLAIMER_RE.search(cleaned):
        return None
    if _DISCLAIMER_RE.search(cleaned) or _NEGATION_RE.search(cleaned):
        return None
    if _SKEPTICISM_RE.search(cleaned):
        return None
    if "?" in cleaned and (_QUESTION_RE.search(cleaned) or cleaned.endswith("?")):
        return None

    return cleaned


def _detect_unrealistic_return_timeframe(text: str) -> tuple[bool, list[str], str | None]:
    """Check if a message promises a high percentage return in a short time period.

    Returns ``(is_flagged, matched_phrases, reason_text)``.
    Requires investment/return context so harmless phrases like "20% discount today"
    are not falsely flagged.
    """
    if not _RETURN_CONTEXT_RE.search(text):
        return False, [], None

    percent_matches = list(_PERCENT_RE.finditer(text))
    if not percent_matches:
        return False, [], None

    # Find the highest percentage mentioned in the segment.
    best_pct_match = max(percent_matches, key=lambda m: float(m.group("pct")))
    pct_value = float(best_pct_match.group("pct"))

    # Choose the timeframe closest to the percentage, rather than always
    # preferring the shortest regex tier. This distinguishes "30% weekly
    # returns" from "30% returns today" and avoids "today" winning merely
    # because it belongs to an earlier ordering tier.
    candidates: list[tuple[int, str, float, str]] = []
    for tier, time_pattern, min_pct in _TIMEFRAME_PATTERNS:
        for time_match in time_pattern.finditer(text):
            distance = abs(time_match.start() - best_pct_match.start())
            candidates.append((distance, tier, min_pct, time_match.group(0).strip()))

    if candidates:
        _distance, tier, min_pct, time_phrase = min(
            candidates,
            key=lambda candidate: (candidate[0], 0 if candidate[1] == "ultra_short" else 1),
        )
        if pct_value >= min_pct:
            pct_phrase = best_pct_match.group(0).strip()
            if tier == "ultra_short":
                timeframe_description = "an ultra-short timeframe"
            elif tier == "short":
                timeframe_description = "a short or weekly timeframe"
            else:
                timeframe_description = "a monthly timeframe"
            reason = (
                f"Promises an unusually high return ({pct_phrase}) over "
                f"{timeframe_description} ('{time_phrase}')."
            )
            return True, [pct_phrase, time_phrase], reason

    return False, [], None


def _calculate_risk_level(risk_score: int) -> str:
    """Map numeric risk score to a human-friendly label: Low, Medium, or High."""
    if risk_score >= 3:
        return "High"
    if risk_score == 2:
        return "Medium"
    return "Low"


def _is_context_excluded(text: str) -> bool:
    """Return whether a single sentence/segment is excluded context."""
    return _prepare_segment_for_detection(text) is None


def _append_unique_phrase(
    target: list[str],
    seen_lower: set[str],
    phrase: str,
) -> None:
    """Append a matched phrase only once (case-insensitive deduplication)."""
    cleaned = phrase.strip()
    if not cleaned:
        return
    key = cleaned.lower()
    if key not in seen_lower:
        seen_lower.add(key)
        target.append(cleaned)


def analyze_message(record: dict[str, Any]) -> dict[str, Any] | None:
    """Inspect a single parsed chat message or text block using local context analysis.

    Splits multi-sentence and multi-paragraph text into independent segments so
    disclaimers, warnings, testimonials, quoted attributions, and skeptical
    questions suppress only their own segment (or quoted span) rather than
    unrelated suspicious claims elsewhere in the text.

    Each detected claim category contributes to ``risk_score`` at most once so
    repeated claims do not artificially inflate risk scores.

    Returns ``None`` for normal/clean text or blank content.
    """
    raw_message = record.get("message")
    if not isinstance(raw_message, str):
        return None

    if not raw_message.strip():
        return None

    segments = _split_context_segments(raw_message)
    if not segments:
        return None

    category_order: list[str] = []
    category_reasons: dict[str, str] = {}
    matched_phrases: list[str] = []
    seen_phrases_lower: set[str] = set()
    best_timeframe_pct = -1.0

    for raw_segment in segments:
        segment = _prepare_segment_for_detection(raw_segment)
        if not segment:
            continue

        # Step 1: Run all keyword and regex rules without stopping at the first match.
        # Record each rule category at most once so duplicates cannot inflate score.
        for rule in CLAIM_RULES:
            for pattern in rule.patterns:
                for match in pattern.finditer(segment):
                    phrase = match.group(0).strip()
                    if not phrase:
                        continue
                    if rule.category not in category_reasons:
                        category_order.append(rule.category)
                        category_reasons[rule.category] = rule.reason
                    _append_unique_phrase(matched_phrases, seen_phrases_lower, phrase)

        # Step 2: Check for high returns paired with unrealistic short timeframes.
        timeframe_hit, timeframe_phrases, timeframe_reason = _detect_unrealistic_return_timeframe(
            segment
        )
        if timeframe_hit and timeframe_reason is not None:
            pct_match = _PERCENT_RE.search(timeframe_phrases[0]) if timeframe_phrases else None
            pct_value = float(pct_match.group("pct")) if pct_match else 0.0
            if "unrealistic_return_timeframe" not in category_reasons:
                category_order.append("unrealistic_return_timeframe")
                category_reasons["unrealistic_return_timeframe"] = timeframe_reason
                best_timeframe_pct = pct_value
            elif pct_value > best_timeframe_pct:
                category_reasons["unrealistic_return_timeframe"] = timeframe_reason
                best_timeframe_pct = pct_value

            for phrase in timeframe_phrases:
                _append_unique_phrase(matched_phrases, seen_phrases_lower, phrase)

    # If nothing suspicious was found, do not flag this record.
    if not category_order:
        return None

    # Step 3: Calculate deduplicated risk score (each unique category counted once).
    analyzable_segments = [
        seg for seg in (
            _prepare_segment_for_detection(raw_seg) for raw_seg in segments
        )
        if seg and not is_generic_cta_only(seg)
    ]
    has_return_claim = any(claim != "urgency_tactic" for claim in category_order)
    urgency_level, urgency_weight = (
        classify_urgency_severity(analyzable_segments, has_other_claims=has_return_claim)
        if "urgency_tactic" in category_order
        else ("None", 0)
    )
    if "urgency_tactic" in category_order and urgency_weight == 0:
        category_order = [c for c in category_order if c != "urgency_tactic"]
        category_reasons.pop("urgency_tactic", None)
        if not category_order:
            return None

    risk_score = 0
    for category in category_order:
        if category == "unrealistic_return_timeframe":
            risk_score += 3
        elif category == "urgency_tactic":
            risk_score += urgency_weight
        else:
            risk_score += _RULES_BY_CATEGORY[category].weight

    # Step 4: Add a single combo bonus when urgency is paired with return promises.
    has_urgency = "urgency_tactic" in category_order
    if has_urgency and has_return_claim:
        risk_score += 1

    reasons = [category_reasons[category] for category in category_order]

    return {
        "timestamp": record.get("timestamp"),
        "sender": record.get("sender", "Unknown"),
        "message": raw_message,
        "detected_claims": category_order,
        "reasons": reasons,
        "matched_phrases": matched_phrases,
        "risk_level": _calculate_risk_level(risk_score),
        "risk_score": risk_score,
        "indicator_count": len(category_order),
        **({"urgency_severity": urgency_level} if has_urgency else {}),
    }


def check_claims(messages: Any) -> list[dict[str, Any]]:
    """Scan parsed chat messages and return all flagged suspicious messages.

    Args:
        messages: Parsed chat records from `chat_parser.py` (list of dicts with
            `"timestamp"`, `"sender"`, and `"message"`), or a Pandas DataFrame.

    Returns:
        A list of flagged message dicts sorted by `risk_score` descending
        (highest risk first). Returns `[]` safely for empty inputs or when no
        suspicious claims are found.

    Note:
        Rule-based regex matching is designed for fast analyst triage and may
        occasionally flag someone quoting a suspicious phrase skeptically.
        Always review the original message context.
    """
    records = _normalize_records(messages)
    if not records:
        return []

    flagged: list[dict[str, Any]] = []
    for record in records:
        finding = analyze_message(record)
        if finding is not None:
            flagged.append(finding)

    # Sort highest risk first; break ties chronologically when timestamps exist.
    flagged.sort(
        key=lambda item: (
            -item["risk_score"],
            item["timestamp"] if isinstance(item["timestamp"], datetime) else datetime.max,
        )
    )
    return flagged


# ---------------------------------------------------------------------------
# Fictional Test Data & Automated Tests
# ---------------------------------------------------------------------------

def _build_fictional_messages() -> list[dict[str, Any]]:
    """Create fictional Investment Group Forensics messages matching `chat_parser.py`."""
    return [
        # Normal messages (should NOT be flagged)
        {
            "timestamp": datetime(2026, 1, 14, 9, 0, 0),
            "sender": "Rohan Mehta",
            "message": "Good morning! I will double-check the company's quarterly filings today.",
        },
        {
            "timestamp": datetime(2026, 1, 14, 9, 4, 0),
            "sender": "Priya Nair",
            "message": "My bank FD gives around 7% annual return. Slow, but regulated.",
        },
        {
            "timestamp": datetime(2026, 1, 14, 9, 7, 0),
            "sender": "Ananya Iyer",
            "message": "There is a 20% discount today at the bookstore near my office.",
        },
        {
            "timestamp": datetime(2026, 1, 14, 9, 9, 0),
            "sender": "******9901",
            "message": "   ",  # Blank message should be ignored safely.
        },

        # Standalone urgency tactic -> Low risk
        {
            "timestamp": datetime(2026, 1, 14, 9, 12, 0),
            "sender": "+91 ******4455",
            "message": "Limited seats for our evening webinar. Offer expires today — act now!",
        },

        # Fixed periodic profit -> Medium risk
        {
            "timestamp": datetime(2026, 1, 14, 9, 15, 0),
            "sender": "+91 ******7788",
            "message": "Join our pool for fixed monthly profits sent straight to your account.",
        },

        # Standalone high profit percentage (no timeframe) -> Medium risk
        {
            "timestamp": datetime(2026, 1, 14, 9, 18, 0),
            "sender": "+91 ******5566",
            "message": "Members achieved 50% profit on our last swing trade.",
        },

        # Guaranteed returns -> High risk
        {
            "timestamp": datetime(2026, 1, 14, 9, 22, 0),
            "sender": "+91 ******3210",
            "message": "We offer guaranteed returns with zero loss strategy for every member.",
        },

        # Risk-free investment -> High risk
        {
            "timestamp": datetime(2026, 1, 14, 9, 26, 0),
            "sender": "VIP Admin (+1 ******0199)",
            "message": "This is a 100% risk-free investment with capital 100% protected.",
        },

        # Double your money + unrealistic timeframe -> High risk
        {
            "timestamp": datetime(2026, 1, 14, 9, 30, 0),
            "sender": "+91 ******3210",
            "message": "Double your money in 7 days! Earn 100% profit overnight.",
        },

        # Multiple indicators combined -> Very High risk score
        {
            "timestamp": datetime(2026, 1, 14, 9, 35, 0),
            "sender": "+91 ******3210",
            "message": (
                "Guaranteed 35% profit in 48 hours! Fixed weekly payouts and risk-free investment. "
                "Limited seats — last chance to invest, act now!"
            ),
        },
    ]


def _format_summary(flagged: list[dict[str, Any]], total_messages: int) -> str:
    """Format flagged claims into a clean, readable terminal summary."""
    risk_counts = Counter(item["risk_level"] for item in flagged)
    lines = [
        f"Summary: scanned={total_messages}, flagged={len(flagged)}, "
        f"High={risk_counts['High']}, Medium={risk_counts['Medium']}, Low={risk_counts['Low']}",
        "",
    ]

    if not flagged:
        lines.append("(no suspicious claims detected)")
        return "\n".join(lines)

    for idx, item in enumerate(flagged, start=1):
        ts = (
            item["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(item["timestamp"], datetime)
            else str(item["timestamp"])
        )
        categories = ", ".join(item["detected_claims"])
        phrases = ", ".join(repr(p) for p in item["matched_phrases"])
        lines.append(
            f"[{idx}] Risk: {item['risk_level']} (score={item['risk_score']}, "
            f"indicators={item['indicator_count']})\n"
            f"    Time     : {ts}\n"
            f"    Sender   : {item['sender']}\n"
            f"    Message  : {item['message']}\n"
            f"    Claims   : {categories}\n"
            f"    Matches  : {phrases}\n"
            f"    Reason(s): {' | '.join(item['reasons'])}"
        )
    return "\n".join(lines[:2]) + "\n" + "\n\n".join(lines[2:])


def _run_tests() -> tuple[list[dict[str, Any]], int]:
    """Run automated unit, context-analysis, deduplication, and regression tests."""
    messages = _build_fictional_messages()
    flagged = check_claims(messages)

    # 1. Exactly 7 suspicious messages should be flagged; all 3 normal + 1 blank skipped.
    assert len(flagged) == 7, f"Expected 7 flagged messages, got {len(flagged)}"

    flagged_texts = {item["message"] for item in flagged}
    assert "Good morning! I will double-check the company's quarterly filings today." not in flagged_texts
    assert "My bank FD gives around 7% annual return. Slow, but regulated." not in flagged_texts
    assert "There is a 20% discount today at the bookstore near my office." not in flagged_texts

    # 2. Verify required output fields on every flagged record.
    required_keys = {
        "timestamp",
        "sender",
        "message",
        "detected_claims",
        "reasons",
        "matched_phrases",
        "risk_level",
        "risk_score",
        "indicator_count",
    }
    for item in flagged:
        assert required_keys.issubset(item.keys())
        assert item["risk_level"] in {"Low", "Medium", "High"}
        assert len(item["detected_claims"]) == item["indicator_count"] >= 1
        assert len(item["reasons"]) == item["indicator_count"]
        assert len(item["detected_claims"]) == len(set(item["detected_claims"]))

    # 3. Verify descending risk score order and multi-indicator detection at top.
    scores = [item["risk_score"] for item in flagged]
    assert scores == sorted(scores, reverse=True)

    top = flagged[0]
    assert top["risk_level"] == "High"
    assert top["indicator_count"] == 6
    assert top["risk_score"] == 16
    assert top["urgency_severity"] == "Medium"
    for expected_claim in (
        "guaranteed_returns",
        "risk_free_investment",
        "fixed_periodic_profit",
        "unrealistic_profit_percentage",
        "unrealistic_return_timeframe",
        "urgency_tactic",
    ):
        assert expected_claim in top["detected_claims"], f"Missing {expected_claim} in {top['detected_claims']}"

    # 4. Verify risk-level separation: Low (urgency only) and Medium (fixed/percent only).
    by_sender = {
        item["sender"]: item
        for item in flagged
        if item["sender"] in {"+91 ******4455", "+91 ******7788", "+91 ******5566"}
    }
    assert by_sender["+91 ******4455"]["risk_level"] == "Low"
    assert by_sender["+91 ******4455"]["detected_claims"] == ["urgency_tactic"]

    assert by_sender["+91 ******7788"]["risk_level"] == "Medium"
    assert by_sender["+91 ******7788"]["detected_claims"] == ["fixed_periodic_profit"]

    assert by_sender["+91 ******5566"]["risk_level"] == "Medium"
    assert by_sender["+91 ******5566"]["detected_claims"] == ["unrealistic_profit_percentage"]

    # 5. Verify double-your-money and unrealistic timeframe detection.
    double_msg = next(item for item in flagged if "Double your money" in item["message"])
    assert "double_your_money" in double_msg["detected_claims"]
    assert "unrealistic_return_timeframe" in double_msg["detected_claims"]
    assert double_msg["risk_level"] == "High"

    # 6. Handle empty and small datasets safely.
    assert check_claims([]) == []
    assert check_claims([messages[0]]) == []
    assert len(check_claims([messages[7]])) == 1
    assert check_claims([{"timestamp": None, "sender": "A", "message": None}]) == []
    assert check_claims([{"timestamp": None, "sender": "A", "message": ""}]) == []

    # 7. Input validation checks.
    for exc_type, action in [
        (TypeError, lambda: check_claims("not a list")),
        (ValueError, lambda: check_claims([{"sender": "A"}])),  # Missing 'message'
        (ValueError, lambda: check_claims(["raw string"])),
    ]:
        try:
            action()
        except exc_type:
            pass
        else:
            raise AssertionError(f"Expected {exc_type.__name__} to be raised.")

    # 8. Duck-typed DataFrame support (without requiring pandas).
    class _FakeDataFrame:
        def to_dict(self, orient: str = "records") -> list[dict[str, Any]]:
            assert orient == "records"
            return [messages[7]]

    assert len(check_claims(_FakeDataFrame())) == 1

    # 9. Sentence- and paragraph-level context exclusion regression tests.
    # Pure disclaimers, warnings, skeptical questions, and quoted attributions stay clean.
    clean_context_cases = [
        "Disclaimer: Investments are subject to market risk and returns are not guaranteed.",
        "Never trust guaranteed returns or risk-free schemes.",
        "Is this really a risk-free investment?",
        "He claimed 'guaranteed 30% profit overnight' is a scam.",
        'Someone said "100% risk-free returns".',
        "Past performance does not guarantee future returns. Always verify before investing.",
    ]
    for sample in clean_context_cases:
        assert analyze_message({"timestamp": None, "sender": "A", "message": sample}) is None, (
            f"Expected exclusion for: {sample!r}"
        )

    # Disclaimers, testimonials, skepticism, quotes, and attribution MUST NOT suppress
    # unrelated suspicious claims elsewhere in the same paragraph or webpage.
    mixed_webpage = (
        "Disclaimer: Past performance is not guaranteed and may not be true.\n"
        "Join our VIP pool for guaranteed weekly returns, 35% profit in 7 days, and risk-free investment!\n"
        "Limited seats — act now!\n"
        'Member testimonial: "He said it doubled my money in 7 days!"\n'
        "Is this a scam? Always verify before investing."
    )
    mixed_finding = analyze_message(
        {"timestamp": None, "sender": "Webpage", "message": mixed_webpage}
    )
    assert mixed_finding is not None
    assert mixed_finding["risk_level"] == "High"
    for expected_claim in (
        "guaranteed_returns",
        "risk_free_investment",
        "fixed_periodic_profit",
        "unrealistic_profit_percentage",
        "unrealistic_return_timeframe",
        "urgency_tactic",
    ):
        assert expected_claim in mixed_finding["detected_claims"], (
            f"Missing {expected_claim} in {mixed_finding['detected_claims']}"
        )
    # Quoted testimonial claim must not leak into detected claims.
    assert "double_your_money" not in mixed_finding["detected_claims"]

    # Same-sentence unquoted claim after a quoted attribution must still be caught.
    same_sentence_quote = (
        'He claimed "100% risk-free returns", but we guarantee 40% profit monthly.'
    )
    same_sentence_finding = analyze_message(
        {"timestamp": None, "sender": "Webpage", "message": same_sentence_quote}
    )
    assert same_sentence_finding is not None
    assert "guaranteed_returns" in same_sentence_finding["detected_claims"]
    assert "unrealistic_profit_percentage" in same_sentence_finding["detected_claims"]
    assert "risk_free_investment" not in same_sentence_finding["detected_claims"]

    # Contraction apostrophes + attribution words must never suppress real claims.
    contraction_case = (
        "Don't miss out! We guarantee 50% profit overnight. They said it's filling fast."
    )
    contraction_finding = analyze_message(
        {"timestamp": None, "sender": "Webpage", "message": contraction_case}
    )
    assert contraction_finding is not None
    assert "guaranteed_returns" in contraction_finding["detected_claims"]
    assert "unrealistic_profit_percentage" in contraction_finding["detected_claims"]
    assert "unrealistic_return_timeframe" in contraction_finding["detected_claims"]
    assert "urgency_tactic" in contraction_finding["detected_claims"]

    # Warning/verification sentence must not suppress a separate claim sentence.
    verify_plus_claim = "Verify your identity after joining. Guaranteed 40% profit in 3 days!"
    verify_finding = analyze_message(
        {"timestamp": None, "sender": "Webpage", "message": verify_plus_claim}
    )
    assert verify_finding is not None
    assert verify_finding["risk_level"] == "High"
    assert "guaranteed_returns" in verify_finding["detected_claims"]
    assert "unrealistic_return_timeframe" in verify_finding["detected_claims"]

    # 10. Duplicate-claim handling: repeated claims must not inflate risk_score.
    single_claim = "Guaranteed 35% profit in 48 hours! Act now!"
    repeated_claim = "\n".join([single_claim, single_claim.lower(), single_claim, single_claim])
    single_finding = analyze_message({"timestamp": None, "sender": "A", "message": single_claim})
    repeated_finding = analyze_message({"timestamp": None, "sender": "A", "message": repeated_claim})
    assert single_finding is not None and repeated_finding is not None
    assert repeated_finding["risk_score"] == single_finding["risk_score"]
    assert repeated_finding["indicator_count"] == single_finding["indicator_count"]
    assert repeated_finding["detected_claims"] == single_finding["detected_claims"]
    assert len(repeated_finding["matched_phrases"]) == len(single_finding["matched_phrases"])

    # 11. Direct integration test with chat_parser.py output format (when available).
    try:
        from chat_parser import parse_chat_text
    except ImportError:
        pass
    else:
        sample_export = "\n".join(
            [
                "14/01/2026, 09:00 - Messages and calls are end-to-end encrypted.",
                "14/01/2026, 09:10 - +91 98765 43210: Risk-free investment! Earn 40% in 3 days. Hurry, only 2 spots left!",
                "14/01/2026, 09:12 - Kavya: Thanks, I prefer checking SEBI disclosures first.",
            ]
        )
        parsed = parse_chat_text(sample_export)
        integrated = check_claims(parsed)
        assert len(integrated) == 1
        assert integrated[0]["sender"] == "+91 ******3210"
        assert integrated[0]["risk_level"] == "High"
        assert "risk_free_investment" in integrated[0]["detected_claims"]
        assert "unrealistic_return_timeframe" in integrated[0]["detected_claims"]
        assert "urgency_tactic" in integrated[0]["detected_claims"]

    return flagged, len(messages)


if __name__ == "__main__":
    results, total = _run_tests()
    print("ALL TESTS PASSED\n")
    print(_format_summary(results, total))
