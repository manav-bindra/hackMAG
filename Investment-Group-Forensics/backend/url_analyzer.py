"""Safe webpage fetching and evidence extraction for URL analysis."""

from __future__ import annotations

import ipaddress
import re
import socket
from html.parser import HTMLParser
from typing import Callable, Iterable
from urllib.parse import urljoin, urlsplit

import httpx

from claim_checker import (
    _FICTIONAL_DISCLAIMER_RE,
    _split_context_segments,
    check_claims,
    classify_urgency_severity,
    is_generic_cta_only,
)
from link_checker import check_links
from risk_scoring import assess_risk
from text_analyzer import extract_amounts, extract_percentages, extract_upi_ids


DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5


class URLAnalysisError(ValueError):
    pass


class HTTPStatusError(URLAnalysisError):
    def __init__(self, status_code: int, reason: str, response_url: str) -> None:
        self.status_code = status_code
        self.reason = reason
        self.response_url = response_url
        reason_text = f" {reason}" if reason else ""
        super().__init__(
            f"Website returned HTTP {status_code}{reason_text} for {response_url}. "
            "The response was not analyzed."
        )


_BLOCK_TAGS = frozenset({
    "address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt",
    "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4",
    "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre", "section",
    "table", "td", "th", "tr", "ul",
})

_CATEGORY_DISPLAY: dict[str, dict[str, str]] = {
    "guaranteed_returns": {
        "title": "Guaranteed returns",
        "severity": "High",
        "why_it_matters": "Promising guaranteed or assured investment returns is a significant warning sign because market investments cannot guarantee profits.",
        "summary_phrase": "guaranteed-return claims",
    },
    "risk_free_investment": {
        "title": "Zero-risk claims",
        "severity": "High",
        "why_it_matters": "No investment is completely free of risk. Describing an offer as zero-risk or 100% safe can obscure potential losses.",
        "summary_phrase": "zero-risk language",
    },
    "double_your_money": {
        "title": "Rapid money-multiplication claim",
        "severity": "High",
        "why_it_matters": "Promises to double or multiply money quickly are strongly associated with fraudulent investment schemes.",
        "summary_phrase": "rapid money-multiplication promises",
    },
    "fixed_periodic_profit": {
        "title": "Fixed periodic profits",
        "severity": "Medium",
        "why_it_matters": "Promising fixed daily, weekly, or monthly profits regardless of market conditions is unrealistic for legitimate market investments.",
        "summary_phrase": "fixed periodic profit promises",
    },
    "unrealistic_profit_percentage": {
        "title": "Unusually high return percentage",
        "severity": "Medium",
        "why_it_matters": "Headline return percentages well above typical market performance deserve independent verification.",
        "summary_phrase": "unusually high return percentages",
    },
    "unrealistic_return_timeframe": {
        "title": "Unrealistic short-term return",
        "severity": "High",
        "why_it_matters": "High returns promised over days or weeks are rarely sustainable and warrant careful skepticism.",
        "summary_phrase": "unrealistic short-term return promises",
    },
    "urgency_tactic": {
        "title": "Urgency and scarcity",
        "severity": "Low",
        "why_it_matters": "Urgency and limited-slot language can pressure people into acting before verifying an opportunity.",
        "summary_phrase": "urgency-based promotional messaging",
    },
    "suspicious_link": {
        "title": "Suspicious link",
        "severity": "Medium",
        "why_it_matters": "Unusual or shortened links can redirect visitors to unverified or phishing destinations.",
        "summary_phrase": "suspicious outgoing links",
    },
}

_FICTIONAL_TESTIMONIAL_RE = re.compile(
    r"\b(?:fictional|fabricated|synthetic|fake|sample|demo)\s+(?:testimonial|review|investor|member|quote|story)s?\b"
    r"|\b(?:testimonial|review|quote)s?\s*(?:is|are)\s*(?:fictional|fabricated|synthetic|fake)\b",
    re.IGNORECASE,
)

_MAX_EXCERPT_CHARS = 320


class _HTMLExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.meta_description = ""
        self.visible_parts: list[str] = []
        self.links: list[str] = []
        self._in_title = False
        self._hidden_depth = 0

    def _emit_break(self) -> None:
        if self.visible_parts and self.visible_parts[-1] != "\n":
            self.visible_parts.append("\n")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attributes = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag in {"script", "style", "noscript"}:
            self._hidden_depth += 1
        elif tag in _BLOCK_TAGS and not self._hidden_depth:
            self._emit_break()
        if tag == "meta":
            name = (attributes.get("name") or attributes.get("property") or "").lower()
            content = attributes.get("content") or ""
            if name in {"description", "og:description"} and not self.meta_description:
                self.meta_description = content.strip()
        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"].strip())

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        if tag in {"script", "style", "noscript"} and self._hidden_depth:
            self._hidden_depth -= 1
        elif tag in _BLOCK_TAGS and not self._hidden_depth:
            self._emit_break()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        elif not self._hidden_depth:
            if data.strip():
                self.visible_parts.append(data)


Resolver = Callable[[str], Iterable[tuple]]


def _default_resolver(hostname: str) -> Iterable[tuple]:
    return socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)


def validate_url(url: str) -> tuple[str, str]:
    if not isinstance(url, str) or not url.strip():
        raise URLAnalysisError("URL is required.")
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"}:
        raise URLAnalysisError("Only HTTP and HTTPS URLs are allowed.")
    if not parts.hostname:
        raise URLAnalysisError("URL must contain a valid hostname.")
    if parts.username or parts.password:
        raise URLAnalysisError("URLs with embedded credentials are not allowed.")
    try:
        parts.port
    except ValueError as exc:
        raise URLAnalysisError("URL contains an invalid port.") from exc
    return url, parts.hostname.lower()


def _is_public_ip(ip_value: ipaddress._BaseAddress) -> bool:
    return (
        ip_value.is_global
        and not ip_value.is_loopback
        and not ip_value.is_link_local
        and not ip_value.is_private
        and not ip_value.is_multicast
        and not ip_value.is_reserved
        and not ip_value.is_unspecified
    )


def validate_host(hostname: str, resolver: Resolver = _default_resolver) -> None:
    try:
        literal = ipaddress.ip_address(hostname.strip("[]"))
        addresses = [literal]
    except ValueError:
        try:
            records = resolver(hostname)
        except (socket.gaierror, OSError) as exc:
            raise URLAnalysisError(f"DNS lookup failed for '{hostname}'.") from exc
        addresses = []
        for record in records:
            try:
                addresses.append(ipaddress.ip_address(record[4][0].split("%", 1)[0]))
            except (ValueError, IndexError, TypeError):
                continue
        if not addresses:
            raise URLAnalysisError(f"DNS lookup returned no usable addresses for '{hostname}'.")

    unsafe = [str(address) for address in addresses if not _is_public_ip(address)]
    if unsafe:
        raise URLAnalysisError(
            f"URL host resolves to a blocked private/internal address: {', '.join(unsafe)}"
        )


def _clean_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _clean_structured_text(parts: Iterable[str]) -> str:
    """Join extracted HTML parts while preserving block-level line breaks."""
    raw = " ".join(parts)
    lines = [_clean_text(line) for line in raw.splitlines()]
    return "\n".join(line for line in lines if line)


def _split_claim_text(text: str) -> list[str]:
    """Split extracted page text into claim-scannable sentence/block segments."""
    if not text:
        return []
    segments = [segment.strip() for segment in _split_context_segments(text) if segment.strip()]
    return list(dict.fromkeys(segments))


def _trim_excerpt(segment: str, matched_phrases: list[str]) -> str:
    """Keep excerpts concise while preserving the matched phrase and surrounding context."""
    cleaned = _clean_text(segment)
    if len(cleaned) <= _MAX_EXCERPT_CHARS:
        return cleaned

    anchor_pos = 0
    lower_cleaned = cleaned.lower()
    for phrase in matched_phrases:
        pos = lower_cleaned.find(phrase.lower())
        if pos >= 0:
            anchor_pos = pos
            break

    half = _MAX_EXCERPT_CHARS // 2
    start = max(0, anchor_pos - half)
    end = min(len(cleaned), start + _MAX_EXCERPT_CHARS)
    if end - start < _MAX_EXCERPT_CHARS:
        start = max(0, end - _MAX_EXCERPT_CHARS)

    # Align to word boundaries when slicing mid-text.
    if start > 0:
        space = cleaned.find(" ", start)
        if 0 < space < end - 20:
            start = space + 1
    if end < len(cleaned):
        space = cleaned.rfind(" ", start + 20, end)
        if space > start:
            end = space

    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(cleaned) else ""
    return f"{prefix}{cleaned[start:end].strip()}{suffix}"


def _detect_fictional_context(segments: list[str]) -> dict[str, Any]:
    """Identify explicit fictional/demo/test disclaimers and fictional testimonials."""
    disclaimer_signals: list[str] = []
    fictional_testimonials: list[str] = []
    seen_signals: set[str] = set()
    seen_testimonials: set[str] = set()

    for segment in segments:
        cleaned = _clean_text(segment)
        if not cleaned:
            continue
        key = cleaned.casefold()
        if _FICTIONAL_DISCLAIMER_RE.search(cleaned):
            if key not in seen_signals:
                seen_signals.add(key)
                disclaimer_signals.append(_trim_excerpt(cleaned, []))
        if _FICTIONAL_TESTIMONIAL_RE.search(cleaned):
            if key not in seen_testimonials:
                seen_testimonials.add(key)
                fictional_testimonials.append(_trim_excerpt(cleaned, []))

    is_fictional = bool(disclaimer_signals or fictional_testimonials)
    if is_fictional:
        summary = (
            "This page explicitly identifies itself as fictional or test content. "
            "Risky promotional wording is still flagged for review, but these excerpts "
            "should not be treated as evidence of a real fraudulent investment service."
        )
    else:
        summary = ""

    return {
        "is_fictional_or_test_page": is_fictional,
        "signals": disclaimer_signals[:5],
        "testimonials": fictional_testimonials[:5],
        "summary": summary,
    }


def _extract_structured_findings(
    segments: list[str],
    suspicious_links: list[dict[str, Any]],
    is_fictional: bool,
) -> list[dict[str, Any]]:
    """Produce grouped, deduplicated findings (one card per category) with stacked excerpts."""
    severity_rank = {"High": 3, "Medium": 2, "Low": 1}
    groups: dict[str, dict[str, Any]] = {}
    group_seen_excerpts: dict[str, set[str]] = {}
    group_non_cta_segments: dict[str, list[str]] = {}
    generic_ctas: list[str] = []
    seen_ctas: set[str] = set()

    for segment in segments:
        cleaned_segment = _clean_text(segment)
        if not cleaned_segment:
            continue
        # Never surface explicit fictional disclaimers or labelled fictional testimonials as claims.
        if _FICTIONAL_DISCLAIMER_RE.search(cleaned_segment):
            continue
        if _FICTIONAL_TESTIMONIAL_RE.search(cleaned_segment):
            continue

        # Collect generic CTAs strictly as contextual supporting text (never as findings).
        if is_generic_cta_only(cleaned_segment):
            cta_key = re.sub(r"\W+", " ", cleaned_segment.casefold()).strip()
            if cta_key and cta_key not in seen_ctas:
                seen_ctas.add(cta_key)
                generic_ctas.append(cleaned_segment)
            continue

        segment_hits = check_claims([{"timestamp": None, "sender": "Webpage", "message": cleaned_segment}])
        if not segment_hits:
            continue

        hit = segment_hits[0]
        reasons_by_cat = dict(zip(hit.get("detected_claims", []), hit.get("reasons", [])))
        all_matched = list(hit.get("matched_phrases", []))

        for category in hit.get("detected_claims", []):
            meta = _CATEGORY_DISPLAY.get(category, {})
            excerpt_phrases = _match_category_phrases(category, cleaned_segment, all_matched)
            excerpt = _trim_excerpt(cleaned_segment, excerpt_phrases)
            norm_excerpt = re.sub(r"\W+", " ", excerpt.casefold()).strip()
            if not norm_excerpt:
                continue

            if category not in groups:
                reason_text = reasons_by_cat.get(category) or meta.get("why_it_matters", "")
                explanation = (
                    reason_text
                    if category == "unrealistic_return_timeframe" and reason_text
                    else meta.get("why_it_matters") or reason_text
                )
                groups[category] = {
                    "id": f"finding-{category}",
                    "title": meta.get("title") or category.replace("_", " ").title(),
                    "category": category,
                    "severity": meta.get("severity") or hit.get("risk_level", "Low"),
                    "excerpt": excerpt,
                    "excerpts": [],
                    "highlighted_phrases": [],
                    "explanation": explanation,
                    "is_fictional_context": is_fictional,
                }
                group_seen_excerpts[category] = set()
                group_non_cta_segments[category] = []

            seen_set = group_seen_excerpts[category]
            if norm_excerpt in seen_set:
                continue
            seen_set.add(norm_excerpt)
            group_non_cta_segments[category].append(cleaned_segment)

            sorted_phrases = sorted(excerpt_phrases, key=len, reverse=True)
            groups[category]["excerpts"].append({
                "text": excerpt,
                "highlighted_phrases": sorted_phrases,
                "contextual": False,
            })
            for phrase in sorted_phrases:
                if phrase.lower() not in {p.lower() for p in groups[category]["highlighted_phrases"]}:
                    groups[category]["highlighted_phrases"].append(phrase)

    # Recompute urgency severity strictly from non-CTA urgency excerpts.
    if "urgency_tactic" in groups:
        has_other_claims = any(cat != "urgency_tactic" for cat in groups)
        urgency_level, _weight = classify_urgency_severity(
            group_non_cta_segments.get("urgency_tactic", []),
            has_other_claims=has_other_claims,
        )
        if urgency_level == "None":
            groups.pop("urgency_tactic", None)
        else:
            groups["urgency_tactic"]["severity"] = urgency_level
            # Attach generic CTAs strictly as contextual supporting excerpts (no score/severity impact).
            for cta in generic_ctas:
                norm_cta = re.sub(r"\W+", " ", cta.casefold()).strip()
                if norm_cta not in group_seen_excerpts["urgency_tactic"]:
                    group_seen_excerpts["urgency_tactic"].add(norm_cta)
                    groups["urgency_tactic"]["excerpts"].append({
                        "text": cta,
                        "highlighted_phrases": [],
                        "contextual": True,
                    })

    # Group suspicious links into one card with stacked URLs.
    seen_urls: set[str] = set()
    for link in suspicious_links:
        raw_url = str(link.get("original_url") or link.get("normalized_url") or "").strip()
        if not raw_url:
            continue
        url_key = raw_url.casefold()
        if url_key in seen_urls:
            continue
        seen_urls.add(url_key)
        link_severity = str(link.get("risk_level") or "Medium")
        reasons = [str(r).strip() for r in (link.get("reasons") or []) if str(r).strip()]
        if "suspicious_link" not in groups:
            groups["suspicious_link"] = {
                "id": "finding-suspicious_link",
                "title": "Suspicious link",
                "category": "suspicious_link",
                "severity": link_severity,
                "excerpt": raw_url,
                "excerpts": [],
                "highlighted_phrases": [],
                "explanation": reasons[0] if reasons else _CATEGORY_DISPLAY["suspicious_link"]["why_it_matters"],
                "is_fictional_context": is_fictional,
            }
        elif severity_rank.get(link_severity, 1) > severity_rank.get(groups["suspicious_link"]["severity"], 1):
            groups["suspicious_link"]["severity"] = link_severity

        groups["suspicious_link"]["excerpts"].append({
            "text": raw_url,
            "highlighted_phrases": [raw_url],
            "contextual": False,
        })
        groups["suspicious_link"]["highlighted_phrases"].append(raw_url)

    findings = list(groups.values())
    findings.sort(key=lambda item: -severity_rank.get(str(item.get("severity")), 1))
    return findings


def _match_category_phrases(
    category: str,
    segment: str,
    fallback_phrases: list[str],
) -> list[str]:
    """Return verbatim phrases inside `segment` that belong to `category`."""
    from claim_checker import _PERCENT_RE, _RULES_BY_CATEGORY, _TIMEFRAME_PATTERNS

    found: list[str] = []
    seen_lower: set[str] = set()

    rule = _RULES_BY_CATEGORY.get(category)
    if rule is not None:
        for pattern in rule.patterns:
            for match in pattern.finditer(segment):
                phrase = match.group(0).strip()
                if phrase and phrase.lower() not in seen_lower:
                    seen_lower.add(phrase.lower())
                    found.append(phrase)
    elif category == "unrealistic_return_timeframe":
        pct_matches = list(_PERCENT_RE.finditer(segment))
        if pct_matches:
            best_pct = max(pct_matches, key=lambda m: float(m.group("pct")))
            phrase = best_pct.group(0).strip()
            if phrase.lower() not in seen_lower:
                seen_lower.add(phrase.lower())
                found.append(phrase)
        for _tier, pattern, _min_pct in _TIMEFRAME_PATTERNS:
            for match in pattern.finditer(segment):
                phrase = match.group(0).strip()
                if phrase and phrase.lower() not in seen_lower:
                    seen_lower.add(phrase.lower())
                    found.append(phrase)

    if not found:
        lower_seg = segment.lower()
        for phrase in fallback_phrases:
            if phrase.lower() in lower_seg and phrase.lower() not in seen_lower:
                seen_lower.add(phrase.lower())
                found.append(phrase)

    return found


def _build_score_breakdown(
    report: dict[str, Any],
    claim_results: list[dict[str, Any]],
    link_results: dict[str, Any],
) -> dict[str, Any]:
    """Build an exact, transparent breakdown matching the existing risk-scoring formula."""
    weights = report["weights_used"]
    items: list[dict[str, Any]] = []

    claims_cat = report["categories"]["claims"]
    claims_score = float(claims_cat["score"])
    if claims_score > 0:
        unique_claims: dict[str, tuple[str, set[str]]] = {}
        for claim in claim_results:
            key = re.sub(r"[a-z0-9]+", lambda m: m.group(0), str(claim.get("message", "")).lower())
            norm = " ".join(re.findall(r"[a-z0-9]+", key))
            if not norm:
                continue
            level = str(claim.get("risk_level", "Low"))
            cats = {str(c) for c in (claim.get("detected_claims") or []) if c}
            if norm in unique_claims:
                prev_level, prev_cats = unique_claims[norm]
                rank = {"Low": 1, "Medium": 2, "High": 3}
                best_level = level if rank.get(level, 1) > rank.get(prev_level, 1) else prev_level
                unique_claims[norm] = (best_level, prev_cats | cats)
            else:
                unique_claims[norm] = (level, cats)

        base_points = 0.0
        extra_cat_points = 0.0
        diversity_points = 0.0
        highest_level = "Low"
        all_cats: set[str] = set()
        rank = {"Low": 1, "Medium": 2, "High": 3}

        for level, cats in unique_claims.values():
            all_cats.update(cats)
            if rank.get(level, 1) > rank.get(highest_level, 1):
                highest_level = level
            if level == "High":
                base_points += float(weights["claim_high"])
            elif level == "Medium":
                base_points += float(weights["claim_medium"])
            else:
                base_points += float(weights["claim_low"])
            if len(cats) > 1:
                extra_cat_points += (len(cats) - 1) * float(weights["claim_category_extra"])
            if len(cats) >= 4:
                diversity_points += float(weights["claim_broad_diversity"])

        independent_points = (
            max(0, len(unique_claims) - 1) * float(weights["claim_independent_message"])
            if len(unique_claims) > 1
            else 0.0
        )

        # Preserve exact human-readable evidence labels.
        cat_labels = [
            _CATEGORY_DISPLAY.get(cat, {}).get("title", cat.replace("_", " ").title())
            for cat in sorted(all_cats)
        ]

        items.append({
            "key": "claims_base",
            "label": f"Promotional claim severity ({highest_level})",
            "points": round(base_points, 2),
            "description": f"Highest severity triggered by detected claims on the page.",
            "evidence_labels": cat_labels[:2] if cat_labels else [],
        })
        if extra_cat_points > 0:
            extra_count = int(round(extra_cat_points / float(weights["claim_category_extra"]))) if weights["claim_category_extra"] else 0
            items.append({
                "key": "claims_additional_categories",
                "label": f"Additional claim categories ({extra_count})",
                "points": round(extra_cat_points, 2),
                "description": f"{weights['claim_category_extra']:.0f} points for each additional distinct type of risky claim detected.",
                "evidence_labels": cat_labels,
            })
        if diversity_points > 0:
            items.append({
                "key": "claims_broad_diversity",
                "label": "Multiple risk types combined",
                "points": round(diversity_points, 2),
                "description": "Added when 4 or more distinct types of promotional claims appear together.",
                "evidence_labels": cat_labels,
            })
        if independent_points > 0:
            items.append({
                "key": "claims_independent",
                "label": "Multiple separate flagged blocks",
                "points": round(independent_points, 2),
                "description": "Added when separate content blocks trigger claims independently.",
                "evidence_labels": [],
            })

    links_cat = report["categories"]["links"]
    links_score = float(links_cat["score"])
    if links_score > 0:
        suspicious = link_results.get("suspicious_links") or []
        unique_link_urls = list(dict.fromkeys(
            str(item.get("original_url") or item.get("normalized_url") or "").strip()
            for item in suspicious
            if str(item.get("original_url") or item.get("normalized_url") or "").strip()
        ))
        items.append({
            "key": "links",
            "label": "Suspicious outgoing links",
            "points": round(links_score, 2),
            "description": f"{len(unique_link_urls)} suspicious link(s) detected on the page.",
            "evidence_labels": unique_link_urls[:5],
        })

    corroboration_points = round(float(report["overall_score"]) - float(report["category_base_score"]), 2)
    if corroboration_points > 0:
        items.append({
            "key": "corroboration",
            "label": "Cross-category corroboration",
            "points": corroboration_points,
            "description": "Added when both promotional claims and suspicious links are present.",
            "evidence_labels": [
                name.replace("_", " ").title()
                for name in report.get("corroboration", {}).get("active_categories", [])
            ],
        })

    claims_raw_total = float(claims_cat.get("raw_score_before_cap", claims_score))
    cap_note = ""
    if claims_raw_total > claims_score:
        cap_note = (
            f"Promotional claim points reached the category limit of "
            f"{claims_cat['max_score']:.0f} points (raw total {claims_raw_total:.0f})."
        )

    return {
        "total_score": report["overall_score"],
        "max_possible_score": report["max_possible_score"],
        "risk_level": report["risk_level"],
        "items": items,
        "cap_note": cap_note,
        "category_totals": {
            "claims": {
                "score": claims_score,
                "max_score": claims_cat["max_score"],
            },
            "links": {
                "score": links_score,
                "max_score": links_cat["max_score"],
            },
        },
    }


def _build_plain_language_explanation(
    findings: list[dict[str, Any]],
    score: float,
    max_score: float,
    risk_level: str,
    fictional_context: dict[str, Any],
) -> str:
    """Generate a concise, plain-English summary directly from actual findings."""
    if not findings:
        base = "No suspicious investment claims or risky links were detected on this webpage."
        if fictional_context.get("is_fictional_or_test_page"):
            return f"{base} The page also identifies itself as fictional test content."
        return base

    phrases: list[str] = []
    seen: set[str] = set()
    for finding in findings:
        category = str(finding.get("category") or "")
        phrase = _CATEGORY_DISPLAY.get(category, {}).get("summary_phrase")
        if phrase and phrase not in seen:
            seen.add(phrase)
            phrases.append(phrase)

    if len(phrases) == 1:
        joined = phrases[0]
    elif len(phrases) == 2:
        joined = f"{phrases[0]} and {phrases[1]}"
    elif len(phrases) > 2:
        joined = ", ".join(phrases[:-1]) + f", and {phrases[-1]}"
    else:
        joined = "promotional risk indicators"

    summary = (
        f"The webpage contains {joined}. Together, these findings resulted in "
        f"a score of {score:.0f} out of {max_score:.0f} ({risk_level} risk)."
    )
    if fictional_context.get("is_fictional_or_test_page"):
        summary += (
            " However, the page explicitly identifies itself as fictional test content, "
            "so it should not be treated as a real fraudulent investment service."
        )
    return summary


def _build_recommended_next_steps(
    findings: list[dict[str, Any]],
    risk_level: str,
    fictional_context: dict[str, Any],
) -> list[str]:
    """Generate practical verification steps tailored to the actual findings."""
    if fictional_context.get("is_fictional_or_test_page"):
        return [
            "Confirm that the page is being used strictly for testing or demonstration and not shared as a real investment offer.",
            "Do not send funds or personal information based on sample claims or fictional testimonials.",
            "If you encounter similar language on a live commercial site, verify the operator with an official financial regulator first.",
        ]

    categories = {str(f.get("category") or "") for f in findings}
    steps: list[str] = []

    if categories & {"guaranteed_returns", "risk_free_investment", "double_your_money", "fixed_periodic_profit", "unrealistic_profit_percentage", "unrealistic_return_timeframe"}:
        steps.append("Independently verify any return claims and check whether the organization is registered with a financial regulator.")
    if "urgency_tactic" in categories:
        steps.append("Pause before acting — urgency and limited-slot claims are commonly used to discourage due diligence.")
    if "suspicious_link" in categories:
        steps.append("Avoid logging in, downloading files, or entering payment details on unverified or shortened links.")
    if risk_level in {"Medium", "High"}:
        steps.append("Do not transfer money or share banking, UPI, or identity details until the company's credentials are independently confirmed.")
    if not steps:
        steps.append("Continue to verify the organization's official registration, disclosures, and terms independently before investing.")
    return steps


def _extract_contact_details(text: str) -> list[str]:
    emails = re.findall(r"(?<![\w.+-])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}(?![\w.-])", text, re.IGNORECASE)
    phones = re.findall(r"(?<!\d)(?:\+?\d[\d\s().-]{7,}\d)(?!\d)", text)
    return list(dict.fromkeys([*emails, *(phone.strip() for phone in phones)]))


def analyze_url(
    submitted_url: str,
    *,
    resolver: Resolver = _default_resolver,
    client: httpx.Client | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> dict:
    url, hostname = validate_url(submitted_url)
    validate_host(hostname, resolver)

    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout_seconds),
            headers={"User-Agent": "Crowd-Xray-URL-Analyzer/1.0"},
        )

    warnings: list[str] = []
    redirects = 0
    try:
        while True:
            validate_host(urlsplit(url).hostname or "", resolver)
            try:
                response = client.send(
                    client.build_request("GET", url, headers={"Accept": "text/html,application/xhtml+xml"}),
                    stream=True,
                )
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                raise URLAnalysisError(f"Website request failed or timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise URLAnalysisError(f"Website request failed: {exc}") from exc

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    raise URLAnalysisError("Redirect response did not contain a Location header.")
                redirects += 1
                if redirects > MAX_REDIRECTS:
                    raise URLAnalysisError("Too many redirects.")
                url = urljoin(str(response.url), location)
                try:
                    url, redirect_host = validate_url(url)
                except URLAnalysisError:
                    raise
                validate_host(redirect_host, resolver)
                response.close()
                continue

            status_code = response.status_code
            if status_code != 200 and not 200 <= status_code < 300:
                response_url = str(response.url)
                response.close()
                raise HTTPStatusError(
                    status_code,
                    str(response.reason_phrase or ""),
                    response_url,
                )

            content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type not in {"text/html", "application/xhtml+xml"}:
                raise URLAnalysisError(
                    f"Unsupported response content type '{content_type or '<none>'}'. "
                    "Only HTML responses can be analyzed."
                )

            body = bytearray()
            try:
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > max_response_bytes:
                        raise URLAnalysisError(
                            f"Response exceeds the {max_response_bytes} byte size limit."
                        )
            except URLAnalysisError:
                raise
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                raise URLAnalysisError(f"Website response failed or timed out: {exc}") from exc
            charset = "utf-8"
            content_type_header = response.headers.get("content-type", "")
            if "charset=" in content_type_header.lower():
                charset = content_type_header.lower().split("charset=", 1)[1].split(";", 1)[0].strip() or "utf-8"
            html = bytes(body).decode(charset, errors="replace")
            status_code = response.status_code
            final_url = str(response.url)
            break
    finally:
        if owns_client:
            client.close()

    parser = _HTMLExtractor()
    parser.feed(html)
    title = _clean_text(" ".join(parser.title_parts))
    description = _clean_text(parser.meta_description)
    visible_text = _clean_structured_text(parser.visible_parts)
    outgoing_links = list(dict.fromkeys(
        urljoin(final_url, link)
        for link in parser.links
        if link and not link.lower().startswith(("javascript:", "mailto:", "tel:", "data:"))
    ))

    evidence_text = "\n".join(part for part in (title, description, visible_text) if part)
    segments = _split_claim_text(evidence_text)
    fictional_context = _detect_fictional_context(segments)

    # Filter explicit fictional disclaimers and labelled fictional testimonials from scoring
    # while keeping all real promotional claim sentences intact.
    analyzable_segments = [
        segment for segment in segments
        if not _FICTIONAL_DISCLAIMER_RE.search(segment)
        and not _FICTIONAL_TESTIMONIAL_RE.search(segment)
    ]
    record_text = "\n".join(analyzable_segments)
    record = {"timestamp": None, "sender": "Webpage", "message": record_text}
    claim_results = check_claims([record]) if record_text.strip() else []

    link_messages = [{"timestamp": None, "sender": "Webpage", "message": link} for link in outgoing_links]
    link_results = check_links(link_messages) if link_messages else check_links([])

    report = assess_risk(
        parsed_messages=[record],
        similarity_results=None,
        burst_results=None,
        claim_results=claim_results,
        link_results=link_results,
    )

    suspicious_links = link_results.get("suspicious_links", [])
    findings = _extract_structured_findings(
        segments=segments,
        suspicious_links=suspicious_links,
        is_fictional=bool(fictional_context["is_fictional_or_test_page"]),
    )
    score_breakdown = _build_score_breakdown(report, claim_results, link_results)
    plain_explanation = _build_plain_language_explanation(
        findings=findings,
        score=report["overall_score"],
        max_score=report["max_possible_score"],
        risk_level=report["risk_level"],
        fictional_context=fictional_context,
    )
    recommended_next_steps = _build_recommended_next_steps(
        findings=findings,
        risk_level=report["risk_level"],
        fictional_context=fictional_context,
    )

    reasons = [
        reason
        for claim in claim_results
        for reason in claim.get("reasons", [])
    ]
    for link in suspicious_links:
        reasons.extend(link.get("reasons", []))

    if not evidence_text:
        warnings.append("No readable page text could be extracted.")

    claim_detector_assessment = {
        "status": "analyzed" if claim_results else "no_claims_detected",
        "raw_score": max(
            (int(claim.get("risk_score", 0)) for claim in claim_results),
            default=0,
        ),
        "risk_level": (
            max(
                claim_results,
                key=lambda claim: (
                    {"Low": 1, "Medium": 2, "High": 3}.get(
                        str(claim.get("risk_level", "Low")),
                        1,
                    )
                ),
            ).get("risk_level", "Low")
            if claim_results
            else "Low"
        ),
        "flagged_message_count": len(claim_results),
        "detected_categories": sorted({
            category
            for claim in claim_results
            for category in (claim.get("detected_claims", []) or [])
        }),
    }

    return {
        "url_submitted": submitted_url,
        "final_url": final_url,
        "status_code": status_code,
        "page_title": title,
        "meta_description": description,
        "visible_text": visible_text,
        "outgoing_links": outgoing_links,
        "extracted_evidence": {
            "percentages": extract_percentages(evidence_text),
            "amounts": extract_amounts(evidence_text),
            "upi_ids": extract_upi_ids(evidence_text),
            "contact_details": _extract_contact_details(evidence_text),
            "claims": claim_results,
        },
        "detected_claims": claim_results,
        "findings": findings,
        "score_breakdown": score_breakdown,
        "fictional_context": fictional_context,
        "recommended_next_steps": recommended_next_steps,
        "suspicious_links": suspicious_links,
        "claim_detector_assessment": claim_detector_assessment,
        "unified_claim_category": report["categories"]["claims"],
        "overall_assessment": {
            "score": report["overall_score"],
            "max_possible_score": report["max_possible_score"],
            "risk_level": report["risk_level"],
            "thresholds_used": report["thresholds_used"],
        },
        "assessment_explanation": plain_explanation,
        "risk_score": report["overall_score"],
        "risk_level": report["risk_level"],
        "reasons": reasons,
        "warnings": warnings,
        "missing_categories": report["missing_categories"],
    }
