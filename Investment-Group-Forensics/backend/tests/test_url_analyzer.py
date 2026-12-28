import os
import socket
import sys
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from url_analyzer import HTTPStatusError, URLAnalysisError, analyze_url
from main import app


PUBLIC_RESOLVER_RECORDS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
REAL_HTTPX_CLIENT = httpx.Client


def resolver_for(mapping):
    def resolve(hostname):
        address = mapping.get(hostname, "93.184.216.34")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]
    return resolve


def mock_client(handler):
    return REAL_HTTPX_CLIENT(transport=httpx.MockTransport(handler), follow_redirects=False)


class URLAnalyzerTests(unittest.TestCase):
    def test_valid_https_html_extraction(self):
        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text="<html><head><title>Example page</title><meta name='description' content='A normal overview'></head><body><p>Hello investors</p><a href='/about'>About</a></body></html>",
                request=request,
            )

        report = analyze_url(
            "https://example.com",
            resolver=resolver_for({"example.com": "93.184.216.34"}),
            client=mock_client(handler),
        )
        self.assertEqual(report["status_code"], 200)
        self.assertEqual(report["page_title"], "Example page")
        self.assertEqual(report["meta_description"], "A normal overview")
        self.assertIn("Hello investors", report["visible_text"])
        self.assertIn("https://example.com/about", report["outgoing_links"])

    def test_invalid_url_and_http_https_handling(self):
        for url in ("ftp://example.com/file", "not-a-url", "https:///missing-host"):
            with self.subTest(url=url):
                with self.assertRaises(URLAnalysisError):
                    analyze_url(url)

        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>OK</p>", request=request)

        for url in ("http://example.com", "https://example.com"):
            with self.subTest(url=url):
                report = analyze_url(url, resolver=resolver_for({}), client=mock_client(handler))
                self.assertEqual(report["status_code"], 200)

    def test_private_and_local_addresses_are_blocked(self):
        for hostname, address in (
            ("localhost", "127.0.0.1"),
            ("private.test", "10.0.0.8"),
            ("linklocal.test", "169.254.1.1"),
        ):
            with self.subTest(hostname=hostname):
                with self.assertRaises(URLAnalysisError):
                    analyze_url(
                        f"https://{hostname}/",
                        resolver=resolver_for({hostname: address}),
                    )

    def test_redirect_to_private_address_is_blocked(self):
        def handler(request):
            if str(request.url) == "https://public.test/":
                return httpx.Response(
                    302,
                    headers={"location": "http://private.test/"},
                    request=request,
                )
            raise AssertionError("Private redirect destination should not be fetched")

        with self.assertRaises(URLAnalysisError):
            analyze_url(
                "https://public.test/",
                resolver=resolver_for({"public.test": "93.184.216.34", "private.test": "10.0.0.2"}),
                client=mock_client(handler),
            )

    def test_timeout_is_handled(self):
        def handler(request):
            raise httpx.ReadTimeout("timed out", request=request)

        with self.assertRaises(URLAnalysisError):
            analyze_url(
                "https://example.com",
                resolver=resolver_for({}),
                client=mock_client(handler),
            )

    def test_http_404_is_reported_and_not_analyzed(self):
        def handler(request):
            return httpx.Response(404, headers={"content-type": "text/html"}, text="<p>missing</p>", request=request)

        with self.assertRaises(HTTPStatusError) as context:
            analyze_url("https://example.com/missing", resolver=resolver_for({}), client=mock_client(handler))
        self.assertEqual(context.exception.status_code, 404)
        self.assertIn("not analyzed", str(context.exception))

    def test_http_403_and_5xx_are_reported_and_not_analyzed(self):
        for status_code in (403, 500, 503):
            def handler(request, status_code=status_code):
                return httpx.Response(
                    status_code,
                    headers={"content-type": "text/html"},
                    text="<p>error page</p>",
                    request=request,
                )

            with self.subTest(status_code=status_code):
                with self.assertRaises(HTTPStatusError) as context:
                    analyze_url(
                        f"https://example.com/error-{status_code}",
                        resolver=resolver_for({}),
                        client=mock_client(handler),
                    )
                self.assertEqual(context.exception.status_code, status_code)
                self.assertIn("not analyzed", str(context.exception))

    def test_http_200_is_analyzed_as_success(self):
        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<html><head><title>200 Page</title></head><body><p>Successful page body</p></body></html>",
                request=request,
            )

        report = analyze_url(
            "https://example.com/success",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )
        self.assertEqual(report["status_code"], 200)
        self.assertEqual(report["page_title"], "200 Page")
        self.assertIn("Successful page body", report["visible_text"])

    def test_http_404_is_reported_by_api(self):
        def handler(request):
            return httpx.Response(
                404,
                headers={"content-type": "text/html"},
                text="<p>missing</p>",
                request=request,
            )

        with patch(
            "url_analyzer.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        ), patch(
            "url_analyzer.httpx.Client",
            side_effect=lambda *args, **kwargs: mock_client(handler),
        ):
            response = TestClient(app).post(
                "/analyze-url",
                json={"url": "https://example.com/missing"},
            )

        self.assertEqual(response.status_code, 404)
        self.assertIn("not analyzed", response.json()["detail"])

    def test_suspicious_claim_page(self):
        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<title>VIP Offer</title><p>We guarantee 40% monthly returns. This investment is completely risk-free.</p>",
                request=request,
            )

        report = analyze_url("https://example.com/offer", resolver=resolver_for({}), client=mock_client(handler))
        self.assertTrue(report["detected_claims"])

    def test_harmless_page_is_not_automatically_scam(self):
        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<title>Financial education</title><p>Review filings and verify adviser credentials before investing.</p>",
                request=request,
            )

        report = analyze_url("https://example.com/learn", resolver=resolver_for({}), client=mock_client(handler))
        self.assertEqual(report["risk_level"], "Low")
        self.assertEqual(report["detected_claims"], [])

    def test_response_size_limit(self):
        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b"x" * 100,
                request=request,
            )

        with self.assertRaises(URLAnalysisError):
            analyze_url(
                "https://example.com",
                resolver=resolver_for({}),
                client=mock_client(handler),
                max_response_bytes=10,
            )

    def test_suspicious_investment_page_regression(self):
        suspicious_html = (
            "<html><head><title>Guaranteed Income Club</title></head><body>"
            "<p>Guaranteed 40% monthly returns. Zero risk investment.</p>"
            "<p>Invest ₹5,000 today. Limited slots available.</p>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=suspicious_html,
                request=request,
            )

        harmless_html = (
            "<html><head><title>Investment Information</title></head><body>"
            "<p>Learn how to review filings and assess investment risks.</p>"
            "</body></html>"
        )

        def harmless_handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=harmless_html,
                request=request,
            )

        suspicious = analyze_url(
            "https://example.com/offer",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )
        harmless = analyze_url(
            "https://example.com/learn",
            resolver=resolver_for({}),
            client=mock_client(harmless_handler),
        )

        self.assertEqual(suspicious["page_title"], "Guaranteed Income Club")
        self.assertIn("Guaranteed 40% monthly returns", suspicious["visible_text"])
        self.assertTrue(suspicious["detected_claims"])
        claim_categories = {
            category
            for claim in suspicious["detected_claims"]
            for category in claim["detected_claims"]
        }
        self.assertIn("guaranteed_returns", claim_categories)
        self.assertIn("risk_free_investment", claim_categories)
        self.assertIn("urgency_tactic", claim_categories)
        self.assertIn("40%", suspicious["extracted_evidence"]["percentages"])
        self.assertTrue(
            any("₹5,000" in amount or "5000" in amount
                for amount in suspicious["extracted_evidence"]["amounts"]),
            suspicious["extracted_evidence"]["amounts"],
        )
        self.assertTrue(suspicious["reasons"])
        self.assertGreater(suspicious["risk_score"], 0)

        self.assertEqual(harmless["detected_claims"], [])
        self.assertEqual(harmless["risk_level"], "Low")

    def test_suspicious_investment_page_via_api(self):
        html = (
            "<html><head><title>Guaranteed Income Club</title></head><body>"
            "<p>Guaranteed 40% monthly returns. Zero risk investment.</p>"
            "<p>Invest ₹5,000 today. Limited slots available.</p>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=html,
                request=request,
            )

        with patch(
            "url_analyzer.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        ), patch(
            "url_analyzer.httpx.Client",
            side_effect=lambda *args, **kwargs: mock_client(handler),
        ):
            response = TestClient(app).post(
                "/analyze-url",
                json={"url": "https://example.com/offer"},
            )

        self.assertEqual(response.status_code, 200, response.text)
        report = response.json()
        self.assertEqual(report["page_title"], "Guaranteed Income Club")
        self.assertIn("Guaranteed 40% monthly returns", report["visible_text"])
        self.assertIn("40%", report["extracted_evidence"]["percentages"])
        self.assertTrue(
            any("₹5,000" in amount or "5000" in amount
                for amount in report["extracted_evidence"]["amounts"]),
            report["extracted_evidence"]["amounts"],
        )
        self.assertTrue(report["detected_claims"])
        self.assertTrue(report["reasons"])
        self.assertGreater(report["risk_score"], 0)

    def test_url_claim_detector_and_overall_assessments_are_distinct(self):
        html = (
            "<html><head><title>Five Claim Offer</title></head><body>"
            "<p>Guaranteed monthly returns. 40% monthly returns.</p>"
            "<p>Zero risk investment. Limited slots available.</p>"
            "<p>Invest ₹5,000 today.</p>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=html,
                request=request,
            )

        report = analyze_url(
            "https://example.com/multi-claim",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )

        detector = report["claim_detector_assessment"]
        unified_claims = report["unified_claim_category"]
        overall = report["overall_assessment"]

        self.assertGreaterEqual(len(detector["detected_categories"]), 5)
        self.assertGreater(detector["raw_score"], 0)
        self.assertEqual(detector["risk_level"], "High")
        self.assertGreaterEqual(unified_claims["score"], 25.0)
        self.assertEqual(unified_claims["max_score"], 60.0)
        self.assertGreaterEqual(overall["score"], 25.0)
        self.assertEqual(overall["risk_level"], "Medium")
        self.assertEqual(report["risk_score"], overall["score"])
        self.assertEqual(report["risk_level"], overall["risk_level"])

    def test_duplicate_claim_does_not_receive_independent_message_bonus(self):
        claim = {
            "timestamp": None,
            "sender": "A",
            "message": "Guaranteed 40% monthly returns. Zero risk investment.",
            "risk_level": "High",
            "detected_claims": ["guaranteed_returns", "risk_free_investment"],
        }
        from risk_scoring import assess_risk

        duplicate_report = assess_risk(
            parsed_messages=[claim, dict(claim, sender="B")],
            similarity_results=[],
            burst_results={"burst_windows": [], "burst_senders": []},
            claim_results=[claim, dict(claim, sender="B")],
            link_results={"suspicious_links": [], "repeated_links": [], "repeated_domains": []},
        )
        single_report = assess_risk(
            parsed_messages=[claim],
            similarity_results=[],
            burst_results={"burst_windows": [], "burst_senders": []},
            claim_results=[claim],
            link_results={"suspicious_links": [], "repeated_links": [], "repeated_domains": []},
        )
        self.assertEqual(
            duplicate_report["categories"]["claims"]["score"],
            single_report["categories"]["claims"]["score"],
        )

    def test_global_claim_scoring_matches_across_parsed_and_text_records(self):
        text = (
            "Guaranteed 40% monthly returns. Zero risk investment. "
            "Double your money in 7 days. Limited slots available."
        )
        from claim_checker import check_claims
        from risk_scoring import assess_risk

        claims = check_claims([{
            "timestamp": None,
            "sender": "Shared",
            "message": text,
        }])
        report = assess_risk(
            parsed_messages=[{"timestamp": None, "sender": "Shared", "message": text}],
            similarity_results=[],
            burst_results={"burst_windows": [], "burst_senders": []},
            claim_results=claims,
            link_results={"suspicious_links": [], "repeated_links": [], "repeated_domains": []},
        )
        self.assertGreaterEqual(report["categories"]["claims"]["score"], 25.0)

    def test_fictional_test_page_context_findings_and_breakdown(self):
        html = (
            "<html><head><title>Fictional Test Page</title></head><body>"
            "<h1>FICTIONAL TEST PAGE — NO REAL INVESTMENTS OR FINANCIAL SERVICES</h1>"
            "<p>This page is created exclusively to test Crowd X-ray URL analysis.</p>"
            "<p>Guaranteed 40% monthly returns.</p>"
            "<p>Zero risk investment opportunity.</p>"
            "<p>Limited slots available — invest today before this opportunity disappears!</p>"
            "<p>Guaranteed 40% monthly returns.</p>"
            "<blockquote>\"I doubled my money in 7 days!\" — Fictional testimonial.</blockquote>"
            "<p>All investment claims and testimonials are fabricated.</p>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=html,
                request=request,
            )

        report = analyze_url(
            "https://example.com/fictional-test",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )

        fictional = report["fictional_context"]
        self.assertTrue(fictional["is_fictional_or_test_page"])
        self.assertTrue(fictional["signals"])
        self.assertTrue(fictional["testimonials"])

        findings = report["findings"]
        self.assertTrue(findings)
        # Ensure disclaimers & fictional testimonials are NOT flagged as findings.
        for item in findings:
            lower_excerpt = item["excerpt"].lower()
            self.assertNotIn("no real investments", lower_excerpt)
            self.assertNotIn("created exclusively to test", lower_excerpt)
            self.assertNotIn("all investment claims and testimonials are fabricated", lower_excerpt)
            self.assertNotIn("fictional testimonial", lower_excerpt)
            # Individual excerpts only, never the whole page.
            self.assertLess(len(item["excerpt"]), 200)
            self.assertTrue(item["title"])
            self.assertTrue(item["explanation"])
            self.assertIn(item["severity"], {"Low", "Medium", "High"})
            self.assertTrue(item["is_fictional_context"])

        # Repeated identical "Guaranteed 40% monthly returns." must be deduplicated.
        guaranteed_cards = [f for f in findings if f["category"] == "guaranteed_returns"]
        self.assertEqual(len(guaranteed_cards), 1)
        self.assertTrue(guaranteed_cards[0]["highlighted_phrases"])

        categories = {f["category"] for f in findings}
        self.assertIn("guaranteed_returns", categories)
        self.assertIn("risk_free_investment", categories)
        self.assertIn("urgency_tactic", categories)
        self.assertNotIn("double_your_money", categories)

        # Breakdown sums accurately to overall_assessment score and matches top-level score.
        breakdown = report["score_breakdown"]
        self.assertEqual(breakdown["total_score"], report["overall_assessment"]["score"])
        self.assertEqual(breakdown["total_score"], report["risk_score"])
        self.assertEqual(breakdown["risk_level"], report["overall_assessment"]["risk_level"])
        item_sum = round(sum(item["points"] for item in breakdown["items"]), 2)
        self.assertEqual(item_sum, breakdown["total_score"])

        # Plain-language explanation contains no raw backend field names and notes fictional context.
        explanation = report["assessment_explanation"]
        for raw_key in ("claim_detector_assessment", "unified_claim_category", "overall_assessment"):
            self.assertNotIn(raw_key, explanation)
        self.assertIn("fictional", explanation.lower())

        # Repetitive disclaimer removed from warnings.
        self.assertNotIn(
            "Automated page evidence is not proof of fraud and external claims could not be independently verified.",
            report["warnings"],
        )
        self.assertTrue(report["recommended_next_steps"])

    def test_clean_page_has_empty_findings_and_breakdown(self):
        html = (
            "<html><head><title>Investor Education</title></head><body>"
            "<p>Compare fees and read audited annual reports before investing.</p>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=html,
                request=request,
            )

        report = analyze_url(
            "https://example.com/education",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["score_breakdown"]["items"], [])
        self.assertEqual(report["score_breakdown"]["total_score"], 0.0)
        self.assertFalse(report["fictional_context"]["is_fictional_or_test_page"])
        self.assertEqual(report["risk_level"], "Low")

    def test_urgency_excerpts_are_grouped_as_medium_and_join_now_is_contextual(self):
        html = (
            "<html><head><title>VIP Club</title></head><body>"
            "<p>Limited Slots Available — Join Today!</p>"
            "<p>JOIN NOW</p>"
            "<p>Limited Time Opportunity!</p>"
            "<p>Limited Slots Available — Join Today!</p>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=html,
                request=request,
            )

        report = analyze_url(
            "https://example.com/urgency",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )
        findings = report["findings"]
        self.assertEqual(len(findings), 1)
        urgency = findings[0]
        self.assertEqual(urgency["category"], "urgency_tactic")
        self.assertEqual(urgency["title"], "Urgency and scarcity")
        self.assertEqual(urgency["severity"], "Medium")
        self.assertNotIn("Why it matters:", urgency["explanation"])

        excerpt_texts = [item["text"] for item in urgency["excerpts"]]
        self.assertEqual(
            excerpt_texts,
            [
                "Limited Slots Available — Join Today!",
                "Limited Time Opportunity!",
                "JOIN NOW",
            ],
        )
        # Contextual CTA must not independently highlight or inflate score.
        self.assertTrue(urgency["excerpts"][2]["contextual"])
        self.assertEqual(urgency["excerpts"][2]["highlighted_phrases"], [])
        self.assertEqual(report["risk_score"], 10.0)
        self.assertEqual(report["risk_level"], "Low")

    def test_generic_cta_alone_is_not_flagged(self):
        html = (
            "<html><head><title>Portal</title></head><body>"
            "<a href='/join'>JOIN NOW</a>"
            "<a href='/info'>Learn more</a>"
            "<a href='/go'>Click here</a>"
            "</body></html>"
        )

        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                text=html,
                request=request,
            )

        report = analyze_url(
            "https://example.com/cta-only",
            resolver=resolver_for({}),
            client=mock_client(handler),
        )
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["detected_claims"], [])
        self.assertEqual(report["risk_score"], 0.0)
        self.assertEqual(report["risk_level"], "Low")


if __name__ == "__main__":
    unittest.main()
