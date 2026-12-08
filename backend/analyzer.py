import asyncio
import os
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

from google import genai
from google.genai import types

from schemas import (
    AI_ASSESSMENT_DISCLAIMER,
    AnalyzeResponse,
    GeminiAnalysisPayload,
    InputType,
    RiskLevel,
)

PLACEHOLDER_KEYS = {
    "",
    "your_gemini_api_key_here",
    "your_api_key_here",
    "replace_with_your_gemini_api_key",
    "changeme",
}

SYSTEM_PROMPT = """You are UPI Shield AI, a cybersecurity analyst specializing in Indian UPI (Unified Payments Interface) fraud, SMS phishing (smishing), fake payment/collect requests, and malicious URLs.

Analyze the user-provided SMS message, UPI payment request (such as a upi://pay link, VPA, or collect prompt), or URL.
Evaluate common Indian UPI scam tactics including:
- PIN-to-receive / collect-request deception (asking a user to enter their UPI PIN or approve a collect request to receive a refund, cashback, prize, or OLX/marketplace payment)
- KYC / PAN / Aadhaar / bank account suspension urgency threats
- Brand impersonation (SBI, HDFC, ICICI, Axis, NPCI, RBI, Paytm, PhonePe, Google Pay, electricity/telecom providers)
- Suspicious or shortened URLs, lookalike domains, IP URLs, or APK/remote-access app lures (AnyDesk, TeamViewer, QuickSupport)
- Mismatched or suspicious UPI VPAs and pre-filled payment deep links (`upi://pay?...`)

Rules:
- Return ONLY structured JSON matching the schema.
- `risk_score` must be an integer from 0 to 100.
- `risk_level` must be one of: "Low", "Medium", "High", "Critical".
- Keep `explanation` concise, factual, and framed as an assessment of risk signals rather than a definitive legal/forensic verdict.
- Provide practical, actionable `recommended_actions`.
"""


@dataclass(frozen=True)
class RuleMatch:
    pattern_name: str
    weight: int
    action: str | None = None


RULES: list[tuple[re.Pattern[str], RuleMatch]] = [
    (
        re.compile(
            r"(enter\s+(your\s+)?(upi\s+)?pin|pin\s+to\s+receive|accept\s+(the\s+)?collect|approve\s+(payment|request)\s+to\s+receive|scan\s+qr\s+to\s+receive)",
            re.IGNORECASE,
        ),
        RuleMatch(
            pattern_name="UPI PIN / Collect-to-Receive Deception",
            weight=45,
            action="Never enter your UPI PIN or approve a collect request to receive money; PIN is only required to send funds.",
        ),
    ),
    (
        re.compile(
            r"(kyc\s*(expired|pending|update|suspended|blocked)|account\s*(blocked|suspended|frozen|deactivated)|pan\s*card\s*update|immediately|within\s*\d+\s*(hour|hr|min))",
            re.IGNORECASE,
        ),
        RuleMatch(
            pattern_name="Urgency / Account Suspension Threat",
            weight=30,
            action="Do not act on urgent account-block threats; verify your status directly inside your official bank app.",
        ),
    ),
    (
        re.compile(
            r"(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|\.apk\b)",
            re.IGNORECASE,
        ),
        RuleMatch(
            pattern_name="Remote Access / Malicious App Lure",
            weight=45,
            action="Never install screen-sharing apps or APK files requested by unknown callers or messages.",
        ),
    ),
    (
        re.compile(
            r"(lottery|won\s*(rs|inr|₹|\$)?\s*\d+|cashback\s*claim|claim\s*(your\s*)?(prize|reward|refund)|olx\s*army)",
            re.IGNORECASE,
        ),
        RuleMatch(
            pattern_name="Too-Good-To-Be-True Reward / Refund Bait",
            weight=25,
            action="Treat unsolicited prize, cashback, or instant-refund claims with extreme caution.",
        ),
    ),
    (
        re.compile(
            r"(sbi|hdfc|icici|axis|paytm|phonepe|gpay|google\s*pay|npci|rbi|airtel|jio|electricity\s*bill)",
            re.IGNORECASE,
        ),
        RuleMatch(
            pattern_name="Institution / Payment Brand Reference",
            weight=10,
            action=None,
        ),
    ),
    (
        re.compile(r"(otp|cvv|card\s*number|mpin|atm\s*pin)", re.IGNORECASE),
        RuleMatch(
            pattern_name="Sensitive Credential Request",
            weight=35,
            action="Never share OTPs, MPIN, ATM PIN, or card details with anyone via SMS, link, or call.",
        ),
    ),
]

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "shorturl.at",
    "tiny.cc",
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".click", ".buzz", ".work", ".info")

URL_REGEX = re.compile(r"https?://[^\s<>\"']+|(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy)/[^\s<>\"']+", re.IGNORECASE)
UPI_URI_REGEX = re.compile(r"upi://pay\?[^\s<>\"']+", re.IGNORECASE)
VPA_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b")


def is_api_key_configured(api_key: str | None) -> bool:
    if not api_key:
        return False
    normalized = api_key.strip().lower()
    return normalized not in PLACEHOLDER_KEYS and not normalized.startswith("your_")


def _score_to_risk_level(score: int) -> RiskLevel:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _inspect_urls(text: str) -> tuple[int, list[str], list[str]]:
    score = 0
    patterns: list[str] = []
    actions: list[str] = []

    raw_urls = URL_REGEX.findall(text)
    if not raw_urls:
        return score, patterns, actions

    for raw_url in raw_urls:
        normalized = raw_url if raw_url.lower().startswith("http") else f"https://{raw_url}"
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()

        if parsed.scheme == "http":
            score += 20
            patterns.append("Insecure HTTP Link")
            actions.append("Avoid entering personal or banking details on non-HTTPS links.")

        if host in SHORTENER_DOMAINS:
            score += 25
            patterns.append("Obfuscated / Shortened URL")
            actions.append("Do not open shortened links from unsolicited payment or bank messages.")

        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            score += 35
            patterns.append("Raw IP Address URL")
            actions.append("Legitimate banks and UPI apps do not ask you to verify via raw IP URLs.")

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            score += 25
            patterns.append("High-Risk / Uncommon Domain TLD")
            actions.append("Verify the official domain of the institution before opening any link.")

        if any(brand in host for brand in ("sbi", "hdfc", "icici", "paytm", "phonepe", "gpay", "npci", "kyc")) and not host.endswith(
            (".sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "paytm.com", "phonepe.com", "npci.org.in")
        ):
            score += 35
            patterns.append("Suspected Lookalike / Brand-Impersonating Domain")
            actions.append("Only trust official bank domains and verified mobile apps.")

        if "@" in parsed.netloc:
            score += 30
            patterns.append("Deceptive '@' Credential Syntax in URL")

    if not actions:
        score += 10
        patterns.append("External Link Present in Message")
        actions.append("Inspect the destination domain carefully before clicking any link.")

    return score, patterns, actions


def _inspect_upi_indicators(text: str, input_type: InputType) -> tuple[int, list[str], list[str]]:
    score = 0
    patterns: list[str] = []
    actions: list[str] = []

    upi_matches = UPI_URI_REGEX.findall(text)
    for uri in upi_matches:
        parsed = urlparse(uri)
        params = parse_qs(parsed.query)
        payee = params.get("pa", [""])[0]
        amount = params.get("am", [""])[0]
        note = params.get("tn", [""])[0]

        patterns.append("Pre-filled UPI Payment Deep Link (`upi://pay`)")
        score += 20
        if amount:
            patterns.append(f"Pre-filled Debit Amount (INR {amount})")
            score += 15
        if re.search(r"(refund|cashback|prize|kyc|receive|claim)", note, re.IGNORECASE):
            patterns.append("Deceptive Refund/Reward Note in UPI Pay Link")
            score += 35
        if payee and re.search(r"(support|helpdesk|kyc|refund|care|official)", payee, re.IGNORECASE):
            patterns.append("Impersonation Keywords in Payee VPA")
            score += 25
        actions.append("Remember: clicking a `upi://pay` link initiates an outgoing payment, not a receipt.")

    if input_type == "upi_request" and not upi_matches:
        vpas = VPA_REGEX.findall(text)
        if vpas:
            for vpa in vpas:
                if re.search(r"(support|helpdesk|kyc|refund|care|customer)", vpa, re.IGNORECASE):
                    patterns.append("Suspicious Support/Refund VPA Pattern")
                    score += 30
                    actions.append("Official banks and customer support teams never use personal-looking VPAs for verification.")

    return score, patterns, actions


def analyze_with_rules(content: str, input_type: InputType, fallback_reason: str | None = None) -> AnalyzeResponse:
    """Deterministic heuristic engine used when Gemini is unavailable."""
    total_score = 0
    patterns: list[str] = []
    actions: list[str] = []

    for regex, match in RULES:
        if regex.search(content):
            total_score += match.weight
            patterns.append(match.pattern_name)
            if match.action:
                actions.append(match.action)

    url_score, url_patterns, url_actions = _inspect_urls(content)
    total_score += url_score
    patterns.extend(url_patterns)
    actions.extend(url_actions)

    upi_score, upi_patterns, upi_actions = _inspect_upi_indicators(content, input_type)
    total_score += upi_score
    patterns.extend(upi_patterns)
    actions.extend(upi_actions)

    # Reduce false positives on standard read-only debit/credit alerts without links or PIN prompts.
    has_only_brand_ref = patterns == ["Institution / Payment Brand Reference"]
    if has_only_brand_ref and re.search(r"(credited|debited|a/c|acct|utr|ref\s*no)", content, re.IGNORECASE):
        total_score = 10
        patterns = ["Standard Transaction Alert Pattern"]

    risk_score = max(0, min(100, total_score))
    risk_level = _score_to_risk_level(risk_score)

    # Deduplicate while preserving order
    unique_patterns = list(dict.fromkeys(patterns))
    unique_actions = list(dict.fromkeys(actions))

    if not unique_patterns:
        unique_patterns = ["No High-Risk Scam Indicators Matched"]

    if not unique_actions:
        if risk_score >= 25:
            unique_actions = [
                "Verify the sender and request independently through your official bank or UPI app.",
                "Do not share your UPI PIN, OTP, or banking credentials.",
            ]
        else:
            unique_actions = [
                "No obvious scam pattern matched, but always double-check the recipient VPA and amount before approving any UPI transaction.",
            ]

    if risk_level in ("High", "Critical"):
        explanation = (
            f"Rule-based assessment flagged {len(unique_patterns)} high-risk indicator(s) "
            f"commonly associated with UPI social engineering or phishing."
        )
    elif risk_level == "Medium":
        explanation = (
            "Rule-based assessment detected moderate caution signals (such as unverified links or payment cues). "
            "Verify the sender before taking action."
        )
    else:
        explanation = (
            "Rule-based assessment did not detect strong UPI scam indicators in the provided text, "
            "though heuristic checks cannot guarantee authenticity."
        )

    return AnalyzeResponse(
        risk_level=risk_level,
        risk_score=risk_score,
        detected_scam_patterns=unique_patterns,
        explanation=explanation,
        recommended_actions=unique_actions,
        analysis_source="rule_based_fallback",
        fallback_reason=fallback_reason,
        disclaimer=AI_ASSESSMENT_DISCLAIMER,
    )


def _call_gemini_sync(api_key: str, model_name: str, content: str, input_type: InputType) -> GeminiAnalysisPayload:
    client = genai.Client(api_key=api_key)
    prompt = (
        f"Input type hint: {input_type}\n"
        f"Content to assess:\n\"\"\"\n{content}\n\"\"\""
    )
    response = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
            response_schema=GeminiAnalysisPayload,
            temperature=0.1,
        ),
    )

    if isinstance(response.parsed, GeminiAnalysisPayload):
        return response.parsed

    if response.text:
        return GeminiAnalysisPayload.model_validate_json(response.text)

    raise ValueError("Gemini returned an empty response.")


async def analyze_content(content: str, input_type: InputType = "auto") -> AnalyzeResponse:
    """Analyze suspicious SMS, UPI payment requests, or URLs with Gemini and rule-based fallback."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model_name = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite").strip() or "gemini-3.1-flash-lite"

    if not is_api_key_configured(api_key):
        return analyze_with_rules(
            content=content,
            input_type=input_type,
            fallback_reason="GEMINI_API_KEY is not configured in backend/.env; using rule-based fallback.",
        )

    try:
        payload = await asyncio.wait_for(
            asyncio.to_thread(_call_gemini_sync, api_key, model_name, content, input_type),
            timeout=15.0,
        )
        return AnalyzeResponse(
            risk_level=payload.risk_level,
            risk_score=payload.risk_score,
            detected_scam_patterns=payload.detected_scam_patterns or ["No High-Risk Scam Indicators Identified"],
            explanation=payload.explanation,
            recommended_actions=payload.recommended_actions
            or ["Verify payment requests directly inside your official bank or UPI app."],
            analysis_source="gemini",
            fallback_reason=None,
            disclaimer=AI_ASSESSMENT_DISCLAIMER,
        )
    except Exception as exc:
        return analyze_with_rules(
            content=content,
            input_type=input_type,
            fallback_reason=f"Gemini API unavailable ({type(exc).__name__}); using rule-based fallback.",
        )

