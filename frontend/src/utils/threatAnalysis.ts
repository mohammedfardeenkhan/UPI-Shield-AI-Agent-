import type { AnalyzeResponse, InputType, SignalStatus, ThreatSignalItem } from "../types";

export function formatInputTypeLabel(type: InputType): string {
  switch (type) {
    case "sms":
      return "SMS";
    case "upi_request":
      return "UPI Request";
    case "url":
      return "URL";
    case "auto":
    default:
      return "Auto-detect";
  }
}

export function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
  }).format(date);
}

export function formatShortTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("en-IN", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}

export function deriveThreatSignals(
  result: AnalyzeResponse,
  content: string,
  inputType: InputType
): ThreatSignalItem[] {
  const haystack = `${result.detected_scam_patterns.join(" ")} ${result.explanation} ${content}`.toLowerCase();
  const isHighScore = result.risk_score >= 50;

  const hasBrand =
    /(impersonat|lookalike|sbi|hdfc|icici|axis|paytm|phonepe|gpay|google pay|npci|rbi|customer\s*care|helpdesk|support)/.test(
      haystack
    ) && result.risk_score >= 25;

  const hasUrgency =
    /(urgen|block|suspend|deactivat|expir|immediately|within\s*\d+|disconnect|fear|threat|last\s*chance|tonight)/.test(
      haystack
    );

  const hasPhishing =
    /(phish|kyc|pin|collect|credential|harvest|otp|cvv|mpin|anydesk|teamviewer|quicksupport|refund|cashback|reward|upi:\/\/pay)/.test(
      haystack
    ) && result.risk_score >= 20;

  const hasSuspiciousUrl =
    /(http:\/\/|https:\/\/|bit\.ly|tinyurl|cutt\.ly|rb\.gy|\.xyz|\.top|\.tk|\.click|shortened url|raw ip|lookalike.*domain|url)/.test(
      haystack
    ) &&
    (inputType === "url" ||
      /http:\/\/|https:\/\/|bit\.ly|tinyurl|cutt\.ly|rb\.gy|\.xyz|\.top|\.tk|\.click/.test(content.toLowerCase()) ||
      /(url|link|domain)/.test(result.detected_scam_patterns.join(" ").toLowerCase()));

  const resolveStatus = (matched: boolean, elevatedCheck: boolean): SignalStatus => {
    if (matched && isHighScore) return "detected";
    if (matched || elevatedCheck) return "elevated";
    return "clear";
  };

  return [
    {
      key: "brand_impersonation",
      title: "Brand Impersonation",
      status: resolveStatus(hasBrand, false),
      summary: hasBrand
        ? "Signals reference trusted bank, UPI app, or support branding in an unverified context."
        : "No deceptive bank or payment-provider impersonation patterns flagged.",
    },
    {
      key: "urgency_fear",
      title: "Urgency & Fear Tactics",
      status: resolveStatus(hasUrgency, false),
      summary: hasUrgency
        ? "Detected pressure language (account freeze, KYC deadline, or disconnection threat)."
        : "No coercive deadline or account-suspension fear cues detected.",
    },
    {
      key: "phishing_indicators",
      title: "Phishing Indicators",
      status: resolveStatus(hasPhishing, false),
      summary: hasPhishing
        ? "Contains credential, UPI PIN, collect-to-receive, or reward-lure phishing signals."
        : "No credential-harvesting or deceptive UPI PIN prompts identified.",
    },
    {
      key: "suspicious_urls",
      title: "Suspicious URLs",
      status: resolveStatus(hasSuspiciousUrl, inputType === "url" && result.risk_score >= 25),
      summary: hasSuspiciousUrl
        ? "Flagged unencrypted HTTP, URL shortener, lookalike domain, or risky link syntax."
        : "No suspicious external link or obfuscated domain flagged.",
    },
  ];
}

