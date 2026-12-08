import type { SampleCase, ScanRecord } from "../types";

export const SAMPLE_CASES: SampleCase[] = [
  {
    label: "Fake KYC SMS",
    inputType: "sms",
    content:
      "URGENT: Your SBI YONO account will be blocked in 2 hours due to pending KYC. Update immediately at http://bit.ly/sbi-kyc-verify-now or call 98XXXXXX10.",
  },
  {
    label: "UPI Collect Scam",
    inputType: "upi_request",
    content:
      "upi://pay?pa=refund-helpdesk@okaxis&pn=CustomerCare&am=4999&tn=Enter%20UPI%20PIN%20to%20receive%20cashback",
  },
  {
    label: "Phishing URL",
    inputType: "url",
    content: "http://paytm-kyc-reward-claim.xyz/verify-upi-pin",
  },
  {
    label: "Legit Bank Alert",
    inputType: "sms",
    content:
      "Your A/c XX4321 is debited for INR 250.00 on 26-11-2026 via UPI Ref No 633145892012. Available bal: INR 14,820.50.",
  },
];

const DEMO_DISCLAIMER =
  "AI-assisted assessment only — not a verified fraud finding. Always confirm payment requests directly inside your official bank or UPI app.";

export const DEMO_SCAN_RECORDS: ScanRecord[] = [
  {
    id: "DEMO-104",
    content:
      "URGENT: Your SBI YONO account will be blocked in 2 hours due to pending KYC. Update immediately at http://bit.ly/sbi-kyc-verify-now.",
    inputType: "sms",
    timestamp: "2026-11-26T20:15:00.000Z",
    isDemo: true,
    result: {
      risk_level: "Critical",
      risk_score: 96,
      detected_scam_patterns: [
        "Brand Impersonation (SBI YONO)",
        "Urgency / Account Suspension Threat",
        "Shortened Phishing URL",
        "KYC Credential Harvesting",
      ],
      explanation:
        "Sample demonstration record: Combines bank impersonation, artificial urgency, and a shortened HTTP link typical of KYC smishing campaigns.",
      recommended_actions: [
        "Do not open shortened links in unsolicited SMS messages.",
        "Verify KYC status directly inside the official YONO SBI app.",
        "Block the sender and report via cybercrime.gov.in.",
      ],
      analysis_source: "gemini",
      fallback_reason: null,
      disclaimer: DEMO_DISCLAIMER,
    },
  },
  {
    id: "DEMO-103",
    content:
      "upi://pay?pa=refund-helpdesk@okaxis&pn=CustomerCare&am=4999&tn=Enter%20UPI%20PIN%20to%20receive%20cashback",
    inputType: "upi_request",
    timestamp: "2026-11-26T19:42:00.000Z",
    isDemo: true,
    result: {
      risk_level: "High",
      risk_score: 84,
      detected_scam_patterns: [
        "UPI PIN-to-Receive Deception",
        "Pre-filled Debit Deep Link (INR 4,999)",
        "Impersonated Support VPA",
      ],
      explanation:
        "Sample demonstration record: Clicking a upi://pay deep link initiates an outgoing debit of INR 4,999 while misleadingly claiming a cashback receipt.",
      recommended_actions: [
        "Never enter your UPI PIN to receive refunds or cashback.",
        "Decline the payment request immediately.",
      ],
      analysis_source: "gemini",
      fallback_reason: null,
      disclaimer: DEMO_DISCLAIMER,
    },
  },
  {
    id: "DEMO-102",
    content: "http://paytm-kyc-reward-claim.xyz/verify-upi-pin",
    inputType: "url",
    timestamp: "2026-11-26T18:55:00.000Z",
    isDemo: true,
    result: {
      risk_level: "Critical",
      risk_score: 92,
      detected_scam_patterns: [
        "Lookalike Brand Domain",
        "High-Risk TLD (.xyz)",
        "Insecure HTTP Protocol",
        "PIN Harvesting Path",
      ],
      explanation:
        "Sample demonstration record: Non-official domain mimicking Paytm on an unencrypted HTTP endpoint requesting UPI PIN verification.",
      recommended_actions: [
        "Do not visit the URL or submit payment credentials.",
        "Use only official verified apps from Google Play or the App Store.",
      ],
      analysis_source: "gemini",
      fallback_reason: null,
      disclaimer: DEMO_DISCLAIMER,
    },
  },
  {
    id: "DEMO-101",
    content:
      "Dear customer, your electricity bill for Rs. 1,420 is overdue. Avoid disconnection tonight by calling 91XXXXXX44.",
    inputType: "sms",
    timestamp: "2026-11-26T17:30:00.000Z",
    isDemo: true,
    result: {
      risk_level: "Medium",
      risk_score: 62,
      detected_scam_patterns: [
        "Disconnection Urgency Threat",
        "Unverified Callback Phone Number",
      ],
      explanation:
        "Sample demonstration record: Uses utility disconnection fear to push the recipient toward an unverified phone line often linked to remote-access scams.",
      recommended_actions: [
        "Check bill status only in your official utility portal or UPI biller section.",
        "Never install screen-sharing apps requested over a callback.",
      ],
      analysis_source: "rule_based_fallback",
      fallback_reason: "Sample DEMO entry",
      disclaimer: DEMO_DISCLAIMER,
    },
  },
  {
    id: "DEMO-100",
    content:
      "Your A/c XX4321 is debited for INR 250.00 on 26-11-2026 via UPI Ref No 633145892012. Available bal: INR 14,820.50.",
    inputType: "sms",
    timestamp: "2026-11-26T16:10:00.000Z",
    isDemo: true,
    result: {
      risk_level: "Low",
      risk_score: 8,
      detected_scam_patterns: ["Standard Transaction Alert Pattern"],
      explanation:
        "Sample demonstration record: Read-only transaction notification containing no external links, callback traps, or PIN/OTP requests.",
      recommended_actions: [
        "Confirm the INR 250.00 debit matches your recent UPI transaction history.",
      ],
      analysis_source: "gemini",
      fallback_reason: null,
      disclaimer: DEMO_DISCLAIMER,
    },
  },
];

