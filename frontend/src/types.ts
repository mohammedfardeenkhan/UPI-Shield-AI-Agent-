export type InputType = "auto" | "sms" | "upi_request" | "url";

export type RiskLevel = "Low" | "Medium" | "High" | "Critical";

export type NavSection = "dashboard" | "analyzer" | "history" | "settings";

export interface AnalyzeResponse {
  risk_level: RiskLevel;
  risk_score: number;
  detected_scam_patterns: string[];
  explanation: string;
  recommended_actions: string[];
  analysis_source: "gemini" | "rule_based_fallback";
  fallback_reason: string | null;
  disclaimer: string;
}

export interface HealthStatus {
  status: string;
  gemini_configured: boolean;
  model: string;
  fallback_mode: string;
}

export interface ScanRecord {
  id: string;
  content: string;
  inputType: InputType;
  timestamp: string;
  isDemo: boolean;
  result: AnalyzeResponse;
}

export interface SampleCase {
  label: string;
  inputType: InputType;
  content: string;
}

export type SignalStatus = "detected" | "elevated" | "clear";

export interface ThreatSignalItem {
  key: "brand_impersonation" | "urgency_fear" | "phishing_indicators" | "suspicious_urls";
  title: string;
  status: SignalStatus;
  summary: string;
}
