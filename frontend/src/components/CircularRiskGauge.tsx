import { OctagonAlert, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import type { RiskLevel } from "../types";

interface CircularRiskGaugeProps {
  score: number;
  level: RiskLevel;
}

const LEVEL_CONFIG: Record<
  RiskLevel,
  {
    color: string;
    trackGlow: string;
    badgeClass: string;
    label: string;
    Icon: typeof ShieldCheck;
  }
> = {
  Low: {
    color: "#22d3ee",
    trackGlow: "rgba(34, 211, 238, 0.25)",
    badgeClass: "severity-low",
    label: "Low Risk",
    Icon: ShieldCheck,
  },
  Medium: {
    color: "#f59e0b",
    trackGlow: "rgba(245, 158, 11, 0.25)",
    badgeClass: "severity-medium",
    label: "Medium Risk",
    Icon: TriangleAlert,
  },
  High: {
    color: "#fb923c",
    trackGlow: "rgba(251, 146, 60, 0.28)",
    badgeClass: "severity-high",
    label: "High Risk",
    Icon: ShieldAlert,
  },
  Critical: {
    color: "#f43f5e",
    trackGlow: "rgba(244, 63, 94, 0.3)",
    badgeClass: "severity-critical",
    label: "Critical Threat",
    Icon: OctagonAlert,
  },
};

export function CircularRiskGauge({ score, level }: CircularRiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;
  const config = LEVEL_CONFIG[level];
  const { Icon } = config;

  return (
    <div className="gauge-panel">
      <div
        className="gauge-ring-wrap"
        style={{ filter: `drop-shadow(0 0 18px ${config.trackGlow})` }}
        role="img"
        aria-label={`Risk score ${clamped} out of 100, severity ${level}`}
      >
        <svg className="gauge-svg" viewBox="0 0 160 160" width="160" height="160">
          <circle
            className="gauge-track"
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            strokeWidth="12"
          />
          <circle
            className="gauge-progress"
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke={config.color}
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            transform="rotate(-90 80 80)"
          />
        </svg>
        <div className="gauge-center">
          <span className="gauge-score">{clamped}</span>
          <span className="gauge-max">/ 100</span>
        </div>
      </div>

      <div className={`severity-pill ${config.badgeClass}`}>
        <Icon size={16} aria-hidden="true" />
        <span>{config.label}</span>
      </div>
      <span className="gauge-caption">AI-Assisted Risk Index</span>
    </div>
  );
}

