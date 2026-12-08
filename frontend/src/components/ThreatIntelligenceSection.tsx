import { Activity, Clock, Eye, ShieldAlert } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { RiskLevel, ScanRecord } from "../types";
import { formatInputTypeLabel, formatShortTime, formatTimestamp } from "../utils/threatAnalysis";

interface ThreatIntelligenceSectionProps {
  records: ScanRecord[];
  onInspectRecord: (record: ScanRecord) => void;
}

const SEVERITY_COLORS: Record<RiskLevel, string> = {
  Critical: "#f43f5e",
  High: "#fb923c",
  Medium: "#f59e0b",
  Low: "#22d3ee",
};

export function ThreatIntelligenceSection({
  records,
  onInspectRecord,
}: ThreatIntelligenceSectionProps) {
  const chronological = [...records].reverse().slice(-10);
  const trendData = chronological.map((rec) => ({
    id: rec.id,
    time: formatShortTime(rec.timestamp),
    score: rec.result.risk_score,
    level: rec.result.risk_level,
    type: formatInputTypeLabel(rec.inputType),
    origin: rec.isDemo ? "DEMO" : "LIVE",
  }));

  const severityCounts: { level: RiskLevel; count: number; color: string }[] = (
    ["Critical", "High", "Medium", "Low"] as RiskLevel[]
  ).map((level) => ({
    level,
    count: records.filter((r) => r.result.risk_level === level).length,
    color: SEVERITY_COLORS[level],
  }));

  const flaggedThreats = records.filter((r) => r.result.risk_score >= 25).slice(0, 4);
  const hasDemoData = records.some((r) => r.isDemo);

  return (
    <section className="glass-card section-block" aria-labelledby="threat-intel-heading">
      <div className="section-header-row">
        <div>
          <h2 id="threat-intel-heading" className="section-title">
            <Activity size={18} className="title-icon" aria-hidden="true" />
            <span>Threat Intelligence</span>
          </h2>
          <p className="section-subtitle">
            Risk velocity across analyzed messages, severity distribution, and flagged threat vectors
          </p>
        </div>
        {hasDemoData && (
          <span className="demo-indicator" title="Includes sample DEMO records">
            Includes DEMO Data
          </span>
        )}
      </div>

      {records.length === 0 ? (
        <div className="empty-state">
          <ShieldAlert size={28} aria-hidden="true" />
          <p>No scan records yet. Run an analysis above to populate live threat telemetry.</p>
        </div>
      ) : (
        <>
          <div className="charts-grid">
            <div className="chart-card">
              <div className="chart-header">
                <h3>Risk Score Timeline</h3>
                <span className="chart-meta">Last {trendData.length} scans</span>
              </div>
              <div className="chart-canvas">
                <ResponsiveContainer width="100%" height={220}>
                  <AreaChart data={trendData} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                    <defs>
                      <linearGradient id="riskAreaGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.45} />
                        <stop offset="95%" stopColor="#2563eb" stopOpacity={0.03} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.14)" />
                    <XAxis
                      dataKey="time"
                      stroke="#94a3b8"
                      fontSize={12}
                      tickLine={false}
                      axisLine={false}
                    />
                    <YAxis
                      domain={[0, 100]}
                      stroke="#94a3b8"
                      fontSize={12}
                      tickLine={false}
                      axisLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0a1224",
                        border: "1px solid rgba(34, 211, 238, 0.35)",
                        borderRadius: "10px",
                        color: "#f1f5f9",
                        fontSize: "0.82rem",
                      }}
                      formatter={(value) => [`${value ?? 0} / 100`, "Risk Score"]}
                      labelFormatter={(label, payload) => {
                        const row = payload?.[0]?.payload as
                          | { id?: string; type?: string; origin?: string; level?: string }
                          | undefined;
                        return row
                          ? `${row.id} (${row.origin}) • ${row.type} • ${label}`
                          : String(label);
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="score"
                      stroke="#22d3ee"
                      strokeWidth={2.5}
                      fillOpacity={1}
                      fill="url(#riskAreaGradient)"
                      activeDot={{ r: 5, fill: "#38bdf8", stroke: "#060b17", strokeWidth: 2 }}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="chart-card">
              <div className="chart-header">
                <h3>Severity Distribution</h3>
                <span className="chart-meta">Count by risk tier</span>
              </div>
              <div className="chart-canvas">
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={severityCounts} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.14)" />
                    <XAxis
                      dataKey="level"
                      stroke="#94a3b8"
                      fontSize={12}
                      tickLine={false}
                      axisLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#94a3b8"
                      fontSize={12}
                      tickLine={false}
                      axisLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: "rgba(59, 130, 246, 0.08)" }}
                      contentStyle={{
                        backgroundColor: "#0a1224",
                        border: "1px solid rgba(59, 130, 246, 0.35)",
                        borderRadius: "10px",
                        color: "#f1f5f9",
                        fontSize: "0.82rem",
                      }}
                      formatter={(value) => [`${value ?? 0} scans`, "Count"]}
                    />
                    <Bar dataKey="count" radius={[8, 8, 0, 0]} maxBarSize={48}>
                      {severityCounts.map((entry) => (
                        <Cell key={entry.level} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="threat-cards-grid">
            {flaggedThreats.length === 0 ? (
              <div className="empty-state">
                <p>No elevated threats detected in the current scan log.</p>
              </div>
            ) : (
              flaggedThreats.map((item) => (
                <article key={item.id} className="threat-intel-card">
                  <div className="threat-card-top">
                    <div className="threat-badges">
                      <span className={`mini-severity severity-${item.result.risk_level.toLowerCase()}`}>
                        {item.result.risk_level} ({item.result.risk_score})
                      </span>
                      <span className={item.isDemo ? "origin-badge demo" : "origin-badge live"}>
                        {item.isDemo ? "DEMO" : "LIVE"}
                      </span>
                    </div>
                    <span className="vector-tag">{formatInputTypeLabel(item.inputType)}</span>
                  </div>

                  <p className="threat-snippet" title={item.content}>
                    {item.content}
                  </p>

                  <div className="threat-patterns-mini">
                    {item.result.detected_scam_patterns.slice(0, 2).map((pattern) => (
                      <span key={pattern} className="mini-pattern-pill">
                        {pattern}
                      </span>
                    ))}
                  </div>

                  <div className="threat-card-footer">
                    <span className="timestamp-text">
                      <Clock size={13} aria-hidden="true" />
                      <span>{formatTimestamp(item.timestamp)}</span>
                    </span>
                    <button
                      type="button"
                      className="ghost-action-btn"
                      onClick={() => onInspectRecord(item)}
                    >
                      <Eye size={14} aria-hidden="true" />
                      <span>Inspect</span>
                    </button>
                  </div>
                </article>
              ))
            )}
          </div>
        </>
      )}
    </section>
  );
}

