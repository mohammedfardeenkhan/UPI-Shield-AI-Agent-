import { useState } from "react";
import { Eye, History, Search } from "lucide-react";
import type { RiskLevel, ScanRecord } from "../types";
import { formatInputTypeLabel, formatTimestamp } from "../utils/threatAnalysis";

interface ScanHistoryTableProps {
  records: ScanRecord[];
  selectedRecordId: string | null;
  onSelectRecord: (record: ScanRecord) => void;
}

const RISK_FILTERS: ("All" | RiskLevel)[] = ["All", "Critical", "High", "Medium", "Low"];

export function ScanHistoryTable({
  records,
  selectedRecordId,
  onSelectRecord,
}: ScanHistoryTableProps) {
  const [filterLevel, setFilterLevel] = useState<"All" | RiskLevel>("All");
  const [searchQuery, setSearchQuery] = useState("");

  const filtered = records.filter((rec) => {
    const matchesLevel = filterLevel === "All" || rec.result.risk_level === filterLevel;
    const q = searchQuery.trim().toLowerCase();
    const matchesQuery =
      !q ||
      rec.content.toLowerCase().includes(q) ||
      rec.id.toLowerCase().includes(q) ||
      rec.result.detected_scam_patterns.some((p) => p.toLowerCase().includes(q));
    return matchesLevel && matchesQuery;
  });

  return (
    <section className="glass-card section-block" aria-labelledby="scan-history-heading">
      <div className="section-header-row">
        <div>
          <h2 id="scan-history-heading" className="section-title">
            <History size={18} className="title-icon" aria-hidden="true" />
            <span>Scan History</span>
          </h2>
          <p className="section-subtitle">
            Audit log of analyzed SMS messages, UPI payment requests, and URLs
          </p>
        </div>

        <div className="history-controls">
          <search className="search-box">
            <Search size={15} className="search-icon" aria-hidden="true" />
            <label htmlFor="history-search" className="visually-hidden">
              Filter scan history
            </label>
            <input
              id="history-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search payload or pattern..."
            />
          </search>

          <div className="filter-pills" role="group" aria-label="Filter by risk level">
            {RISK_FILTERS.map((level) => (
              <button
                key={level}
                type="button"
                className={`filter-pill ${filterLevel === level ? "active" : ""}`}
                onClick={() => setFilterLevel(level)}
                aria-pressed={filterLevel === level}
              >
                {level}
              </button>
            ))}
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state">
          <p>No scan history entries match the current filter.</p>
        </div>
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="scan-history-table-caption"
          className="table-wrapper"
        >
          <table className="history-table">
            <caption id="scan-history-table-caption" className="visually-hidden">
              Recent UPI Shield AI scan results showing input type, risk score, risk level, date and time
            </caption>
            <thead>
              <tr>
                <th scope="col">Scan &amp; Payload</th>
                <th scope="col">Input Type</th>
                <th scope="col">Risk Score</th>
                <th scope="col">Risk Level</th>
                <th scope="col">Engine</th>
                <th scope="col">Date &amp; Time</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((rec) => {
                const isSelected = rec.id === selectedRecordId;
                return (
                  <tr key={rec.id} className={isSelected ? "selected-row" : undefined}>
                    <th scope="row">
                      <div className="row-primary-cell">
                        <div className="row-id-line">
                          <span className="mono-id">{rec.id}</span>
                          <span className={rec.isDemo ? "origin-badge demo" : "origin-badge live"}>
                            {rec.isDemo ? "DEMO" : "LIVE"}
                          </span>
                        </div>
                        <span className="row-snippet" title={rec.content}>
                          {rec.content}
                        </span>
                      </div>
                    </th>
                    <td>
                      <span className="vector-tag">{formatInputTypeLabel(rec.inputType)}</span>
                    </td>
                    <td>
                      <span className="score-mono">{rec.result.risk_score} / 100</span>
                    </td>
                    <td>
                      <span className={`mini-severity severity-${rec.result.risk_level.toLowerCase()}`}>
                        {rec.result.risk_level}
                      </span>
                    </td>
                    <td>
                      <span className="engine-cell">
                        {rec.result.analysis_source === "gemini" ? "Gemini AI" : "Rule Fallback"}
                      </span>
                    </td>
                    <td className="date-cell">{formatTimestamp(rec.timestamp)}</td>
                    <td>
                      <button
                        type="button"
                        className="ghost-action-btn"
                        onClick={() => onSelectRecord(rec)}
                      >
                        <Eye size={14} aria-hidden="true" />
                        <span>View</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

