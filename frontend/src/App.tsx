import { FormEvent, useEffect, useId, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  History,
  LayoutDashboard,
  Link2,
  Lock,
  Menu,
  OctagonAlert,
  RotateCcw,
  ScanSearch,
  Settings as SettingsIcon,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserCheck,
  X,
} from "lucide-react";
import "./App.css";
import { CircularRiskGauge } from "./components/CircularRiskGauge";
import { ScanHistoryTable } from "./components/ScanHistoryTable";
import { ThreatIntelligenceSection } from "./components/ThreatIntelligenceSection";
import { DEMO_SCAN_RECORDS, SAMPLE_CASES } from "./data/demoScans";
import type { AnalyzeResponse, HealthStatus, InputType, NavSection, ScanRecord } from "./types";
import { deriveThreatSignals, formatInputTypeLabel, formatTimestamp } from "./utils/threatAnalysis";

const STORAGE_KEY = "upi_shield_live_scans_v1";
const DEMO_PREF_KEY = "upi_shield_include_demo_v1";

const NAV_ITEMS: { id: NavSection; label: string; Icon: typeof LayoutDashboard }[] = [
  { id: "dashboard", label: "Dashboard", Icon: LayoutDashboard },
  { id: "analyzer", label: "Fraud Analyzer", Icon: ScanSearch },
  { id: "history", label: "Scan History", Icon: History },
  { id: "settings", label: "Settings", Icon: SettingsIcon },
];

const INPUT_TYPE_OPTIONS: { value: InputType; label: string }[] = [
  { value: "auto", label: "Auto-detect" },
  { value: "sms", label: "SMS" },
  { value: "upi_request", label: "UPI Request" },
  { value: "url", label: "URL" },
];

function loadSavedLiveScans(): ScanRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as ScanRecord[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function loadDemoPreference(): boolean {
  try {
    const raw = localStorage.getItem(DEMO_PREF_KEY);
    return raw === null ? true : raw === "true";
  } catch {
    return true;
  }
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>("dashboard");
  const [inputType, setInputType] = useState<InputType>("auto");
  const [content, setContent] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [healthError, setHealthError] = useState(false);

  const [liveScans, setLiveScans] = useState<ScanRecord[]>(loadSavedLiveScans);
  const [includeDemo, setIncludeDemo] = useState<boolean>(loadDemoPreference);
  const [activeRecord, setActiveRecord] = useState<ScanRecord | null>(null);

  const [fieldInvalid, setFieldInvalid] = useState(false);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const [drawerOpen, setDrawerOpen] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const drawerRef = useRef<HTMLDialogElement>(null);
  const resultsRef = useRef<HTMLElement>(null);

  const formHeadingId = useId();
  const contentInputId = useId();
  const contentHelpId = useId();
  const contentErrorId = useId();
  const typeLegendId = useId();

  useEffect(() => {
    let active = true;
    fetch("/api/health")
      .then((res) => {
        if (!res.ok) throw new Error("Health check failed");
        return res.json() as Promise<HealthStatus>;
      })
      .then((data) => {
        if (active) {
          setHealth(data);
          setHealthError(false);
        }
      })
      .catch(() => {
        if (active) setHealthError(true);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(liveScans));
    } catch {
      // Ignore storage quota errors in restricted browsing modes.
    }
  }, [liveScans]);

  useEffect(() => {
    try {
      localStorage.setItem(DEMO_PREF_KEY, String(includeDemo));
    } catch {
      // Ignore storage errors.
    }
  }, [includeDemo]);

  useEffect(() => {
    const dialog = drawerRef.current;
    if (!dialog) return;
    if (drawerOpen && !dialog.open) {
      dialog.showModal();
    } else if (!drawerOpen && dialog.open) {
      dialog.close();
    }
  }, [drawerOpen]);

  const combinedRecords: ScanRecord[] = includeDemo
    ? [...liveScans, ...DEMO_SCAN_RECORDS]
    : [...liveScans];

  const totalScans = combinedRecords.length;
  const highRiskCount = combinedRecords.filter((r) => r.result.risk_level === "High").length;
  const criticalCount = combinedRecords.filter((r) => r.result.risk_level === "Critical").length;
  const safeCount = combinedRecords.filter((r) => r.result.risk_level === "Low").length;

  const syncFieldValidation = (el: HTMLTextAreaElement, announce: boolean) => {
    const isUserInvalid =
      el.matches(":user-invalid") ||
      (!el.value.trim() && el.classList.contains("user-invalid-fallback"));
    setFieldInvalid(isUserInvalid);
    if (isUserInvalid && announce) {
      setLiveAnnouncement("Suspicious message, UPI request, or URL: Please enter content to analyze.");
    } else if (!isUserInvalid) {
      setLiveAnnouncement("");
    }
  };

  const runAnalysis = async (textToAnalyze: string, selectedType: InputType) => {
    setIsLoading(true);
    setErrorMessage(null);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: textToAnalyze,
          input_type: selectedType,
        }),
      });

      if (!response.ok) {
        let detail = `Server returned status ${response.status}.`;
        try {
          const payload = (await response.json()) as { detail?: string | { msg?: string }[] };
          if (typeof payload.detail === "string") {
            detail = payload.detail;
          } else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
            detail = payload.detail[0].msg;
          }
        } catch {
          // Keep default status detail when body is not JSON.
        }
        throw new Error(detail);
      }

      const data = (await response.json()) as AnalyzeResponse;
      const newRecord: ScanRecord = {
        id: `LIVE-${String(liveScans.length + 101)}`,
        content: textToAnalyze,
        inputType: selectedType,
        timestamp: new Date().toISOString(),
        isDemo: false,
        result: data,
      };

      setLiveScans((prev) => [newRecord, ...prev]);
      setActiveRecord(newRecord);
      setLiveAnnouncement(
        `AI-assisted assessment complete. Risk level ${data.risk_level}, score ${data.risk_score} out of 100.`
      );
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : "Unable to reach the FastAPI analysis service. Verify the backend is running.";
      setErrorMessage(message);
      setLiveAnnouncement(`Analysis error: ${message}`);
    } finally {
      setIsLoading(false);
    }
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const el = textareaRef.current;
    const trimmed = content.trim();

    if (!trimmed) {
      if (el) {
        el.classList.add("user-invalid-fallback");
        setFieldInvalid(true);
        setLiveAnnouncement("Suspicious SMS, UPI request, or URL: Please enter content to analyze.");
        el.focus();
      }
      return;
    }

    if (el) {
      el.classList.remove("user-invalid-fallback");
      setFieldInvalid(false);
    }

    await runAnalysis(trimmed, inputType);
  };

  const handleSelectSample = (sampleContent: string, sampleType: InputType) => {
    setInputType(sampleType);
    setContent(sampleContent);
    setErrorMessage(null);
    setFieldInvalid(false);
    if (textareaRef.current) {
      textareaRef.current.classList.remove("user-invalid-fallback");
    }
  };

  const handleClear = () => {
    setContent("");
    setErrorMessage(null);
    setFieldInvalid(false);
    setLiveAnnouncement("");
    if (textareaRef.current) {
      textareaRef.current.classList.remove("user-invalid-fallback");
      textareaRef.current.focus();
    }
  };

  const handleInspectRecord = (record: ScanRecord) => {
    setActiveRecord(record);
    setInputType(record.inputType);
    setContent(record.content);
    setErrorMessage(null);
    if (activeSection === "history" || activeSection === "settings") {
      setActiveSection("dashboard");
    }
    setTimeout(() => {
      resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 60);
  };

  const handleNavigate = (section: NavSection) => {
    setActiveSection(section);
    setDrawerOpen(false);
  };

  const engineStatusClass = healthError
    ? "offline"
    : health?.gemini_configured
      ? "gemini-ok"
      : "fallback-mode";

  const engineStatusLabel = healthError
    ? "AI Engine: Offline"
    : health?.gemini_configured
      ? "AI Engine: Gemini Connected"
      : "AI Engine: Rule-Based Fallback";

  const systemStatusLabel = healthError ? "Backend Unreachable" : "System Operational";
  const describedByIds = fieldInvalid ? `${contentHelpId} ${contentErrorId}` : contentHelpId;
  const activeSignals = activeRecord
    ? deriveThreatSignals(activeRecord.result, activeRecord.content, activeRecord.inputType)
    : [];

  const renderSidebarNav = () => (
    <nav aria-label="Primary navigation">
      <ul className="nav-list">
        {NAV_ITEMS.map(({ id, label, Icon }) => (
          <li key={id}>
            <button
              type="button"
              className={`nav-item-btn ${activeSection === id ? "active" : ""}`}
              aria-current={activeSection === id ? "page" : undefined}
              onClick={() => handleNavigate(id)}
            >
              <Icon size={18} aria-hidden="true" />
              <span>{label}</span>
            </button>
          </li>
        ))}
      </ul>
    </nav>
  );

  return (
    <div className="app-layout">
      <aside className="sidebar" aria-label="Workspace sidebar">
        <div>
          <div className="brand-lockup">
            <div className="brand-logo" aria-hidden="true">
              <Shield size={22} />
            </div>
            <div>
              <div className="brand-name">UPI Shield AI</div>
              <div className="brand-tag">FinTech Threat Ops</div>
            </div>
          </div>
          {renderSidebarNav()}
        </div>

        <div className="sidebar-footer-card">
          <div className="sidebar-footer-title">
            <Lock size={14} aria-hidden="true" />
            <span>Zero-Leak Architecture</span>
          </div>
          <p>
            Gemini API keys remain isolated in FastAPI <code>backend/.env</code> with deterministic
            rule fallback.
          </p>
        </div>
      </aside>

      <dialog
        ref={drawerRef}
        id="mobile-nav-drawer"
        className="mobile-drawer"
        aria-label="Navigation menu"
        onCancel={(e) => {
          e.preventDefault();
          setDrawerOpen(false);
        }}
        onClick={(e) => {
          if (e.target === drawerRef.current) {
            setDrawerOpen(false);
          }
        }}
      >
        <div className="drawer-header">
          <div className="brand-name">UPI Shield AI</div>
          <button
            type="button"
            className="icon-btn"
            aria-label="Close navigation menu"
            onClick={() => setDrawerOpen(false)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        {renderSidebarNav()}
      </dialog>

      <div className="main-column">
        <header className="top-header">
          <div className="header-left">
            <button
              type="button"
              className="icon-btn mobile-menu-trigger"
              aria-label="Open navigation menu"
              aria-expanded={drawerOpen}
              aria-controls="mobile-nav-drawer"
              onClick={() => setDrawerOpen(true)}
            >
              <Menu size={20} aria-hidden="true" />
            </button>
            <div>
              <h1 className="welcome-title">Welcome back, Security Analyst</h1>
              <p className="welcome-subtitle">
                AI-assisted UPI fraud assessment across SMS, payment deep links, and phishing URLs
              </p>
            </div>
          </div>

          <div className="header-right">
            <div className={`status-pill ${engineStatusClass}`} aria-live="polite">
              <Sparkles size={14} aria-hidden="true" />
              <span>{engineStatusLabel}</span>
            </div>

            <div className={`status-pill ${healthError ? "offline" : "system-ok"}`}>
              <span className="pulse-dot" aria-hidden="true" />
              <span>{systemStatusLabel}</span>
            </div>

            <div className="profile-chip" aria-label="Analyst profile">
              <div className="profile-avatar" aria-hidden="true">
                US
              </div>
              <div className="profile-meta">
                <span className="profile-name">SOC Analyst</span>
                <span className="profile-role">UPI Shield Ops</span>
              </div>
            </div>
          </div>
        </header>

        <div className="visually-hidden" aria-live="polite">
          {liveAnnouncement}
        </div>

        <main className="workspace-content">
          {activeSection === "dashboard" && (
            <section className="stats-section" aria-label="Dashboard statistics">
              <div className="stats-meta-bar">
                <h2 className="stats-heading">Telemetry Overview</h2>
                {includeDemo && (
                  <span className="demo-indicator">
                    Includes DEMO Sample Records ({liveScans.length} live / {DEMO_SCAN_RECORDS.length} DEMO)
                  </span>
                )}
              </div>

              <div className="stats-grid">
                <article className="stat-card">
                  <div className="stat-top">
                    <span className="stat-label">Total Scans</span>
                    <div className="stat-icon-box blue" aria-hidden="true">
                      <ScanSearch size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{totalScans}</div>
                  <div className="stat-foot">
                    {includeDemo ? "Live + DEMO telemetry" : "Live session scans only"}
                  </div>
                </article>

                <article className="stat-card">
                  <div className="stat-top">
                    <span className="stat-label">High-Risk Detections</span>
                    <div className="stat-icon-box orange" aria-hidden="true">
                      <ShieldAlert size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{highRiskCount}</div>
                  <div className="stat-foot">Severity tier: High (50–74+)</div>
                </article>

                <article className="stat-card">
                  <div className="stat-top">
                    <span className="stat-label">Critical Threats</span>
                    <div className="stat-icon-box rose" aria-hidden="true">
                      <OctagonAlert size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{criticalCount}</div>
                  <div className="stat-foot">Immediate review advised</div>
                </article>

                <article className="stat-card">
                  <div className="stat-top">
                    <span className="stat-label">Safe Messages</span>
                    <div className="stat-icon-box cyan" aria-hidden="true">
                      <ShieldCheck size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{safeCount}</div>
                  <div className="stat-foot">Low risk signal profile</div>
                </article>
              </div>
            </section>
          )}

          {(activeSection === "dashboard" || activeSection === "analyzer") && (
            <section className="analyzer-workspace" aria-label="Fraud analyzer and AI results">
              <div className="glass-card">
                <div className="section-header-row">
                  <div>
                    <h2 id={formHeadingId} className="section-title">
                      <ScanSearch size={18} className="title-icon" aria-hidden="true" />
                      <span>Fraud Analyzer</span>
                    </h2>
                    <p className="section-subtitle">
                      Inspect SMS alerts, <code>upi://pay</code> requests, VPA prompts, or URLs
                    </p>
                  </div>
                </div>

                <p className="required-note">Fields marked * are required.</p>

                <form onSubmit={handleSubmit} noValidate aria-labelledby={formHeadingId}>
                  <fieldset className="type-fieldset">
                    <legend id={typeLegendId}>Content Type</legend>
                    <div className="radio-pills" role="radiogroup" aria-labelledby={typeLegendId}>
                      {INPUT_TYPE_OPTIONS.map((option) => (
                        <label
                          key={option.value}
                          className={`radio-pill-label ${inputType === option.value ? "checked" : ""}`}
                        >
                          <input
                            type="radio"
                            name="input_type"
                            value={option.value}
                            checked={inputType === option.value}
                            onChange={() => setInputType(option.value)}
                          />
                          <span>{option.label}</span>
                        </label>
                      ))}
                    </div>
                  </fieldset>

                  <div className="samples-block">
                    <span className="samples-label">Example messages (Demo payloads):</span>
                    <div className="samples-row">
                      {SAMPLE_CASES.map((sample) => (
                        <button
                          key={sample.label}
                          type="button"
                          className="sample-btn"
                          onClick={() => handleSelectSample(sample.content, sample.inputType)}
                        >
                          {sample.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="field">
                    <div className="field-label-row">
                      <label htmlFor={contentInputId}>
                        Suspicious payload <span aria-hidden="true">*</span>
                      </label>
                      <span className="char-count">{content.length} / 4000</span>
                    </div>
                    <span id={contentHelpId} className="hint">
                      Paste the exact SMS text, UPI collect/deep link, or URL you want Gemini AI to
                      evaluate.
                    </span>
                    <textarea
                      ref={textareaRef}
                      id={contentInputId}
                      name="content"
                      required
                      maxLength={4000}
                      value={content}
                      aria-invalid={fieldInvalid ? "true" : "false"}
                      aria-describedby={describedByIds}
                      data-error={contentErrorId}
                      placeholder="Example: URGENT: Your SBI KYC is pending. Click http://bit.ly/... and enter UPI PIN to verify."
                      onChange={(e) => {
                        const next = e.target.value;
                        setContent(next);
                        if (next.trim()) {
                          e.target.classList.remove("user-invalid-fallback");
                          setFieldInvalid(false);
                        }
                      }}
                      onBlur={(e) => {
                        if (!e.target.value.trim()) {
                          syncFieldValidation(e.target, true);
                        }
                      }}
                    />
                    <div id={contentErrorId} className="error-msg">
                      <span className="error-icon" role="img" aria-label="Error">
                        !
                      </span>
                      <span>Please enter an SMS message, UPI payment request, or URL to analyze.</span>
                    </div>
                  </div>

                  <div className="actions-row">
                    <button type="submit" className="primary-analyze-btn" disabled={isLoading}>
                      <Sparkles size={17} aria-hidden="true" />
                      <span>{isLoading ? "Analyzing with Gemini..." : "Analyze Risk"}</span>
                    </button>
                    <button
                      type="button"
                      className="secondary-btn"
                      onClick={handleClear}
                      disabled={isLoading && !content}
                    >
                      <RotateCcw size={15} aria-hidden="true" />
                      <span>Clear</span>
                    </button>
                  </div>
                </form>
              </div>

              <section
                ref={resultsRef}
                className="glass-card results-card"
                aria-live="polite"
                aria-label="AI Analysis Results"
              >
                <div className="section-header-row">
                  <div>
                    <h2 className="section-title">
                      <Cpu size={18} className="title-icon" aria-hidden="true" />
                      <span>AI Analysis Results</span>
                    </h2>
                    <p className="section-subtitle">
                      Structured threat breakdown from FastAPI + Google Gemini
                    </p>
                  </div>
                  {activeRecord && (
                    <span className={activeRecord.isDemo ? "origin-badge demo" : "origin-badge live"}>
                      {activeRecord.id} • {activeRecord.isDemo ? "DEMO" : "LIVE"}
                    </span>
                  )}
                </div>

                {errorMessage && !isLoading && (
                  <div className="error-alert-box" role="alert">
                    <div>
                      <strong>Analysis Error:</strong> {errorMessage}
                    </div>
                    <button
                      type="button"
                      className="secondary-btn"
                      onClick={() => {
                        if (content.trim()) {
                          void runAnalysis(content.trim(), inputType);
                        }
                      }}
                    >
                      Retry
                    </button>
                  </div>
                )}

                {isLoading ? (
                  <div className="loading-state-panel" role="status">
                    <div className="cyber-spinner" aria-hidden="true" />
                    <div>
                      <strong>Running Gemini Threat Assessment...</strong>
                      <p className="section-subtitle">
                        Evaluating social engineering cues, UPI deep links, and URL patterns.
                      </p>
                    </div>
                  </div>
                ) : !activeRecord ? (
                  <div className="result-placeholder">
                    <div className="placeholder-orb" aria-hidden="true">
                      <Shield size={30} />
                    </div>
                    <h3>Ready for Threat Assessment</h3>
                    <p>
                      Paste a suspicious message or choose an example payload on the left, then
                      click <strong>Analyze Risk</strong> to view the circular risk gauge, signal
                      breakdown, and recommended safety actions.
                    </p>
                  </div>
                ) : (
                  <>
                    <div className="disclaimer-banner" role="note">
                      <AlertTriangle size={17} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                      <div>
                        <strong>AI-Assisted Assessment Only:</strong> {activeRecord.result.disclaimer}{" "}
                        Do not treat an AI risk score alone as verified proof of fraud against any
                        person or account.
                      </div>
                    </div>

                    <div className="result-hero">
                      <CircularRiskGauge
                        score={activeRecord.result.risk_score}
                        level={activeRecord.result.risk_level}
                      />

                      <div className="result-summary-col">
                        <div className="result-meta-badges">
                          <span className="engine-chip">
                            <Sparkles size={13} aria-hidden="true" />
                            <span>
                              {activeRecord.result.analysis_source === "gemini"
                                ? `Gemini AI (${health?.model ?? "gemini-3.1-flash-lite"})`
                                : "Rule-Based Fallback Engine"}
                            </span>
                          </span>
                          <span className="vector-tag">
                            {formatInputTypeLabel(activeRecord.inputType)}
                          </span>
                          <span className="timestamp-text">
                            {formatTimestamp(activeRecord.timestamp)}
                          </span>
                        </div>

                        {activeRecord.result.fallback_reason && (
                          <p className="fallback-notice">
                            <strong>Fallback notice:</strong> {activeRecord.result.fallback_reason}
                          </p>
                        )}

                        <div className="explanation-box">
                          <h3>Gemini AI Analysis Explanation</h3>
                          <p>{activeRecord.result.explanation}</p>
                        </div>
                      </div>
                    </div>

                    <div className="signals-grid" aria-label="Threat signal breakdown">
                      {activeSignals.map((signal) => {
                        const SignalIcon =
                          signal.key === "brand_impersonation"
                            ? UserCheck
                            : signal.key === "urgency_fear"
                              ? AlertTriangle
                              : signal.key === "phishing_indicators"
                                ? ShieldAlert
                                : Link2;
                        const statusLabel =
                          signal.status === "detected"
                            ? "Detected"
                            : signal.status === "elevated"
                              ? "Elevated"
                              : "Not Flagged";

                        return (
                          <article key={signal.key} className={`signal-card ${signal.status}`}>
                            <div className="signal-card-top">
                              <span className="signal-title">
                                <SignalIcon size={15} aria-hidden="true" />
                                <span>{signal.title}</span>
                              </span>
                              <span className={`signal-status ${signal.status}`}>
                                {statusLabel}
                              </span>
                            </div>
                            <p className="signal-desc">{signal.summary}</p>
                          </article>
                        );
                      })}
                    </div>

                    <div className="patterns-block">
                      <h3 className="sub-heading">Detected Scam Patterns</h3>
                      <ul className="pattern-tags">
                        {activeRecord.result.detected_scam_patterns.map((pattern) => (
                          <li key={pattern} className="pattern-tag">
                            <Activity size={13} className="title-icon" aria-hidden="true" />
                            <span>{pattern}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="actions-block">
                      <h3 className="sub-heading">Recommended Safety Actions</h3>
                      <ul className="safety-actions-list">
                        {activeRecord.result.recommended_actions.map((action) => (
                          <li key={action}>
                            <CheckCircle2 size={16} className="safety-check-icon" aria-hidden="true" />
                            <span>{action}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </>
                )}
              </section>
            </section>
          )}

          {(activeSection === "dashboard" || activeSection === "history") && (
            <>
              <ThreatIntelligenceSection
                records={combinedRecords}
                onInspectRecord={handleInspectRecord}
              />

              <ScanHistoryTable
                records={combinedRecords}
                selectedRecordId={activeRecord?.id ?? null}
                onSelectRecord={handleInspectRecord}
              />
            </>
          )}

          {activeSection === "settings" && (
            <section className="glass-card" aria-labelledby="settings-heading">
              <div className="section-header-row">
                <div>
                  <h2 id="settings-heading" className="section-title">
                    <SettingsIcon size={18} className="title-icon" aria-hidden="true" />
                    <span>Platform Settings &amp; Engine Diagnostics</span>
                  </h2>
                  <p className="section-subtitle">
                    Backend connection status, API key isolation, and local telemetry preferences
                  </p>
                </div>
              </div>

              <div className="settings-grid">
                <div className="setting-panel">
                  <h3>Backend AI Engine</h3>
                  <dl className="kv-list">
                    <div className="kv-row">
                      <dt>FastAPI Health</dt>
                      <dd>{healthError ? "unreachable" : health?.status ?? "checking"}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>Gemini Key Configured</dt>
                      <dd>{health?.gemini_configured ? "true (backend .env)" : "false"}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>Active Gemini Model</dt>
                      <dd>{health?.model ?? "gemini-3.1-flash-lite"}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>Fallback Strategy</dt>
                      <dd>{health?.fallback_mode ?? "rule_based_fallback"}</dd>
                    </div>
                  </dl>
                </div>

                <div className="setting-panel">
                  <h3>Telemetry &amp; DEMO Data Controls</h3>
                  <p className="section-subtitle">
                    Sample records are labeled <strong>DEMO</strong> so live statistics are never
                    mixed ambiguously or fabricated.
                  </p>
                  <div className="actions-row">
                    <button
                      type="button"
                      className="secondary-btn"
                      onClick={() => setIncludeDemo((prev) => !prev)}
                    >
                      <span>{includeDemo ? "Hide DEMO Sample Records" : "Show DEMO Sample Records"}</span>
                    </button>

                    <button
                      type="button"
                      className="secondary-btn"
                      onClick={() => {
                        setLiveScans([]);
                        if (activeRecord && !activeRecord.isDemo) {
                          setActiveRecord(null);
                        }
                      }}
                      disabled={liveScans.length === 0}
                    >
                      <Trash2 size={15} aria-hidden="true" />
                      <span>Clear Live Scans ({liveScans.length})</span>
                    </button>
                  </div>
                </div>
              </div>
            </section>
          )}
        </main>

        <footer className="app-footer">
          UPI Shield AI delivers AI-assisted risk assessments, not verified fraud findings. Gemini
          API credentials remain strictly in <code>backend/.env</code>.
        </footer>
      </div>
    </div>
  );
}
