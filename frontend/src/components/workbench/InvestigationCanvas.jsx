import React, { useState } from 'react'

const RISK_STYLES = {
  Safe: 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/35',
  Suspicious: 'bg-amber-500/15 text-amber-300 ring-amber-500/35',
  'High Risk': 'bg-orange-500/15 text-orange-400 ring-orange-500/35',
  Critical: 'bg-rose-500/15 text-rose-400 ring-rose-500/35',
}

export default function InvestigationCanvas({
  scan,
  darkMode,
  onEnrichScan,
  onDetonateScan,
  busyAction,
}) {
  const [activeTab, setActiveTab] = useState('explainability')

  const panelClass = darkMode
    ? 'rounded-xl border border-slate-800 bg-slate-900/75 p-5'
    : 'rounded-xl border border-slate-200 bg-white p-5 shadow-xs'

  if (!scan) {
    return (
      <section className={panelClass}>
        <h2 className="text-sm font-semibold">Investigation Inspector</h2>
        <p className="mt-2 text-xs text-slate-400">
          Submit a new URL, message, email, or screenshot above—or pick an item
          from the Triage Queue—to inspect indicators, threat intel, and sandbox
          telemetry.
        </p>
      </section>
    )
  }

  const vtData = scan.threat_intel?.virustotal || null
  const sandboxData = scan.threat_intel?.sandbox || scan.sandbox || null

  return (
    <section className={panelClass} aria-label="Investigation Inspector">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-400">
            <span className="text-cyan-400">{scan.scan_id}</span>
            <span>•</span>
            <span className="uppercase">{scan.channel}</span>
            <span>•</span>
            <span>{scan.engine_stage}</span>
          </div>
          <h2 className="mt-1 text-base font-bold">{scan.scam_category}</h2>
          <p className="mt-1 break-all rounded-md bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-300">
            {scan.target_preview}
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-right">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Risk Score
            </div>
            <div className="font-mono text-2xl font-bold">
              {scan.risk_score}
              <span className="text-xs font-normal text-slate-400">/100</span>
            </div>
          </div>
          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ring-1 ${
              RISK_STYLES[scan.risk_level] || RISK_STYLES.Suspicious
            }`}
          >
            {scan.risk_level}
          </span>
        </div>
      </div>

      {/* Risk Progress Bar */}
      <div className="mt-3">
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className={`h-full transition-all ${
              scan.risk_score >= 75
                ? 'bg-rose-500'
                : scan.risk_score >= 50
                  ? 'bg-orange-400'
                  : scan.risk_score >= 25
                    ? 'bg-amber-400'
                    : 'bg-emerald-400'
            }`}
            style={{ width: `${Math.min(100, Math.max(4, scan.risk_score))}%` }}
          />
        </div>
      </div>

      {/* Inspector Sub-Tabs */}
      <div className="mt-4 flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'explainability', label: '1. Explainability & Rules' },
          { id: 'virustotal', label: '2. VirusTotal Intel' },
          { id: 'sandbox', label: '3. Browser Sandbox' },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={
              activeTab === tab.id
                ? 'cursor-pointer rounded-lg bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-400 ring-1 ring-cyan-500/40'
                : darkMode
                  ? 'cursor-pointer rounded-lg bg-slate-950/70 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800'
                  : 'cursor-pointer rounded-lg bg-slate-100 px-3 py-1.5 text-xs text-slate-700 hover:bg-slate-200'
            }
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'explainability' && (
        <div className="mt-4 space-y-4">
          {scan.extracted_text_preview && (
            <div className="rounded-lg border border-cyan-500/25 bg-cyan-950/20 p-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                Extracted OCR Text
              </p>
              <p className="mt-1 whitespace-pre-wrap font-mono text-xs text-slate-200">
                {scan.extracted_text_preview}
              </p>
            </div>
          )}

          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Detection Explanation & Indicators
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">
                {scan.explanation}
              </p>
              <ul className="mt-3 list-disc space-y-1.5 pl-4 text-xs text-slate-300">
                {(scan.indicators || []).map((ind) => (
                  <li key={ind}>{ind}</li>
                ))}
              </ul>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Recommended Safety & Response Actions
              </h3>
              <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs text-slate-300">
                {(scan.recommendations || []).map((rec) => (
                  <li key={rec}>{rec}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'virustotal' && (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
            <div>
              <p className="text-xs font-semibold">
                VirusTotal v3 Multi-Engine Reputation
              </p>
              <p className="text-[11px] text-slate-400">
                DynamoDB-cached lookups protect free-tier quota (4 req/min).
              </p>
            </div>
            <button
              type="button"
              disabled={busyAction === 'enrich'}
              onClick={() => onEnrichScan(scan)}
              className="cursor-pointer rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              {busyAction === 'enrich'
                ? 'Querying VT...'
                : 'Run / Refresh VirusTotal'}
            </button>
          </div>

          {vtData ? (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-[11px] text-slate-400">Malicious</span>
                <p className="mt-1 font-mono text-lg font-bold text-rose-400">
                  {vtData.malicious ?? 0}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-[11px] text-slate-400">Suspicious</span>
                <p className="mt-1 font-mono text-lg font-bold text-amber-300">
                  {vtData.suspicious ?? 0}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-[11px] text-slate-400">Harmless</span>
                <p className="mt-1 font-mono text-lg font-bold text-emerald-400">
                  {vtData.harmless ?? 0}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-[11px] text-slate-400">Cache Source</span>
                <p className="mt-1 font-mono text-sm font-semibold text-cyan-400">
                  {vtData.cache_hit ? 'DynamoDB Hit' : 'Live API'}
                </p>
              </div>
            </div>
          ) : (
            <p className="rounded-lg border border-dashed border-slate-700 p-4 text-xs text-slate-400">
              No VirusTotal enrichment attached to <span className="font-mono">{scan.scan_id}</span> yet.
              Click <strong className="text-slate-200">Run / Refresh VirusTotal</strong> once Module 11 is connected.
            </p>
          )}
        </div>
      )}

      {activeTab === 'sandbox' && (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
            <div>
              <p className="text-xs font-semibold">
                Isolated Web Sandbox (urlscan.io + Browserling)
              </p>
              <p className="text-[11px] text-slate-400">
                Detonates untrusted URLs outside your browser and captures DOM,
                screenshot, and contacted IPs.
              </p>
            </div>
            <button
              type="button"
              disabled={busyAction === 'detonate'}
              onClick={() => onDetonateScan(scan)}
              className="cursor-pointer rounded-lg bg-amber-400 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-300 disabled:opacity-50"
            >
              {busyAction === 'detonate'
                ? 'Detonating...'
                : 'Detonate in Sandbox'}
            </button>
          </div>

          {sandboxData?.screenshot_url ? (
            <div className="space-y-3">
              <img
                src={sandboxData.screenshot_url}
                alt={`Sandbox screenshot for ${scan.scan_id}`}
                className="max-h-80 w-full rounded-lg border border-slate-800 object-contain bg-slate-950"
              />
              {sandboxData.verdict && (
                <p className="font-mono text-xs text-slate-300">
                  Sandbox Verdict: {sandboxData.verdict}
                </p>
              )}
            </div>
          ) : (
            <p className="rounded-lg border border-dashed border-slate-700 p-4 text-xs text-slate-400">
              Sandbox detonation is staged for Module 12. You can also launch an
              isolated manual session in Browserling from the right-hand{' '}
              <strong className="text-slate-200">SOAR & Response</strong> drawer.
            </p>
          )}
        </div>
      )}
    </section>
  )
}
