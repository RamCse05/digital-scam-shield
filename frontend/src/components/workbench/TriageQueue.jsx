import React from 'react'

const RISK_PILL = {
  Safe: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  Suspicious: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  'High Risk': 'bg-orange-500/10 text-orange-400 border-orange-500/30',
  Critical: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
}

const RISK_ACCENT = {
  Safe: 'border-l-emerald-400',
  Suspicious: 'border-l-amber-400',
  'High Risk': 'border-l-orange-500',
  Critical: 'border-l-rose-500',
}

export default function TriageQueue({
  items,
  selectedScanId,
  onSelectScan,
  riskFilter,
  setRiskFilter,
  searchQuery,
  setSearchQuery,
  darkMode,
}) {
  const surface = darkMode
    ? 'rounded-xl border border-slate-800/90 bg-[#0d1424] p-3.5'
    : 'rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs'

  return (
    <section className={surface} aria-label="Investigation Triage Queue">
      <div className="flex items-center justify-between">
        <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-400">
          Alert Triage Queue
        </span>
        <span className="rounded bg-slate-800/90 px-2 py-0.5 font-mono text-[11px] text-cyan-400">
          {items.length}
        </span>
      </div>

      <input
        type="text"
        value={searchQuery}
        onChange={(e) => setSearchQuery(e.target.value)}
        placeholder="Search scan ID, domain, text..."
        className={
          darkMode
            ? 'mt-2.5 w-full rounded-lg border border-slate-800 bg-[#070b14] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/70 focus:outline-none'
            : 'mt-2.5 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none'
        }
      />

      <div className="mt-2 flex flex-wrap gap-1">
        {['ALL', 'Critical', 'High Risk', 'Suspicious', 'Safe'].map((level) => (
          <button
            key={level}
            type="button"
            onClick={() => setRiskFilter(level)}
            className={
              riskFilter === level
                ? 'cursor-pointer rounded bg-cyan-500 px-2 py-0.5 font-mono text-[10px] font-bold text-slate-950'
                : darkMode
                  ? 'cursor-pointer rounded border border-slate-800 bg-[#070b14] px-2 py-0.5 font-mono text-[10px] text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  : 'cursor-pointer rounded border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-600'
            }
          >
            {level}
          </button>
        ))}
      </div>

      <div className="mt-3 max-h-[580px] space-y-1.5 overflow-y-auto pr-0.5">
        {items.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 py-10 text-center text-xs text-slate-500">
            No matching scans
          </div>
        ) : (
          items.map((item) => {
            const active = item.scan_id === selectedScanId
            return (
              <button
                key={item.scan_id}
                type="button"
                onClick={() => onSelectScan(item)}
                className={`w-full cursor-pointer rounded-lg border-l-[3px] p-2.5 text-left transition ${
                  RISK_ACCENT[item.risk_level] || 'border-l-slate-600'
                } ${
                  active
                    ? 'border border-cyan-500/50 bg-cyan-500/10'
                    : darkMode
                      ? 'border border-slate-800/80 bg-[#090e1a] hover:border-slate-700 hover:bg-[#0f172a]'
                      : 'border border-slate-200 bg-slate-50 hover:bg-slate-100'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-semibold text-cyan-400">
                    {item.scan_id}
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.2 font-mono text-[10px] font-semibold ${
                      RISK_PILL[item.risk_level] || RISK_PILL.Suspicious
                    }`}
                  >
                    {item.risk_level}
                  </span>
                </div>

                <p className="mt-1 truncate text-xs font-medium text-slate-200">
                  {item.scam_category}
                </p>

                <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-slate-400">
                  <span className="uppercase">{item.channel}</span>
                  <span className="font-semibold text-slate-300">
                    {item.risk_score}/100
                  </span>
                </div>
              </button>
            )
          })
        )}
      </div>
    </section>
  )
}
