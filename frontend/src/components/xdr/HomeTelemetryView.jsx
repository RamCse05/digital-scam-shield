import React from 'react'

const HEATMAP_MATRIX = [
  [1, 2, 1, 3, 2, 1, 2, 4, 3, 2, 1, 2],
  [2, 1, 2, 2, 3, 2, 1, 3, 4, 3, 2, 1],
  [1, 3, 2, 1, 2, 4, 3, 2, 5, 4, 3, 2],
  [3, 2, 4, 3, 2, 3, 4, 5, 4, 3, 2, 1],
  [2, 3, 2, 4, 3, 2, 3, 4, 5, 5, 4, 2],
  [1, 2, 1, 2, 3, 2, 2, 3, 4, 4, 3, 2],
  [1, 1, 2, 1, 2, 1, 2, 3, 3, 4, 2, 1],
]

const HEAT_COLORS = {
  1: 'bg-violet-100 dark:bg-violet-950/50',
  2: 'bg-violet-200 dark:bg-violet-900/60',
  3: 'bg-violet-400 dark:bg-violet-700/80',
  4: 'bg-violet-500 dark:bg-violet-600',
  5: 'bg-violet-700 dark:bg-violet-500',
}

export default function HomeTelemetryView({ items = [], onNavigate }) {
  const highCount = items.filter((i) =>
    ['Critical', 'High Risk'].includes(i.risk_level)
  ).length
  const medCount = items.filter((i) => i.risk_level === 'Suspicious').length
  const lowCount = items.filter((i) => i.risk_level === 'Safe').length

  const displayHigh = highCount || 0
  const displayMed = medCount || 0
  const displayLow = lowCount || 0
  const total = Math.max(1, displayHigh + displayMed + displayLow)

  const highPct = Math.round((displayHigh / total) * 100)
  const medPct = Math.round((displayMed / total) * 100)
  const lowPct = Math.max(0, 100 - highPct - medPct)

  // Compute category counts dynamically from live scans
  const categoryMap = items.reduce((acc, item) => {
    const key = item.scam_category || 'General Scam Lure'
    acc[key] = (acc[key] || 0) + 1
    return acc
  }, {})

  const sortedCategories = Object.entries(categoryMap)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)

  const topCategories =
    sortedCategories.length > 0
      ? sortedCategories
      : [
          ['Fake banking / brand phishing', 0],
          ['Smishing / fake KYC', 0],
          ['UPI collect fraud', 0],
          ['Invoice / email lures', 0],
        ]

  const maxCat = Math.max(1, ...topCategories.map((c) => c[1]))

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-bold tracking-tight">Home</h1>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          Telemetry &amp; identity · live workspace state
        </span>
      </div>

      {/* Top Row: 3 Cards */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Card 1: Incidents by Severity */}
        <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="h-1 bg-gradient-to-r from-blue-600 to-indigo-500" />
          <div className="p-4">
            <h2 className="text-xs font-bold text-slate-800 dark:text-slate-100">
              Incidents by severity
            </h2>

            <div className="mt-4 flex items-center justify-around gap-4">
              <div className="relative h-28 w-28 shrink-0">
                <svg viewBox="0 0 36 36" className="h-28 w-28 -rotate-90">
                  <circle
                    cx="18"
                    cy="18"
                    r="14"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="4.2"
                    className="text-slate-100 dark:text-slate-800"
                  />
                  <circle
                    cx="18"
                    cy="18"
                    r="14"
                    fill="none"
                    stroke="#dc2626"
                    strokeWidth="4.2"
                    strokeDasharray={`${highPct} 100`}
                  />
                  <circle
                    cx="18"
                    cy="18"
                    r="14"
                    fill="none"
                    stroke="#f59e0b"
                    strokeWidth="4.2"
                    strokeDasharray={`${medPct} 100`}
                    strokeDashoffset={`-${highPct}`}
                  />
                  <circle
                    cx="18"
                    cy="18"
                    r="14"
                    fill="none"
                    stroke="#eab308"
                    strokeWidth="4.2"
                    strokeDasharray={`${lowPct} 100`}
                    strokeDashoffset={`-${highPct + medPct}`}
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-mono text-sm font-bold">
                    {items.length}
                  </span>
                  <span className="text-[10px] text-slate-400">total</span>
                </div>
              </div>

              <div className="space-y-2 text-xs">
                <div className="rounded-md bg-rose-50 px-2.5 py-1 font-semibold text-rose-700 dark:bg-rose-500/15 dark:text-rose-300">
                  High {displayHigh}
                </div>
                <div className="rounded-md bg-amber-50 px-2.5 py-1 font-semibold text-amber-700 dark:bg-amber-500/15 dark:text-amber-300">
                  Medium {displayMed}
                </div>
                <div className="rounded-md bg-yellow-50 px-2.5 py-1 font-semibold text-yellow-700 dark:bg-yellow-500/15 dark:text-yellow-300">
                  Low {displayLow}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Card 2: Alert Volume */}
        <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="h-1 bg-gradient-to-r from-indigo-500 to-purple-500" />
          <div className="p-4">
            <h2 className="text-xs font-bold text-slate-800 dark:text-slate-100">
              Alert volume
            </h2>
            <div className="mt-6 flex h-28 items-center">
              <svg viewBox="0 0 280 80" className="h-24 w-full overflow-visible">
                <polyline
                  fill="none"
                  stroke="#6366f1"
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points="8,62 38,54 68,58 98,42 128,46 158,34 188,37 218,26 248,29 272,18"
                />
              </svg>
            </div>
            <p className="mt-1 text-[11px] text-slate-400">
              Rolling ingestion trend across URL, SMS, Email &amp; OCR channels
            </p>
          </div>
        </section>

        {/* Card 3: Top Scam Categories */}
        <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="h-1 bg-gradient-to-r from-sky-500 to-cyan-500" />
          <div className="p-4">
            <h2 className="text-xs font-bold text-slate-800 dark:text-slate-100">
              Top scam categories
            </h2>
            <div className="mt-3 space-y-3">
              {topCategories.map(([label, count], idx) => {
                const pct = Math.max(12, Math.round((count / maxCat) * 100))
                const barColors = [
                  'from-blue-600 to-cyan-500',
                  'from-indigo-600 to-violet-500',
                  'from-amber-500 to-orange-500',
                  'from-rose-600 to-pink-500',
                ]
                return (
                  <div key={label}>
                    <div className="flex items-center justify-between text-xs">
                      <span className="truncate pr-2 font-medium text-slate-700 dark:text-slate-200">
                        {label}
                      </span>
                      <span className="font-mono font-bold text-slate-900 dark:text-white">
                        {count}
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                      <div
                        className={`h-full rounded-full bg-gradient-to-r ${
                          barColors[idx % barColors.length]
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </section>
      </div>

      {/* Bottom Row: 3 Cards */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Card 4: Scam Activity by Day and Time Heatmap */}
        <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="h-1 bg-gradient-to-r from-violet-500 to-fuchsia-500" />
          <div className="p-4">
            <h2 className="text-xs font-bold text-slate-800 dark:text-slate-100">
              Scam activity by day and time
            </h2>
            <div className="mt-3 space-y-1.5">
              {HEATMAP_MATRIX.map((row, rIdx) => (
                <div key={rIdx} className="grid grid-cols-12 gap-1">
                  {row.map((val, cIdx) => (
                    <div
                      key={cIdx}
                      className={`h-3.5 rounded-[3px] ${HEAT_COLORS[val]}`}
                    />
                  ))}
                </div>
              ))}
            </div>
            <p className="mt-3 text-[11px] text-slate-400">
              Peaks late evening, 9 pm to midnight IST
            </p>
          </div>
        </section>

        {/* Card 5: Connector Health */}
        <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="h-1 bg-gradient-to-r from-rose-500 via-amber-500 to-emerald-500" />
          <div className="p-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-bold text-slate-800 dark:text-slate-100">
                Connector health
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('sentinel')}
                className="cursor-pointer text-[11px] font-semibold text-blue-600 hover:underline dark:text-cyan-400"
              >
                Configure
              </button>
            </div>

            <table className="mt-3 w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-100 font-mono text-[10px] uppercase text-slate-400 dark:border-slate-800">
                  <th className="pb-1.5">Service</th>
                  <th className="pb-1.5">Status</th>
                  <th className="pb-1.5">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {[
                  {
                    service: 'Microsoft Sentinel',
                    status: 'Active (Mod 14)',
                    ready: true,
                    detail: 'Custom-DigitalScamShield_CL',
                  },
                  {
                    service: 'Defender for Endpoint',
                    status: 'Staged (Mod 15)',
                    ready: false,
                    detail: 'SOAR block ready',
                  },
                  {
                    service: 'VirusTotal API v3',
                    status: 'Active (Mod 11)',
                    ready: true,
                    detail: 'DynamoDB cached',
                  },
                  {
                    service: 'Browser sandbox',
                    status: 'Active (Mod 12)',
                    ready: true,
                    detail: 'urlscan + Browserling',
                  },
                ].map((row) => (
                  <tr key={row.service}>
                    <td className="py-2 font-semibold text-slate-800 dark:text-slate-200">
                      {row.service}
                    </td>
                    <td className="py-2">
                      <span
                        className={
                          row.ready
                            ? 'rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
                            : 'rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:bg-amber-500/15 dark:text-amber-300'
                        }
                      >
                        {row.status}
                      </span>
                    </td>
                    <td className="py-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {row.detail}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Card 6: Identity & Access (SC-300) */}
        <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="h-1 bg-gradient-to-r from-blue-600 to-cyan-400" />
          <div className="p-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-bold text-slate-800 dark:text-slate-100">
                Identity &amp; access (SC-300)
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('identities')}
                className="cursor-pointer text-[11px] font-semibold text-blue-600 hover:underline dark:text-cyan-400"
              >
                Entra ID
              </button>
            </div>

            <table className="mt-3 w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-100 font-mono text-[10px] uppercase text-slate-400 dark:border-slate-800">
                  <th className="pb-1.5">Role</th>
                  <th className="pb-1.5">MFA</th>
                  <th className="pb-1.5">Policy</th>
                  <th className="pb-1.5">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {[
                  {
                    role: 'Soc-Analyst-L1',
                    mfa: 'Required',
                    policy: 'Compliant',
                    risk: 'Low',
                  },
                  {
                    role: 'Soc-Responder',
                    mfa: 'Required',
                    policy: 'Compliant',
                    risk: 'Low',
                  },
                  {
                    role: 'Sentinel-Contributor',
                    mfa: 'Phishing-resistant',
                    policy: 'Compliant',
                    risk: 'Low',
                  },
                  {
                    role: 'Break-glass admin',
                    mfa: 'Hardware key',
                    policy: 'Monitored',
                    risk: 'Medium',
                  },
                ].map((r) => (
                  <tr key={r.role}>
                    <td className="py-2 font-semibold text-slate-800 dark:text-slate-200">
                      {r.role}
                    </td>
                    <td className="py-2 text-[11px] text-slate-600 dark:text-slate-300">
                      {r.mfa}
                    </td>
                    <td className="py-2">
                      <span
                        className={
                          r.policy === 'Compliant'
                            ? 'rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
                            : 'rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:bg-amber-500/15 dark:text-amber-300'
                        }
                      >
                        {r.policy}
                      </span>
                    </td>
                    <td className="py-2">
                      <span
                        className={
                          r.risk === 'Low'
                            ? 'rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:bg-amber-500/15 dark:text-amber-300'
                            : 'rounded-full bg-orange-50 px-2 py-0.5 text-[10px] font-semibold text-orange-700 dark:bg-orange-500/15 dark:text-orange-300'
                        }
                      >
                        {r.risk}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  )
}
