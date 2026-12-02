import React, { useMemo, useState } from 'react'
import SocShell from './components/SocShell'
import { INITIAL_RECENT_SCANS } from './data/previewScans'

const CHANNELS = ['URL', 'SMS / WhatsApp', 'Email', 'Screenshot OCR']

const RISK_STYLES = {
  Safe: 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/35',
  Suspicious: 'bg-amber-500/15 text-amber-300 ring-amber-500/35',
  'High Risk': 'bg-orange-500/15 text-orange-400 ring-orange-500/35',
  Critical: 'bg-rose-500/15 text-rose-400 ring-rose-500/35',
}

export default function App() {
  const [darkMode, setDarkMode] = useState(true)
  const [activeNav, setActiveNav] = useState('scanner')
  const [channel, setChannel] = useState('URL')
  const [inputValue, setInputValue] = useState('')
  const [selectedFileName, setSelectedFileName] = useState('')
  const [selectedScan, setSelectedScan] = useState(INITIAL_RECENT_SCANS[0])
  const [statusNotice, setStatusNotice] = useState(
    'UI layout ready (Module 4). Live FastAPI detection connects in Module 5 & Module 6.'
  )

  const summary = useMemo(() => {
    const total = INITIAL_RECENT_SCANS.length
    const elevated = INITIAL_RECENT_SCANS.filter((s) =>
      ['High Risk', 'Critical'].includes(s.riskLevel)
    ).length
    const avgScore = Math.round(
      INITIAL_RECENT_SCANS.reduce((acc, item) => acc + item.riskScore, 0) / total
    )
    return { total, elevated, avgScore }
  }, [])

  const cardClass = darkMode
    ? 'rounded-xl border border-slate-800 bg-slate-900/75 p-5'
    : 'rounded-xl border border-slate-200 bg-white p-5 shadow-xs'

  const handlePreviewSubmit = (e) => {
    e.preventDefault()
    if (channel === 'Screenshot OCR') {
      if (!selectedFileName) {
        setStatusNotice('Select a screenshot image file first to preview OCR staging.')
        return
      }
      setStatusNotice(
        `Staged screenshot "${selectedFileName}" for OCR pipeline (backend endpoint added in Modules 5–7).`
      )
      return
    }

    if (!inputValue.trim()) {
      setStatusNotice(`Enter ${channel} content before triggering a scan preview.`)
      return
    }

    setStatusNotice(
      `Captured ${channel} input (${inputValue.trim().length} chars). Real scoring will run once FastAPI /api/v1/analyze is wired in Module 5.`
    )
  }

  return (
    <SocShell
      activeNav={activeNav}
      setActiveNav={setActiveNav}
      darkMode={darkMode}
      setDarkMode={setDarkMode}
    >
      <div className="space-y-6">
        <section
          aria-label="Security Summary"
          className="grid grid-cols-1 gap-4 sm:grid-cols-3"
        >
          <div className={cardClass}>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Sample Scans Loaded
            </p>
            <p className="mt-2 font-mono text-2xl font-bold">{summary.total}</p>
            <p className="mt-1 text-xs text-slate-400">
              Preview fixtures prior to DB wiring
            </p>
          </div>

          <div className={cardClass}>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              High / Critical Alerts
            </p>
            <p className="mt-2 font-mono text-2xl font-bold text-rose-400">
              {summary.elevated}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Requires immediate user caution
            </p>
          </div>

          <div className={cardClass}>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Average Risk Score
            </p>
            <p className="mt-2 font-mono text-2xl font-bold text-cyan-400">
              {summary.avgScore} / 100
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Scale: Safe, Suspicious, High Risk, Critical
            </p>
          </div>
        </section>

        {activeNav === 'scanner' && (
          <>
            <section className={cardClass} aria-label="Scam Submission Workbench">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h1 className="text-lg font-semibold">
                    Analyze Suspicious Content
                  </h1>
                  <p className="text-xs text-slate-400">
                    Submit URLs, SMS/WhatsApp messages, emails, or screenshots
                    for explainable risk assessment.
                  </p>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                {CHANNELS.map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => {
                      setChannel(tab)
                      setInputValue('')
                      setSelectedFileName('')
                    }}
                    className={
                      channel === tab
                        ? 'cursor-pointer rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950'
                        : darkMode
                          ? 'cursor-pointer rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-700'
                          : 'cursor-pointer rounded-lg border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-200'
                    }
                  >
                    {tab}
                  </button>
                ))}
              </div>

              <form onSubmit={handlePreviewSubmit} className="mt-4 space-y-4">
                {channel === 'Screenshot OCR' ? (
                  <div>
                    <label
                      htmlFor="screenshot-input"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Upload Message or Payment Screenshot (PNG, JPG, WEBP)
                    </label>
                    <input
                      id="screenshot-input"
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={(e) => {
                        const file = e.target.files?.[0]
                        setSelectedFileName(file ? file.name : '')
                      }}
                      className="mt-2 block w-full text-xs text-slate-400 file:mr-4 file:cursor-pointer file:rounded-lg file:border-0 file:bg-slate-800 file:px-3.5 file:py-2 file:text-xs file:font-semibold file:text-cyan-400 hover:file:bg-slate-700"
                    />
                  </div>
                ) : (
                  <div>
                    <label
                      htmlFor="scam-input"
                      className="block text-xs font-medium text-slate-300"
                    >
                      {channel === 'URL'
                        ? 'Suspicious URL (passive inspection only)'
                        : `${channel} Content`}
                    </label>
                    <textarea
                      id="scam-input"
                      rows={4}
                      value={inputValue}
                      onChange={(e) => setInputValue(e.target.value)}
                      placeholder={
                        channel === 'URL'
                          ? 'Paste suspicious link (e.g., http://example-kyc-alert.test/verify)'
                          : 'Paste suspicious SMS, WhatsApp message, email body, or banking alert...'
                      }
                      className={
                        darkMode
                          ? 'mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none'
                          : 'mt-2 w-full rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none'
                      }
                    />
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-cyan-400">{statusNotice}</p>
                  <button
                    type="submit"
                    className="cursor-pointer rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                  >
                    Stage Scan Preview
                  </button>
                </div>
              </form>
            </section>

            <section className={cardClass} aria-label="Analysis Result Breakdown">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <span className="font-mono text-xs text-slate-400">
                    {selectedScan.id} • {selectedScan.channel} •{' '}
                    {selectedScan.timestamp}
                  </span>
                  <h2 className="mt-1 text-base font-semibold">
                    {selectedScan.category}
                  </h2>
                  <p className="mt-0.5 font-mono text-xs text-slate-400 break-all">
                    {selectedScan.target}
                  </p>
                </div>

                <div className="flex items-center gap-3">
                  <div className="text-right">
                    <div className="text-xs text-slate-400">Risk Score</div>
                    <div className="font-mono text-xl font-bold">
                      {selectedScan.riskScore}/100
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-3 py-1 text-xs font-semibold ring-1 ${
                      RISK_STYLES[selectedScan.riskLevel] || RISK_STYLES.Suspicious
                    }`}
                  >
                    {selectedScan.riskLevel}
                  </span>
                </div>
              </div>

              <div className="mt-5 grid grid-cols-1 gap-5 md:grid-cols-2">
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Suspicious Indicators & Explanation
                  </h3>
                  <p className="mt-2 text-xs leading-relaxed text-slate-300">
                    {selectedScan.explanation}
                  </p>
                  <ul className="mt-3 list-disc space-y-1.5 pl-4 text-xs text-slate-300">
                    {selectedScan.indicators.map((ind) => (
                      <li key={ind}>{ind}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Recommended Safety Actions
                  </h3>
                  <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs text-slate-300">
                    {selectedScan.recommendations.map((rec) => (
                      <li key={rec}>{rec}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </section>
          </>
        )}

        <section className={cardClass} aria-label="Recent Scan History">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold">Recent Scan History</h2>
            <span className="text-xs text-slate-400">
              Click a row to inspect details
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2.5 pr-4">Scan ID</th>
                  <th className="py-2.5 pr-4">Channel</th>
                  <th className="py-2.5 pr-4">Category</th>
                  <th className="py-2.5 pr-4">Score</th>
                  <th className="py-2.5">Risk Level</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {INITIAL_RECENT_SCANS.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => {
                      setSelectedScan(item)
                      setActiveNav('scanner')
                    }}
                    className="cursor-pointer hover:bg-slate-800/40"
                  >
                    <td className="py-2.5 pr-4 font-mono">{item.id}</td>
                    <td className="py-2.5 pr-4">{item.channel}</td>
                    <td className="py-2.5 pr-4">{item.category}</td>
                    <td className="py-2.5 pr-4 font-mono">
                      {item.riskScore}/100
                    </td>
                    <td className="py-2.5">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ring-1 ${
                          RISK_STYLES[item.riskLevel] || RISK_STYLES.Suspicious
                        }`}
                      >
                        {item.riskLevel}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {activeNav === 'telemetry' && (
          <section className={cardClass} aria-label="SOC Telemetry Status">
            <h2 className="text-base font-semibold">
              AWS & Microsoft Sentinel Telemetry Roadmap
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              Planned security observability pipeline: FastAPI structured audit logs
              and AWS CloudTrail / CloudWatch / S3 / SQS event forwarding into
              Microsoft Sentinel for KQL threat hunting and incident correlation
              in later modules.
            </p>
          </section>
        )}
      </div>
    </SocShell>
  )
}
