import React, { useCallback, useEffect, useState } from 'react'
import SocShell from './components/SocShell'
import {
  fetchApiHealth,
  fetchScanHistory,
  submitScanAnalysis,
  submitScreenshotScan,
} from './api/client'

const CHANNELS = [
  { id: 'url', label: 'URL' },
  { id: 'message', label: 'SMS / WhatsApp' },
  { id: 'email', label: 'Email' },
  { id: 'screenshot', label: 'Screenshot OCR' },
]

const RISK_STYLES = {
  Safe: 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/35',
  Suspicious: 'bg-amber-500/15 text-amber-300 ring-amber-500/35',
  'High Risk': 'bg-orange-500/15 text-orange-400 ring-orange-500/35',
  Critical: 'bg-rose-500/15 text-rose-400 ring-rose-500/35',
}

export default function App() {
  const [darkMode, setDarkMode] = useState(true)
  const [activeNav, setActiveNav] = useState('scanner')
  const [channel, setChannel] = useState('url')
  const [inputValue, setInputValue] = useState('')
  const [selectedFile, setSelectedFile] = useState(null)
  const [apiHealth, setApiHealth] = useState(null)
  const [historyData, setHistoryData] = useState({
    total_scans: 0,
    high_or_critical_count: 0,
    average_risk_score: 0,
    items: [],
  })
  const [selectedScan, setSelectedScan] = useState(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [statusNotice, setStatusNotice] = useState('Connecting to FastAPI backend...')
  const [errorMessage, setErrorMessage] = useState('')

  const loadBackendState = useCallback(async () => {
    try {
      const [health, history] = await Promise.all([
        fetchApiHealth(),
        fetchScanHistory(25),
      ])
      setApiHealth(health)
      setHistoryData(history)
      if (history.items.length > 0) {
        setSelectedScan((prev) => prev || history.items[0])
      }
      setStatusNotice('Connected to FastAPI backend. Ready for submission.')
      setErrorMessage('')
    } catch (err) {
      setApiHealth(null)
      setErrorMessage(
        `Backend unreachable (${err.message}). Ensure Uvicorn is running on 127.0.0.1:8000.`
      )
    }
  }, [])

  useEffect(() => {
    loadBackendState()
  }, [loadBackendState])

  const cardClass = darkMode
    ? 'rounded-xl border border-slate-800 bg-slate-900/75 p-5'
    : 'rounded-xl border border-slate-200 bg-white p-5 shadow-xs'

  const handleAnalyzeSubmit = async (e) => {
    e.preventDefault()
    setErrorMessage('')

    if (channel === 'screenshot') {
      if (!selectedFile) {
        setErrorMessage('Select a PNG, JPG, or WEBP screenshot first (max 5 MB).')
        return
      }
      setIsSubmitting(true)
      try {
        const result = await submitScreenshotScan(selectedFile)
        setSelectedScan(result)
        setSelectedFile(null)
        const fileInput = document.getElementById('screenshot-input')
        if (fileInput) fileInput.value = ''
        setStatusNotice(`OCR completed and persisted scan ${result.scan_id}.`)
        await loadBackendState()
      } catch (err) {
        setErrorMessage(err.message)
      } finally {
        setIsSubmitting(false)
      }
      return
    }

    if (!inputValue.trim()) {
      setErrorMessage('Please enter content before running analysis.')
      return
    }

    setIsSubmitting(true)
    try {
      const result = await submitScanAnalysis({
        channel,
        content: inputValue.trim(),
      })
      setSelectedScan(result)
      setInputValue('')
      setStatusNotice(`Scan ${result.scan_id} processed and persisted via FastAPI.`)
      await loadBackendState()
    } catch (err) {
      setErrorMessage(err.message)
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <SocShell
      activeNav={activeNav}
      setActiveNav={setActiveNav}
      darkMode={darkMode}
      setDarkMode={setDarkMode}
      apiHealth={apiHealth}
    >
      <div className="space-y-6">
        <section
          aria-label="Security Summary"
          className="grid grid-cols-1 gap-4 sm:grid-cols-3"
        >
          <div className={cardClass}>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Total Persisted Scans
            </p>
            <p className="mt-2 font-mono text-2xl font-bold">
              {historyData.total_scans}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Stored in FastAPI dev database
            </p>
          </div>

          <div className={cardClass}>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              High / Critical Alerts
            </p>
            <p className="mt-2 font-mono text-2xl font-bold text-rose-400">
              {historyData.high_or_critical_count}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Elevated threat detections
            </p>
          </div>

          <div className={cardClass}>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Average Risk Score
            </p>
            <p className="mt-2 font-mono text-2xl font-bold text-cyan-400">
              {historyData.average_risk_score} / 100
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
                    for OCR and explainable risk scoring.
                  </p>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                {CHANNELS.map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      setChannel(tab.id)
                      setInputValue('')
                      setSelectedFile(null)
                      setErrorMessage('')
                    }}
                    className={
                      channel === tab.id
                        ? 'cursor-pointer rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950'
                        : darkMode
                          ? 'cursor-pointer rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-700'
                          : 'cursor-pointer rounded-lg border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-200'
                    }
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <form onSubmit={handleAnalyzeSubmit} className="mt-4 space-y-4">
                {channel === 'screenshot' ? (
                  <div>
                    <label
                      htmlFor="screenshot-input"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Upload Message or Payment Screenshot (PNG, JPG, WEBP — max 5 MB)
                    </label>
                    <input
                      id="screenshot-input"
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={(e) => {
                        setSelectedFile(e.target.files?.[0] || null)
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
                      {channel === 'url'
                        ? 'Suspicious URL (passive inspection only)'
                        : 'Suspicious Text / Email Content'}
                    </label>
                    <textarea
                      id="scam-input"
                      rows={4}
                      value={inputValue}
                      onChange={(e) => setInputValue(e.target.value)}
                      placeholder={
                        channel === 'url'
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

                {errorMessage && (
                  <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                    {errorMessage}
                  </p>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-cyan-400">{statusNotice}</p>
                  <button
                    type="submit"
                    disabled={isSubmitting}
                    className="cursor-pointer rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                  >
                    {isSubmitting ? 'Analyzing...' : 'Analyze via API'}
                  </button>
                </div>
              </form>
            </section>

            {selectedScan && (
              <section className={cardClass} aria-label="Analysis Result Breakdown">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <span className="font-mono text-xs text-slate-400">
                      {selectedScan.scan_id} • {selectedScan.channel.toUpperCase()} •{' '}
                      {selectedScan.engine_stage}
                    </span>
                    <h2 className="mt-1 text-base font-semibold">
                      {selectedScan.scam_category}
                    </h2>
                    <p className="mt-0.5 font-mono text-xs text-slate-400 break-all">
                      {selectedScan.target_preview}
                    </p>
                    {selectedScan.extracted_text_preview && (
                      <p className="mt-2 rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2 font-mono text-[11px] text-cyan-300">
                        OCR Text: {selectedScan.extracted_text_preview}
                      </p>
                    )}
                  </div>

                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <div className="text-xs text-slate-400">Risk Score</div>
                      <div className="font-mono text-xl font-bold">
                        {selectedScan.risk_score}/100
                      </div>
                    </div>
                    <span
                      className={`rounded-full px-3 py-1 text-xs font-semibold ring-1 ${
                        RISK_STYLES[selectedScan.risk_level] || RISK_STYLES.Suspicious
                      }`}
                    >
                      {selectedScan.risk_level}
                    </span>
                  </div>
                </div>

                <div className="mt-5 grid grid-cols-1 gap-5 md:grid-cols-2">
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Indicators & Explanation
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
            )}
          </>
        )}

        <section className={cardClass} aria-label="Recent Scan History">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold">Recent Scan History</h2>
            <span className="text-xs text-slate-400">
              {historyData.items.length === 0
                ? 'No scans submitted yet'
                : 'Click a row to inspect details'}
            </span>
          </div>

          {historyData.items.length > 0 && (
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
                  {historyData.items.map((item) => (
                    <tr
                      key={item.scan_id}
                      onClick={() => {
                        setSelectedScan(item)
                        setActiveNav('scanner')
                      }}
                      className="cursor-pointer hover:bg-slate-800/40"
                    >
                      <td className="py-2.5 pr-4 font-mono">{item.scan_id}</td>
                      <td className="py-2.5 pr-4 uppercase">{item.channel}</td>
                      <td className="py-2.5 pr-4">{item.scam_category}</td>
                      <td className="py-2.5 pr-4 font-mono">
                        {item.risk_score}/100
                      </td>
                      <td className="py-2.5">
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ring-1 ${
                            RISK_STYLES[item.risk_level] || RISK_STYLES.Suspicious
                          }`}
                        >
                          {item.risk_level}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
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
