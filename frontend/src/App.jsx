import { isCurrentUserAdmin, loginAdminWithEntra } from './auth/msalConfig'
import React, { useCallback, useEffect, useState } from 'react'
import SocShell from './components/SocShell'
import HomeTelemetryView from './components/xdr/HomeTelemetryView'
import SentinelConnectorView from './components/xdr/SentinelConnectorView'
import {
  IncidentDetailView,
  IncidentsListView,
} from './components/xdr/IncidentsViews'
import DefenderView from './components/xdr/DefenderView'
import {
  deleteScanRecord,
  fetchApiHealth,
  fetchScanHistory,
  forwardScanToSentinel,
  requestSandboxDetonation,
  requestThreatIntelEnrichment,
  lookupIpReputation,
  submitScanAnalysis,
  submitScreenshotScan,
  triggerSoarAction,
  fetchDefenderStatus,
  syncScanToDefender,
} from './api/client'

const CHANNELS = [
  { id: 'url', label: 'URL' },
  { id: 'ip', label: 'IP' },
  { id: 'message', label: 'SMS / WhatsApp' },
  { id: 'email', label: 'Email' },
  { id: 'screenshot', label: 'Screenshot OCR' },
]

class DefenderErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
  }
  static getDerivedStateFromError(error) {
    return { error }
  }
  render() {
    if (this.state.error) {
      return (
        <div className="rounded-xl border border-rose-300 bg-rose-50 p-5 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200">
          <div className="font-bold">Defender View Render Error</div>
          <pre className="mt-2 whitespace-pre-wrap font-mono text-xs">{String(this.state.error?.stack || this.state.error?.message || this.state.error)}</pre>
        </div>
      )
    }
    return this.props.children
  }
}

export default function App() {
  const [darkMode, setDarkMode] = useState(() => {
    return localStorage.getItem('dss-theme') === 'dark'
  })
  const [navStack, setNavStack] = useState(['home'])
  const [navIdx, setNavIdx] = useState(0)
  const activeNav = navStack[navIdx] || 'home'

  const setActiveNav = useCallback((nextNav) => {
    if (!nextNav) return
    const currentNav = navStack[navIdx] || 'home'
    if (nextNav === currentNav) return
    const sliced = navStack.slice(0, navIdx + 1)
    const nextStack = [...sliced, nextNav]
    setNavStack(nextStack)
    setNavIdx(nextStack.length - 1)
  }, [navStack, navIdx])

  const canGoBack = navIdx > 0
  const canGoForward = navIdx < navStack.length - 1

  const handleGoBack = useCallback(() => {
    if (navIdx > 0) setNavIdx(navIdx - 1)
  }, [navIdx])

  const handleGoForward = useCallback(() => {
    if (navIdx < navStack.length - 1) setNavIdx(navIdx + 1)
  }, [navIdx, navStack.length])
  const [globalSearch, setGlobalSearch] = useState('')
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
  const [selectedIncident, setSelectedIncident] = useState(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [ipResult, setIpResult] = useState(null)
  const [ipLoading, setIpLoading] = useState(false)
  const [ipError, setIpError] = useState('')
  const [busyAction, setBusyAction] = useState('')
  const [isAdmin, setIsAdmin] = useState(false)
  const [adminStatus, setAdminStatus] = useState('')

  useEffect(() => {
    const isAdminRoute = window.location.pathname.replace(/\/+$/, '') === '/admin'
    if (!isAdminRoute) return

    let active = true
    ;(async () => {
      try {
        const tokenRes = await loginAdminWithEntra()
        if (!tokenRes || !active) return
        const allowed = await isCurrentUserAdmin()
        if (!active) return
        setIsAdmin(allowed)
        setAdminStatus(
          allowed
            ? 'Admin session verified (SOC.Admin): Incident deletion enabled.'
            : 'Signed in without SOC.Admin role: Incident deletion remains hidden.'
        )
      } catch (err) {
        if (!active) return
        setIsAdmin(false)
        setAdminStatus(`Admin sign-in failed: ${err.message}`)
      }
    })()

    return () => {
      active = false
    }
  }, [])
  const [errorMessage, setErrorMessage] = useState('')

  useEffect(() => {
    const root = document.documentElement
    if (darkMode) {
      root.classList.add('dark')
      localStorage.setItem('dss-theme', 'dark')
    } else {
      root.classList.remove('dark')
      localStorage.setItem('dss-theme', 'light')
    }
  }, [darkMode])

  const loadBackendState = useCallback(async () => {
    try {
      const [health, history] = await Promise.all([
        fetchApiHealth(),
        fetchScanHistory(50),
      ])
      setApiHealth(health)
      setHistoryData(history)
      setErrorMessage('')
    } catch (err) {
      setApiHealth(null)
      setErrorMessage(`Backend unreachable (${err.message}).`)
    }
  }, [])

  useEffect(() => {
    loadBackendState()
  }, [loadBackendState])

  const handleGlobalSearchSubmit = (e) => {
    e.preventDefault()
    setSelectedIncident(null)
    setActiveNav('incidents')
  }

  const handleIpLookup = async (e) => {
    e.preventDefault()
    setIpError('')
    setIpResult(null)
    if (!inputValue.trim()) {
      setIpError('Enter an IPv4 or IPv6 address to check.')
      return
    }
    setIpLoading(true)
    try {
      const data = await lookupIpReputation(inputValue.trim())
      setIpResult(data)
      await loadBackendState()
      await loadBackendState()
    } catch (err) {
      setIpError(err.message)
    } finally {
      setIpLoading(false)
    }
  }

  const handleAnalyzeSubmit = async (e) => {
    e.preventDefault()
    setErrorMessage('')

    if (channel === 'screenshot') {
      if (!selectedFile) {
        setErrorMessage('Select a PNG, JPG, or WEBP screenshot (max 10 MB).')
        return
      }
      setIsSubmitting(true)
      try {
        const result = await submitScreenshotScan(selectedFile)
        setSelectedFile(null)
        const fileInput = document.getElementById('screenshot-input')
        if (fileInput) fileInput.value = ''
        await loadBackendState()
        setSelectedIncident(result)
        setActiveNav('incidents')
      } catch (err) {
        setErrorMessage(err.message)
      } finally {
        setIsSubmitting(false)
      }
      return
    }

    if (!inputValue.trim()) {
      setErrorMessage('Enter a URL, message, or email before analyzing.')
      return
    }

    setIsSubmitting(true)
    try {
      const result = await submitScanAnalysis({
        channel,
        content: inputValue.trim(),
      })
      setInputValue('')
      await loadBackendState()
      setSelectedIncident(result)
      setActiveNav('incidents')
    } catch (err) {
      setErrorMessage(err.message)
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleEnrichScan = async (scan) => {
    setBusyAction('enrich')
    try {
      const updated = await requestThreatIntelEnrichment(scan.scan_id)
      setSelectedIncident(updated)
      await loadBackendState()
      return `VirusTotal enrichment updated for ${scan.scan_id}.`
    } catch (err) {
      return `VirusTotal lookup: ${err.message}`
    } finally {
      setBusyAction('')
    }
  }

  const handleDetonateScan = async (scan) => {
    setBusyAction('detonate')
    try {
      const updated = await requestSandboxDetonation(scan.scan_id)
      setSelectedIncident(updated)
      await loadBackendState()
      return `Sandbox detonation completed for ${scan.scan_id}.`
    } catch (err) {
      return `Module 12 Sandbox endpoint not wired yet (${err.message}).`
    } finally {
      setBusyAction('')
    }
  }

  const handleSoarAction = async (scan, actionType, payload) => {
    setBusyAction(actionType)
    try {
      await triggerSoarAction(scan.scan_id, actionType, payload)
      await loadBackendState()
      return `Action '${actionType}' completed for ${scan.scan_id}.`
    } catch (err) {
      return `Modules 13–15 backend route pending (${err.message}).`
    } finally {
      setBusyAction('')
    }
  }

  const handleNavChange = (navId) => {
    setActiveNav(navId)
    if (navId !== 'incidents') {
      setSelectedIncident(null)
    }
  }

  const handleDeleteScan = async (scan) => {
    setBusyAction('delete')
    try {
      await deleteScanRecord(scan.scan_id)
      setSelectedIncident(null)
      await loadBackendState()
      return `Incident ${scan.scan_id} deleted from database.`
    } catch (err) {
      return `Failed to delete ${scan.scan_id}: ${err.message}`
    } finally {
      setBusyAction('')
    }
  }

  return (
    <SocShell
      activeNav={activeNav}
      setActiveNav={handleNavChange}
      darkMode={darkMode}
      setDarkMode={setDarkMode}
      apiHealth={apiHealth}
      globalSearch={globalSearch}
      setGlobalSearch={setGlobalSearch}
      onSearchSubmit={handleGlobalSearchSubmit}
    >
      {adminStatus && (
        <div className="mb-4 rounded-lg border border-indigo-300 bg-indigo-50 px-3.5 py-2 text-xs font-medium text-indigo-900 dark:border-indigo-500/40 dark:bg-indigo-500/10 dark:text-indigo-200">
          {adminStatus}
        </div>
      )}

      {errorMessage && (
        <div className="mb-4 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
          {errorMessage}
        </div>
      )}

      <div className="mb-3 flex items-center gap-2">
        <button
          type="button"
          onClick={handleGoBack}
          disabled={!canGoBack}
          className="cursor-pointer rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 shadow-xs hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          &larr; Back
        </button>
        <button
          type="button"
          onClick={handleGoForward}
          disabled={!canGoForward}
          className="cursor-pointer rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 shadow-xs hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          Forward &rarr;
        </button>
      </div>
      {activeNav === 'home' && (
        <HomeTelemetryView
          items={historyData.items || []}
          onNavigate={handleNavChange}
        />
      )}

      {activeNav === 'incidents' && !selectedIncident && (
        <IncidentsListView
          historyData={historyData}
          globalSearch={globalSearch}
          onSelectIncident={(inc) => setSelectedIncident(inc)}
          onOpenSubmission={() => setActiveNav('submissions')}
        />
      )}

      {activeNav === 'incidents' && selectedIncident && (
        <IncidentDetailView
          scan={selectedIncident}
          onBack={() => setSelectedIncident(null)}
          onEnrichScan={handleEnrichScan}
          onDetonateScan={handleDetonateScan}
          onDeleteScan={handleDeleteScan}
          canDelete={isAdmin}
          onSoarAction={handleSoarAction}
          busyAction={busyAction}
        />
      )}

      {(activeNav === 'hunting') && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h1 className="text-xl font-bold tracking-tight">
              {activeNav === 'hunting'
                ? 'Threat Hunting & Active Submission'
                : 'Actions & Submissions'}
            </h1>
            <button
              type="button"
              onClick={() => setActiveNav('incidents')}
              className="cursor-pointer rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#0f1626] dark:text-slate-200"
            >
              View All Incidents ({historyData.total_scans})
            </button>
          </div>

          <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
            <div className="h-1 bg-gradient-to-r from-amber-500 to-blue-600" />
            <div className="p-5">
              <div className="flex flex-wrap gap-2">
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
                        ? 'cursor-pointer rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white'
                        : 'cursor-pointer rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#131b2e] dark:text-slate-300'
                    }
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {channel === 'ip' ? (
                <div className="mt-4 space-y-4">
                  <form onSubmit={handleIpLookup} className="space-y-3">
                    <div>
                      <label
                        htmlFor="ip-lookup-input"
                        className="block text-xs font-semibold text-slate-700 dark:text-slate-200"
                      >
                        IP Reputation & Geolocation Lookup (AbuseIPDB + IPVoid Style)
                      </label>
                      <div className="mt-2 flex flex-col gap-2 sm:flex-row">
                        <input
                          id="ip-lookup-input"
                          type="text"
                          value={inputValue}
                          onChange={(e) => setInputValue(e.target.value)}
                          placeholder="Enter IPv4 or IPv6 address (e.g. 8.8.8.8 or 185.220.101.1)..."
                          className="flex-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs focus:border-blue-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-[#0b101d] dark:text-slate-100"
                        />
                        <button
                          type="submit"
                          disabled={ipLoading}
                          className="cursor-pointer rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
                        >
                          {ipLoading ? 'Checking IP...' : 'Check IP'}
                        </button>
                      </div>
                    </div>
                  </form>

                  {ipError && (
                    <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
                      {ipError}
                    </div>
                  )}

                  {ipResult && (
                    <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-700 dark:bg-[#0b101d]">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                            {ipResult.ip}
                          </span>
                          <span className="rounded-full border border-slate-300 px-2.5 py-0.5 text-[11px] font-semibold dark:border-slate-600">
                            {ipResult.verdict}
                          </span>
                        </div>
                        <div className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                          Abuse Confidence: <span className="text-blue-600 dark:text-blue-400">{ipResult.abuseConfidenceScore}%</span> ({ipResult.totalReports} reports)
                        </div>
                      </div>

                      <div className="mt-3 grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2 lg:grid-cols-3">
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">City: </span>
                          <strong className="text-slate-800 dark:text-slate-100">{ipResult.city}</strong>
                        </div>
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">Region / Country: </span>
                          <strong className="text-slate-800 dark:text-slate-100">
                            {ipResult.region}, {ipResult.country} {ipResult.countryCode ? `(${ipResult.countryCode})` : ''}
                          </strong>
                        </div>
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">ISP: </span>
                          <strong className="text-slate-800 dark:text-slate-100">{ipResult.isp}</strong>
                        </div>
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">ASN / Org: </span>
                          <strong className="text-slate-800 dark:text-slate-100">{ipResult.asn}</strong>
                        </div>
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">Usage Type: </span>
                          <strong className="text-slate-800 dark:text-slate-100">{ipResult.usageType}</strong>
                        </div>
                        <div>
                          <span className="text-slate-500 dark:text-slate-400">Domain: </span>
                          <strong className="text-slate-800 dark:text-slate-100">{ipResult.domain}</strong>
                        </div>
                      </div>

                      <div className="mt-3 flex flex-wrap gap-4 border-t border-slate-200 pt-2.5 text-xs dark:border-slate-800">
                        <a
                          href={`https://www.abuseipdb.com/check/${encodeURIComponent(ipResult.ip)}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-medium text-blue-600 hover:underline dark:text-blue-400"
                        >
                          Open on AbuseIPDB ↗
                        </a>
                        <a
                          href={`https://www.ipvoid.com/ip/${encodeURIComponent(ipResult.ip)}/`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-medium text-blue-600 hover:underline dark:text-blue-400"
                        >
                          Open on IPVoid ↗
                        </a>
                        {ipResult.incident && (
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedIncident(ipResult.incident)
                              setActiveNav('incidents')
                            }}
                            className="cursor-pointer font-medium text-blue-600 hover:underline dark:text-blue-400"
                          >
                            Open Incident ({ipResult.scan_id}) →
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <form onSubmit={handleAnalyzeSubmit} className="mt-4 space-y-4">
                  {channel === 'screenshot' ? (
                    <div>
                      <label
                        htmlFor="screenshot-input"
                        className="block text-xs font-semibold text-slate-700 dark:text-slate-200"
                      >
                        Upload Screenshot (PNG, JPG, WEBP — max 10 MB)
                      </label>
                      <input
                        id="screenshot-input"
                        type="file"
                        accept="image/png,image/jpeg,image/webp"
                        onChange={(e) =>
                          setSelectedFile(e.target.files?.[0] || null)
                        }
                        className="mt-2 block w-full text-xs text-slate-500 file:mr-4 file:cursor-pointer file:rounded-md file:border-0 file:bg-blue-600 file:px-3.5 file:py-2 file:text-xs file:font-semibold file:text-white hover:file:bg-blue-500"
                      />
                    </div>
                  ) : (
                    <div>
                      <label
                        htmlFor="scam-input"
                        className="block text-xs font-semibold text-slate-700 dark:text-slate-200"
                      >
                        {channel === 'url'
                          ? 'Suspicious URL (passive inspection + sandbox workflow)'
                          : 'Suspicious Message / Email Body'}
                      </label>
                      <textarea
                        id="scam-input"
                        rows={4}
                        value={inputValue}
                        onChange={(e) => setInputValue(e.target.value)}
                        placeholder={
                          channel === 'url'
                            ? 'http://sbi-kyc-update.verify-now.test/login'
                            : 'Paste suspicious SMS, WhatsApp lure, or email text...'
                        }
                        className="mt-2 w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs focus:border-blue-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-[#0b101d] dark:text-slate-100"
                      />
                    </div>
                  )}

                  <div className="flex justify-end">
                    <button
                      type="submit"
                      disabled={isSubmitting}
                      className="cursor-pointer rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
                    >
                      {isSubmitting
                        ? 'Running Analysis...'
                        : 'Submit & Open Incident Workbench'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          </section>
        </div>
      )}

      {activeNav === 'submissions' && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-white">Actions &amp; Submissions</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Inspect submitted scans, open any incident in the SOC workbench, or open Defender Alert TI.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setActiveNav('hunting')}
              className="cursor-pointer rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-700"
            >
              + New Scan in Hunting
            </button>
          </div>
          <div className="mt-4 overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
              <thead>
                <tr className="font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4">Scan ID</th>
                  <th className="px-3 py-2.5">Channel</th>
                  <th className="px-3 py-2.5">Target</th>
                  <th className="px-3 py-2.5">Risk</th>
                  <th className="py-2.5 pl-3 text-right">SOC Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {(historyData?.items || []).length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500 dark:text-slate-400">
                      No scan submissions recorded yet.
                    </td>
                  </tr>
                ) : (
                  (historyData?.items || []).slice(0, 15).map((s) => (
                    <tr key={s.scan_id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 pr-4 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {s.scan_id}
                      </td>
                      <td className="px-3 py-2.5 uppercase text-slate-600 dark:text-slate-300">{s.channel}</td>
                      <td className="max-w-md truncate px-3 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                        {s.target_preview}
                      </td>
                      <td className="px-3 py-2.5 font-medium text-slate-800 dark:text-slate-200">
                        {s.risk_score} ({s.risk_level})
                      </td>
                      <td className="py-2.5 pl-3 text-right space-x-2">
                        <button
                          type="button"
                          onClick={() => { setSelectedIncident(s); setActiveNav('incidents'); }}
                          className="cursor-pointer rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                        >
                          Investigate
                        </button>
                        <button
                          type="button"
                          onClick={() => setActiveNav('defender')}
                          className="cursor-pointer rounded bg-amber-500 px-2.5 py-1 text-xs font-semibold text-white hover:bg-amber-600"
                        >
                          Alert TI
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {activeNav === 'defender' && (
        <DefenderErrorBoundary>
          <DefenderView
            scans={historyData?.items || []}
            onFetchStatus={fetchDefenderStatus}
            onSyncIndicator={syncScanToDefender}
            onRefreshScans={loadBackendState}
          />
        </DefenderErrorBoundary>
      )}

      {activeNav === 'intel' && (
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-white">Threat Intelligence &amp; IOC Enrichment</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                High-risk indicators extracted from recent scans paired with VirusTotal v3 and Defender Alert TI.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setActiveNav('defender')}
              className="cursor-pointer rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              Open Defender TI View
            </button>
          </div>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Tracked Scans</div>
              <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">{(historyData?.items || []).length}</div>
            </div>
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">High / Critical IOCs (&ge;70)</div>
              <div className="mt-1 text-2xl font-bold text-rose-600 dark:text-rose-400">
                {(historyData?.items || []).filter((s) => Number(s.risk_score) >= 70).length}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Enrichment Stack</div>
              <div className="mt-1 text-sm font-semibold text-emerald-600 dark:text-emerald-400">VirusTotal v3 + urlscan.io + Sentinel</div>
            </div>
          </div>
        </section>
      )}

      {activeNav === 'identities' && (
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">Identities &amp; Zero-Trust Access (Entra ID)</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Microsoft Entra ID authentication and role-based access state protecting administrative and SOC operations.
          </p>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Entra Tenant ID</div>
              <div className="mt-1 font-mono text-xs text-slate-900 dark:text-slate-100">47911123-9eb1-426d-bbca-139905f0b502</div>
            </div>
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Current Operator Privileges</div>
              <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                {isCurrentUserAdmin() ? "SOC Admin (Entra ID Authenticated)" : "Standard Analyst Session"}
              </div>
            </div>
          </div>
        </section>
      )}

      {activeNav === 'reports' && (
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">Security &amp; Detection Reports</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live breakdown of scan telemetry stored in DynamoDB and correlated with Sentinel.
          </p>
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            {['url', 'ip', 'message', 'screenshot'].map((ch) => (
              <div key={ch} className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
                <div className="text-xs font-semibold uppercase text-slate-500">{ch} Scans</div>
                <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">
                  {(historyData?.items || []).filter((s) => String(s.channel || '').toLowerCase() === ch).length}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {activeNav === 'settings' && (
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">Platform &amp; Connector Settings</h2>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Storage Backend</div>
              <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                {apiHealth?.storage_backend || "dynamodb"}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Sentinel Workspace</div>
              <div className="mt-1 font-mono text-xs text-slate-900 dark:text-white">stevesentinelws (eastus)</div>
            </div>
            <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold uppercase text-slate-500">Auto-Forward Threshold</div>
              <div className="mt-1 text-sm font-semibold text-amber-600 dark:text-amber-400">RiskScore &ge; 70</div>
            </div>
          </div>
        </section>
      )}

      {activeNav === 'sentinel' && (
        <SentinelConnectorView
          scans={historyData?.items || []}
          onRefreshScans={loadBackendState}
          onForwardToSentinel={forwardScanToSentinel}
        />
      )}

    </SocShell>
  )
}
