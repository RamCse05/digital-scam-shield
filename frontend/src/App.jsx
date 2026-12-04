import { isCurrentUserAdmin, loginAdminWithEntra } from './auth/msalConfig'
import React, { useCallback, useEffect, useState } from 'react'
import SocShell from './components/SocShell'
import HomeTelemetryView from './components/xdr/HomeTelemetryView'
import SentinelConnectorView from './components/xdr/SentinelConnectorView'
import {
  IncidentDetailView,
  IncidentsListView,
} from './components/xdr/IncidentsViews'
import {
  deleteScanRecord,
  fetchApiHealth,
  fetchScanHistory,
  forwardScanToSentinel,
  requestSandboxDetonation,
  requestThreatIntelEnrichment,
  submitScanAnalysis,
  submitScreenshotScan,
  triggerSoarAction,
} from './api/client'

const CHANNELS = [
  { id: 'url', label: 'URL' },
  { id: 'message', label: 'SMS / WhatsApp' },
  { id: 'email', label: 'Email' },
  { id: 'screenshot', label: 'Screenshot OCR' },
]

export default function App() {
  const [darkMode, setDarkMode] = useState(() => {
    return localStorage.getItem('dss-theme') === 'dark'
  })
  const [activeNav, setActiveNav] = useState('home')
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

  const handleAnalyzeSubmit = async (e) => {
    e.preventDefault()
    setErrorMessage('')

    if (channel === 'screenshot') {
      if (!selectedFile) {
        setErrorMessage('Select a PNG, JPG, or WEBP screenshot (max 5 MB).')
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

      {(activeNav === 'submissions' || activeNav === 'hunting') && (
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

              <form onSubmit={handleAnalyzeSubmit} className="mt-4 space-y-4">
                {channel === 'screenshot' ? (
                  <div>
                    <label
                      htmlFor="screenshot-input"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-200"
                    >
                      Upload Screenshot (PNG, JPG, WEBP — max 5 MB)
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
            </div>
          </section>
        </div>
      )}

      {activeNav === 'sentinel' && (
        <SentinelConnectorView
          scans={historyData?.items || []}
          onRefreshScans={loadBackendState}
          onForwardToSentinel={forwardScanToSentinel}
        />
      )}

            {['intel', 'identities', 'reports', 'settings', 'defender'].includes(
        activeNav
      ) && (
        <div className="space-y-4">
          <h1 className="text-xl font-bold capitalize tracking-tight">
            {activeNav === 'intel'
              ? 'Threat Intelligence (VirusTotal v3 & Defender TI)'
              : activeNav === 'identities'
                ? 'Identities & Zero-Trust Access (SC-300)'
                : activeNav}
          </h1>
          <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white p-5 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              This XDR workspace module is active in the UI and ready to bind to
              its live cloud connector:
            </p>
            <ul className="mt-3 list-disc space-y-1.5 pl-5 text-xs text-slate-600 dark:text-slate-300">
              <li>
                <strong>Module 11:</strong> VirusTotal API v3 + DynamoDB IOC
                caching (<code>Threat intelligence</code>)
              </li>
              <li>
                <strong>Module 12:</strong> urlscan.io automated detonation +
                Browserling live sessions
              </li>
              <li>
                <strong>Module 13:</strong> Microsoft Entra ID OIDC, App Roles,
                Conditional Access MFA &amp; PIM (<code>Identities</code>)
              </li>
              <li>
                <strong>Modules 14–15:</strong> Microsoft Sentinel Logs Ingestion
                API, KQL Analytics Rules &amp; Defender XDR Custom Indicators (
                <code>Sentinel</code> &amp; <code>Defender</code>)
              </li>
            </ul>
          </section>
        </div>
      )}
    </SocShell>
  )
}
