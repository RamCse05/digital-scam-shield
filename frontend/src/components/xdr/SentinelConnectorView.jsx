import React, { useMemo, useState } from 'react'
import { fetchScanHistory } from '../../api/client'

const STORAGE_KEY = 'dss-sentinel-forwarded-v1'

const KQL_SNIPPETS = [
  {
    id: 'recent-logs',
    title: 'Recent Custom Log Telemetry (DigitalScamShield_CL)',
    query: `DigitalScamShield_CL
| where TimeGenerated > ago(1h)
| project TimeGenerated, ScanId, Channel, TargetValue, RiskScore, Verdict, Classification, SourceAction, TriggeredBy
| order by TimeGenerated desc`,
  },
  {
    id: 'high-risk-hunt',
    title: 'High-Risk & Critical Scam Hunting Query',
    query: `DigitalScamShield_CL
| where TimeGenerated > ago(24h)
| where RiskScore >= 70 or Verdict in ("High", "High Risk", "Critical") or VtMaliciousCount > 0
| summarize EventCount = count(), MaxRiskScore = max(RiskScore), LatestSeen = max(TimeGenerated) by TargetValue, Channel, Classification, Verdict
| order by MaxRiskScore desc, LatestSeen desc`,
  },
  {
    id: 'analytics-rule-t1566',
    title: 'Scheduled Analytics Rule Logic (MITRE T1566)',
    query: `DigitalScamShield_CL
| where RiskScore >= 70 or Verdict in ("High", "High Risk", "Critical") or VtMaliciousCount > 0
| extend ParsedUrl = iif(TargetValue startswith "http://" or TargetValue startswith "https://", TargetValue, "")
| project TimeGenerated, ScanId, Channel, TargetValue, ParsedUrl, RiskScore, Verdict, Classification, Signals, VtMaliciousCount, SourceAction, TriggeredBy`,
  },
]

function loadPersistedStatuses() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    const parsed = raw ? JSON.parse(raw) : {}
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function normalizeScan(item, index) {
  const safe = item && typeof item === 'object' ? item : {}
  const scanId = String(safe.scan_id || safe.id || `SCAN-${index + 1}`)
  const rawScore = Number(safe.risk_score ?? 0)
  const riskScore = Number.isFinite(rawScore) ? rawScore : 0
  const channel = String(safe.channel || safe.input_type || 'url')
  const rawTarget =
    safe.target_preview ||
    safe.target ||
    safe.target_value ||
    safe.input_value ||
    safe.content ||
    safe.extracted_text_preview
  const target =
    rawTarget && String(rawTarget).trim() !== '' ? String(rawTarget) : '—'
  const verdict = String(
    safe.risk_level || safe.verdict || (riskScore >= 70 ? 'High' : 'Low')
  )
  return { scanId, riskScore, channel, target, verdict }
}

export default function SentinelConnectorView({
  scans = [],
  onRefreshScans,
  onForwardToSentinel,
}) {
  const [liveScans, setLiveScans] = useState(null)
  const [onlyHighRisk, setOnlyHighRisk] = useState(false)
  const [sendingId, setSendingId] = useState('')
  const [statusByScanId, setStatusByScanId] = useState(loadPersistedStatuses)
  const [copiedId, setCopiedId] = useState('')
  const [refreshing, setRefreshing] = useState(false)

  const sourceList = liveScans !== null ? liveScans : scans

  const normalizedScans = useMemo(() => {
    const list = Array.isArray(sourceList) ? sourceList.map(normalizeScan) : []
    return onlyHighRisk ? list.filter((s) => s.riskScore >= 70) : list
  }, [sourceList, onlyHighRisk])

  const highRiskCount = useMemo(() => {
    return (Array.isArray(sourceList) ? sourceList : []).filter(
      (s) => Number(s?.risk_score ?? 0) >= 70
    ).length
  }, [sourceList])

  const persistSuccessStatus = (scanId, statusObj) => {
    setStatusByScanId((prev) => {
      const next = { ...prev, [scanId]: statusObj }
      try {
        const persistedOnly = Object.fromEntries(
          Object.entries(next).filter(([, v]) => v?.type === 'success')
        )
        localStorage.setItem(STORAGE_KEY, JSON.stringify(persistedOnly))
      } catch {
        // Ignore storage quota or privacy mode errors
      }
      return next
    })
  }

  const handleSendClick = async (scanId) => {
    if (!scanId || sendingId || typeof onForwardToSentinel !== 'function') return
    setSendingId(scanId)
    setStatusByScanId((prev) => ({
      ...prev,
      [scanId]: { type: 'pending', message: 'Sending to DCR...' },
    }))

    try {
      const data = await onForwardToSentinel(scanId)
      const httpStatus = data?.sentinel?.http_status ?? 204
      const stream = data?.sentinel?.stream || 'Custom-DigitalScamShield_CL'
      persistSuccessStatus(scanId, {
        type: 'success',
        message: `HTTP ${httpStatus} -> ${stream}`,
      })
    } catch (err) {
      setStatusByScanId((prev) => ({
        ...prev,
        [scanId]: {
          type: 'error',
          message: err?.message || 'Ingestion failed',
        },
      }))
    } finally {
      setSendingId('')
    }
  }

  const handleRefresh = async () => {
    if (refreshing) return
    setRefreshing(true)
    try {
      if (typeof onRefreshScans === 'function') {
        await onRefreshScans()
      }
      const data = await fetchScanHistory(50)
      if (Array.isArray(data?.items)) {
        setLiveScans(data.items)
      } else if (Array.isArray(data)) {
        setLiveScans(data)
      }
    } catch {
      // Keep current list if refresh fails
    } finally {
      setRefreshing(false)
    }
  }

  const handleCopyKql = async (snippet) => {
    try {
      await navigator.clipboard.writeText(snippet.query)
      setCopiedId(snippet.id)
      setTimeout(() => setCopiedId(''), 1800)
    } catch {
      setCopiedId('')
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold tracking-tight">
            Microsoft Sentinel SIEM Connector
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live custom log ingestion into <code>DigitalScamShield_CL</code> via
            Azure Monitor DCE/DCR and automated forwarding for risk scores
            &ge; 70.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
          <span className="h-2 w-2 rounded-full bg-emerald-500" />
          Module 14 Active
        </span>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200/90 bg-white p-4 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Log Analytics Workspace
          </div>
          <div className="mt-1 font-mono text-sm font-semibold">
            StevesentinelWS
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            Region: East US
          </div>
        </div>

        <div className="rounded-xl border border-slate-200/90 bg-white p-4 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Custom Table &amp; Stream
          </div>
          <div className="mt-1 font-mono text-sm font-semibold">
            DigitalScamShield_CL
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
            Custom-DigitalScamShield_CL
          </div>
        </div>

        <div className="rounded-xl border border-slate-200/90 bg-white p-4 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Auto-Forward Policy
          </div>
          <div className="mt-1 text-sm font-semibold">Risk Score &ge; 70</div>
          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            {highRiskCount} high-risk scan{highRiskCount === 1 ? '' : 's'} in
            queue
          </div>
        </div>

        <div className="rounded-xl border border-slate-200/90 bg-white p-4 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Data Collection Rule
          </div>
          <div className="mt-1 truncate font-mono text-xs font-semibold">
            dcr-9787ab57c2834308870dd031fb1dc0f9
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            dcr-digital-scam-shield
          </div>
        </div>
      </div>

      <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 px-5 py-3.5 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold">
              Scan Telemetry &amp; Manual Sentinel Escalation
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Scans scoring 70+ auto-ingest on analysis; use Send to Sentinel to
              manually forward any scan.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setOnlyHighRisk((v) => !v)}
              className={`cursor-pointer rounded-md border px-2.5 py-1.5 text-xs font-medium ${
                onlyHighRisk
                  ? 'border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                  : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200'
              }`}
            >
              {onlyHighRisk ? 'Showing: Risk >= 70' : 'Filter: Risk >= 70'}
            </button>
            <button
              type="button"
              onClick={handleRefresh}
              disabled={refreshing}
              className="cursor-pointer rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-[#0b101d] dark:text-slate-200"
            >
              {refreshing ? 'Refreshing...' : 'Refresh Scans'}
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200/80 bg-slate-50/80 text-[11px] uppercase text-slate-500 dark:border-slate-800 dark:bg-[#0b101d] dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Scan ID</th>
                <th className="px-4 py-2.5">Channel</th>
                <th className="px-4 py-2.5">Target</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5">Sentinel Status</th>
                <th className="px-4 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/80">
              {normalizedScans.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-6 text-center text-xs text-slate-500 dark:text-slate-400"
                  >
                    No scans match the current filter.
                  </td>
                </tr>
              ) : (
                normalizedScans.map((scan) => {
                  const rowStatus = statusByScanId[scan.scanId]
                  const isHighRisk = scan.riskScore >= 70
                  const isBusy = sendingId === scan.scanId

                  return (
                    <tr
                      key={scan.scanId}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-900/40"
                    >
                      <td className="px-4 py-2.5 font-mono font-medium">
                        {scan.scanId}
                      </td>
                      <td className="px-4 py-2.5 uppercase text-slate-600 dark:text-slate-300">
                        {scan.channel}
                      </td>
                      <td
                        title={scan.target}
                        className="max-w-xs truncate px-4 py-2.5 font-mono text-slate-700 dark:text-slate-200"
                      >
                        {scan.target}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            isHighRisk
                              ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                              : 'bg-slate-500/15 text-slate-700 dark:text-slate-300'
                          }`}
                        >
                          {scan.riskScore} ({scan.verdict})
                        </span>
                      </td>
                      <td className="px-4 py-2.5">
                        {rowStatus ? (
                          <span
                            className={`text-[11px] font-medium ${
                              rowStatus.type === 'success'
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : rowStatus.type === 'error'
                                  ? 'text-rose-600 dark:text-rose-400'
                                  : 'text-sky-600 dark:text-sky-400'
                            }`}
                          >
                            {rowStatus.message}
                          </span>
                        ) : isHighRisk ? (
                          <span className="text-[11px] text-amber-700 dark:text-amber-300">
                            Auto-forwarded (&ge; 70)
                          </span>
                        ) : (
                          <span className="text-[11px] text-slate-400">
                            On-demand only
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => handleSendClick(scan.scanId)}
                          disabled={Boolean(sendingId)}
                          className="cursor-pointer rounded-md bg-blue-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
                        >
                          {isBusy ? 'Sending...' : 'Send to Sentinel'}
                        </button>
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-3 rounded-xl border border-slate-200/90 bg-white p-5 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
        <div>
          <h2 className="text-sm font-semibold">
            KQL Hunting &amp; Analytics Queries
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Run these in Microsoft Sentinel &rarr; <code>StevesentinelWS</code>{' '}
            &rarr; Logs.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {KQL_SNIPPETS.map((snippet) => (
            <div
              key={snippet.id}
              className="flex flex-col justify-between rounded-lg border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-[#0b101d]"
            >
              <div>
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">{snippet.title}</span>
                  <button
                    type="button"
                    onClick={() => handleCopyKql(snippet)}
                    className="cursor-pointer rounded border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                  >
                    {copiedId === snippet.id ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="overflow-x-auto font-mono text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                  {snippet.query}
                </pre>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}
