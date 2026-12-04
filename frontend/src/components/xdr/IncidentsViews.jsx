import React, { useMemo, useState } from 'react'

function mapSeverity(riskLevel) {
  if (riskLevel === 'Critical' || riskLevel === 'High Risk') return 'High'
  if (riskLevel === 'Suspicious') return 'Medium'
  if (riskLevel === 'Safe') return 'Low'
  return 'Info'
}

const SEVERITY_BADGE = {
  High: 'bg-rose-50 text-rose-700 ring-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:ring-rose-500/30',
  Medium:
    'bg-amber-50 text-amber-700 ring-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:ring-amber-500/30',
  Low: 'bg-yellow-50 text-yellow-700 ring-yellow-200 dark:bg-yellow-500/15 dark:text-yellow-300 dark:ring-yellow-500/30',
  Info: 'bg-slate-100 text-slate-600 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700',
}

const STATUS_BADGE = {
  Active:
    'bg-blue-50 text-blue-700 ring-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:ring-blue-500/30',
  'In progress':
    'bg-indigo-50 text-indigo-700 ring-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:ring-indigo-500/30',
  Resolved:
    'bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:ring-emerald-500/30',
}

export function IncidentsListView({
  historyData,
  globalSearch,
  onSelectIncident,
  onOpenSubmission,
}) {
  const [severityFilter, setSeverityFilter] = useState('All')
  const [typeFilter, setTypeFilter] = useState('All')

  const items = historyData.items || []

  const filtered = useMemo(() => {
    const q = globalSearch.trim().toLowerCase()
    return items.filter((item) => {
      const sev = mapSeverity(item.risk_level)
      const okSev = severityFilter === 'All' || sev === severityFilter
      const okType =
        typeFilter === 'All' ||
        item.channel?.toLowerCase() === typeFilter.toLowerCase()
      const okQuery =
        !q ||
        item.scan_id?.toLowerCase().includes(q) ||
        item.scam_category?.toLowerCase().includes(q) ||
        item.target_preview?.toLowerCase().includes(q)
      return okSev && okType && okQuery
    })
  }, [items, severityFilter, typeFilter, globalSearch])

  const handleExportCsv = () => {
    const header = 'scan_id,channel,category,risk_score,risk_level,target\n'
    const rows = filtered
      .map(
        (r) =>
          `"${r.scan_id}","${r.channel}","${r.scam_category}",${r.risk_score},"${r.risk_level}","${(
            r.target_preview || ''
          ).replace(/"/g, '""')}"`
      )
      .join('\n')
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'digital-scam-shield-incidents.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-bold tracking-tight">Incidents</h1>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onOpenSubmission}
            className="cursor-pointer rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500"
          >
            + New Scan
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="cursor-pointer rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#0f1626] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            Export
          </button>
        </div>
      </div>

      {/* 4 Vibrant Gradient KPI Cards */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl bg-gradient-to-r from-blue-600 to-sky-500 p-4 text-white shadow-xs">
          <p className="text-xs font-medium text-blue-100">Active incidents</p>
          <p className="mt-1 font-mono text-2xl font-extrabold">
            {historyData.total_scans}
          </p>
          <p className="mt-1 text-[11px] text-blue-100/90">
            Persisted in DynamoDB
          </p>
        </div>

        <div className="rounded-xl bg-gradient-to-r from-rose-600 to-pink-500 p-4 text-white shadow-xs">
          <p className="text-xs font-medium text-rose-100">High severity</p>
          <p className="mt-1 font-mono text-2xl font-extrabold">
            {historyData.high_or_critical_count}
          </p>
          <p className="mt-1 text-[11px] text-rose-100/90">
            Elevated phishing &amp; scam alerts
          </p>
        </div>

        <div className="rounded-xl bg-gradient-to-r from-indigo-600 to-purple-500 p-4 text-white shadow-xs">
          <p className="text-xs font-medium text-indigo-100">
            Average risk score
          </p>
          <p className="mt-1 font-mono text-2xl font-extrabold">
            {historyData.average_risk_score}
          </p>
          <p className="mt-1 text-[11px] text-indigo-100/90">
            0–100 explainable risk index
          </p>
        </div>

        <div className="rounded-xl bg-gradient-to-r from-emerald-600 to-teal-500 p-4 text-white shadow-xs">
          <p className="text-xs font-medium text-emerald-100">
            Auto-contained
          </p>
          <p className="mt-1 font-mono text-2xl font-extrabold">
            {items.filter((i) => i.risk_score >= 75).length}
          </p>
          <p className="mt-1 text-[11px] text-emerald-100/90">
            Ready for Sentinel / Defender SOAR
          </p>
        </div>
      </div>

      {/* Filter Bar + Incident Table */}
      <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
        <div className="h-1 bg-gradient-to-r from-rose-500 via-purple-500 to-blue-600" />
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-100 p-3.5 dark:border-slate-800">
          {['All', 'High', 'Medium', 'Low'].map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={
                severityFilter === sev
                  ? 'cursor-pointer rounded-md bg-blue-600 px-2.5 py-1 text-xs font-semibold text-white'
                  : 'cursor-pointer rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#131b2e] dark:text-slate-300'
              }
            >
              Severity: {sev}
            </button>
          ))}

          <div className="mx-1 h-4 w-px bg-slate-200 dark:bg-slate-700" />

          {['All', 'url', 'message', 'email', 'screenshot'].map((ch) => (
            <button
              key={ch}
              type="button"
              onClick={() => setTypeFilter(ch)}
              className={
                typeFilter === ch
                  ? 'cursor-pointer rounded-md bg-indigo-600 px-2.5 py-1 text-xs font-semibold text-white uppercase'
                  : 'cursor-pointer rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 uppercase hover:bg-slate-50 dark:border-slate-700 dark:bg-[#131b2e] dark:text-slate-300'
              }
            >
              {ch === 'All' ? 'Type: All' : ch}
            </button>
          ))}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-100 font-mono text-[10px] uppercase text-slate-400 dark:border-slate-800">
                <th className="px-4 py-2.5">Incident name</th>
                <th className="px-4 py-2.5">Scan ID</th>
                <th className="px-4 py-2.5">Type</th>
                <th className="px-4 py-2.5">Risk score</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Response</th>
                <th className="px-4 py-2.5">Trend</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-8 text-center text-xs text-slate-400"
                  >
                    No incidents match current filters. Click{' '}
                    <strong>+ New Scan</strong> to analyze a target.
                  </td>
                </tr>
              ) : (
                filtered.map((item) => {
                  const sev = mapSeverity(item.risk_level)
                  const status =
                    item.risk_score >= 50
                      ? 'Active'
                      : item.risk_score >= 25
                        ? 'In progress'
                        : 'Resolved'
                  const responseLabel =
                    item.risk_score >= 75
                      ? 'Sentinel'
                      : item.risk_score >= 50
                        ? 'Defender'
                        : 'None'

                  return (
                    <tr
                      key={item.scan_id}
                      onClick={() => onSelectIncident(item)}
                      className="cursor-pointer transition hover:bg-blue-50/50 dark:hover:bg-slate-800/50"
                    >
                      <td className="px-4 py-3 font-semibold text-blue-700 dark:text-cyan-300">
                        {item.scam_category}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {item.scan_id}
                      </td>
                      <td className="px-4 py-3 uppercase font-medium">
                        {item.channel}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                            <div
                              className={`h-full ${
                                item.risk_score >= 70
                                  ? 'bg-rose-600'
                                  : item.risk_score >= 35
                                    ? 'bg-amber-500'
                                    : 'bg-emerald-500'
                              }`}
                              style={{
                                width: `${Math.min(
                                  100,
                                  Math.max(6, item.risk_score)
                                )}%`,
                              }}
                            />
                          </div>
                          <span className="font-mono font-bold">
                            {item.risk_score}
                          </span>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${SEVERITY_BADGE[sev]}`}
                        >
                          {sev}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${STATUS_BADGE[status]}`}
                        >
                          {status}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-300">
                        {responseLabel}
                      </td>
                      <td className="px-4 py-3">
                        <svg viewBox="0 0 48 16" className="h-3.5 w-12">
                          <polyline
                            fill="none"
                            stroke="#2563eb"
                            strokeWidth="1.8"
                            points="2,13 14,9 26,11 38,5 46,7"
                          />
                        </svg>
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between border-t border-slate-100 px-4 py-2.5 text-xs text-slate-400 dark:border-slate-800">
          <span>
            1–{filtered.length} of {items.length} incidents
          </span>
          <span className="font-mono text-[11px]">Click row to investigate</span>
        </div>
      </section>
    </div>
  )
}

export function IncidentDetailView({
  scan,
  onBack,
  onEnrichScan,
  onDetonateScan,
  onDeleteScan,
  canDelete = false,
  onSoarAction,
  busyAction,
}) {
  const [subTab, setSubTab] = useState('attack-story')
  const [note, setNote] = useState('')
  const [actionBanner, setActionBanner] = useState('')

  if (!scan) return null

  const sev = mapSeverity(scan.risk_level)
  const buildBrowserlingUrl = (target) => {
    if (!target || !target.startsWith('http')) {
      return 'https://www.browserling.com/'
    }
    return `https://www.browserling.com/browse/win10/chrome127/${encodeURIComponent(
      target
    )}`
  }

  const runAction = async (type) => {
    setActionBanner('')
    const msg = await onSoarAction(scan, type, { analyst_note: note })
    setActionBanner(msg)
    if (type === 'note') setNote('')
  }

  return (
    <div className="space-y-4">
      {/* Breadcrumb + Top Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            <button
              type="button"
              onClick={onBack}
              className="cursor-pointer font-medium text-blue-600 hover:underline dark:text-cyan-400"
            >
              Incidents &amp; alerts
            </button>
            <span>›</span>
            <span>Incidents</span>
            <span>›</span>
            <span className="font-mono">{scan.scan_id}</span>
          </div>

          <h1 className="mt-1 text-xl font-bold tracking-tight">
            {scan.scam_category}
          </h1>

          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${SEVERITY_BADGE[sev]}`}
            >
              {sev}
            </span>
            <span className="rounded-full bg-blue-50 px-2 py-0.5 text-[10px] font-semibold text-blue-700 ring-1 ring-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:ring-blue-500/30">
              Active
            </span>
            <span>·</span>
            <span>
              Type: <strong className="uppercase">{scan.channel}</strong>
            </span>
            <span>·</span>
            <span>Detection: {scan.engine_stage}</span>
            <span>·</span>
            <span>Assigned to: SOC Analyst L1</span>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onBack}
            className="cursor-pointer rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#0f1626] dark:text-slate-200"
          >
            ← All incidents
          </button>
          <button
            type="button"
            disabled={busyAction === 'defender-block'}
            onClick={() => runAction('defender-block')}
            className="cursor-pointer rounded-md border border-rose-300 bg-white px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-50 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300"
          >
            Block IOC in Defender
          </button>
          <button
            type="button"
            disabled={busyAction === 'sentinel'}
            onClick={() => runAction('sentinel')}
            className="cursor-pointer rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Forward to Microsoft Sentinel
          </button>
          {canDelete && (
            <button
              type="button"
              disabled={busyAction === 'delete'}
              onClick={async () => {
                if (onDeleteScan) {
                  const msg = await onDeleteScan(scan)
                  if (msg) setActionBanner(msg)
                }
              }}
              className="cursor-pointer rounded-md border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300 dark:hover:bg-rose-900/60"
            >
              {busyAction === 'delete' ? 'Deleting...' : 'Delete Incident'}
            </button>
          )}
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap gap-5 border-b border-slate-200 text-xs dark:border-slate-800">
        {[
          { id: 'summary', label: 'Summary' },
          { id: 'attack-story', label: 'Attack story' },
          { id: 'alerts', label: `Alerts (${(scan.indicators || []).length || 1})` },
          { id: 'evidence', label: 'Evidence and response' },
          { id: 'investigations', label: 'Investigations (VT & Sandbox)' },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setSubTab(t.id)}
            className={
              subTab === t.id
                ? 'cursor-pointer border-b-2 border-blue-600 pb-2.5 font-semibold text-blue-600 dark:border-cyan-400 dark:text-cyan-400'
                : 'cursor-pointer pb-2.5 font-medium text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }
          >
            {t.label}
          </button>
        ))}
      </div>

      {actionBanner && (
        <div className="rounded-lg border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs text-blue-800 dark:border-cyan-500/30 dark:bg-cyan-950/30 dark:text-cyan-200">
          {actionBanner}
        </div>
      )}

      {/* Two-Column Workbench Layout */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Main Left/Center Column (8 cols) */}
        <div className="space-y-4 xl:col-span-8">
          {/* Attack Story Graph Card */}
          {(subTab === 'attack-story' || subTab === 'summary') && (
            <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
              <div className="h-1 bg-gradient-to-r from-indigo-500 to-purple-500" />
              <div className="p-4">
                <h2 className="text-xs font-bold">Attack story graph</h2>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  {[
                    {
                      title: `${scan.channel.toUpperCase()} lure`,
                      sub: 'Initial vector',
                      dot: 'bg-amber-500',
                    },
                    {
                      title: 'Target inspection',
                      sub: scan.engine_stage,
                      dot: 'bg-orange-500',
                    },
                    {
                      title: scan.scam_category,
                      sub: `Risk ${scan.risk_score}/100`,
                      dot: 'bg-rose-600',
                    },
                    {
                      title: 'Signal extraction',
                      sub: `${(scan.indicators || []).length} indicators`,
                      dot: 'bg-rose-500',
                    },
                    {
                      title: 'SOAR response',
                      sub: 'Sentinel + Defender',
                      dot: 'bg-blue-600',
                    },
                  ].map((node, idx, arr) => (
                    <React.Fragment key={node.title}>
                      <div className="min-w-[135px] flex-1 rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 dark:border-slate-800 dark:bg-[#0b101d]">
                        <div className="flex items-center gap-1.5">
                          <span className={`h-2 w-2 rounded-full ${node.dot}`} />
                          <span className="truncate text-[11px] font-bold">
                            {node.title}
                          </span>
                        </div>
                        <p className="mt-0.5 truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          {node.sub}
                        </p>
                      </div>
                      {idx < arr.length - 1 && (
                        <span className="hidden font-mono text-xs text-slate-400 sm:inline">
                          →
                        </span>
                      )}
                    </React.Fragment>
                  ))}
                </div>
              </div>
            </section>
          )}

          {/* Alerts in this incident */}
          {(subTab === 'attack-story' || subTab === 'alerts' || subTab === 'summary') && (
            <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
              <div className="h-1 bg-gradient-to-r from-teal-500 to-cyan-500" />
              <div className="p-4">
                <h2 className="text-xs font-bold">Alerts in this incident</h2>
                <div className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                  {(scan.indicators && scan.indicators.length > 0
                    ? scan.indicators
                    : ['No elevated scam signatures triggered']
                  ).map((ind, idx) => (
                    <div
                      key={ind}
                      className="flex flex-wrap items-center justify-between gap-2 py-2.5"
                    >
                      <div className="flex items-center gap-2.5">
                        <span className="rounded bg-blue-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-blue-700 dark:bg-blue-500/15 dark:text-blue-300">
                          SIG-0{idx + 1}
                        </span>
                        <span className="font-medium text-slate-800 dark:text-slate-200">
                          {ind}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          T1566.002
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${SEVERITY_BADGE[sev]}`}
                        >
                          {sev}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          )}

          {/* Evidence: Scored Indicators */}
          {(subTab === 'attack-story' || subTab === 'evidence' || subTab === 'summary') && (
            <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
              <div className="h-1 bg-gradient-to-r from-amber-500 to-orange-500" />
              <div className="p-4">
                <h2 className="text-xs font-bold">Evidence: scored indicators</h2>
                {scan.extracted_text_preview && (
                  <div className="mt-2.5 rounded-lg border border-blue-200 bg-blue-50/70 p-2.5 font-mono text-[11px] text-slate-800 dark:border-cyan-500/30 dark:bg-cyan-950/20 dark:text-cyan-200">
                    OCR Text: {scan.extracted_text_preview}
                  </div>
                )}

                <table className="mt-3 w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-100 font-mono text-[10px] uppercase text-slate-400 dark:border-slate-800">
                      <th className="pb-2">Indicator</th>
                      <th className="pb-2">Type</th>
                      <th className="pb-2">Verdict</th>
                      <th className="pb-2 text-right">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    <tr>
                      <td className="py-2.5 pr-3 font-mono text-[11px] break-all text-slate-800 dark:text-slate-200">
                        {scan.target_preview}
                      </td>
                      <td className="py-2.5 uppercase font-medium">
                        {scan.channel}
                      </td>
                      <td className="py-2.5">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${SEVERITY_BADGE[sev]}`}
                        >
                          {scan.risk_level}
                        </span>
                      </td>
                      <td className="py-2.5 text-right font-mono font-bold">
                        +{scan.risk_score}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* VirusTotal & Sandbox Investigation Tab */}
          {subTab === 'investigations' && (
            <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white p-4 shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
              <h2 className="text-xs font-bold">
                External Threat Intel &amp; Sandbox Detonation
              </h2>
              <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-lg border border-slate-200 p-3.5 dark:border-slate-800">
                  <p className="text-xs font-bold">VirusTotal API v3</p>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    Multi-engine reputation check cached in DynamoDB (Module 11).
                  </p>
                  <button
                    type="button"
                    disabled={busyAction === 'enrich'}
                    onClick={async () => {
                      const msg = await onEnrichScan(scan)
                      setActionBanner(msg)
                    }}
                    className="mt-3 cursor-pointer rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
                  >
                    {busyAction === 'enrich'
                      ? 'Querying VirusTotal...'
                      : 'Enrich via VirusTotal'}
                  </button>
                  {scan.threat_intel?.virustotal && (
                    <div className="mt-3 rounded-md bg-slate-50 p-2.5 font-mono text-[11px] dark:bg-[#0b101d]">
                      <p className="font-bold text-cyan-600 dark:text-cyan-400">
                        {scan.threat_intel.virustotal.cache_hit
                          ? 'CACHE HIT (DynamoDB)'
                          : 'LIVE VT v3 QUERY'}
                      </p>
                  {scan.threat_intel.virustotal.found === false ? (
                    <p className="mt-1 font-semibold text-amber-600 dark:text-amber-400">Item not found</p>
                  ) : (
                    <p className="mt-1">
                      Malicious: {scan.threat_intel.virustotal.malicious} · Suspicious: {scan.threat_intel.virustotal.suspicious} · Harmless: {scan.threat_intel.virustotal.harmless}
                    </p>
                  )}
                    </div>
                  )}
                </div>

                <div className="rounded-lg border border-slate-200 p-3.5 dark:border-slate-800">
                  <p className="text-xs font-bold">
                    urlscan.io Automated Detonation
                  </p>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    Headless sandbox screenshot &amp; DOM capture (Module 12).
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={busyAction === 'detonate'}
                      onClick={async () => {
                        const msg = await onDetonateScan(scan)
                        setActionBanner(msg)
                      }}
                      className="cursor-pointer rounded-md bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                    >
                      {busyAction === 'detonate' ? 'Checking urlscan...' : 'Check urlscan.io'}
                    </button>
                    {(() => {
                      const raw = (scan.target_preview || "").trim().split(/\s+/)[0].replace(/[.,);\]]+$/, "")
                      if (!raw) return null
                      const targetUrl = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`
                      const bUrl = `https://www.browserling.com/browse/win10/chrome127/${encodeURIComponent(targetUrl)}`
                      return (
                        <a
                          href={bUrl}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="inline-flex items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800"
                        >
                          Launch Browserling Sandbox
                        </a>
                      )
                    })()}
                  </div>
                  {scan.threat_intel?.sandbox && (
                    <div className="mt-3 space-y-1.5 rounded-md bg-slate-50 p-2.5 font-mono text-[11px] dark:bg-[#0b101d]">
                      <p className="font-bold text-amber-600 dark:text-amber-400">{scan.threat_intel.sandbox.cache_hit ? "SANDBOX CACHE HIT (DynamoDB)" : "urlscan.io PUBLIC LOOKUP"}</p>
                      {scan.threat_intel.sandbox.found === false ? (
                        <p className="mt-1 font-semibold text-amber-600 dark:text-amber-400">Item not found</p>
                      ) : (
                        <>
                          <p className="break-all">Final URL: {scan.threat_intel.sandbox.final_url}</p>
                          <p>IP: {scan.threat_intel.sandbox.ip || "pending"} · Country: {scan.threat_intel.sandbox.country || "n/a"} · Malicious: {scan.threat_intel.sandbox.malicious ? "YES" : "NO"}</p>
                          {scan.threat_intel.sandbox.screenshot_url && (<img src={scan.threat_intel.sandbox.screenshot_url} alt="urlscan sandbox screenshot" className="mt-2 max-h-48 w-full rounded border border-slate-200 object-cover dark:border-slate-800" />)}
                          {scan.threat_intel.sandbox.report_url && (<a href={scan.threat_intel.sandbox.report_url} target="_blank" rel="noreferrer noopener" className="inline-block text-blue-600 underline dark:text-cyan-400">Open urlscan.io Report</a>)}
                        </>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </section>
          )}
        </div>

        {/* Right Column: Incident Details + AI Summary + Response (4 cols) */}
        <div className="space-y-4 xl:col-span-4">
          {/* Incident Details Card */}
          <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
            <div className="h-1 bg-gradient-to-r from-rose-500 to-pink-500" />
            <div className="p-4">
              <h2 className="text-xs font-bold">Incident details</h2>
              <div className="mt-2 flex items-baseline gap-1.5">
                <span className="font-mono text-3xl font-extrabold text-rose-600 dark:text-rose-400">
                  {scan.risk_score}
                </span>
                <span className="text-xs text-slate-400">/ 100 risk score</span>
              </div>

              <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                <div
                  className="h-full bg-rose-600"
                  style={{
                    width: `${Math.min(100, Math.max(5, scan.risk_score))}%`,
                  }}
                />
              </div>

              <dl className="mt-4 space-y-2 text-xs">
                <div className="flex justify-between">
                  <dt className="text-slate-400">Severity</dt>
                  <dd className="font-semibold">{sev}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Status</dt>
                  <dd className="font-semibold">Active</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Classification</dt>
                  <dd className="font-semibold">{scan.scam_category}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Scan ID</dt>
                  <dd className="font-mono font-semibold">{scan.scan_id}</dd>
                </div>
              </dl>
            </div>
          </section>

          {/* AI Triage Summary Card */}
          <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
            <div className="h-1 bg-gradient-to-r from-blue-600 to-indigo-500" />
            <div className="p-4">
              <h2 className="text-xs font-bold">AI triage summary</h2>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {scan.explanation}
              </p>
              <ul className="mt-3 list-disc space-y-1 pl-4 text-xs text-slate-600 dark:text-slate-300">
                {(scan.recommendations || []).map((rec) => (
                  <li key={rec}>{rec}</li>
                ))}
              </ul>
            </div>
          </section>

          {/* Response Card */}
          <section className="overflow-hidden rounded-xl border border-slate-200/90 bg-white shadow-2xs dark:border-slate-800 dark:bg-[#0f1626]">
            <div className="h-1 bg-gradient-to-r from-emerald-500 to-teal-500" />
            <div className="p-4 space-y-3">
              <h2 className="text-xs font-bold">Response</h2>
              <textarea
                rows={2}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Analyst triage note..."
                className="w-full rounded-lg border border-slate-200 bg-slate-50 p-2 text-xs focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-[#0b101d] dark:text-slate-100"
              />
              <div className="flex items-center gap-2">
                <a
                  href={buildBrowserlingUrl(scan.target_preview)}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="flex-1 rounded-md border border-slate-200 bg-white px-3 py-2 text-center text-xs font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#131b2e] dark:text-slate-100"
                >
                  Launch Browserling Sandbox
                </a>
                <button
                  type="button"
                  onClick={() => runAction('note')}
                  className="cursor-pointer rounded-md bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-500"
                >
                  Save note
                </button>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  )
}
