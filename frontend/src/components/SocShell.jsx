import React, { useEffect, useState } from 'react'

const PRIMARY_NAV = [
  { id: 'home', label: 'Home', dot: 'bg-blue-600' },
  { id: 'incidents', label: 'Incidents & alerts', dot: 'bg-indigo-600' },
  { id: 'hunting', label: 'Hunting', dot: 'bg-teal-600' },
  { id: 'submissions', label: 'Actions & submissions', dot: 'bg-amber-500' },
  { id: 'intel', label: 'Threat intelligence', dot: 'bg-rose-600' },
  { id: 'identities', label: 'Identities', dot: 'bg-sky-500' },
  { id: 'reports', label: 'Reports', dot: 'bg-emerald-600' },
  { id: 'settings', label: 'Settings', dot: 'bg-slate-500' },
]

const CONNECTOR_NAV = [
  { id: 'sentinel', label: 'Sentinel', dot: 'bg-violet-600' },
  { id: 'defender', label: 'Defender', dot: 'bg-blue-600' },
]

export default function SocShell({

  activeNav,
  setActiveNav,
  darkMode,
  setDarkMode,
  apiHealth,
  globalSearch,
  setGlobalSearch,
  onSearchSubmit,
  children,
}) {
  const [clientIp, setClientIp] = useState("")
  useEffect(() => { fetch("/api/v1/client-ip").then((r) => r.ok ? r.json() : null).then((d) => { if (d && d.ip) setClientIp(d.ip) }).catch(() => {}) }, [])

  const isHealthy = apiHealth?.status === 'healthy'

  return (
    <div className="min-h-screen bg-[#f5f7fb] text-slate-900 transition-colors dark:bg-[#080c16] dark:text-slate-100">
      {/* Top Defender XDR / Sentinel Command Header */}
      <header className="sticky top-0 z-30 border-b border-slate-200/90 bg-white/95 backdrop-blur dark:border-slate-800 dark:bg-[#0d1322]/95">
        <div className="flex h-13 items-center justify-between gap-4 px-4">
          {/* Brand */}
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-blue-600 font-mono text-[11px] font-extrabold text-white shadow-xs">
              DSS
            </div>
            <span className="text-sm font-bold tracking-tight">
              Digital Scam Shield
            </span>
            <span className="rounded bg-blue-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-blue-700 ring-1 ring-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:ring-blue-500/30">
              XDR
            </span>
          </div>

          {/* Global Search Input */}
          <form
            onSubmit={onSearchSubmit}
            className="hidden max-w-md flex-1 md:block"
          >
            <input
              type="text"
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              placeholder="Search incidents, scan IDs, domains"
              className="w-full rounded-md border border-slate-200 bg-slate-100/80 px-3.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-blue-500 focus:bg-white focus:outline-none dark:border-slate-700/80 dark:bg-[#131b2e] dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-cyan-500"
            />
          </form>

          {/* Right Status + Theme Switch + User Avatar */}
          <div className="flex items-center gap-2.5">
            <div className="hidden items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-700 sm:flex dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  isHealthy ? 'bg-emerald-500' : 'bg-rose-500'
                }`}
              />
              <span>
                {isHealthy
                  ? `API v${apiHealth.version} connected`
                  : 'API offline'}
              </span>
            </div>
            {clientIp && (
              <div className="hidden items-center rounded-full border border-sky-200 bg-sky-50 px-2.5 py-1 font-mono text-[11px] font-medium text-sky-700 md:flex dark:border-sky-500/30 dark:bg-sky-500/10 dark:text-sky-300">
                IP: {clientIp}
              </div>
            )}

            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              title="Toggle Light / Dark Theme"
              className="cursor-pointer rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#131b2e] dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {darkMode ? 'Light' : 'Dark'}
            </button>

            <button
              type="button"
              onClick={() => setActiveNav('identities')}
              title="Ram Chander — SOC Analyst L1"
              className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-full bg-blue-600 font-mono text-[11px] font-bold text-white ring-2 ring-blue-100 dark:ring-blue-500/30"
            >
              RC
            </button>
          </div>
        </div>
      </header>

      {/* Body Layout: Fixed Left Rail + Fluid Workspace */}
      <div className="flex min-h-[calc(100vh-3.25rem)]">
        <aside className="w-52 shrink-0 border-r border-slate-200/90 bg-[#f9fafc] px-2.5 py-3 dark:border-slate-800 dark:bg-[#0b101d]">
          <nav aria-label="XDR Navigation" className="space-y-0.5">
            {PRIMARY_NAV.map((item) => {
              const active = activeNav === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveNav(item.id)}
                  className={
                    active
                      ? 'flex w-full cursor-pointer items-center gap-2.5 rounded-md border-l-[3px] border-blue-600 bg-indigo-50/90 px-2.5 py-2 text-left text-xs font-semibold text-slate-900 dark:border-cyan-400 dark:bg-cyan-500/10 dark:text-white'
                      : 'flex w-full cursor-pointer items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs font-medium text-slate-600 hover:bg-slate-200/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-200'
                  }
                >
                  <span className={`h-3 w-3 shrink-0 rounded-[3px] ${item.dot}`} />
                  <span className="truncate">{item.label}</span>
                </button>
              )
            })}
          </nav>

          <div className="my-3 border-t border-slate-200 dark:border-slate-800" />

          <nav aria-label="Integrated Platforms" className="space-y-0.5">
            {CONNECTOR_NAV.map((item) => {
              const active = activeNav === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveNav(item.id)}
                  className={
                    active
                      ? 'flex w-full cursor-pointer items-center gap-2.5 rounded-md border-l-[3px] border-blue-600 bg-indigo-50/90 px-2.5 py-2 text-left text-xs font-semibold text-slate-900 dark:border-cyan-400 dark:bg-cyan-500/10 dark:text-white'
                      : 'flex w-full cursor-pointer items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs font-medium text-slate-600 hover:bg-slate-200/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-200'
                  }
                >
                  <span className={`h-3 w-3 shrink-0 rounded-[3px] ${item.dot}`} />
                  <span className="truncate">{item.label}</span>
                </button>
              )
            })}
          </nav>
        </aside>

        <main className="min-w-0 flex-1 p-5">{children}</main>
      </div>
    </div>
  )
}
