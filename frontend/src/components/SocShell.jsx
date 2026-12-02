import React from 'react'

const NAV_ITEMS = [
  { id: 'scanner', label: 'Threat Scanner', badge: 'Connected' },
  { id: 'history', label: 'Scan History', badge: null },
  { id: 'telemetry', label: 'SOC Telemetry', badge: 'Mod 9+' },
]

export default function SocShell({
  activeNav,
  setActiveNav,
  darkMode,
  setDarkMode,
  apiHealth,
  children,
}) {
  const isHealthy = apiHealth?.status === 'healthy'

  return (
    <div
      className={
        darkMode
          ? 'min-h-screen bg-slate-950 text-slate-100 transition-colors'
          : 'min-h-screen bg-slate-50 text-slate-900 transition-colors'
      }
    >
      <header
        className={
          darkMode
            ? 'sticky top-0 z-20 border-b border-slate-800 bg-slate-900/95 backdrop-blur'
            : 'sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur'
        }
      >
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 font-mono text-sm font-bold text-cyan-400 ring-1 ring-cyan-500/40">
              DSS
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-wider uppercase sm:text-base">
                  Digital Scam Shield
                </span>
                <span className="hidden rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-400 ring-1 ring-emerald-500/30 sm:inline-block">
                  SOC Workbench
                </span>
              </div>
              <p
                className={
                  darkMode ? 'text-xs text-slate-400' : 'text-xs text-slate-500'
                }
              >
                Phishing, Fraud & Scam Explainability Platform
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div
              className={
                darkMode
                  ? 'hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-300 md:flex'
                  : 'hidden items-center gap-2 rounded-lg border border-slate-200 bg-slate-100 px-3 py-1.5 text-xs text-slate-700 md:flex'
              }
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  isHealthy ? 'bg-emerald-400' : 'bg-rose-400'
                }`}
              />
              <span>
                {isHealthy
                  ? `API Online (v${apiHealth.version})`
                  : 'API Disconnected'}
              </span>
            </div>

            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              className={
                darkMode
                  ? 'cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700'
                  : 'cursor-pointer rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100'
              }
            >
              {darkMode ? 'Light Mode' : 'Dark Mode'}
            </button>
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:grid-cols-12 lg:px-8">
        <aside className="lg:col-span-3">
          <nav
            aria-label="Primary Navigation"
            className={
              darkMode
                ? 'space-y-1 rounded-xl border border-slate-800 bg-slate-900/70 p-3'
                : 'space-y-1 rounded-xl border border-slate-200 bg-white p-3 shadow-xs'
            }
          >
            {NAV_ITEMS.map((item) => {
              const isActive = activeNav === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveNav(item.id)}
                  className={
                    isActive
                      ? 'flex w-full cursor-pointer items-center justify-between rounded-lg bg-cyan-500/15 px-3 py-2.5 text-left text-sm font-semibold text-cyan-400 ring-1 ring-cyan-500/35'
                      : darkMode
                        ? 'flex w-full cursor-pointer items-center justify-between rounded-lg px-3 py-2.5 text-left text-sm font-medium text-slate-300 hover:bg-slate-800/70'
                        : 'flex w-full cursor-pointer items-center justify-between rounded-lg px-3 py-2.5 text-left text-sm font-medium text-slate-700 hover:bg-slate-100'
                  }
                >
                  <span>{item.label}</span>
                  {item.badge && (
                    <span
                      className={
                        darkMode
                          ? 'rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400'
                          : 'rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600'
                      }
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              )
            })}
          </nav>

          <div
            className={
              darkMode
                ? 'mt-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-xs text-slate-400'
                : 'mt-4 rounded-xl border border-slate-200 bg-white p-4 text-xs text-slate-600 shadow-xs'
            }
          >
            <p className="font-semibold uppercase tracking-wider text-cyan-500">
              Safe Analysis Policy
            </p>
            <p className="mt-1.5 leading-relaxed">
              Submitted URLs are parsed passively without blindly opening untrusted
              sites or executing uploaded files.
            </p>
          </div>
        </aside>

        <main className="lg:col-span-9">{children}</main>
      </div>
    </div>
  )
}
