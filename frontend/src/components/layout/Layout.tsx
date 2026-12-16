import { useState } from 'react'
import { Outlet } from 'react-router-dom'
import { Sidebar } from './Sidebar'

export function Layout() {
  const [mobileOpen, setMobileOpen] = useState(false)

  return (
    <div className="flex h-screen overflow-hidden bg-background-0">
      {/* Hamburger button — mobile only, top-left, above everything */}
      <button
        type="button"
        onClick={() => setMobileOpen(true)}
        aria-label="Open navigation"
        className="fixed top-4 left-4 z-50 flex md:hidden h-9 w-9 items-center justify-center rounded-md bg-dark-secondary border border-dark-tertiary text-text-1 hover:text-text-0"
      >
        <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
        </svg>
      </button>

      {/* Backdrop — mobile only, closes sidebar on tap */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/50 md:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar — always visible on desktop; slides in as overlay on mobile */}
      <div
        className={`
          fixed inset-y-0 left-0 z-50 md:static md:z-auto md:flex md:flex-shrink-0
          transition-transform duration-300 ease-in-out
          ${mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'}
        `}
      >
        <Sidebar onMobileClose={() => setMobileOpen(false)} />
      </div>

      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="container mx-auto px-4 sm:px-6 py-8 max-w-7xl">
          {/* Spacer so content clears the hamburger button on mobile */}
          <div className="h-6 md:hidden" aria-hidden="true" />
          <Outlet />
        </div>
      </main>
    </div>
  )
}
