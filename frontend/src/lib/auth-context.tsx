import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api } from '@/lib/api-client'
import { saveSessionToken, clearSessionToken } from '@/lib/api-client'
import type { UserOut } from '@/types/api'

interface AuthState {
  user: UserOut | null
  loading: boolean
}

interface AuthContextValue extends AuthState {
  setUser: (user: UserOut | null, token?: string) => void
  logout: () => Promise<void>
  refresh: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>({ user: null, loading: true })

  const refresh = useCallback(async () => {
    try {
      const data = await api.getMe()
      setState({ user: data.user, loading: false })
    } catch {
      clearSessionToken()
      setState({ user: null, loading: false })
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const setUser = useCallback((user: UserOut | null, token?: string) => {
    if (token) saveSessionToken(token)
    if (!user) clearSessionToken()
    setState({ user, loading: false })
  }, [])

  const logout = useCallback(async () => {
    try {
      await api.logout()
    } catch {
      // best effort
    }
    clearSessionToken()
    setState({ user: null, loading: false })
  }, [])

  return (
    <AuthContext.Provider value={{ ...state, setUser, logout, refresh }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}
