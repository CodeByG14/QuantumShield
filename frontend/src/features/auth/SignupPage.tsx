import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useGoogleLogin } from '@react-oauth/google'
import { api } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Input } from '@/components/ui/Input'
import { Button } from '@/components/ui/Button'
import goldLogo from '@/assets/lockup-gold.svg'

export function SignupPage() {
  const navigate = useNavigate()
  const { setUser } = useAuth()
  const [displayName, setDisplayName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [googleLoading, setGoogleLoading] = useState(false)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    if (password !== confirm) {
      setError('Passwords do not match.')
      return
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters.')
      return
    }
    setLoading(true)
    try {
      const res = await api.register({ email, password, display_name: displayName || undefined })
      setUser(res.user, res.session_token)
      navigate('/', { replace: true })
    } catch (err: any) {
      setError(err?.message ?? 'Registration failed.')
    } finally {
      setLoading(false)
    }
  }

  const googleLogin = useGoogleLogin({
    flow: 'implicit',
    onSuccess: async (tokenResponse) => {
      setGoogleLoading(true)
      setError(null)
      try {
        const res = await api.googleAuth(tokenResponse.access_token)
        setUser(res.user, res.session_token)
        navigate('/', { replace: true })
      } catch (err: any) {
        setError(err?.message ?? 'Google sign-in failed.')
      } finally {
        setGoogleLoading(false)
      }
    },
    onError: () => setError('Google sign-in was cancelled or failed.'),
  })

  return (
    <div className="min-h-screen flex items-center justify-center bg-background-0 px-4">
      <div className="w-full max-w-md">
        {/* Logo */}
        <div className="flex flex-col items-center mb-8">
          <svg className="h-16 w-14 mb-3" viewBox="82 10 84 100" role="img" aria-label="QuantumShield logo">
            <image href={goldLogo} width="240" height="170" />
          </svg>
          <h1 className="text-2xl font-bold text-text-0">QuantumShield</h1>
          <p className="mt-1 text-sm text-text-3">Post-quantum cryptography migration</p>
        </div>

        <div className="bg-dark-secondary border border-dark-tertiary rounded-xl p-8 shadow-lg">
          <h2 className="text-xl font-semibold text-text-0 mb-6">Create account</h2>

          {/* Google */}
          <Button
            type="button"
            variant="outline"
            className="w-full mb-4 gap-3"
            onClick={() => googleLogin()}
            isLoading={googleLoading}
            disabled={loading}
          >
            {!googleLoading && (
              <svg className="h-5 w-5 flex-shrink-0" viewBox="0 0 24 24">
                <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
                <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
                <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l3.66-2.84z"/>
                <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
              </svg>
            )}
            Continue with Google
          </Button>

          <div className="relative my-5">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-dark-tertiary" />
            </div>
            <div className="relative flex justify-center text-xs">
              <span className="bg-dark-secondary px-3 text-text-3">or sign up with email</span>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <Input
              label="Display name"
              type="text"
              autoComplete="name"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Your name"
            />
            <Input
              label="Email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="johndoe@example.com"
            />
            <Input
              label="Password"
              type="password"
              autoComplete="new-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Min. 8 characters"
            />
            <Input
              label="Confirm password"
              type="password"
              autoComplete="new-password"
              required
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="••••••••"
            />

            {error && (
              <p className="text-sm text-red-400 rounded-md bg-red-950/40 border border-red-800 px-3 py-2">
                {error}
              </p>
            )}

            <Button
              type="submit"
              variant="primary"
              className="w-full"
              isLoading={loading}
              disabled={googleLoading}
            >
              Create account
            </Button>
          </form>

          <p className="mt-5 text-center text-sm text-text-3">
            Already have an account?{' '}
            <Link to="/login" className="text-dark-accent hover:underline font-medium">
              Sign in
            </Link>
          </p>
        </div>
      </div>
    </div>
  )
}
