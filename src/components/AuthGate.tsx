import { useState, type FormEvent } from 'react';
import { Loader2, Lock, ShieldCheck, UserCheck } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';

type AuthMode = 'sso' | 'local';
type LocalTab = 'login' | 'register';

export function AuthGate({ children }: { children: React.ReactNode }) {
  const {
    user,
    authReady,
    signingInProvider,
    authError,
    signInGoogle,
    signInMicrosoft,
    signInApple,
    loginLocal,
    registerLocal,
    clearAuthError,
  } = useAuth();

  const [mode, setMode] = useState<AuthMode>('sso');
  const [localTab, setLocalTab] = useState<LocalTab>('login');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center p-6">
        <div className="flex items-center gap-3 text-sm text-slate-400">
          <Loader2 className="w-5 h-5 animate-spin text-blue-400" />
          <span>Checking active session...</span>
        </div>
      </div>
    );
  }

  if (!user) {
    const busy = signingInProvider !== null;
    const shownError = formError || authError;

    const handleLocalSubmit = async (e: FormEvent) => {
      e.preventDefault();
      setFormError(null);
      clearAuthError();

      const trimmedUser = username.trim();
      if (!/^[a-zA-Z0-9._-]{3,32}$/.test(trimmedUser)) {
        setFormError(
          'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.',
        );
        return;
      }
      if (password.length < 8) {
        setFormError('Password must be at least 8 characters.');
        return;
      }

      if (localTab === 'register') {
        if (password !== confirmPassword) {
          setFormError('Passwords do not match.');
          return;
        }
        await registerLocal(trimmedUser, password, displayName.trim() || undefined);
      } else {
        await loginLocal(trimmedUser, password);
      }
    };

    return (
      <div className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-[#111827] border border-slate-800 rounded-2xl p-8 space-y-6">
          {/* Header */}
          <div className="space-y-2">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="w-6 h-6 text-blue-500 shrink-0" />
              <span className="font-display font-bold text-xl tracking-tight text-slate-100">
                CodeSentinel AI
              </span>
            </div>
            <h1 className="font-display text-lg font-semibold text-slate-100 pt-1">
              Sign in to your private workspace
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Choose single sign-on with Google, Microsoft, or Apple, or create a system username and password account.
            </p>
          </div>

          {/* Auth Method Segmented Switch */}
          <div className="grid grid-cols-2 gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-xl">
            <button
              type="button"
              onClick={() => {
                setMode('sso');
                setFormError(null);
                clearAuthError();
              }}
              className={`py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'sso'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              SSO (OAuth)
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('local');
                setFormError(null);
                clearAuthError();
              }}
              className={`py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'local'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Username &amp; Password
            </button>
          </div>

          {shownError && (
            <div className="p-3 bg-red-950/50 border border-red-900/70 rounded-lg text-xs text-red-300 leading-relaxed">
              {shownError}
            </div>
          )}

          {mode === 'sso' ? (
            <div className="space-y-3">
              {/* Google */}
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setFormError(null);
                  void signInGoogle();
                }}
                className="w-full inline-flex items-center justify-center gap-3 px-4 py-2.5 text-sm font-semibold text-slate-900 bg-white hover:bg-slate-100 disabled:opacity-60 rounded-xl transition-colors cursor-pointer"
              >
                {signingInProvider === 'google' ? (
                  <Loader2 className="w-4 h-4 animate-spin text-slate-700" />
                ) : (
                  <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                    <path
                      fill="#4285F4"
                      d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
                    />
                    <path
                      fill="#34A853"
                      d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"
                    />
                    <path
                      fill="#FBBC05"
                      d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"
                    />
                    <path
                      fill="#EA4335"
                      d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
                    />
                  </svg>
                )}
                <span>Continue with Google</span>
              </button>

              {/* Microsoft */}
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setFormError(null);
                  void signInMicrosoft();
                }}
                className="w-full inline-flex items-center justify-center gap-3 px-4 py-2.5 text-sm font-semibold text-slate-100 bg-[#1E293B] hover:bg-slate-700 border border-slate-700 disabled:opacity-60 rounded-xl transition-colors cursor-pointer"
              >
                {signingInProvider === 'microsoft' ? (
                  <Loader2 className="w-4 h-4 animate-spin text-slate-300" />
                ) : (
                  <svg className="w-4 h-4 shrink-0" viewBox="0 0 21 21" aria-hidden="true">
                    <rect x="1" y="1" width="9" height="9" fill="#F25022" />
                    <rect x="11" y="1" width="9" height="9" fill="#7FBA00" />
                    <rect x="1" y="11" width="9" height="9" fill="#00A4EF" />
                    <rect x="11" y="11" width="9" height="9" fill="#FFB900" />
                  </svg>
                )}
                <span>Continue with Microsoft</span>
              </button>

              {/* Apple */}
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setFormError(null);
                  void signInApple();
                }}
                className="w-full inline-flex items-center justify-center gap-3 px-4 py-2.5 text-sm font-semibold text-white bg-black hover:bg-neutral-900 border border-slate-700 disabled:opacity-60 rounded-xl transition-colors cursor-pointer"
              >
                {signingInProvider === 'apple' ? (
                  <Loader2 className="w-4 h-4 animate-spin text-slate-300" />
                ) : (
                  <svg className="w-4 h-4 shrink-0 fill-current" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M16.365 1.43c0 1.14-.493 2.27-1.177 3.08-.744.9-1.99 1.57-2.987 1.57-.12 0-.23-.02-.3-.03-.01-.06-.04-.22-.04-.39 0-1.15.572-2.27 1.206-2.98.804-.94 2.142-1.64 3.248-1.68.03.13.05.28.05.43zm4.565 15.71c-.03.07-.463 1.58-1.518 3.12-.945 1.34-1.94 2.71-3.43 2.71-1.517 0-1.9-.88-3.63-.88-1.698 0-2.302.91-3.67.91-1.377 0-2.332-1.26-3.428-2.8-1.287-1.82-2.323-4.63-2.323-7.28 0-4.28 2.797-6.55 5.552-6.55 1.448 0 2.675.95 3.6.95.865 0 2.222-1.01 3.902-1.01.613 0 2.886.06 4.374 2.19-.13.09-2.383 1.37-2.383 4.19 0 3.26 2.854 4.42 2.955 4.45z" />
                  </svg>
                )}
                <span>Continue with Apple</span>
              </button>

              <p className="text-[11px] text-slate-500 leading-relaxed pt-1">
                Google is ready out of the box. Microsoft and Apple require enabling their OAuth provider under Firebase Console → Authentication → Sign-in method.
              </p>
            </div>
          ) : (
            <form onSubmit={(e) => void handleLocalSubmit(e)} className="space-y-4">
              <div className="flex items-center gap-4 border-b border-slate-800 pb-2 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => {
                    setLocalTab('login');
                    setFormError(null);
                    clearAuthError();
                  }}
                  className={`pb-2 -mb-[9px] border-b-2 transition-colors cursor-pointer ${
                    localTab === 'login'
                      ? 'border-blue-500 text-slate-100'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLocalTab('register');
                    setFormError(null);
                    clearAuthError();
                  }}
                  className={`pb-2 -mb-[9px] border-b-2 transition-colors cursor-pointer ${
                    localTab === 'register'
                      ? 'border-blue-500 text-slate-100'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Create Account
                </button>
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300" htmlFor="cs-username">
                  Username
                </label>
                <input
                  id="cs-username"
                  type="text"
                  autoComplete="username"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. alex_dev"
                  className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>

              {localTab === 'register' && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300" htmlFor="cs-displayname">
                    Display Name <span className="text-slate-500">(optional)</span>
                  </label>
                  <input
                    id="cs-displayname"
                    type="text"
                    autoComplete="name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300" htmlFor="cs-password">
                  Password
                </label>
                <input
                  id="cs-password"
                  type="password"
                  autoComplete={localTab === 'register' ? 'new-password' : 'current-password'}
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>

              {localTab === 'register' && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300" htmlFor="cs-confirm-password">
                    Confirm Password
                  </label>
                  <input
                    id="cs-confirm-password"
                    type="password"
                    autoComplete="new-password"
                    required
                    minLength={8}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter your password"
                    className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-60 rounded-xl transition-colors cursor-pointer"
              >
                {(signingInProvider === 'local' || signingInProvider === 'local-register') && (
                  <Loader2 className="w-4 h-4 animate-spin" />
                )}
                <span>{localTab === 'register' ? 'Create Account' : 'Sign In'}</span>
              </button>
            </form>
          )}

          {/* Safeguards Footer */}
          <div className="space-y-2 text-[11px] text-slate-400 border-t border-slate-800 pt-4">
            <div className="flex items-start gap-2">
              <UserCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
              <span>Each account gets an isolated workspace verified on every request by a signed Bearer token.</span>
            </div>
            <div className="flex items-start gap-2">
              <Lock className="w-3.5 h-3.5 text-blue-400 shrink-0 mt-0.5" />
              <span>Zero source-code retention · Passwords are salted &amp; scrypt-hashed on the server.</span>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return <>{children}</>;
}
