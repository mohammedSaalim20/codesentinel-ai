import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { onAuthStateChanged, type User as FirebaseUser } from 'firebase/auth';
import {
  auth,
  signInWithApple as firebaseSignInWithApple,
  signInWithGoogle as firebaseSignInWithGoogle,
  signInWithMicrosoft as firebaseSignInWithMicrosoft,
  signOutUser,
  syncUserProfile,
  testConnection,
} from '../firebase';
import { api, setAuthTokenProvider } from '../services/api';

export type AuthProviderKind = 'google' | 'microsoft' | 'apple' | 'local';

export interface AppUser {
  uid: string;
  email: string;
  displayName: string;
  photoURL?: string;
  provider: AuthProviderKind;
  username?: string;
}

interface AuthContextValue {
  user: AppUser | null;
  authReady: boolean;
  signingInProvider: AuthProviderKind | 'local-register' | null;
  authError: string | null;
  signInGoogle: () => Promise<void>;
  signInMicrosoft: () => Promise<void>;
  signInApple: () => Promise<void>;
  loginLocal: (username: string, password: string) => Promise<void>;
  registerLocal: (username: string, password: string, displayName?: string) => Promise<void>;
  signOut: () => Promise<void>;
  clearAuthError: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function detectFirebaseProvider(fbUser: FirebaseUser): AuthProviderKind {
  const pid = fbUser.providerData[0]?.providerId || '';
  if (pid === 'microsoft.com') return 'microsoft';
  if (pid === 'apple.com') return 'apple';
  return 'google';
}

function mapFirebaseUser(fbUser: FirebaseUser): AppUser {
  return {
    uid: fbUser.uid,
    email: fbUser.email || '',
    displayName:
      fbUser.displayName || fbUser.email?.split('@')[0] || 'SSO User',
    photoURL: fbUser.photoURL || undefined,
    provider: detectFirebaseProvider(fbUser),
  };
}

function formatAuthError(error: unknown, providerLabel: string): string {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code)
      : '';

  if (code === 'auth/popup-closed-by-user') {
    return `Sign-in window was closed before completing ${providerLabel} authentication.`;
  }
  if (code === 'auth/popup-blocked') {
    return `Your browser blocked the ${providerLabel} sign-in popup. Allow popups for this site and try again.`;
  }
  if (code === 'auth/cancelled-popup-request') {
    return 'Another sign-in window is already open.';
  }
  if (code === 'auth/operation-not-allowed') {
    return `${providerLabel} sign-in is not enabled yet in Firebase Console (Authentication → Sign-in method). You can enable it there or use Username & Password right now.`;
  }
  if (code === 'auth/account-exists-with-different-credential') {
    return 'An account already exists with this email using a different sign-in provider. Sign in with the original provider.';
  }
  if (code === 'auth/unauthorized-domain') {
    return 'This domain is not yet authorized in Firebase Authentication settings.';
  }
  if (code === 'auth/network-request-failed') {
    return `Network error while contacting ${providerLabel}. Check your connection and retry.`;
  }
  return error instanceof Error ? error.message : `Unable to sign in with ${providerLabel}.`;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AppUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [signingInProvider, setSigningInProvider] = useState<
    AuthProviderKind | 'local-register' | null
  >(null);
  const [authError, setAuthError] = useState<string | null>(null);

  // Local username/password session token lives strictly in JS memory (never localStorage/sessionStorage)
  const localTokenRef = useRef<string | null>(null);

  useEffect(() => {
    setAuthTokenProvider(async () => {
      if (localTokenRef.current) return localTokenRef.current;
      if (auth.currentUser) return auth.currentUser.getIdToken();
      return null;
    });

    void testConnection();

    const unsubscribe = onAuthStateChanged(auth, (firebaseUser) => {
      if (firebaseUser) {
        // Prefer active SSO user if signed in via Google/Microsoft/Apple
        localTokenRef.current = null;
        setUser(mapFirebaseUser(firebaseUser));
        void syncUserProfile(firebaseUser);
      } else if (!localTokenRef.current) {
        setUser(null);
      }
      setAuthReady(true);
    });

    return () => {
      unsubscribe();
      setAuthTokenProvider(null);
    };
  }, []);

  const runSso = useCallback(
    async (provider: 'google' | 'microsoft' | 'apple', label: string, fn: () => Promise<FirebaseUser>) => {
      setSigningInProvider(provider);
      setAuthError(null);
      try {
        localTokenRef.current = null;
        const fbUser = await fn();
        setUser(mapFirebaseUser(fbUser));
      } catch (err) {
        setAuthError(formatAuthError(err, label));
      } finally {
        setSigningInProvider(null);
      }
    },
    [],
  );

  const signInGoogle = useCallback(
    () => runSso('google', 'Google', firebaseSignInWithGoogle),
    [runSso],
  );

  const signInMicrosoft = useCallback(
    () => runSso('microsoft', 'Microsoft', firebaseSignInWithMicrosoft),
    [runSso],
  );

  const signInApple = useCallback(
    () => runSso('apple', 'Apple', firebaseSignInWithApple),
    [runSso],
  );

  const loginLocal = useCallback(async (username: string, password: string) => {
    setSigningInProvider('local');
    setAuthError(null);
    try {
      const res = await api.loginLocal({ username, password });
      localTokenRef.current = res.token;
      setUser({
        uid: res.user.uid,
        email: '',
        displayName: res.user.name,
        provider: 'local',
        username: res.user.username,
      });
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Invalid username or password.');
    } finally {
      setSigningInProvider(null);
    }
  }, []);

  const registerLocal = useCallback(
    async (username: string, password: string, displayName?: string) => {
      setSigningInProvider('local-register');
      setAuthError(null);
      try {
        const res = await api.registerLocal({ username, password, displayName });
        localTokenRef.current = res.token;
        setUser({
          uid: res.user.uid,
          email: '',
          displayName: res.user.name,
          provider: 'local',
          username: res.user.username,
        });
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : 'Unable to create account.');
      } finally {
        setSigningInProvider(null);
      }
    },
    [],
  );

  const signOut = useCallback(async () => {
    setAuthError(null);
    const hadLocal = Boolean(localTokenRef.current);
    if (hadLocal) {
      await api.logoutLocal().catch(() => {});
      localTokenRef.current = null;
    }
    if (auth.currentUser) {
      await signOutUser().catch(() => {});
    }
    setUser(null);
  }, []);

  const clearAuthError = useCallback(() => setAuthError(null), []);

  return (
    <AuthContext.Provider
      value={{
        user,
        authReady,
        signingInProvider,
        authError,
        signInGoogle,
        signInMicrosoft,
        signInApple,
        loginLocal,
        registerLocal,
        signOut,
        clearAuthError,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
