import type { Session, User } from '@supabase/supabase-js';
import { getSupabase, isSupabaseConfigured } from './supabase';

export interface AuthResult {
  user: User | null;
  session: Session | null;
  needsEmailVerification: boolean;
}

/**
 * Full app URL (including subpath like /LOXVLT-V1-/ on GitHub Pages)
 * so email confirmation & reset links return directly into LOXVLT.
 */
function getAuthRedirectUrl(): string {
  const path = window.location.pathname || '/';
  const normalizedPath = path.endsWith('/') ? path : path.replace(/[^/]*$/, '');
  return `${window.location.origin}${normalizedPath}`;
}

export async function signUpAccount(
  email: string,
  password: string,
  displayName: string
): Promise<AuthResult> {
  const sb = getSupabase();
  const { data, error } = await sb.auth.signUp({
    email: email.trim(),
    password,
    options: {
      data: { display_name: displayName.trim() },
      emailRedirectTo: getAuthRedirectUrl(),
    },
  });
  if (error) throw new Error(error.message);

  // Supabase returns an empty identities array when the email already exists
  // (anti-enumeration) without sending a new signup confirmation email.
  if (data.user && Array.isArray(data.user.identities) && data.user.identities.length === 0) {
    throw new Error(
      'This email is already registered. Please sign in instead (or check Spam/Trash for an earlier confirmation email).'
    );
  }

  return {
    user: data.user,
    session: data.session,
    needsEmailVerification: Boolean(data.user && !data.session),
  };
}

export async function signInAccount(email: string, password: string): Promise<AuthResult> {
  const sb = getSupabase();
  const { data, error } = await sb.auth.signInWithPassword({
    email: email.trim(),
    password,
  });
  if (error) throw new Error(error.message);
  return {
    user: data.user,
    session: data.session,
    needsEmailVerification: false,
  };
}

export async function resendVerificationEmail(email: string): Promise<void> {
  const sb = getSupabase();
  const { error } = await sb.auth.resend({
    type: 'signup',
    email: email.trim(),
    options: {
      emailRedirectTo: getAuthRedirectUrl(),
    },
  });
  if (error) throw new Error(error.message);
}

export async function signOutAccount(): Promise<void> {
  if (!isSupabaseConfigured) return;
  const sb = getSupabase();
  await sb.auth.signOut({ scope: 'local' });
}

export async function getCurrentSession(): Promise<Session | null> {
  if (!isSupabaseConfigured) return null;
  const sb = getSupabase();
  const { data, error } = await sb.auth.getSession();
  if (error) return null;
  return data.session;
}

/**
 * Re-authenticate the current user before high-risk actions (e.g. account deletion).
 */
export async function reauthenticateWithPassword(email: string, password: string): Promise<void> {
  if (!password) {
    throw new Error('Enter your Supabase account login password.');
  }
  const sb = getSupabase();
  const reauthPromise = sb.auth.signInWithPassword({
    email: email.trim(),
    password,
  });
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    globalThis.setTimeout(
      () => reject(new Error('Verification timed out. Check your internet connection and retry.')),
      15000
    );
  });
  const { error } = await Promise.race([reauthPromise, timeoutPromise]);
  if (error) {
    if (/invalid login credentials/i.test(error.message)) {
      throw new Error(
        'Incorrect Supabase account password. Enter your email login password (NOT your vault Master Password).'
      );
    }
    throw new Error(`Password verification failed: ${error.message}`);
  }
}

export async function sendPasswordReset(email: string): Promise<void> {
  const sb = getSupabase();
  const { error } = await sb.auth.resetPasswordForEmail(email.trim(), {
    redirectTo: getAuthRedirectUrl(),
  });
  if (error) throw new Error(error.message);
}
