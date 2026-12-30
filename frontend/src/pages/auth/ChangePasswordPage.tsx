// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Change Password Page
 *
 * Self-service password change at /change-password.
 *
 * This used to say it was "shown when `forcePasswordChange` is true in the
 * auth store". Nothing ever set that: /auth/login declares
 * response_model=BrowserAuthResponse, a response_model is a whitelist that
 * silently drops undeclared keys, and no backend code or User column produced
 * a force_password_change flag to begin with -- so the ProtectedRoute redirect
 * that pointed here never fired in any release. The flag and the guard are
 * gone; forcing a rotation needs a must_change_password column, a migration
 * and an admin path to set it, and none of those exist yet.
 *
 * The page itself is real and reached by navigating to /change-password. The
 * server ends every session of the account with the change, so it leads to
 * the sign-in page, not to the dashboard.
 */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { api, getApiErrorMessage } from '@/lib/api';
import { PASSWORD_SPECIAL } from '@/lib/passwordRules';
import { ProtectedRoute } from '@/components/auth/ProtectedRoute';
import { endedByWrongProof, useSignInAgain } from '@/components/auth/useSignInAgain';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card, CardContent } from '@/components/ui/card';
import { Network, Loader2, AlertCircle, Eye, EyeOff, ShieldAlert } from 'lucide-react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuthStore } from '@/stores/authStore';

export default function ChangePasswordPage() {
  return (
    <ProtectedRoute>
      <ChangePassword />
    </ProtectedRoute>
  );
}

/** An account that signs in only through SSO has no password to change here. */
function ChangePassword() {
  const { t } = useTranslation('common');
  const { t: tAuth } = useTranslation('auth');
  useDocumentTitle(tAuth('ChangePasswordPage.heading'));
  const here = useAuthStore((state) => state.user?.has_local_password !== false);
  if (here) return <ChangePasswordForm />;
  return (
    <main className="min-h-screen flex items-center justify-center p-4">
      <Card className="w-full max-w-md">
        <CardContent noOffset className="space-y-6">
          <h1 className="text-xl font-semibold">{tAuth('ChangePasswordPage.heading')}</h1>
          <p className="text-sm">{t('UserProfile.password.elsewhere')}</p>
          <Button asChild className="w-full"><Link to="/">{t('Sidebar.dashboard')}</Link></Button>
        </CardContent>
      </Card>
    </main>
  );
}

function ChangePasswordForm() {
  const { t } = useTranslation('auth');
  // The page names itself in the browser tab and history (it sits outside MainLayout).
  useDocumentTitle(t('ChangePasswordPage.heading'));
  const signInAgain = useSignInAgain();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // NOTE: backend validate_password()
  // requires a special character. Mirror AdminStep.tsx:37 so the user
  // can't submit and get a backend 400.
  const passwordErrors: string[] = [];
  if (newPassword.length > 0 && newPassword.length < 12) passwordErrors.push(t('ChangePasswordPage.requirements.minLength'));
  if (newPassword.length > 0 && !/[A-Z]/.test(newPassword)) passwordErrors.push(t('ChangePasswordPage.requirements.uppercase'));
  if (newPassword.length > 0 && !/[a-z]/.test(newPassword)) passwordErrors.push(t('ChangePasswordPage.requirements.lowercase'));
  if (newPassword.length > 0 && !/[0-9]/.test(newPassword)) passwordErrors.push(t('ChangePasswordPage.requirements.number'));
  if (newPassword.length > 0 && !PASSWORD_SPECIAL.test(newPassword))
    passwordErrors.push(t('ChangePasswordPage.requirements.specialChar'));
  const mismatch = confirmPassword !== '' && newPassword !== confirmPassword;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (newPassword !== confirmPassword) {
      setError(t('ChangePasswordPage.errors.mismatch'));
      return;
    }
    if (passwordErrors.length > 0) {
      setError(t('ChangePasswordPage.errors.requirementsNotMet'));
      return;
    }

    setIsLoading(true);
    try {
      await api.post('/auth/password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      await signInAgain('passwordChanged');
    } catch (err: unknown) {
      if (await endedByWrongProof(err)) return signInAgain('tooManyWrong');
      setError(getApiErrorMessage(err, t('ChangePasswordPage.errors.changeFailed')));
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <main className="min-h-screen flex items-center justify-center bg-gradient-to-br from-background via-background to-muted/20 p-4">
      <div className="w-full max-w-md space-y-8">
        <div className="flex flex-col items-center gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-10 w-10 text-primary" />
            <span className="text-3xl font-bold gradient-text">FreeSDN</span>
          </div>
        </div>

        <Card className="border-border/40 shadow-xl">
          <CardContent noOffset>
            <form onSubmit={handleSubmit} className="space-y-6">
              <div className="flex justify-center mb-2">
                <div className="p-3 rounded-full bg-warning/10">
                  <ShieldAlert className="h-7 w-7 text-warning" />
                </div>
              </div>
              <div className="space-y-2 text-center">
                <h1 className="text-2xl font-semibold tracking-tight">{t('ChangePasswordPage.heading')}</h1>
                <p className="text-sm text-muted-foreground">
                  {t('ChangePasswordPage.subheading')}
                </p>
              </div>

              {error && (
                <div role="alert" className="flex items-center gap-2 p-3 rounded-lg bg-destructive/10 text-destructive text-sm">
                  <AlertCircle className="h-4 w-4 flex-shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <div className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="currentPassword">{t('ChangePasswordPage.fields.currentPassword')}</Label>
                  <Input
                    id="currentPassword"
                    type={showPassword ? 'text' : 'password'}
                    placeholder="••••••••"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    autoComplete="current-password"
                    autoFocus
                    required
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="newPassword">{t('ChangePasswordPage.fields.newPassword')}</Label>
                  <div className="relative">
                    <Input className="pr-10"
                      id="newPassword"
                      aria-describedby={passwordErrors.length > 0 ? 'passwordRules' : undefined}
                      type={showPassword ? 'text' : 'password'}
                      placeholder="••••••••"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      autoComplete="new-password"
                      required
                      minLength={12}
                    />
                    <button
                      type="button"
                      aria-pressed={showPassword}
                      aria-label={showPassword ? t('common:hidePassword') : t('common:showPassword')}
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-1 top-1/2 -translate-y-1/2 inline-flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {passwordErrors.length > 0 && (
                    <ul id="passwordRules" className="text-xs text-muted-foreground list-disc pl-4">
                      {passwordErrors.map((err) => (
                        <li key={err} className="text-destructive">{err}</li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="space-y-2">
                  <Label htmlFor="confirmNewPassword">{t('ChangePasswordPage.fields.confirmNewPassword')}</Label>
                  <Input
                    id="confirmNewPassword"
                    aria-invalid={mismatch || undefined}
                    aria-describedby={mismatch ? 'passwordMismatch' : undefined}
                    type={showPassword ? 'text' : 'password'}
                    placeholder="••••••••"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    required
                    minLength={12}
                  />
                  {mismatch && (
                    <p id="passwordMismatch" className="text-xs text-destructive">{t('ChangePasswordPage.errors.mismatch')}</p>
                  )}
                </div>
              </div>

              <Button
                type="submit"
                className="w-full"
                disabled={isLoading || newPassword.length < 12 || newPassword !== confirmPassword}
              >
                {isLoading ? (
                  <>
                    <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                    {t('ChangePasswordPage.actions.changing')}
                  </>
                ) : (
                  t('ChangePasswordPage.actions.changePassword')
                )}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </main>
  );
}
