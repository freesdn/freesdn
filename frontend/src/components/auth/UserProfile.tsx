// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import React, { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { useAuthStore } from '../../stores/authStore';
import { endedByWrongProof, useSignInAgain } from './useSignInAgain';
import { PasswordRulesLeft } from './PasswordRulesLeft';
import { passwordRulesLeft } from '@/lib/passwordRules';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { api } from '../../lib/api';
import {
  User,
  Mail,
  Building2,
  Shield,
  Key,
  Smartphone,
  LogOut,
  Loader2,
  AlertCircle,
  Check,
} from 'lucide-react';
import { getApiErrorMessage, parseApiError } from '@/lib/api/errors';
import { CopyButton } from '@/components/ui/copy-button';
import { Skeleton } from '@/components/ui/skeleton';
import { humanizeValue } from '@/lib/statusText';
import { scrollBehavior } from '@/lib/motion';
import { useInlineFormFocus } from '@/hooks/useInlineFormFocus';

/**
 * The user record has ONE name column, `full_name`; `first_name`/`last_name`
 * are split out of it by the auth store's normalizeUser. So the form edits the
 * halves and the request has to carry the whole.
 */
function nameFields(user: { first_name?: string; last_name?: string } | null | undefined) {
  return { first_name: user?.first_name || '', last_name: user?.last_name || '' };
}

export function UserProfile() {
  // users too: the role names live there, and a page that mounts this card (Settings, Security) need not have
  // loaded it, so they fell back to English.
  const { t } = useTranslation(['common', 'users']);
  const { user, logout, fetchCurrentUser } = useAuthStore();
  const signInAgain = useSignInAgain();
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  // The answer stands above the forms: on a phone the last form is a whole screen further down.
  const answerRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (error || success) answerRef.current?.scrollIntoView({ block: 'center', behavior: scrollBehavior() });
  }, [error, success]);

  // Profile form
  const [profile, setProfile] = useState(() => nameFields(user));

  // Re-seed from the server's answer, not from what was typed. Keyed on
  // `full_name` (the only field the backend actually stores) so it fires when a
  // save lands or another session renames the account, and never mid-typing --
  // editing the inputs does not change the store.
  const storedFullName = user?.full_name ?? '';
  useEffect(() => {
    setProfile(nameFields(useAuthStore.getState().user));
  }, [storedFullName]);

  // /auth/me sends only the id of the organization.
  const organizationId = user?.organization_id;
  const organization = useQuery({
    queryKey: ['organizations', organizationId, 'name'],
    queryFn: async () => (await api.get<{ name: string }>(`/organizations/${organizationId}`)).data.name,
    enabled: !!organizationId,
  });

  // Password change form
  const [passwordForm, setPasswordForm] = useState({
    current_password: '',
    new_password: '',
    confirm_password: '',
  });
  const [showPasswords, setShowPasswords] = useState(false);
  
  // MFA state
  const [mfaSetup, setMfaSetup] = useState<{
    secret: string;
    backup_codes: string[];
  } | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  // POST /auth/mfa/disable takes a REQUIRED `password` body field (step-up
  // re-auth). This used to post no body at all, so FastAPI rejected it with a
  // 422 before the handler ran and MFA could never be turned off from the UI —
  // the toast just said "Failed to disable MFA". Collect the password first.
  const [showDisableMfa, setShowDisableMfa] = useState(false);
  const [disableMfaPassword, setDisableMfaPassword] = useState('');
  // The first setup takes the password as well (E1083): a session left open is not enough to lock its owner out.
  const [enableMfaPassword, setEnableMfaPassword] = useState<string | null>(null);
  // An account that signs in only through SSO has no password here: the server takes a code from it instead.
  const [noPassword, setNoPassword] = useState(false);
  const [disableMfaCode, setDisableMfaCode] = useState('');
  const byCode = noPassword || user?.has_local_password === false;

  const handleProfileUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setIsLoading(true);
    
    try {
      // PATCH /auth/me is validated by ProfileUpdateRequest, which declares
      // full_name / username / language and (like every schema here) does not
      // forbid extras. This used to send `{first_name, last_name}`: pydantic
      // dropped both, the handler committed an empty update, the endpoint
      // answered 200 and the UI reported "profile updated" while nothing had
      // changed -- the old name was still there on reload. There is no
      // first_name column to write; core.users has full_name.
      const full_name = [profile.first_name.trim(), profile.last_name.trim()]
        .filter(Boolean)
        .join(' ');
      await api.patch('/auth/me', { full_name });
      await fetchCurrentUser();
      setSuccess(t('UserProfile.messages.profileUpdated'));
    } catch (err: unknown) {
      const axiosErr = err as import('axios').AxiosError<{ detail?: string }>;
      setError(getApiErrorMessage(axiosErr, t('UserProfile.messages.profileUpdateFailed')));
    } finally {
      setIsLoading(false);
    }
  };
  
  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    
    if (passwordForm.new_password !== passwordForm.confirm_password) {
      setError(t('UserProfile.messages.passwordsDoNotMatch'));
      return;
    }
    if (passwordRulesLeft(passwordForm.new_password).length > 0) {
      setError(t('UserProfile.passwordRules.notMet'));
      return;
    }
    
    setIsLoading(true);
    
    try {
      await api.post('/auth/password', {
        current_password: passwordForm.current_password,
        new_password: passwordForm.new_password,
      });
      await signInAgain('passwordChanged');
    } catch (err: unknown) {
      if (await endedByWrongProof(err)) return signInAgain('tooManyWrong');
      setError(getApiErrorMessage(err, t('UserProfile.messages.passwordChangeFailed')));
    } finally {
      setIsLoading(false);
    }
  };
  
  // Each of these opens in the page and takes its button away; without this the keyboard focus went with it.
  const mfaButtonRef = useRef<HTMLButtonElement>(null);
  const enableFormRef = useInlineFormFocus<HTMLFormElement>(enableMfaPassword !== null, mfaButtonRef);
  const disableFormRef = useInlineFormFocus<HTMLFormElement>(showDisableMfa, mfaButtonRef);
  // Here the key comes first, before the field for the code.
  const mfaSetupRef = useInlineFormFocus<HTMLParagraphElement>(mfaSetup !== null, mfaButtonRef);

  const handleEnableMfa = async (password?: string) => {
    setError(null);
    setIsLoading(true);
    
    try {
      const response = await api.post('/auth/mfa/setup', password === undefined ? undefined : { password });
      setMfaSetup(response.data);
      setEnableMfaPassword(null);
    } catch (err: unknown) {
      if (await endedByWrongProof(err)) return signInAgain('tooManyWrong');
      setError(getApiErrorMessage(err, t('UserProfile.messages.mfaSetupFailed')));
    } finally {
      setIsLoading(false);
    }
  };
  
  const handleConfirmMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsLoading(true);
    
    try {
      await api.post('/auth/mfa/enable', { code: mfaCode });
      await signInAgain('mfaEnabled');
    } catch (err: unknown) {
      if (await endedByWrongProof(err)) return signInAgain('tooManyWrong');
      const message = getApiErrorMessage(err, t('UserProfile.messages.mfaInvalidCode'));
      // The server drops a setup after 15 minutes: its key and its codes are worth nothing then, so they go away.
      const over = parseApiError(err).status === 400 && /setup has expired|mfa\/setup first/i.test(message);
      if (over) setMfaSetup(null);
      setMfaCode('');
      setError(over ? t('UserProfile.messages.mfaSetupExpired') : message);
    } finally {
      setIsLoading(false);
    }
  };
  
  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setIsLoading(true);

    try {
      await api.post('/auth/mfa/disable', byCode ? { code: disableMfaCode } : { password: disableMfaPassword });
      await signInAgain('mfaDisabled');
    } catch (err: unknown) {
      if (await endedByWrongProof(err)) return signInAgain('tooManyWrong');
      setError(getApiErrorMessage(err, t('UserProfile.messages.mfaDisableFailed')));
    } finally {
      setIsLoading(false);
    }
  };
  
  if (!user) return null;
  
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold">{t('UserProfile.header.title')}</h2>
          <p className="text-muted-foreground">{t('UserProfile.header.subtitle')}</p>
        </div>
        <Button variant="destructive" onClick={logout}>
          <LogOut className="mr-2 h-4 w-4" />
          {t('UserProfile.actions.signOut')}
        </Button>
      </div>
      
      {/* Messages */}
      {error && (
        <div ref={answerRef} role="alert" className="flex items-center gap-2 p-3 rounded-lg bg-destructive/10 text-destructive text-sm">
          <AlertCircle className="h-4 w-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}
      
      {success && (
        <div ref={answerRef} role="status" className="flex items-center gap-2 p-3 rounded-lg bg-success/10 text-success text-sm">
          <Check className="h-4 w-4 flex-shrink-0" />
          <span>{success}</span>
        </div>
      )}
      
      <div className="grid gap-6 xl:grid-cols-2">
        {/* Profile Information */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <User className="h-5 w-5" />
              {t('UserProfile.profile.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleProfileUpdate} className="space-y-4">
              <div className="space-y-2">
                <Label>{t('UserProfile.profile.email')}</Label>
                <div className="flex items-center gap-2">
                  <Mail className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm">{user.email}</span>
                </div>
              </div>
              
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="first_name">{t('UserProfile.profile.firstName')}</Label>
                  <Input
                    id="first_name"
                    autoComplete="given-name"
                    value={profile.first_name}
                    onChange={(e) => setProfile({ ...profile, first_name: e.target.value })}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="last_name">{t('UserProfile.profile.lastName')}</Label>
                  <Input
                    id="last_name"
                    autoComplete="family-name"
                    value={profile.last_name}
                    onChange={(e) => setProfile({ ...profile, last_name: e.target.value })}
                  />
                </div>
              </div>
              
              <div className="space-y-2">
                <Label>{t('UserProfile.profile.organization')}</Label>
                <div className="flex items-center gap-2">
                  <Building2 className="h-4 w-4 text-muted-foreground" />
                  {organizationId && organization.isPending ? (
                    <Skeleton className="h-4 w-32" />
                  ) : (
                    <span className="text-sm">
                      {!organizationId
                        ? t('UserProfile.profile.none')
                        : organization.data ?? t('UserProfile.profile.organizationNotLoaded')}
                    </span>
                  )}
                </div>
              </div>
              
              <div className="space-y-2">
                <Label>{t('UserProfile.profile.roles')}</Label>
                <div className="flex flex-wrap gap-2">
                  {(user.roles ?? []).map((role) => (
                    <span
                      key={role}
                      className="px-2 py-1 bg-primary/10 text-primary text-xs rounded-full"
                    >
                      {t(`users:UsersPage.roles.${role}`, { defaultValue: humanizeValue(role) })}
                    </span>
                  ))}
                </div>
              </div>
              
              <Button type="submit" disabled={isLoading}>
                {isLoading ? (
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                ) : null}
                {t('UserProfile.actions.saveChanges')}
              </Button>
            </form>
          </CardContent>
        </Card>
        
        {/* Change Password */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Key className="h-5 w-5" />
              {t('UserProfile.password.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {user.has_local_password === false ? (
              <p className="text-sm text-muted-foreground">{t('UserProfile.password.elsewhere')}</p>
            ) : (
            <form onSubmit={handlePasswordChange} className="space-y-4">
              <p className="text-sm text-muted-foreground">{t('UserProfile.password.signsOut')}</p>
              <div className="space-y-2">
                <Label htmlFor="current_password">{t('UserProfile.password.current')}</Label>
                <div className="relative">
                  <Input
                    id="current_password"
                    type={showPasswords ? 'text' : 'password'}
                    autoComplete="current-password"
                    value={passwordForm.current_password}
                    onChange={(e) => setPasswordForm({ ...passwordForm, current_password: e.target.value })}
                    required
                  />
                </div>
              </div>
              
              <div className="space-y-2">
                <Label htmlFor="new_password">{t('UserProfile.password.new')}</Label>
                <div className="relative">
                  <Input
                    id="new_password"
                    type={showPasswords ? 'text' : 'password'}
                    autoComplete="new-password"
                    aria-describedby={passwordForm.new_password ? 'new_password_rules' : undefined}
                    value={passwordForm.new_password}
                    onChange={(e) => setPasswordForm({ ...passwordForm, new_password: e.target.value })}
                    required
                  />
                </div>
                <PasswordRulesLeft id="new_password_rules" password={passwordForm.new_password} />
              </div>
              
              <div className="space-y-2">
                <Label htmlFor="confirm_password">{t('UserProfile.password.confirm')}</Label>
                <div className="relative">
                  <Input
                    id="confirm_password"
                    type={showPasswords ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={passwordForm.confirm_password}
                    onChange={(e) => setPasswordForm({ ...passwordForm, confirm_password: e.target.value })}
                    required
                  />
                </div>
              </div>
              
              <div className="flex items-center gap-2">
                <input
                  type="checkbox"
                  id="show_passwords"
                  checked={showPasswords}
                  onChange={(e) => setShowPasswords(e.target.checked)}
                  className="rounded"
                />
                <Label htmlFor="show_passwords" className="text-sm font-normal cursor-pointer">
                  {t('UserProfile.password.showPasswords')}
                </Label>
              </div>
              
              <Button type="submit" disabled={isLoading}>
                {isLoading ? (
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                ) : null}
                {t('UserProfile.password.title')}
              </Button>
            </form>
            )}
          </CardContent>
        </Card>
        
        {/* Two-Factor Authentication */}
        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5" />
              {t('UserProfile.mfa.title')}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-sm text-muted-foreground">{t('UserProfile.mfa.signsOut')}</p>
            {mfaSetup ? (
              <div className="space-y-4">
                {/* /auth/mfa/setup sends the key, no QR picture. */}
                <p ref={mfaSetupRef} tabIndex={-1} className="text-sm text-muted-foreground focus:outline-none">
                  {t('UserProfile.mfa.manualInstructions')}
                </p>
                
                  <div className="space-y-4">
                    <div>
                      <Label className="text-xs text-muted-foreground">{t('UserProfile.mfa.manualEntryKey')}</Label>
                      <div className="flex items-center gap-2 mt-1">
                        <code className="min-w-0 wrap-anywhere px-2 py-1 bg-muted rounded text-sm font-mono">
                          {mfaSetup.secret}
                        </code>
                        <CopyButton
                          value={mfaSetup.secret}
                          aria-label={t('UserProfile.mfa.copyKey')}
                        />
                      </div>
                    </div>
                    
                    <div>
                      <Label className="text-xs text-muted-foreground">{t('UserProfile.mfa.backupCodes')}</Label>
                      <div className="grid grid-cols-2 gap-2 mt-1">
                        {mfaSetup.backup_codes.map((code, i) => (
                          <code key={i} className="px-2 py-1 bg-muted rounded text-sm font-mono text-center">
                            {code}
                          </code>
                        ))}
                      </div>
                    </div>
                    
                    <form onSubmit={handleConfirmMfa} className="space-y-2">
                      <Label htmlFor="mfa_code">{t('UserProfile.mfa.enterCode')}</Label>
                      <div className="flex flex-wrap gap-2">
                        <Input verbatim
                          id="mfa_code"
                          autoComplete="one-time-code"
                          type="text"
                          inputMode="numeric"
                          pattern="[0-9]*"
                          maxLength={6}
                          placeholder="000000"
                          value={mfaCode}
                          onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, ''))}
                          className="w-32 text-center font-mono"
                        />
                        <Button type="submit" disabled={isLoading || mfaCode.length !== 6}>
                          {isLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : t('UserProfile.mfa.verifyEnable')}
                        </Button>
                        <Button type="button" variant="outline" onClick={() => setMfaSetup(null)}>
                          {t('UserProfile.actions.cancel')}
                        </Button>
                      </div>
                    </form>
                  </div>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-4">
                    <Smartphone className="h-8 w-8 text-muted-foreground" />
                    <div>
                      <p className="font-medium">
                        {user.mfa_enabled ? t('UserProfile.mfa.statusEnabled') : t('UserProfile.mfa.statusDisabled')}
                      </p>
                      <p className="text-sm text-muted-foreground">
                        {user.mfa_enabled
                          ? t('UserProfile.mfa.statusEnabledDescription')
                          : t('UserProfile.mfa.statusDisabledDescription')}
                      </p>
                    </div>
                  </div>

                  {user.mfa_enabled ? (
                    <Button
                      ref={mfaButtonRef}
                      type="button"
                      variant="destructive"
                      onClick={() => setShowDisableMfa(true)}
                      disabled={isLoading || showDisableMfa}
                    >
                      {t('UserProfile.mfa.disable')}
                    </Button>
                  ) : (
                    <Button
                      ref={mfaButtonRef}
                      type="button"
                      onClick={() => (user.has_local_password === false ? handleEnableMfa() : setEnableMfaPassword(''))}
                      disabled={isLoading || enableMfaPassword !== null}
                    >
                      {isLoading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                      {t('UserProfile.mfa.enable')}
                    </Button>
                  )}
                </div>

                {!user.mfa_enabled && enableMfaPassword !== null && (
                  <form ref={enableFormRef} onSubmit={(e) => { e.preventDefault(); void handleEnableMfa(enableMfaPassword); }} className="space-y-2 max-w-md">
                    <Label htmlFor="enable_mfa_password">{t('UserProfile.password.current')}</Label>
                    <div className="flex gap-2">
                      <Input
                        id="enable_mfa_password"
                        type="password"
                        autoComplete="current-password"
                        value={enableMfaPassword}
                        onChange={(e) => setEnableMfaPassword(e.target.value)}
                        required
                      />
                      <Button type="submit" disabled={isLoading || !enableMfaPassword}>
                        {isLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : t('UserProfile.mfa.continue')}
                      </Button>
                      <Button type="button" variant="outline" onClick={() => setEnableMfaPassword(null)}>
                        {t('UserProfile.actions.cancel')}
                      </Button>
                    </div>
                  </form>
                )}

                {/* Step-up re-auth: /auth/mfa/disable requires the account
                    password, so there has to be somewhere to type it. */}
                {user.mfa_enabled && showDisableMfa && (
                  <form ref={disableFormRef} onSubmit={handleDisableMfa} className="space-y-2 max-w-md">
                    <Label htmlFor={byCode ? 'disable_mfa_code' : 'disable_mfa_password'}>
                      {t(byCode ? 'UserProfile.mfa.codeOrBackup' : 'UserProfile.password.current')}
                    </Label>
                    <div className="flex gap-2">
                      {byCode ? (
                        <Input verbatim
                          key="code"
                          id="disable_mfa_code"
                          autoComplete="one-time-code"
                          className="font-mono"
                          value={disableMfaCode}
                          onChange={(e) => setDisableMfaCode(e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 10))}
                          required
                        />
                      ) : (
                        <Input
                          key="password"
                          id="disable_mfa_password"
                          type="password"
                          autoComplete="current-password"
                          value={disableMfaPassword}
                          onChange={(e) => setDisableMfaPassword(e.target.value)}
                          required
                        />
                      )}
                      <Button
                        type="submit"
                        variant="destructive"
                        disabled={isLoading || !(byCode ? disableMfaCode : disableMfaPassword)}
                      >
                        {isLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : t('UserProfile.mfa.disable')}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => {
                          setShowDisableMfa(false);
                          setDisableMfaPassword('');
                          setDisableMfaCode('');
                          setNoPassword(false);
                        }}
                      >
                        {t('UserProfile.actions.cancel')}
                      </Button>
                    </div>
                    {user.has_local_password === undefined && (
                      <Button type="button" variant="link" size="sm" className="h-auto min-h-6 p-0" onClick={() => setNoPassword(!noPassword)}>
                        {t(noPassword ? 'UserProfile.mfa.usePassword' : 'UserProfile.mfa.noPasswordHere')}
                      </Button>
                    )}
                  </form>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
