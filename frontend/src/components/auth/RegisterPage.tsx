// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import React, { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { useAuthStore } from '../../stores/authStore';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { Card, CardContent } from '../ui/card';
import { Network, Eye, EyeOff, Loader2, AlertCircle, Check } from 'lucide-react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { PASSWORD_SPECIAL } from '@/lib/passwordRules';

export function RegisterPage() {
  const { t } = useTranslation(['common', 'auth']);
  // The page names itself in the browser tab and history (it sits outside MainLayout).
  useDocumentTitle(t('RegisterPage.heading'));
  const { register, isLoading, error, clearError } = useAuthStore();
  // The sign-in page shows the same store message: what was refused here says nothing there.
  useEffect(() => () => clearError(), [clearError]);

  const [formData, setFormData] = useState({
    email: '',
    password: '',
    confirmPassword: '',
    first_name: '',
    last_name: '',
  });
  const [showPassword, setShowPassword] = useState(false);
  const [success, setSuccess] = useState(false);
  const [passwordErrors, setPasswordErrors] = useState<string[]>([]);
  
  const validatePassword = (password: string): string[] => {
    const errors: string[] = [];
    if (password.length < 12) errors.push(t('RegisterPage.passwordRules.minLength'));
    if (!/[a-z]/.test(password)) errors.push(t('RegisterPage.passwordRules.lowercase'));
    if (!/[A-Z]/.test(password)) errors.push(t('RegisterPage.passwordRules.uppercase'));
    if (!/[0-9]/.test(password)) errors.push(t('RegisterPage.passwordRules.number'));
    if (!PASSWORD_SPECIAL.test(password)) errors.push(t('RegisterPage.passwordRules.special'));
    return errors;
  };
  
  const handlePasswordChange = (password: string) => {
    setFormData({ ...formData, password });
    setPasswordErrors(validatePassword(password));
  };
  
  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    clearError();
    
    // Validate passwords match
    if (formData.password !== formData.confirmPassword) {
      return;
    }
    
    // Validate password requirements
    const errors = validatePassword(formData.password);
    if (errors.length > 0) {
      setPasswordErrors(errors);
      return;
    }
    
    const result = await register({
      email: formData.email,
      password: formData.password,
      first_name: formData.first_name,
      last_name: formData.last_name,
    });
    
    if (result) {
      setSuccess(true);
    }
  };
  
  const mismatch = formData.confirmPassword !== '' && formData.password !== formData.confirmPassword;

  // Success state
  if (success) {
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
              <div className="text-center space-y-4">
                <div className="mx-auto w-12 h-12 rounded-full bg-success/10 flex items-center justify-center">
                  <Check className="h-6 w-6 text-success" />
                </div>
                <h1 className="text-xl font-semibold">{t('RegisterPage.success.title')}</h1>
                <p className="text-sm text-muted-foreground">
                  {t('RegisterPage.success.description')}
                </p>
                <Button asChild className="w-full"><Link to="/login">
                  {t('RegisterPage.success.goToLogin')}
                </Link></Button>
              </div>
            </CardContent>
          </Card>
        </div>
      </main>
    );
  }
  
  return (
    <main className="min-h-screen flex items-center justify-center bg-gradient-to-br from-background via-background to-muted/20 p-4">
      <div className="w-full max-w-md space-y-8">
        {/* Logo */}
        <div className="flex flex-col items-center gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-10 w-10 text-primary" />
            <span className="text-3xl font-bold gradient-text">FreeSDN</span>
          </div>
          <p className="text-muted-foreground text-sm">
            {t('RegisterPage.tagline')}
          </p>
        </div>
        
        <Card className="border-border/40 shadow-xl">
          <CardContent noOffset>
            <form onSubmit={handleSubmit} className="space-y-6">
              <div className="space-y-2 text-center">
                <h1 className="text-2xl font-semibold tracking-tight">{t('RegisterPage.heading')}</h1>
                <p className="text-sm text-muted-foreground">
                  {t('RegisterPage.subheading')}
                </p>
              </div>
              
              {error && (
                <div role="alert" className="flex items-center gap-2 p-3 rounded-lg bg-destructive/10 text-destructive text-sm">
                  <AlertCircle className="h-4 w-4 flex-shrink-0" />
                  <span>{error}</span>
                </div>
              )}
              
              <div className="space-y-4">
                {/* Name fields */}
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label htmlFor="first_name">{t('RegisterPage.fields.firstName')}</Label>
                    <Input
                      id="first_name"
                      type="text"
                      placeholder={t('RegisterPage.placeholders.firstName')}
                      value={formData.first_name}
                      onChange={(e) => setFormData({ ...formData, first_name: e.target.value })}
                      autoComplete="given-name"
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="last_name">{t('RegisterPage.fields.lastName')}</Label>
                    <Input
                      id="last_name"
                      type="text"
                      placeholder={t('RegisterPage.placeholders.lastName')}
                      value={formData.last_name}
                      onChange={(e) => setFormData({ ...formData, last_name: e.target.value })}
                      autoComplete="family-name"
                      required
                    />
                  </div>
                </div>
                
                {/* Email */}
                <div className="space-y-2">
                  <Label htmlFor="email">{t('RegisterPage.fields.email')}</Label>
                  <Input
                    id="email"
                    type="email"
                    placeholder="john.doe@example.com"
                    value={formData.email}
                    onChange={(e) => setFormData({ ...formData, email: e.target.value })}
                    autoComplete="email"
                    required
                  />
                </div>
                
                {/* Password */}
                <div className="space-y-2">
                  <Label htmlFor="password">{t('RegisterPage.fields.password')}</Label>
                  <div className="relative">
                    <Input className="pr-10"
                      id="password"
                      aria-describedby={formData.password ? 'passwordRules' : undefined}
                      type={showPassword ? 'text' : 'password'}
                      placeholder="••••••••••••"
                      value={formData.password}
                      onChange={(e) => handlePasswordChange(e.target.value)}
                      autoComplete="new-password"
                      required
                    />
                    <button
                      type="button"
                      aria-pressed={showPassword}
                      aria-label={showPassword ? t('common:hidePassword') : t('common:showPassword')}
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-1 top-1/2 -translate-y-1/2 inline-flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                  
                  {/* Password requirements */}
                  {formData.password && (
                    <div id="passwordRules" className="text-xs space-y-1 mt-2">
                      {[
                        { text: t('RegisterPage.passwordRules.minLength'), valid: formData.password.length >= 12 },
                        { text: t('RegisterPage.passwordRules.lowercase'), valid: /[a-z]/.test(formData.password) },
                        { text: t('RegisterPage.passwordRules.uppercase'), valid: /[A-Z]/.test(formData.password) },
                        { text: t('RegisterPage.passwordRules.number'), valid: /[0-9]/.test(formData.password) },
                        { text: t('RegisterPage.passwordRules.special'), valid: PASSWORD_SPECIAL.test(formData.password) },
                      ].map((req, i) => (
                        <div
                          key={i}
                          className={`flex items-center gap-1 ${
                            req.valid ? 'text-success' : 'text-muted-foreground'
                          }`}
                        >
                          <Check className={`h-3 w-3 ${req.valid ? 'opacity-100' : 'opacity-30'}`} />
                          <span>{req.text}</span>
                          <span className="sr-only">{t(req.valid ? 'auth:passwordRuleState.met' : 'auth:passwordRuleState.missing')}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                
                {/* Confirm Password */}
                <div className="space-y-2">
                  <Label htmlFor="confirmPassword">{t('RegisterPage.fields.confirmPassword')}</Label>
                  <Input
                    id="confirmPassword"
                    aria-invalid={mismatch || undefined}
                    aria-describedby={mismatch ? 'passwordMismatch' : undefined}
                    type={showPassword ? 'text' : 'password'}
                    placeholder="••••••••••••"
                    value={formData.confirmPassword}
                    onChange={(e) => setFormData({ ...formData, confirmPassword: e.target.value })}
                    autoComplete="new-password"
                    required
                  />
                  {mismatch && (
                    <p id="passwordMismatch" className="text-xs text-destructive">{t('RegisterPage.passwordMismatch')}</p>
                  )}
                </div>
              </div>
              
              <Button
                type="submit"
                className="w-full"
                disabled={
                  isLoading ||
                  passwordErrors.length > 0 ||
                  formData.password !== formData.confirmPassword
                }
              >
                {isLoading ? (
                  <>
                    <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                    {t('RegisterPage.submitting')}
                  </>
                ) : (
                  t('RegisterPage.submit')
                )}
              </Button>
              
              <div className="text-center text-sm">
                <span className="text-muted-foreground">{t('RegisterPage.haveAccount')} </span>
                <Link to="/login" className="text-primary hover:underline font-medium">
                  {t('RegisterPage.signIn')}
                </Link>
              </div>
            </form>
          </CardContent>
        </Card>
      </div>
    </main>
  );
}
