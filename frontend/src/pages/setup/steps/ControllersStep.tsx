// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Setup Wizard: Controllers Step
 * Includes site-binding step for mapping Omada sites to FreeSdn sites.
 */
import { useControllerLogin } from '@/hooks/useControllerLogin';
import { distinctLabel } from '@/lib/distinctLabel';
import { useCallback, useState, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { setupApi, type ControllerType, type ControllerAddRequest, type ControllerTestResult } from '@/lib/setup-api';
import { sitesApi, getApiErrorMessage } from '@/lib/api';
import { useLoginToHost } from '@/hooks/useLoginToHost';
import { connectionReason } from '@/lib/connectionReason';
import { controllerAddress, exampleAddress } from '../controllerAddress';
import { useSetupStore } from '@/stores/setupStore';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Badge } from '@/components/ui/badge';
import { vendorLabel } from '@/components/ui/type-badge';
import { useInlineFormFocus } from '@/hooks/useInlineFormFocus';
import { 
  Loader2, 
  Network,
  ChevronRight,
  ChevronLeft,
  Plus,
  CheckCircle2,
  XCircle,
  TestTube,
  Cloud,
  Monitor,
  MapPin,
} from 'lucide-react';

interface ControllersStepProps {
  onNext: () => void;
  onPrevious: () => void;
}

interface AddedController {
  name: string;
  host: string;
  adapter_id: string;
  devices_found: number;
}

interface RemoteSite {
  id: string;
  name: string;
}

type FormStep = 'connection' | 'site-binding';

/**
 * Cameras, phones and phone systems are not controllers: the Cameras and VoIP pages read their own records, so one
 * added here showed up on neither, and the test of a phone passed without a word to the phone.
 */
const OWN_PAGE = new Set(['hikvision', 'onvif', 'freepbx', 'grandstream']);

export function ControllersStep({ onNext, onPrevious }: ControllersStepProps) {
  const { t } = useTranslation('setup');
  const { siteId, addController, controllersAdded, setAvailableControllerTypes, availableControllerTypes } = useSetupStore();
  const [loading, setLoading] = useState(true);
  const [controllerTypes, setControllerTypes] = useState<ControllerType[]>([]);
  const [addedControllers, setAddedControllers] = useState<AddedController[]>([]);
  // The list above is empty again after a reload or a step back; the count is kept.
  const anyAdded = addedControllers.length > 0 || controllersAdded > 0;
  const [showForm, setShowForm] = useState(false);
  const [testing, setTesting] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [testResult, setTestResult] = useState<ControllerTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [formStep, setFormStep] = useState<FormStep>('connection');
  const [remoteSites, setRemoteSites] = useState<RemoteSite[]>([]);
  const [probingRemoteSites, setProbingRemoteSites] = useState(false);
  const [freesdnSites, setFreesdnSites] = useState<Array<{ id: string; name: string }>>([]);
  
  const [formData, setFormData] = useState<ControllerAddRequest>({
    adapter_id: '',
    name: '',
    host: '',
    username: '',
    password: '',
    verify_ssl: true,
    connection_mode: 'local',
    client_id: '',
    client_secret: '',
    omada_id: '',
    cloud_region: '',
    site_mappings: {},
  });
  const formChanges = useRef(0);

  const login = useLoginToHost();
  const sendLogin = <T,>(send: (confirmed: boolean) => Promise<T>) => login.send(formData.host, send);

  const loadTypes = useCallback(async () => {
    setError(null);
    try {
      const data = await setupApi.getControllerTypes();
      setControllerTypes(data);
      setAvailableControllerTypes(data);
    } catch (err) {
      setError(getApiErrorMessage(err, t('ControllersStep.errors.loadTypes')));
    } finally {
      setLoading(false);
    }
  }, [setAvailableControllerTypes, t]);

  useEffect(() => {
    if (availableControllerTypes.length > 0) {
      setControllerTypes(availableControllerTypes);
      setLoading(false);
    } else {
      void loadTypes();
    }
  }, [availableControllerTypes, loadTypes]);

  // Opening the form took its button away, and the keyboard focus with it; the same for its second step.
  const addRef = useRef<HTMLButtonElement>(null);
  const formRef = useInlineFormFocus<HTMLDivElement>(showForm && formStep, addRef);

  const openForm = () => {
    setShowForm(true);
    // The first read failed: the form had an empty list of types and no way to ask again.
    if (controllerTypes.length === 0) void loadTypes();
  };

  // Load FreeSdn sites for the binding step
  useEffect(() => {
    const loadSites = async () => {
      try {
        const response = await sitesApi.getAll();
        setFreesdnSites(response.data?.items || []);
      } catch {
        // Sites may not exist yet during setup · that's fine
      }
    };
    loadSites();
  }, []);

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handleChange = (field: keyof ControllerAddRequest, value: any) => {
    setFormData(prev => {
      const updated = { ...prev, [field]: value };
      
      if (field === 'adapter_id') {
        if (value !== 'omada') {
          updated.connection_mode = 'local';
          updated.client_id = '';
          updated.client_secret = '';
          updated.omada_id = '';
          updated.cloud_region = '';
        }
      }
      
      if (field === 'connection_mode') {
        if (value === 'cloud') {
          updated.username = '';
          updated.password = '';
          updated.host = '';
        } else {
          updated.client_id = '';
          updated.client_secret = '';
          updated.omada_id = '';
          updated.cloud_region = '';
        }
      }
      
      return updated;
    });
    setError(null);
    setTestResult(null);
    formChanges.current += 1;
  };

  const vendorLogin = useControllerLogin(formData.adapter_id);
  const isCloudMode = formData.connection_mode === 'cloud';
  const showCloudToggle = formData.adapter_id === 'omada';
  const supportsMultiSite = formData.adapter_id === 'omada';

  // Cloud mode has no address of its own: the server uses the region.
  const address = () =>
    isCloudMode ? { host: formData.host || 'cloud' } : controllerAddress(formData.adapter_id, formData.host);

  const handleTest = async () => {
    if (isCloudMode) {
      if (!formData.adapter_id || !formData.name.trim() || !formData.client_id || !formData.client_secret || !formData.omada_id || !formData.cloud_region) {
        setError(t('ControllersStep.errors.requiredCloudFields'));
        return;
      }
    } else {
      if (!formData.adapter_id || !formData.name.trim() || !formData.host || !formData.username || !formData.password) {
        setError(t('ControllersStep.errors.requiredFields'));
        return;
      }
    }
    
    setTesting(true);
    setError(null);
    const tested = formChanges.current;

    try {
      const result = await sendLogin((confirmed) => setupApi.testController({ ...formData, ...address() }, confirmed));
      // Not agreed, or the form has changed since: this result is not about what it says now.
      if (!result || tested !== formChanges.current) return;
      setTestResult(result);

      if (!result.success) {
        setError(connectionReason(t, result.error || t('ControllersStep.errors.connectionTestFailed'), formData.adapter_id));
      }
    } catch (err: unknown) {
      if (tested !== formChanges.current) return;
      setError(getApiErrorMessage(err, t('ControllersStep.errors.connectionTestFailed')));
    } finally {
      setTesting(false);
    }
  };

  const handleProbeAndBindSites = async () => {
    if (!testResult?.success) {
      setError(t('ControllersStep.errors.testFirst'));
      return;
    }

    if (!supportsMultiSite) {
      // Skip site binding for non-multi-site controllers
      await handleAdd();
      return;
    }

    setProbingRemoteSites(true);
    setError(null);
    const asked = formChanges.current;
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const probePayload: any = {
        controller_type: formData.adapter_id,
        ...address(),
        username: formData.username,
        password: formData.password,
        verify_ssl: formData.verify_ssl,
        connection_mode: formData.connection_mode,
        client_id: formData.client_id,
        client_secret: formData.client_secret,
        omada_id: formData.omada_id,
        cloud_region: formData.cloud_region,
      };
      const result = await sendLogin((confirmed) => setupApi.probeRemoteSites(probePayload, confirmed));
      // Not agreed, or changed since: these are the sites of another address, and the new one was not tested.
      if (!result || asked !== formChanges.current) return;
      setRemoteSites(result.remote_sites || []);
      // Also update freesdn sites from probe response
      if (result.freesdn_sites?.length) {
        setFreesdnSites(result.freesdn_sites);
      }
      // Initialize empty mappings
      const initialMappings: Record<string, string> = {};
      for (const rs of result.remote_sites || []) {
        initialMappings[rs.id] = '';
      }
      setFormData(prev => ({ ...prev, site_mappings: initialMappings }));
      setFormStep('site-binding');
    } catch (err: unknown) {
      if (asked !== formChanges.current) return;
      setError(getApiErrorMessage(err, t('ControllersStep.errors.probeFailed')));
    } finally {
      setProbingRemoteSites(false);
    }
  };

  const handleSiteMappingChange = (omadaSiteId: string, freesdnSiteId: string) => {
    setFormData(prev => ({
      ...prev,
      site_mappings: { ...prev.site_mappings, [omadaSiteId]: freesdnSiteId },
    }));
  };

  const handleAdd = async () => {
    if (!testResult?.success) {
      setError(t('ControllersStep.errors.testFirst'));
      return;
    }
    
    setSubmitting(true);
    setError(null);
    
    try {
      const payload: ControllerAddRequest = { ...formData, ...address() };
      // Filter out empty site mappings
      const activeMappings: Record<string, string> = {};
      for (const [omadaId, freesdnId] of Object.entries(payload.site_mappings || {})) {
        if (freesdnId && freesdnId !== '__skip__') {
          activeMappings[omadaId] = freesdnId;
        }
      }
      payload.site_mappings = activeMappings;
      // The first mapped site, else the site created with the organization.
      // Never an empty text: the server takes a UUID or nothing.
      const targetSite = Object.values(activeMappings)[0] || siteId || freesdnSites[0]?.id;
      if (targetSite) payload.site_id = targetSite;

      const response = await sendLogin((confirmed) => setupApi.addController(payload, confirmed));
      if (!response) return;

      if (response.success) {
        login.forget();
        addController(testResult.devices_found || 0);
        setAddedControllers(prev => [...prev, {
          name: formData.name,
          host: formData.host || (formData.cloud_region ? t('ControllersStep.regionCloud', { region: formData.cloud_region }) : t('ControllersStep.cloud')),
          adapter_id: formData.adapter_id,
          devices_found: testResult.devices_found || 0,
        }]);
        
        // Reset form
        setFormData({
          adapter_id: '',
          name: '',
          host: '',
          username: '',
          password: '',
          verify_ssl: true,
          connection_mode: 'local',
          client_id: '',
          client_secret: '',
          omada_id: '',
          cloud_region: '',
          site_mappings: {},
        });
        setTestResult(null);
        setShowForm(false);
        setFormStep('connection');
        setRemoteSites([]);
      } else {
        setError(response.error || t('ControllersStep.errors.addFailed'));
      }
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, t('ControllersStep.errors.addFailed')));
    } finally {
      setSubmitting(false);
    }
  };

  const selectedType = (controllerTypes ?? []).find(ct => ct.adapter_id === formData.adapter_id);

  if (loading) {
    return (
      <Card>
        <CardContent noOffset className="py-12 flex items-center justify-center">
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-col min-h-full">
      <div className="flex-1 space-y-6">
      <div>
        <h1 className="text-2xl font-bold">{t('ControllersStep.title')}</h1>
        <p className="text-muted-foreground mt-1">
          {t('ControllersStep.subtitle')}
        </p>
      </div>

      {/* Added Controllers */}
      {addedControllers.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-lg">{t('ControllersStep.addedControllers')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {addedControllers.map((controller, index) => (
                <div
                  key={index}
                  className="flex items-center justify-between p-3 rounded-lg bg-accent/50"
                >
                  <div className="flex items-center gap-3">
                    <CheckCircle2 className="h-5 w-5 shrink-0 text-success" />
                    <div>
                      <p className="font-medium">{controller.name}</p>
                      <p className="text-sm text-muted-foreground">{controller.host}</p>
                    </div>
                  </div>
                  <Badge variant="secondary">
                    {t('ControllersStep.devicesCount', { count: controller.devices_found })}
                  </Badge>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Add Controller Form */}
      {showForm ? (
        <Card ref={formRef}>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              {formStep === 'connection' ? (
                <>
                  <Network className="h-5 w-5" />
                  {t('ControllersStep.form.newController')}
                </>
              ) : (
                <>
                  <MapPin className="h-5 w-5" />
                  {t('ControllersStep.form.bindSites')}
                </>
              )}
            </CardTitle>
            <CardDescription>
              {formStep === 'connection'
                ? t('ControllersStep.form.connectionDescription')
                : t('ControllersStep.form.bindSitesDescription')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {formStep === 'connection' && (
                <>
                  <div className="space-y-2">
                    <Label>{t('ControllersStep.fields.controllerType')}</Label>
                    <Select
                      value={formData.adapter_id}
                      onValueChange={(value) => handleChange('adapter_id', value)}
                    >
                      <SelectTrigger aria-required="true" aria-label={t('ControllersStep.fields.controllerType')}>
                        {/* The two-line option does not fit the one-line trigger. */}
                        <SelectValue placeholder={t('ControllersStep.fields.controllerTypePlaceholder')}>
                          {selectedType?.name}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        {(controllerTypes ?? []).filter((type) => !OWN_PAGE.has(type.adapter_id)).map((type) => (
                          <SelectItem key={type.adapter_id} value={type.adapter_id}>
                            <div className="flex flex-col">
                              <span>{type.name}</span>
                              <span className="text-xs text-muted-foreground">{vendorLabel(type.vendor)}</span>
                            </div>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <p className="text-xs text-muted-foreground">
                      {selectedType ? selectedType.description : t('ControllersStep.fields.controllerTypeHint')}
                    </p>
                  </div>

                  {/* Connection Mode Toggle (Omada cloud support) */}
                  {showCloudToggle && (
                    <div className="space-y-2">
                      <Label>{t('ControllersStep.fields.connectionMode')}</Label>
                      <div className="grid grid-cols-2 gap-2">
                        <button
                          aria-pressed={!isCloudMode}
                          type="button"
                          className={`flex items-center justify-center gap-2 rounded-md border p-3 text-sm transition-colors ${
                            !isCloudMode
                              ? 'border-primary bg-primary/10 text-primary font-medium'
                              : 'border-border hover:bg-accent'
                          }`}
                          onClick={() => handleChange('connection_mode', 'local')}
                        >
                          <Monitor className="h-4 w-4" />
                          {t('ControllersStep.fields.modeLocal')}
                        </button>
                        <button
                          aria-pressed={isCloudMode}
                          type="button"
                          className={`flex items-center justify-center gap-2 rounded-md border p-3 text-sm transition-colors ${
                            isCloudMode
                              ? 'border-primary bg-primary/10 text-primary font-medium'
                              : 'border-border hover:bg-accent'
                          }`}
                          onClick={() => handleChange('connection_mode', 'cloud')}
                        >
                          <Cloud className="h-4 w-4" />
                          {t('ControllersStep.fields.modeCloud')}
                        </button>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {isCloudMode
                          ? t('ControllersStep.fields.modeCloudHint')
                          : t('ControllersStep.fields.modeLocalHint')}
                      </p>
                    </div>
                  )}

                  <div className="space-y-2">
                    <Label htmlFor="name">{t('ControllersStep.fields.displayName')}</Label>
                    <Input
                      aria-required="true"
                      id="name"
                      placeholder={t('ControllersStep.fields.displayNamePlaceholder')}
                      value={formData.name}
                      onChange={(e) => handleChange('name', e.target.value)}
                    />
                  </div>

                  {/* LOCAL MODE FIELDS */}
                  {!isCloudMode && (
                    <>
                      <div className="space-y-2">
                        <Label htmlFor="host">{t('ControllersStep.fields.host')}</Label>
                        <Input inputMode="url" verbatim
                          aria-required="true"
                          id="host"
                          aria-describedby={vendorLogin.port ? 'controller-port-hint' : undefined}
                          placeholder={exampleAddress(formData.adapter_id)}
                          value={formData.host}
                          onChange={(e) => handleChange('host', e.target.value)}
                        />
                        {vendorLogin.port && <p id="controller-port-hint" className="text-xs text-muted-foreground">{vendorLogin.port}</p>}
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        <div className="space-y-2">
                          <Label htmlFor="username">{vendorLogin.user ?? t('ControllersStep.fields.username')}</Label>
                          <Input
                            aria-required="true"
                            id="username"
                            aria-describedby={vendorLogin.hint ? 'controller-login-hint' : undefined}
                            placeholder={vendorLogin.user ? undefined : t('ControllersStep.fields.usernamePlaceholder')}
                            value={formData.username}
                            onChange={(e) => handleChange('username', e.target.value)}
                          />
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor="password">{vendorLogin.secret ?? t('ControllersStep.fields.password')}</Label>
                          <Input
                            aria-required="true"
                            id="password"
                            type="password"
                            autoComplete="new-password"
                            placeholder="••••••••"
                            value={formData.password}
                            onChange={(e) => handleChange('password', e.target.value)}
                          />
                        </div>
                      </div>
                      {vendorLogin.hint && <p id="controller-login-hint" className="text-xs text-muted-foreground">{vendorLogin.hint}</p>}
                    </>
                  )}

                  {/* CLOUD MODE FIELDS */}
                  {isCloudMode && (
                    <>
                      <div className="space-y-2">
                        <Label htmlFor="cloud_region">{t('ControllersStep.fields.cloudRegion')}</Label>
                        <Select
                          value={formData.cloud_region || ''}
                          onValueChange={(value) => handleChange('cloud_region', value)}
                        >
                          <SelectTrigger id="cloud_region" aria-required="true" aria-label={t('ControllersStep.fields.cloudRegion')}>
                            <SelectValue placeholder={t('ControllersStep.fields.cloudRegionPlaceholder')} />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="use1">{t('ControllersStep.fields.regionUsEast')}</SelectItem>
                            <SelectItem value="euw1">{t('ControllersStep.fields.regionEuWest')}</SelectItem>
                            <SelectItem value="aps1">{t('ControllersStep.fields.regionAsiaPacific')}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>

                      <div className="space-y-2">
                        <Label htmlFor="client_id">{t('ControllersStep.fields.clientId')}</Label>
                        <Input
                          aria-required="true"
                          id="client_id"
                          placeholder={t('ControllersStep.fields.clientIdPlaceholder')}
                          value={formData.client_id || ''}
                          onChange={(e) => handleChange('client_id', e.target.value)}
                        />
                      </div>

                      <div className="space-y-2">
                        <Label htmlFor="client_secret">{t('ControllersStep.fields.clientSecret')}</Label>
                        <Input
                          aria-required="true"
                          id="client_secret"
                          type="password"
                          autoComplete="new-password"
                          placeholder="••••••••"
                          value={formData.client_secret || ''}
                          onChange={(e) => handleChange('client_secret', e.target.value)}
                        />
                      </div>

                      <div className="space-y-2">
                        <Label htmlFor="omada_id">{t('ControllersStep.fields.omadaId')}</Label>
                        <Input
                          aria-required="true"
                          id="omada_id"
                          placeholder={t('ControllersStep.fields.omadaIdPlaceholder')}
                          value={formData.omada_id || ''}
                          onChange={(e) => handleChange('omada_id', e.target.value)}
                        />
                        <p className="text-xs text-muted-foreground">
                          {t('ControllersStep.fields.omadaIdHintBefore')}<code className="text-xs">omadacId</code>{t('ControllersStep.fields.omadaIdHintAfter')}
                        </p>
                      </div>
                    </>
                  )}

                  <div className="flex items-center space-x-2">
                    <Switch
                      id="verify_ssl"
                      checked={formData.verify_ssl}
                      onCheckedChange={(checked) => handleChange('verify_ssl', checked)}
                    />
                    <Label htmlFor="verify_ssl" className="font-normal">
                      {t('ControllersStep.fields.verifySsl')}
                    </Label>
                  </div>

                  {/* Test Result */}
                  {testResult && (
                    <div role={testResult.success ? 'status' : 'alert'} className={`p-3 rounded-lg ${
                      testResult.success 
                        ? 'bg-success/10 border border-success/20' 
                        : 'bg-destructive/10 border border-destructive/20'
                    }`}>
                      <div className="flex items-center gap-2">
                        {testResult.success ? (
                          <CheckCircle2 className="h-5 w-5 shrink-0 text-success" />
                        ) : (
                          <XCircle className="h-5 w-5 shrink-0 text-destructive" />
                        )}
                        <span className={testResult.success ? 'text-success' : 'text-destructive'}>
                          {testResult.success
                            ? t('ControllersStep.testSuccess', { count: testResult.devices_found })
                            : connectionReason(t, testResult.error || t('ControllersStep.errors.connectionTestFailed'), formData.adapter_id)}
                        </span>
                      </div>
                    </div>
                  )}

                  {/* A failed test shows its own message above. */}
                  {error && (!testResult || testResult.success) && (
                    <div role="alert" className="p-3 bg-destructive/10 border border-destructive/20 rounded-lg">
                      <p className="text-destructive text-sm whitespace-pre-line">{error}</p>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2 pt-2">
                    <Button
                      variant="outline"
                      onClick={handleTest}
                      disabled={testing || submitting || probingRemoteSites}
                    >
                      {testing && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                      <TestTube className="mr-2 h-4 w-4" />
                      {t('ControllersStep.actions.testConnection')}
                    </Button>
                    {supportsMultiSite ? (
                      <Button
                        onClick={handleProbeAndBindSites}
                        disabled={!testResult?.success || submitting || probingRemoteSites}
                      >
                        {probingRemoteSites && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                        <MapPin className="mr-2 h-4 w-4" />
                        {probingRemoteSites ? t('ControllersStep.actions.probingSites') : t('ControllersStep.actions.nextBindSites')}
                      </Button>
                    ) : (
                      <Button
                        onClick={handleAdd}
                        disabled={!testResult?.success || submitting}
                      >
                        {submitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                        <Plus className="mr-2 h-4 w-4" />
                        {t('ControllersStep.actions.addController')}
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      onClick={() => {
                        setShowForm(false);
                        setTestResult(null);
                        setError(null);
                        setFormStep('connection');
                        setRemoteSites([]);
                      }}
                    >
                      {t('ControllersStep.actions.cancel')}
                    </Button>
                  </div>
                </>
              )}

              {/* ============ SITE BINDING STEP ============ */}
              {formStep === 'site-binding' && (
                <>
                  <p className="text-sm text-muted-foreground">
                    {t('ControllersStep.binding.intro.before')}<strong>{remoteSites.length}</strong>{t('ControllersStep.binding.intro.after', { count: remoteSites.length })}
                  </p>

                  <div className="space-y-3">
                    {remoteSites.map((rs) => (
                      <div key={rs.id} className="rounded-lg border p-3 space-y-2">
                        <div className="flex items-center gap-2">
                          <MapPin className="h-4 w-4 text-primary" />
                          <span className="font-medium text-sm">{rs.name}</span>
                          {distinctLabel(rs.name, rs.id) && <span className="text-xs text-muted-foreground">({rs.id})</span>}
                        </div>
                        <Select
                          value={formData.site_mappings?.[rs.id] || '__skip__'}
                          onValueChange={(value) => handleSiteMappingChange(rs.id, value === '__skip__' ? '' : value)}
                        >
                          <SelectTrigger aria-label={t('common:filterLabels.site')} className="h-9">
                            <SelectValue placeholder={t('ControllersStep.binding.selectSitePlaceholder')} />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="__skip__">
                              <span className="text-muted-foreground">{t('ControllersStep.binding.skipOption')}</span>
                            </SelectItem>
                            {freesdnSites.map((site) => (
                              <SelectItem key={site.id} value={site.id}>
                                {site.name}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    ))}
                  </div>

                  {remoteSites.length === 0 && (
                    <div className="text-center py-4 text-muted-foreground text-sm">
                      {t('ControllersStep.binding.noSites')}
                    </div>
                  )}

                  {error && (
                    <div role="alert" className="p-3 bg-destructive/10 border border-destructive/20 rounded-lg">
                      <p className="text-destructive text-sm whitespace-pre-line">{error}</p>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2 pt-2">
                    <Button
                      variant="outline"
                      onClick={() => { setFormStep('connection'); setError(null); }}
                      disabled={submitting}
                    >
                      <ChevronLeft className="mr-1 h-4 w-4" />
                      {t('ControllersStep.actions.back')}
                    </Button>
                    <Button
                      onClick={handleAdd}
                      disabled={submitting}
                    >
                      {submitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                      <Plus className="mr-2 h-4 w-4" />
                      {t('ControllersStep.actions.addController')}
                    </Button>
                  </div>
                </>
              )}
            </div>
          </CardContent>
        </Card>
      ) : (
        <Card className="border-dashed">
          <CardContent noOffset className="py-8 text-center">
            <Network className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
            <p className="text-muted-foreground mb-4">
              {anyAdded
                ? t('ControllersStep.empty.addAnother')
                : t('ControllersStep.empty.none')}
            </p>
            <Button ref={addRef} onClick={openForm}>
              <Plus className="mr-2 h-4 w-4" />
              {t('ControllersStep.actions.addController')}
            </Button>
          </CardContent>
        </Card>
      )}

      <div className="p-4 bg-accent/50 rounded-lg">
        <p className="text-sm text-muted-foreground">
          <strong>{t('ControllersStep.note.label')}</strong> {t('ControllersStep.note.text')}
        </p>
      </div>

      </div>

      <div className="sticky bottom-0 bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/80 border-t border-border/50 pt-4 pb-4 -mx-1 px-1 mt-6">
        <div className="flex justify-between">
          <Button variant="outline" onClick={onPrevious}>
            <ChevronLeft className="mr-2 h-4 w-4" />
            {t('ControllersStep.actions.previous')}
          </Button>
          <Button onClick={onNext}>
            {anyAdded ? t('ControllersStep.actions.continue') : t('ControllersStep.actions.skipForNow')}
            <ChevronRight className="ml-2 h-4 w-4" />
          </Button>
        </div>
      </div>
    </div>
  );
}
