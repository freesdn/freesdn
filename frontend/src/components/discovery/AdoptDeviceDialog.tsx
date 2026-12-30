// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * AdoptDeviceDialog - 3-step wizard to adopt a discovered device.
 *
 * Steps: 1) Select Driver  2) Configure Credentials  3) Review & Adopt
 *
 * Built on the canonical FormDialog primitive. The wizard step is local
 * UI state (not part of the form values). FormDialog's submit button
 * is bound to "Adopt Device" and is only enabled on the final step.
 * Back/Next navigation lives in the `footerExtra` slot.
 */

import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { z } from 'zod';
import {
  Cpu,
  Key,
  CheckCircle2,
  ChevronRight,
  ChevronLeft,
  Plus,
} from 'lucide-react';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormGroup, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import { Button } from '@/components/ui/button';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { cn } from '@/lib/utils';
import { discoveryApi, credentialsApi, devicesApi } from '@/lib/api';
import { forgetDeviceLists } from '@/lib/api/deviceLists';
import { useSameDevice } from './useSameDevice';
import DriverSelector, { type DriverInfo } from './DriverSelector';
import type { DiscoveredDevice } from './DiscoveredDeviceCard';
import { vendorLabel } from '@/components/ui/type-badge';
import { FailedRead } from '@/components/ui/empty-state';

/** What the list of devices says of one that has the host's address. */
interface DeviceAtAddress {
  id: string;
  name: string;
  ip_address?: string | null;
  mac_address?: string | null;
  controller_id?: string | null;
  external_id?: string | null;
}

const bareMac = (mac: string) => mac.toLowerCase().replace(/[^0-9a-f]/g, '');

/** The server gives a device no other MAC address, nor one that its controller or module reports (`_keeps_its_mac`). */
const takesMac = (known: DeviceAtAddress, mac: string) =>
  !known.controller_id && !known.external_id && (!known.mac_address || bareMac(known.mac_address) === bareMac(mac));

interface AdoptDeviceDialogProps {
  device: DiscoveredDevice | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  siteId: string;
  onAdopted?: () => void;
  /**
   * Live driver registry from discoveryApi.listDrivers(). When the parent
   * page already fetches it, pass it down so the selector shows real
   * registry ids (the adopt endpoint 400s on unknown ids). Falls back to
   * FALLBACK_DRIVERS when empty/omitted.
   */
  drivers?: DriverInfo[];
}

const WIZARD_STEPS = [
  { labelKey: 'steps.driver', icon: Cpu },
  { labelKey: 'steps.credentials', icon: Key },
  { labelKey: 'steps.confirm', icon: CheckCircle2 },
];

// Fallback driver list used only when the live registry is unavailable.
// IDs match the backend DRIVER_REGISTRY (discovery.py), single-device adopt
// 400s on any id the registry doesn't know. Grandstream/SNMP are intentionally
// absent: they are not registered backend drivers (use "generic" for those).
const FALLBACK_DRIVERS: DriverInfo[] = [
  { id: 'omada_controller', name: 'TP-Link Omada Controller', vendor: 'tp-link', device_types: ['omada_controller', 'access_point', 'switch', 'gateway'], capabilities: ['monitoring', 'configuration'], version: '1.0.0' },
  { id: 'hikvision_isapi', name: 'Hikvision ISAPI', vendor: 'hikvision', device_types: ['camera', 'nvr', 'dvr'], capabilities: ['streams', 'monitoring'], version: '1.0.0' },
  { id: 'mikrotik_routeros', name: 'MikroTik RouterOS', vendor: 'mikrotik', device_types: ['router', 'switch', 'access_point'], capabilities: ['monitoring', 'configuration', 'firmware'], version: '1.0.0' },
  { id: 'opnsense_api', name: 'OPNsense Firewall', vendor: 'deciso', device_types: ['firewall', 'router', 'gateway'], capabilities: ['monitoring', 'firewall_rules', 'vpn'], version: '1.0.0' },
  { id: 'pfsense_api', name: 'pfSense Firewall', vendor: 'netgate', device_types: ['firewall', 'router', 'gateway'], capabilities: ['monitoring', 'firewall_rules', 'vpn'], version: '1.0.0' },
  { id: 'generic', name: 'Generic Tracked Device', vendor: 'generic', device_types: ['other', 'iot_device', 'voip_phone', 'switch', 'router', 'camera'], capabilities: ['inventory'], version: '1.0.0' },
];

// Cross-field validation: enforce credential requirements based on mode +
// driver selection. The driver itself isn't a form input (it's chosen via the
// custom <DriverSelector>) so we surface a refinement-level error if missing.
/** The generic driver only lists the device, so it needs no credential. */
const GENERIC = 'generic';
const NO_CREDENTIAL = 'none';

const buildSchema = (t: TFunction, mayListCredentials: boolean) =>
  z
    .object({
      deviceName: z.string(),
      driverId: z.string().min(1, t('AdoptDeviceDialog.validation.selectDriver')),
      credentialMode: z.enum(['existing', 'new']),
      selectedCredentialId: z.string(),
      newCredName: z.string(),
      newCredUsername: z.string(),
      newCredPassword: z.string(),
    })
    .superRefine((data, ctx) => {
      if (data.credentialMode === 'existing') {
        if (mayListCredentials && data.driverId !== GENERIC && ['', NO_CREDENTIAL].includes(data.selectedCredentialId)) {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['selectedCredentialId'], message: t('AdoptDeviceDialog.validation.selectCredential') });
        }
      } else {
        if (!data.newCredUsername.trim()) {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['newCredUsername'], message: t('AdoptDeviceDialog.validation.usernameRequired') });
        }
        if (!data.newCredPassword.trim()) {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['newCredPassword'], message: t('AdoptDeviceDialog.validation.passwordRequired') });
        }
      }
    });
type AdoptFormValues = z.infer<ReturnType<typeof buildSchema>>;

const initialValues: AdoptFormValues = {
  deviceName: '',
  driverId: '',
  credentialMode: 'existing',
  selectedCredentialId: '',
  newCredName: '',
  newCredUsername: '',
  newCredPassword: '',
};

export default function AdoptDeviceDialog({
  device,
  open,
  onOpenChange,
  siteId,
  onAdopted,
  drivers,
}: AdoptDeviceDialogProps) {
  const { t } = useTranslation('common');
  // Saving a new credential has a permission of its own (credentials.py).
  const mayAddCredential = useMayWrite('settings:write');
  // Without the list no credential can be chosen; the server adopts without one, and it can be assigned later.
  const mayListCredentials = useMayWrite('settings:read');
  const queryClient = useQueryClient();
  const schema = buildSchema(t, mayListCredentials);
  const [step, setStep] = useState(0);
  // Prefer the live registry passed from the page; fall back only if absent.
  const availableDrivers = drivers && drivers.length > 0 ? drivers : FALLBACK_DRIVERS;
  // Per-instance ref bridging children render-prop (where form state lives)
  // with footerExtra (rendered in FormDialog's outer scope).
  const canProceedRef = useRef<() => boolean>(() => false);
  // Says what is missing, at its field.
  const sayMissingRef = useRef<() => void>(() => {});
  // The new credential is saved before the device is adopted. A second try after a refusal uses it again.
  const savedCredentialRef = useRef<{ of: string; id: string } | null>(null);

  // Fetch existing credentials
  const credentialsQuery = useQuery({
    queryKey: ['credentials'],
    queryFn: async () => {
      const res = await credentialsApi.list();
      return res.data;
    },
    enabled: open && mayListCredentials,
  });
  const credentials = credentialsQuery.data ?? [];  // backend returns a bare array

  // Adopt mutation · server errors propagate via FormDialog's banner.
  const adoptMutation = useMutation({
    mutationFn: (data: Parameters<typeof discoveryApi.adoptDevice>[0]) =>
      discoveryApi.adoptDevice(data),
    onSuccess: () => {
      savedCredentialRef.current = null;
      queryClient.invalidateQueries({ queryKey: ['discovery'] });
      forgetDeviceLists(queryClient);
      onOpenChange(false);
      onAdopted?.();
      setStep(0);
    },
  });

  // The server adds no second device at an address that one of the site has already.
  const { data: atAddress = [] } = useQuery({
    queryKey: ['devices', 'at-address', siteId, device?.ip],
    queryFn: async () => {
      const res = await devicesApi.getAll({ site_id: siteId, search: device?.ip, per_page: 500 });
      const items: DeviceAtAddress[] = res.data?.items ?? [];
      return items.filter((d) => d.ip_address === device?.ip);
    },
    enabled: open && !!siteId && !!device,
  });
  const sameDevice = useSameDevice(() => {
    onOpenChange(false);
    onAdopted?.();
    setStep(0);
  });

  if (!device) return null;

  const { mac } = device;
  const recommendedDriverId = device.driver_match?.driver_id;
  const isFinalStep = step === WIZARD_STEPS.length - 1;

  return (
    <FormDialog<AdoptFormValues>
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          setStep(0);
          savedCredentialRef.current = null;
        }
        onOpenChange(next);
      }}
      title={t('AdoptDeviceDialog.title', { ip: device.ip })}
      schema={schema}
      defaultValues={initialValues}
      submitLabel={t('AdoptDeviceDialog.submitLabel')}
      submitDisabled={!isFinalStep || atAddress.length > 0}
      contentClassName="max-w-lg"
      onSubmit={async (values) => {
        if (!isFinalStep) return;
        const driver = availableDrivers.find((d) => d.id === values.driverId);
        if (!driver) throw new Error(t('AdoptDeviceDialog.errors.driverNotSelected'));

        let credentialId = values.credentialMode === 'existing' && values.selectedCredentialId !== NO_CREDENTIAL
          ? values.selectedCredentialId || undefined
          : undefined;

        // If creating new credential, create it first.
        if (values.credentialMode === 'new') {
          const credential = {
            name: values.newCredName || t('AdoptDeviceDialog.defaultCredentialName', { ip: device.ip }),
            credential_type: 'username_password',
            scope: 'device',
            username: values.newCredUsername,
            password: values.newCredPassword,
            site_id: siteId,
          };
          const of = JSON.stringify(credential);
          if (savedCredentialRef.current?.of !== of) {
            savedCredentialRef.current = { of, id: (await credentialsApi.create(credential)).data.id };
            queryClient.invalidateQueries({ queryKey: ['credentials'] });
          }
          credentialId = savedCredentialRef.current.id;
        }

        await adoptMutation.mutateAsync({
          ip_address: device.ip,
          name: values.deviceName || device.hostname || device.ip,
          mac_address: device.mac,
          site_id: siteId,
          driver_id: driver.id,
          credential_id: credentialId,
          device_type: device.device_type || driver.device_types[0],
        });
      }}
      footerExtra={
        <div className="flex flex-1 items-center gap-2">
          {step > 0 && (
            <Button
              type="button"
              variant="ghost"
              onClick={() => setStep((s) => s - 1)}
              className="gap-1.5"
            >
              <ChevronLeft className="h-4 w-4" />
              {t('AdoptDeviceDialog.actions.back')}
            </Button>
          )}
          {!isFinalStep && (
            <Button
              type="button"
              onClick={() => {
                if (canProceedRef.current()) setStep((s) => s + 1);
                else sayMissingRef.current();
              }}
              className="gap-1.5 ml-auto"
            >
              {t('AdoptDeviceDialog.actions.next')} <ChevronRight className="h-4 w-4" />
            </Button>
          )}
        </div>
      }
    >
      {(form) => {
        const driverId = form.watch('driverId');
        const credentialMode = form.watch('credentialMode');
        const selectedCredentialId = form.watch('selectedCredentialId');
        const newCredUsername = form.watch('newCredUsername');
        const newCredPassword = form.watch('newCredPassword');
        const newCredName = form.watch('newCredName');
        const deviceName = form.watch('deviceName');

        const selectedDriver = availableDrivers.find((d) => d.id === driverId) ?? null;
        const generic = driverId === GENERIC;
        const chosenCredential = credentials.find((c: { id: string; name: string }) => c.id === selectedCredentialId);

        // Bridge form state (only readable inside this render-prop) into the
        // Next button rendered in `footerExtra` via the ref.
        canProceedRef.current = () => {
          if (step === 0) return !!driverId;
          if (step === 1) {
            if (credentialMode === 'existing') return !mayListCredentials || generic || !!chosenCredential;
            return !!(newCredUsername.trim() && newCredPassword.trim());
          }
          return true;
        };
        sayMissingRef.current = () => void form.trigger(
          step === 0 ? ['driverId'] : credentialMode === 'existing' ? ['selectedCredentialId'] : ['newCredUsername', 'newCredPassword'],
        );

        return (
          <>
            {atAddress.length > 0 && (
              <div className="space-y-2 rounded-lg border border-warning/30 bg-warning/10 p-3 text-sm">
                <p>{t('AdoptDeviceDialog.taken', { ip: device.ip, names: atAddress.map((d) => d.name).join(', ') })}</p>
                {mac && sameDevice.allowed && atAddress.filter((d) => takesMac(d, mac)).map((d) => (
                  <Button
                    key={d.id}
                    type="button"
                    size="sm"
                    variant="secondary"
                    className="h-auto min-h-8 max-w-full whitespace-normal text-left"
                    disabled={sameDevice.isPending}
                    onClick={() => void sameDevice.ask({ ip: device.ip, mac, siteId }, d)}
                  >
                    {t('SameDevice.action', { name: d.name })}
                  </Button>
                ))}
              </div>
            )}

            {/* Step indicator */}
            <div className="flex items-center gap-3">
              {WIZARD_STEPS.map((s, i) => {
                const Icon = s.icon;
                return (
                  <div key={i} className="flex items-center gap-2">
                    <div className={cn(
                      'w-8 h-8 rounded-full flex items-center justify-center border transition-colors',
                      i < step ? 'bg-primary text-primary-foreground border-primary' :
                      i === step ? 'bg-primary/10 text-primary border-primary' :
                      'bg-muted text-muted-foreground border-border',
                    )}>
                      <Icon className="h-4 w-4" />
                    </div>
                    <span className={cn('text-xs', i === step ? 'font-medium' : 'text-muted-foreground max-sm:sr-only')}>
                      {t(`AdoptDeviceDialog.${s.labelKey}`)}
                    </span>
                    {i < WIZARD_STEPS.length - 1 && (
                      <div className={cn('w-6 h-0.5 rounded', i < step ? 'bg-primary' : 'bg-border')} />
                    )}
                  </div>
                );
              })}
            </div>

            {/* Step 0: Driver Selection */}
            {step === 0 && (
              <div className="space-y-3">
                <FormField
                  control={form.control}
                  name="deviceName"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('AdoptDeviceDialog.fields.deviceName')}</FormLabel>
                      <FormControl>
                        <Input placeholder={device.hostname || device.ip} {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                <FormField
                  control={form.control}
                  name="driverId"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('AdoptDeviceDialog.fields.selectDriver')}</FormLabel>
                      <FormGroup aria-label={t('AdoptDeviceDialog.fields.selectDriver')}>
                        <DriverSelector
                          drivers={availableDrivers}
                          selectedDriverId={field.value || undefined}
                          recommendedDriverId={recommendedDriverId}
                          onSelect={(d) => field.onChange(d.id)}
                        />
                      </FormGroup>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              </div>
            )}

            {/* Step 1: Credentials */}
            {step === 1 && (
              <FormField
                control={form.control}
                name="credentialMode"
                render={({ field }) => (
                  <Tabs
                    value={field.value}
                    onValueChange={(v) => field.onChange(v as 'existing' | 'new')}
                  >
                    <TabsList className="grid w-full grid-cols-2">
                      <TabsTrigger value="existing">
                        <Key className="h-3.5 w-3.5 mr-1.5" /> {t('AdoptDeviceDialog.credentials.useExisting')}
                      </TabsTrigger>
                      <TabsTrigger value="new" disabled={!mayAddCredential}>
                        <Plus className="h-3.5 w-3.5 mr-1.5" /> {t('AdoptDeviceDialog.credentials.createNew')}
                      </TabsTrigger>
                    </TabsList>

                    <TabsContent value="existing" className="space-y-3 mt-3">
                      {!mayListCredentials && (
                        <p className="text-sm text-muted-foreground">{t('AdoptDeviceDialog.credentials.notListed')}</p>
                      )}
                      {mayListCredentials && <FormField
                        control={form.control}
                        name="selectedCredentialId"
                        render={({ field: credField }) => (
                          <FormItem>
                            <Select value={credField.value} onValueChange={credField.onChange}>
                              <FormControl>
                                <SelectTrigger>
                                  <SelectValue placeholder={t(generic ? 'AdoptDeviceDialog.credentials.none' : 'AdoptDeviceDialog.credentials.selectPlaceholder')} />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                {generic && <SelectItem value={NO_CREDENTIAL}>{t('AdoptDeviceDialog.credentials.none')}</SelectItem>}
                                {credentials.map((c: { id: string; name: string; vendor?: string }) => (
                                  <SelectItem key={c.id} value={c.id}>
                                    <div className="flex items-center gap-2">
                                      <Key className="h-3.5 w-3.5" />
                                      {c.name}
                                      {c.vendor && <Badge variant="secondary" className="text-[9px]">{vendorLabel(c.vendor)}</Badge>}
                                    </div>
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />}
                      {mayListCredentials && generic && (
                        <p className="text-sm text-muted-foreground">{t('AdoptDeviceDialog.credentials.optional')}</p>
                      )}
                      {mayListCredentials && <FailedRead read={credentialsQuery} />}
                      {mayListCredentials && !generic && credentialsQuery.data?.length === 0 && (
                        <p className="text-xs text-muted-foreground text-center py-4">
                          {t('AdoptDeviceDialog.credentials.noneFound')}
                        </p>
                      )}
                    </TabsContent>

                    <TabsContent value="new" className="space-y-3 mt-3">
                      <FormField
                        control={form.control}
                        name="newCredName"
                        render={({ field: nameField }) => (
                          <FormItem>
                            <FormLabel>{t('AdoptDeviceDialog.fields.nameOptional')}</FormLabel>
                            <FormControl>
                              <Input placeholder={t('AdoptDeviceDialog.fields.namePlaceholder')} {...nameField} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                      <FormField
                        control={form.control}
                        name="newCredUsername"
                        render={({ field: userField }) => (
                          <FormItem>
                            <FormLabel>{t('AdoptDeviceDialog.fields.username')}</FormLabel>
                            <FormControl>
                              <Input verbatim placeholder="admin" {...userField} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                      <FormField
                        control={form.control}
                        name="newCredPassword"
                        render={({ field: pwField }) => (
                          <FormItem>
                            <FormLabel>{t('AdoptDeviceDialog.fields.password')}</FormLabel>
                            <FormControl>
                              <Input type="password" autoComplete="new-password" placeholder="••••••••" {...pwField} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </TabsContent>
                  </Tabs>
                )}
              />
            )}

            {/* Step 2: Review & Confirm */}
            {step === 2 && (
              <div className="space-y-4">
                <div className="p-4 rounded-lg bg-muted/50 space-y-2.5">
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('AdoptDeviceDialog.review.device')}</span>
                    <span className="font-mono">{device.ip}</span>
                  </div>
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('AdoptDeviceDialog.review.name')}</span>
                    <span>{deviceName || device.hostname || device.ip}</span>
                  </div>
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('AdoptDeviceDialog.review.driver')}</span>
                    <span className="font-medium">{selectedDriver?.name}</span>
                  </div>
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('AdoptDeviceDialog.review.credentials')}</span>
                    <span>
                      {credentialMode === 'existing'
                        ? chosenCredential?.name ?? t('AdoptDeviceDialog.credentials.none')
                        : t('AdoptDeviceDialog.review.newCredential', { name: newCredName || t('AdoptDeviceDialog.review.autoNamed') })
                      }
                    </span>
                  </div>
                  {device.vendor && (
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">{t('AdoptDeviceDialog.review.vendor')}</span>
                      <Badge variant="secondary">{vendorLabel(device.vendor)}</Badge>
                    </div>
                  )}
                </div>
                <div className="p-3 rounded-lg bg-info/10 border border-info/20 text-sm text-info">
                  {t('AdoptDeviceDialog.review.info')}
                </div>
              </div>
            )}
          </>
        );
      }}
    </FormDialog>
  );
}

