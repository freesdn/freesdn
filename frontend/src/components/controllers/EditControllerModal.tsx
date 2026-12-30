// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Edit Controller Modal
 *
 * Modal dialog for editing existing network controllers.
 * Built on the canonical FormDialog primitive.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { deviceHostValid } from '@/lib/hostUrl';
import { Server } from 'lucide-react';
import { FormDialog } from '@/components/ui/form-dialog';
import {
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { useControllerLogin } from '@/hooks/useControllerLogin';
import { useSyncFloor } from '@/hooks/useSyncFloor';
import { controllersApi, sitePickerQuery } from '@/lib/api';
import { shortestIntervalText } from '@/lib/syncFloor';
import { useAskedRequest } from '@/hooks/useAskedRequest';

interface Controller {
  id: string;
  name: string;
  description: string | null;
  controller_type: string;
  host: string;
  port: number;
  use_ssl: boolean;
  verify_ssl: boolean;
  sync_enabled: boolean;
  sync_interval_seconds: number;
  is_active: boolean;
  site_id: string;
  /** The stored config, secrets redacted (a stored secret reads as a non-empty mask). */
  config?: Record<string, unknown>;
  connection_mode?: string;
}

/**
 * The secret this controller signs in with, as the backend picks it (controllers.py `_secret_in_use`): the cloud
 * client secret, a Proxmox API token secret, or the password. A move to a new host, port or scheme needs it again
 * in the same save: a stored secret is never sent to a new address, and the backend answers 409 without it.
 */
export type ControllerSecretKey = 'password' | 'client_secret' | 'token_secret';

export function controllerSecretKey(controller: Pick<Controller, 'controller_type' | 'config' | 'connection_mode'>): ControllerSecretKey {
  const config = controller.config ?? {};
  if ((controller.connection_mode ?? config.connection_mode) === 'cloud') return 'client_secret';
  if ((controller.controller_type || '').toLowerCase() === 'proxmox' && config.token_id) return 'token_secret';
  return 'password';
}

/** The account each secret belongs to. */
const ACCOUNT_KEY = { password: 'username', client_secret: 'client_id', token_secret: 'token_id' } as const;

const sameHost = (a: string, b: string) =>
  a.trim().replace(/\.$/, '').toLowerCase() === b.trim().replace(/\.$/, '').toLowerCase();

export function controllerEndpointChanged(
  controller: Pick<Controller, 'host' | 'port' | 'use_ssl'>,
  values: { host: string; port: number | string; use_ssl: boolean },
): boolean {
  return !sameHost(values.host, controller.host) || Number(values.port) !== controller.port || values.use_ssl !== controller.use_ssl;
}

interface EditControllerModalProps {
  controller: Controller | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

const buildSchema = (t: (key: string) => string) =>
  z.object({
    name: z.string().trim().min(1, t('EditControllerModal.validation.nameRequired')),
    description: z.string(),
    host: z
      .string()
      .trim()
      .min(1, t('EditControllerModal.validation.hostRequired'))
      .refine(deviceHostValid, t('netInput.deviceHost')),
    port: z.coerce
      .number()
      .int()
      .min(1, t('EditControllerModal.validation.portRange'))
      .max(65535, t('EditControllerModal.validation.portRange')),
    use_ssl: z.boolean(),
    verify_ssl: z.boolean(),
    sync_enabled: z.boolean(),
    sync_interval_seconds: z.coerce.number().int().min(60, t('EditControllerModal.validation.minSeconds')).max(86400),
    is_active: z.boolean(),
    account: z.string().trim(),
    secret: z.string(),
  });
type EditFormValues = z.infer<ReturnType<typeof buildSchema>>;

export function EditControllerModal({ controller, open, onOpenChange }: EditControllerModalProps) {
  const { t } = useTranslation('common');
  const queryClient = useQueryClient();
  const syncFloor = useSyncFloor('controller');
  const secretKey = controller ? controllerSecretKey(controller) : 'password';
  // Only a secret the controller has stored blocks a move; one with none stored moves freely (as the backend does).
  const hasStoredSecret = !!controller?.config?.[secretKey];
  const accountKey = ACCOUNT_KEY[secretKey];
  const accountReply = typeof controller?.config?.[accountKey] === 'string' ? (controller.config[accountKey] as string) : '';
  // The server hides the ID of an API token as it hides its secret: the field is empty then, and empty keeps the stored one.
  const accountHidden = accountReply.includes('***REDACTED');
  const storedAccount = accountHidden ? '' : accountReply;
  // OPNsense and TrueNAS take an API key: the same names as in the form that added the controller.
  const vendorLogin = useControllerLogin(controller?.controller_type.toLowerCase());
  const plain = (label: string | undefined) => label?.replace(/\s*\*$/, '');
  const accountLabel = (secretKey === 'password' && plain(vendorLogin.user)) || t(`EditControllerModal.account.${accountKey}`);
  const secretLabel = (secretKey === 'password' && plain(vendorLogin.secret)) || t(`EditControllerModal.secret.label.${secretKey}`);
  const schema = buildSchema(t).superRefine((values, ctx) => {
    if (controller && hasStoredSecret && controllerEndpointChanged(controller, values) && !values.secret) {
      ctx.addIssue({ code: 'custom', path: ['secret'], message: t('EditControllerModal.secret.required') });
    }
    if (storedAccount && !values.account) {
      ctx.addIssue({ code: 'custom', path: ['account'], message: t('EditControllerModal.account.required') });
    }
  });

  // Fetch sites for reference (display only · site_id is immutable here)
  const { data: sitesData } = useQuery({
    ...sitePickerQuery,
    enabled: open,
  });

  const sites = sitesData?.items || [];
  const siteName = sites.find((s: { id: string; name: string }) => s.id === controller?.site_id)?.name || t('EditControllerModal.unknownSite');

  const ask = useAskedRequest();
  const updateMutation = useMutation({
    mutationFn: async (data: EditFormValues) => {
      if (!controller) throw new Error('No controller selected');
      return ask((confirmed) => controllersApi.update(controller.id, {
        name: data.name,
        description: data.description || null,
        host: data.host,
        port: data.port,
        use_ssl: data.use_ssl,
        verify_ssl: data.verify_ssl,
        sync_enabled: data.sync_enabled,
        sync_interval_seconds: data.sync_interval_seconds,
        is_active: data.is_active,
        // Left empty, the server keeps the stored one.
        ...(data.account !== storedAccount ? { [accountKey]: data.account } : {}),
        ...(data.secret ? { [secretKey]: data.secret } : {}),
      }, confirmed));
    },
    onSuccess: (saved) => {
      // Asked about a public address, and the answer was no: the dialog keeps what was filled in.
      if (!saved) return;
      queryClient.invalidateQueries({ queryKey: ['controllers'] });
      // The controller's own page is cached for 5 minutes; without this it showed the old name and host.
      if (controller) queryClient.invalidateQueries({ queryKey: ['controller', controller.id] });
      onOpenChange(false);
    },
  });

  if (!controller) return null;

  const defaultValues: EditFormValues = {
    name: controller.name,
    description: controller.description || '',
    host: controller.host,
    port: controller.port,
    use_ssl: controller.use_ssl,
    verify_ssl: controller.verify_ssl,
    sync_enabled: controller.sync_enabled,
    sync_interval_seconds: controller.sync_interval_seconds,
    is_active: controller.is_active,
    account: storedAccount,
    secret: '',
  };

  return (
    <FormDialog<EditFormValues>
      open={open}
      onOpenChange={onOpenChange}
      title={t('EditControllerModal.title')}
      description={t('EditControllerModal.description', { name: controller.name })}
      schema={schema}
      defaultValues={defaultValues}
      onSubmit={async (values) => {
        await updateMutation.mutateAsync(values);
      }}
      submitLabel={t('EditControllerModal.submitLabel')}
      contentClassName="sm:max-w-[500px]"
    >
      {(form) => (
        <>
          <div className="flex items-center gap-2 text-sm font-medium">
            <Server className="h-4 w-4" />
            {t('EditControllerModal.sectionHeading')}
          </div>

          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('EditControllerModal.fields.name')}</FormLabel>
                <FormControl>
                  <Input aria-required="true" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          <FormField
            control={form.control}
            name="description"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('EditControllerModal.fields.description')}</FormLabel>
                <FormControl>
                  <Textarea placeholder={t('EditControllerModal.placeholders.description')} rows={2} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          <FormItem>
            <FormLabel>{t('EditControllerModal.fields.site')}</FormLabel>
            <Input aria-label={t('EditControllerModal.fields.site')} value={siteName} disabled className="bg-muted" />
            <FormDescription>{t('EditControllerModal.descriptions.siteImmutable')}</FormDescription>
          </FormItem>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <FormField
                control={form.control}
                name="host"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('EditControllerModal.fields.host')}</FormLabel>
                    <FormControl>
                      <Input aria-required="true" {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>
            <FormField
              control={form.control}
              name="port"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('EditControllerModal.fields.port')}</FormLabel>
                  <FormControl>
                    <Input aria-required="true" type="number" min={1} max={65535} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </div>

          <FormField
            control={form.control}
            name="use_ssl"
            render={({ field }) => (
              <FormItem className="flex items-center justify-between space-y-0">
                <div className="space-y-0.5">
                  <FormLabel>{t('EditControllerModal.fields.useSsl')}</FormLabel>
                  <FormDescription>{t('EditControllerModal.descriptions.useSsl')}</FormDescription>
                </div>
                <FormControl>
                  <Switch checked={field.value} onCheckedChange={field.onChange} />
                </FormControl>
              </FormItem>
            )}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <FormField
              control={form.control}
              name="account"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{accountLabel}</FormLabel>
                  <FormControl>
                    <Input verbatim aria-required={!!storedAccount} autoComplete="off" {...field} />
                  </FormControl>
                  {accountHidden && <FormDescription>{t('EditControllerModal.secret.keep')}</FormDescription>}
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="secret"
              render={({ field }) => {
                const moved = hasStoredSecret && controllerEndpointChanged(controller, form.watch());
                return (
                  <FormItem>
                    <FormLabel>{secretLabel}</FormLabel>
                    <FormControl>
                      <Input type="password" autoComplete="new-password" aria-required={moved} {...field} />
                    </FormControl>
                    {(moved || hasStoredSecret) && (
                      <FormDescription>{t(moved ? 'EditControllerModal.secret.description' : 'EditControllerModal.secret.keep')}</FormDescription>
                    )}
                    <FormMessage />
                  </FormItem>
                );
              }}
            />
          </div>

          <FormField
            control={form.control}
            name="verify_ssl"
            render={({ field }) => (
              <FormItem className="flex items-center justify-between space-y-0">
                <div className="space-y-0.5">
                  <FormLabel>{t('EditControllerModal.fields.verifySsl')}</FormLabel>
                  <FormDescription>{t('EditControllerModal.descriptions.verifySsl')}</FormDescription>
                </div>
                <FormControl>
                  <Switch checked={field.value} onCheckedChange={field.onChange} />
                </FormControl>
              </FormItem>
            )}
          />

          <FormField
            control={form.control}
            name="sync_enabled"
            render={({ field }) => (
              <FormItem className="flex items-center justify-between space-y-0">
                <div className="space-y-0.5">
                  <FormLabel>{t('EditControllerModal.fields.syncEnabled')}</FormLabel>
                  <FormDescription>{t('EditControllerModal.descriptions.syncEnabled')}</FormDescription>
                </div>
                <FormControl>
                  <Switch checked={field.value} onCheckedChange={field.onChange} />
                </FormControl>
              </FormItem>
            )}
          />

          <FormField
            control={form.control}
            name="sync_interval_seconds"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('EditControllerModal.fields.syncInterval')}</FormLabel>
                <FormControl>
                  <Input type="number" min={60} max={86400} {...field} />
                </FormControl>
                <FormDescription>
                  {syncFloor === undefined
                    ? t('common:syncFloor.controllerHelp')
                    : shortestIntervalText(syncFloor, t)}
                </FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />

          <FormField
            control={form.control}
            name="is_active"
            render={({ field }) => (
              <FormItem className="flex items-center justify-between space-y-0">
                <div className="space-y-0.5">
                  <FormLabel>{t('EditControllerModal.fields.isActive')}</FormLabel>
                  <FormDescription>{t('EditControllerModal.descriptions.isActive')}</FormDescription>
                </div>
                <FormControl>
                  <Switch checked={field.value} onCheckedChange={field.onChange} />
                </FormControl>
              </FormItem>
            )}
          />
        </>
      )}
    </FormDialog>
  );
}
