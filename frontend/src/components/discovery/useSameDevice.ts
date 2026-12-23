// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A host that a scan found can be a device FreeSDN has already, added by its IP address before its MAC address was
 * known. The server never guesses that (discovery.py, ``_adopt_as_known_device``): the user says it, and the device
 * gets the host's MAC and IP address. A device is changed, so it needs ``device:update`` next to the adoption's own
 * permission.
 */
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { useConfirm } from '@/components/ui/confirm-dialog';
import { useToast } from '@/hooks/use-toast';
import { discoveryApi } from '@/lib/api/discovery';
import { getApiErrorMessage } from '@/lib/api/errors';

interface Host { ip: string; mac: string; siteId: string }
/** `movedFrom`: the address the device has in FreeSDN, when its own MAC address was seen at the host's address. */
interface KnownDevice { id: string; name: string; movedFrom?: string }

export function useSameDevice(onDone?: () => void) {
  const { t } = useTranslation('common');
  const { toast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const mayAdopt = useMayWrite('discovery:write');
  const mayUpdate = useMayWrite('device:update');

  const mutation = useMutation({
    mutationFn: ({ host, device }: { host: Host; device: KnownDevice }) =>
      discoveryApi.adoptDevice({
        site_id: host.siteId, ip_address: host.ip, mac_address: host.mac, name: device.name, device_id: device.id,
      }),
    onSuccess: (_reply, { host, device }) => {
      toast({
        title: device.movedFrom
          ? t('SameDevice.doneMoved', { name: device.name, ip: host.ip })
          : t('SameDevice.done', { name: device.name, mac: host.mac }),
      });
      for (const key of ['discovery', 'discovered-hosts', 'devices', 'device']) {
        queryClient.invalidateQueries({ queryKey: [key] });
      }
      onDone?.();
    },
    onError: (err) => toast({ title: t('SameDevice.failed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const ask = async (host: Host, device: KnownDevice) => {
    const yes = await confirm({
      title: t('SameDevice.title', { name: device.name }),
      description: device.movedFrom
        ? t('SameDevice.bodyMoved', { name: device.name, from: device.movedFrom, ip: host.ip })
        : t('SameDevice.body', { name: device.name, ip: host.ip, mac: host.mac }),
      confirmLabel: t('SameDevice.confirm'),
    });
    if (yes) mutation.mutate({ host, device });
  };

  return { allowed: mayAdopt && mayUpdate, ask, isPending: mutation.isPending };
}
