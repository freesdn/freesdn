// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a vendor takes as its login. The server has one pair of fields for every controller type (username and
 * password), but OPNsense and TrueNAS take an API key there, and the normal login of their web page is refused.
 * The add form and the setup wizard asked for "Username" and "Password" all the same, so the first test failed.
 */
import { useTranslation } from 'react-i18next';

export interface ControllerLogin {
  /** Label of the username field; undefined: the normal one. */
  user?: string;
  /** Label of the password field; undefined: the normal one. */
  secret?: string;
  /** What to prepare on the device; undefined: nothing special. */
  hint?: string;
  /** Which port the vendor uses where; undefined: always its default port. */
  port?: string;
}

export function useControllerLogin(controllerType: string | undefined): ControllerLogin {
  const { t } = useTranslation('common');
  switch (controllerType) {
    case 'opnsense':
      return { user: t('ControllerLogin.apiKey'), secret: t('ControllerLogin.apiSecret'), hint: t('ControllerLogin.hint.opnsense') };
    case 'truenas':
      return { user: t('ControllerLogin.apiKeyOwner'), secret: t('ControllerLogin.apiKey'), hint: t('ControllerLogin.hint.truenas') };
    case 'pfsense':
      return { hint: t('ControllerLogin.hint.pfsense') };
    case 'unifi':
      return { hint: t('ControllerLogin.hint.unifi'), port: t('ControllerLogin.port.unifi') };
    case 'omada':
      return { hint: t('ControllerLogin.hint.omada'), port: t('ControllerLogin.port.omada') };
    case 'mikrotik':
      return { hint: t('ControllerLogin.hint.mikrotik') };
    case 'openwrt':
      return { hint: t('ControllerLogin.hint.openwrt') };
    case 'proxmox':
      return { hint: t('ControllerLogin.hint.proxmox') };
    default:
      return {};
  }
}
