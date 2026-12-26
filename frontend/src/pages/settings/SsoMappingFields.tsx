// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Which group gives which role, and where the email, username and name of an account come from. */
import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { MAPPED_ATTRIBUTES, MAPPED_ROLES, type MappedAttribute } from './ssoMapping';

interface Props {
  protocol: 'oidc' | 'saml' | 'ldap';
  groups: Record<string, string>;
  onGroup: (role: string, group: string) => void;
  /** The roles below the caller's own: the server refuses a map that gives a higher one. */
  assignable: string[];
  attributes: Record<MappedAttribute, string>;
  onAttribute: (name: MappedAttribute, value: string) => void;
}

export function SsoMappingFields({ protocol, groups, onGroup, assignable, attributes, onAttribute }: Props) {
  const { t } = useTranslation('settings');
  const id = useId();
  const roles = MAPPED_ROLES.filter((role) => assignable.includes(role) || groups[role]);
  // Any change sends the whole map, and the server refuses it for the one role that is too high.
  const locked = roles.some((role) => !assignable.includes(role));
  const kind = protocol === 'ldap' ? 'ldap' : 'oidc';
  return (
    <>
      <fieldset className="space-y-4 border-t border-border pt-4">
        <legend className="text-sm font-semibold text-foreground">{t('SSOSettingsPage.mapping.rolesLegend')}</legend>
        <p id={`${id}-roles`} className="text-xs text-muted-foreground">
          {t('SSOSettingsPage.mapping.rolesHint')} {t(`SSOSettingsPage.mapping.groupHint.${kind}`)}
        </p>
        {locked && <p className="text-sm text-muted-foreground">{t('SSOSettingsPage.mapping.locked')}</p>}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {roles.map((role) => {
            const label = t('SSOSettingsPage.mapping.groupFor', { role: t(`SSOSettingsPage.roles.${role}`) });
            return (
              <div key={role} className="space-y-2">
                <Label>{label}</Label>
                <Input
                  verbatim
                  aria-label={label}
                  aria-describedby={`${id}-roles`}
                  value={groups[role] ?? ''}
                  disabled={locked}
                  onChange={(e) => onGroup(role, e.target.value)}
                  placeholder={kind === 'ldap' ? 'cn=netops,ou=groups,dc=example,dc=com' : 'network-operators'}
                />
              </div>
            );
          })}
        </div>
      </fieldset>
      <fieldset className="space-y-4 border-t border-border pt-4">
        <legend className="text-sm font-semibold text-foreground">{t('SSOSettingsPage.mapping.attributesLegend')}</legend>
        <p id={`${id}-attributes`} className="text-xs text-muted-foreground">{t(`SSOSettingsPage.mapping.attributesHint.${kind}`)}</p>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          {MAPPED_ATTRIBUTES.map((name) => {
            const label = t(`SSOSettingsPage.mapping.attributes.${name}`);
            return (
              <div key={name} className="space-y-2">
                <Label>{label}</Label>
                <Input
                  verbatim
                  aria-label={label}
                  aria-describedby={`${id}-attributes`}
                  value={attributes[name]}
                  onChange={(e) => onAttribute(name, e.target.value)}
                />
              </div>
            );
          })}
        </div>
      </fieldset>
    </>
  );
}
