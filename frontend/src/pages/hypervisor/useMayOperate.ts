import { useSiteAllows } from '@/components/auth/writeAccess';
import { useAuthStore } from '@/stores/authStore';

/** Whether the server lets this account change anything here: it asks the role, site admin or above (modules/hypervisor/api.py),
 * and the level at the controller's site. */
export function useMayOperate(): boolean {
  const siteAllows = useSiteAllows('write');
  const role = useAuthStore((s) => !s.user || s.user.is_superuser || s.user.is_org_admin || s.user.role === 'site_admin');
  return role && siteAllows;
}
