/**
 * Comparing plugin versions the same way the backend does.
 *
 * The marketplace decides whether to offer an update by comparing the version
 * an instance has installed against the one the catalogue carries. The backend
 * makes the same comparison and refuses anything that is not forward motion, so
 * the two have to agree: a UI that offers an update the API then rejects with
 * 409 is worse than not offering one at all.
 *
 * Mirrors `version_order` in `app/plugins/loader.py`: the numbers first, then a
 * pre-release before the version it leads to (1.2.0-beta.2, 1.2.0-beta.10,
 * 1.2.0). What follows a "+" does not count. Anything with no leading number at
 * all is "cannot judge" rather than zero -- treating an unparseable version as
 * 0.0.0 would offer an update for every plugin whose version string we do not
 * recognise.
 */

/** The numbers of a version, and its pre-release part: null for a finished version. */
function split(value: string): [numbers: string, pre: string | null] {
  const version = value.trim().split('+', 1)[0];
  const dash = version.indexOf('-');
  return dash < 0 ? [version, null] : [version.slice(0, dash), version.slice(dash + 1)];
}

/** Dotted version to comparable numbers, or null when it cannot be judged. */
export function versionTuple(value: string | null | undefined): number[] | null {
  if (!value) return null;
  const parts: number[] = [];
  for (const chunk of split(String(value))[0].split('.')) {
    let digits = '';
    for (const ch of chunk) {
      if (ch >= '0' && ch <= '9') digits += ch;
      else break;
    }
    if (!digits) break;
    parts.push(Number(digits));
  }
  return parts.length ? parts : null;
}

/** Two pre-releases of one version: part by part, numbers as numbers and before words; the longer one is newer. */
function comparePre(a: string, b: string): number {
  const pa = a.split('.');
  const pb = b.split('.');
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
    const [x, y] = [pa[i], pb[i]];
    const [nx, ny] = [/^\d+$/.test(x), /^\d+$/.test(y)];
    if (nx !== ny) return nx ? -1 : 1;
    const [vx, vy] = nx ? [Number(x), Number(y)] : [x, y];
    if (vx !== vy) return vx < vy ? -1 : 1;
  }
  return Math.sign(pa.length - pb.length);
}

/** -1, 0, 1 as `a` is older, equal, or newer than `b`. null if either is unjudgeable. */
export function compareVersions(
  a: string | null | undefined,
  b: string | null | undefined,
): number | null {
  const ta = versionTuple(a);
  const tb = versionTuple(b);
  if (!ta || !tb) return null;
  const len = Math.max(ta.length, tb.length);
  for (let i = 0; i < len; i++) {
    // "1.2" and "1.2.0" are the same version; a missing segment is zero.
    const x = ta[i] ?? 0;
    const y = tb[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  const pa = split(String(a))[1];
  const pb = split(String(b))[1];
  if (pa === null || pb === null) return pa === pb ? 0 : pa === null ? 1 : -1;
  return comparePre(pa, pb);
}

/**
 * Is `latest` a version worth offering over `installed`?
 *
 * False when they match, when the installed one is newer (the backend refuses
 * to roll back, so offering it would produce a 409), and when either cannot be
 * parsed.
 */
export function isUpdateAvailable(
  installed: string | null | undefined,
  latest: string | null | undefined,
): boolean {
  return compareVersions(installed, latest) === -1;
}

/**
 * What the marketplace can offer for an installed plugin: a newer version, also for a disabled one, which stays off
 * (E1247), or, for one left in "error" by a failed update or start, the version the catalogue has, also when it is the
 * same (E904). The server refuses to go back to an older version.
 */
export function pluginUpdateOffer(
  status: string | null | undefined,
  installed: string | null | undefined,
  latest: string | null | undefined,
): 'update' | 'repair' | null {
  if (!installed || !latest) return null;
  if (status === 'error') return compareVersions(installed, latest) === 1 ? null : 'repair';
  return (status == null || status === 'installed' || status === 'disabled') && isUpdateAvailable(installed, latest) ? 'update' : null;
}
