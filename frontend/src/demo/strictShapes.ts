// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo-only sweep switch: `window.__demoStrict = true` cuts every demo GET answer down to the fields the backend's
 * openapi reply schema declares, so a page can be walked on the reply shape the real backend sends. The demo
 * fixtures drift (a NAT tab once read fields only the demo had); a page that breaks or shows "undefined" here
 * would do the same against a real gateway. Off by default; it loads /openapi.json (served by the dev server) only
 * when switched on.
 */

type J = Record<string, unknown>;
interface Spec {
  paths: Record<string, J>;
  components: { schemas: Record<string, J> };
}

let specPromise: Promise<{ spec: Spec; routes: { re: RegExp; schema: J }[] } | null> | null = null;

function load() {
  specPromise ??= fetch('/openapi.json')
    .then((r) => (r.ok ? (r.json() as Promise<Spec>) : null))
    .then((spec) => {
      if (!spec) return null;
      const routes: { re: RegExp; schema: J }[] = [];
      for (const [tpl, ops] of Object.entries(spec.paths)) {
        const get = ops.get as J | undefined;
        const schema = (((get?.responses as J | undefined)?.['200'] as J | undefined)?.content as J | undefined)?.[
          'application/json'
        ] as J | undefined;
        if (!schema?.schema) continue;
        const body = tpl.replace(/^\/api\/v1/, '').replace(/\/+$/, '');
        const re = new RegExp('^' + body.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\\?\{[^}]+\\?\}|\{[^}]+\}/g, '[^/]+') + '$');
        routes.push({ re, schema: schema.schema as J });
      }
      // Fixed segments before templated ones: /devices/stats before /devices/{id}.
      routes.sort((a, b) => (a.re.source.match(/\[\^\/\]\+/g)?.length ?? 0) - (b.re.source.match(/\[\^\/\]\+/g)?.length ?? 0));
      return { spec, routes };
    })
    .catch(() => null);
  return specPromise;
}

/** Keeps only declared fields. Unions with more than one object branch are left whole (no guessing). */
export function prune(schema: J | undefined, data: unknown, spec: Spec, depth = 0): unknown {
  if (!schema || depth > 12 || data === null || data === undefined) return data;
  const ref = schema.$ref as string | undefined;
  if (ref) return prune(spec.components.schemas[ref.split('/').pop() as string], data, spec, depth + 1);
  for (const k of ['anyOf', 'oneOf', 'allOf'] as const) {
    const alts = schema[k] as J[] | undefined;
    if (alts) {
      const real = alts.filter((a) => a.type !== 'null');
      return real.length === 1 ? prune(real[0], data, spec, depth + 1) : data;
    }
  }
  if (Array.isArray(data)) return schema.items ? data.map((d) => prune(schema.items as J, d, spec, depth + 1)) : data;
  if (typeof data !== 'object') return data;
  const props = schema.properties as J | undefined;
  const extra = schema.additionalProperties;
  if (props && (extra === undefined || extra === false)) {
    const out: J = {};
    for (const [k, v] of Object.entries(data as J)) if (k in props) out[k] = prune(props[k] as J, v, spec, depth + 1);
    return out;
  }
  if (extra && typeof extra === 'object') {
    const out: J = {};
    for (const [k, v] of Object.entries(data as J)) out[k] = prune(extra as J, v, spec, depth + 1);
    return out;
  }
  return data;
}

export async function strictShape(path: string, data: unknown): Promise<unknown> {
  if (typeof window === 'undefined' || !(window as unknown as { __demoStrict?: boolean }).__demoStrict) return data;
  const loaded = await load();
  if (!loaded) return data;
  const route = loaded.routes.find((r) => r.re.test(path));
  return route ? prune(route.schema, data, loaded.spec) : data;
}
