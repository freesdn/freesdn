// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo camera replies carry no field the API's response model drops. FastAPI filters a reply through its
 * `response_model`, so a field the adapter returns but the model lacks never reaches the browser. The demo showed
 * a Resolution card (CameraResponse has no resolution) and the image tab's exposure, day/night, backlight, WDR and
 * noise reduction rows (ImageSettingsResponse has only the five sliders): views a real install cannot show
 * (2026-12-07). When the backend adds a field, openapi.json gains it and the demo may serve it: since 2e1d8ad75 both
 * models carry resolution and the image modes, and the demo serves them again (hue null: many Hikvision models do not
 * report it, and the tab says so).
 */
import { describe, expect, it } from 'vitest';
import axios from 'axios';
import { demoAxiosAdapter } from '../mockApi';
import openapi from '../../../openapi.json';

type Schema = { $ref?: string; properties?: Record<string, unknown>; anyOf?: Schema[]; type?: string; items?: Schema };
const spec = openapi as unknown as { paths: Record<string, Record<string, { responses: Record<string, { content?: Record<string, { schema: Schema }> }> }>>; components: { schemas: Record<string, Schema> } };
const client = axios.create({ adapter: demoAxiosAdapter });
const CAMERA = 'fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a';

function resolve(s: Schema | undefined): Schema | undefined {
  let cur = s;
  for (let i = 0; i < 10 && cur?.$ref; i++) cur = spec.components.schemas[cur.$ref.split('/').pop()!];
  if (cur?.anyOf) return resolve(cur.anyOf.find((x) => x.type !== 'null'));
  return cur;
}

function properties(path: string, field?: string): string[] {
  let s = resolve(spec.paths[path].get.responses['200'].content!['application/json'].schema);
  if (field) s = resolve((s?.properties?.[field] as Schema | undefined)?.items);
  return Object.keys(s?.properties ?? {});
}

describe('demo camera replies stay inside the API response models', () => {
  it('a camera row has no field CameraResponse lacks', async () => {
    const allowed = properties('/api/v1/cameras/{camera_id}');
    const one = (await client.get(`/cameras/${CAMERA}`)).data as Record<string, unknown>;
    expect(Object.keys(one).filter((k) => !allowed.includes(k))).toEqual([]);
    const listAllowed = properties('/api/v1/cameras/', 'items');
    const row = ((await client.get('/cameras/')).data as { items: Record<string, unknown>[] }).items[0];
    expect(Object.keys(row).filter((k) => !listAllowed.includes(k))).toEqual([]);
  });

  it('the image settings reply has only what ImageSettingsResponse serves', async () => {
    const allowed = properties('/api/v1/cameras/{camera_id}/image');
    const image = (await client.get(`/cameras/${CAMERA}/image`)).data as Record<string, unknown>;
    expect(Object.keys(image).filter((k) => !allowed.includes(k))).toEqual([]);
  });
});
