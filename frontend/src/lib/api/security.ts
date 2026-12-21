// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { api } from './client';
import type {
  Credential, CreateCredentialRequest,
} from './types';

export const credentialsApi = {
  // List credentials. NOTE: the backend returns a BARE ARRAY
  // (response_model=list[CredentialResponse]), not a {items} envelope.
  list: (params?: { scope?: string; vendor?: string; site_id?: string }) =>
    api.get<Credential[]>('/credentials', { params }),

  // Create credential
  create: (data: CreateCredentialRequest) =>
    api.post<Credential>('/credentials', data),

  // Update credential
  update: (id: string, data: Partial<CreateCredentialRequest>) =>
    api.put<Credential>(`/credentials/${id}`, data),

  // Delete credential
  delete: (id: string) =>
    api.delete(`/credentials/${id}`),

  // Test credential, matches backend CredentialTestResponse
  test: (id: string, targetIp: string) =>
    api.post<{
      success: boolean;
      message: string;
      device_info?: Record<string, unknown> | null;
      capabilities?: string[];
    }>(`/credentials/${id}/test`, { target_ip: targetIp }),
};
