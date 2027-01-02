// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

// Default to the current origin so the SPA uses the same-origin /api
// proxy (Vite's dev proxy in dev, nginx in prod). The previous dev
// fallback ('http://localhost:8000') forced cross-origin requests
// which broke CSRF, the freesdn_csrf cookie is set on :8000 but the
// SPA runs on :5173, so document.cookie couldn't see it and every
// mutation returned 403.
const rawApiUrl = import.meta.env.VITE_API_URL
  || (typeof window !== 'undefined' ? window.location.origin : '');
export const API_URL = rawApiUrl.replace(/\/api\/v1\/?$/, '');
