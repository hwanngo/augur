/**
 * FutureScope API wrapper
 * - credentials: 'include' (session cookie)
 * - X-CSRF-Token header on mutations
 * - 401 → clears auth store + redirects to /login
 */

let _onUnauthorized: (() => void) | null = null;
let _getCsrf: (() => string | null) | null = null;

export function configureApi(opts: {
  onUnauthorized: () => void;
  getCsrf: () => string | null;
}) {
  _onUnauthorized = opts.onUnauthorized;
  _getCsrf = opts.getCsrf;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function apiFetch<T>(
  url: string,
  options: RequestInit = {}
): Promise<T> {
  const csrf = _getCsrf?.();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };
  if (csrf) {
    headers['X-CSRF-Token'] = csrf;
  }

  const res = await fetch(url, {
    credentials: 'include',
    ...options,
    headers,
  });

  if (res.status === 401) {
    _onUnauthorized?.();
    throw new ApiError(401, 'Unauthorized');
  }

  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = await res.json() as { detail?: string };
      message = body.detail ?? message;
    } catch {
      // ignore
    }
    throw new ApiError(res.status, message);
  }

  // Handle 204 No Content
  if (res.status === 204) {
    return undefined as T;
  }

  return res.json() as Promise<T>;
}

export const apiGet = <T>(url: string) =>
  apiFetch<T>(url, { method: 'GET' });

export const apiPost = <T>(url: string, body?: unknown) =>
  apiFetch<T>(url, { method: 'POST', body: body !== undefined ? JSON.stringify(body) : undefined });

export const apiPostForm = <T>(url: string, data: Record<string, string>) => {
  const csrf = _getCsrf?.();
  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  if (csrf) {
    headers['X-CSRF-Token'] = csrf;
  }
  const body = Object.entries(data)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  return fetch(url, {
    method: 'POST',
    credentials: 'include',
    headers,
    body,
  }).then(async (res) => {
    if (res.status === 401) {
      _onUnauthorized?.();
      throw new ApiError(401, 'Unauthorized');
    }
    if (!res.ok) {
      let message = res.statusText;
      try {
        const body = await res.json() as { detail?: string };
        message = body.detail ?? message;
      } catch {
        // ignore
      }
      throw new ApiError(res.status, message);
    }
    return res.json() as Promise<T>;
  });
};

export const apiPatch = <T>(url: string, body: unknown) =>
  apiFetch<T>(url, { method: 'PATCH', body: JSON.stringify(body) });

export const apiDelete = <T>(url: string) =>
  apiFetch<T>(url, { method: 'DELETE' });
