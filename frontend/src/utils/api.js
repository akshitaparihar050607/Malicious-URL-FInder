/**
 * Defang a URL so it cannot be clicked or opened by accident.
 * http -> hxxp, https -> hxxps, dots in host replaced by [.]
 */
const API_BASE_URL = import.meta.env.VITE_API_URL || '';
export function defangUrl(rawUrl) {
  if (!rawUrl) return '';
  const match = rawUrl.match(/^(https?):\/\/([^/?#]*)(.*)$/i);
  if (match) {
    const scheme = match[1].toLowerCase().replace('http', 'hxxp');
    const host = match[2].replace(/\./g, '[.]');
    const rest = match[3];
    return `${scheme}://${host}${rest}`;
  }
  return rawUrl.replace(/\./g, '[.]');
}

/**
 * Format numbers with standard comma grouping.
 */
export function formatNumber(num) {
  if (num === null || num === undefined || isNaN(num)) return '0';
  return Number(num).toLocaleString('en-IN');
}

/**
 * Format date string safely.
 */
export function formatDate(val) {
  if (!val) return 'unknown';
  return String(val).slice(0, 10);
}

/**
 * Unified API fetch helper.
 */
export async function apiRequest(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };

const response = await fetch(`${API_BASE_URL}${path}`, {    ...options,
    headers,
  });

  const isJson = response.headers.get('content-type')?.includes('application/json');
  const data = isJson ? await response.json().catch(() => ({})) : {};

  if (!response.ok) {
    let message = response.statusText;
    if (typeof data.detail === 'string') {
      message = data.detail;
    } else if (Array.isArray(data.detail)) {
      message = data.detail.map((x) => x.msg || JSON.stringify(x)).join(' ');
    } else if (response.status === 429) {
      const retryAfter = response.headers.get('retry-after') || '60';
      message = `Rate limit exceeded. Try again in ${retryAfter} seconds.`;
    }

    const error = new Error(message);
    error.status = response.status;
    error.data = data;
    error.headers = response.headers;
    throw error;
  }

  return data;
}
