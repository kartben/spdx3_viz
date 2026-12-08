// @ts-check
/**
 * SBOM documents named in the page URL (`?url=https://host/doc.jsonld`, once
 * per document): which ones the app may fetch, and what to call them.
 *
 * Every byte of a remote document is untrusted, exactly like a dropped file, so
 * nothing here makes a document safer to render. What this module decides is
 * whether a URL is fetched at all: https only, no credentials in the URL, a
 * bounded number of documents. The app asks the user before fetching, naming
 * the hosts this returns.
 *
 * @module lib/remote
 */

/** At most this many `url` parameters are honored; a longer list is refused. */
export const REMOTE_MAX_FILES = 16;

/**
 * Largest remote document the app downloads, in bytes. It is where parsing
 * switches to the streaming path (parser/limits.js), so a remote document is
 * always one that parses in a single pass.
 */
export const REMOTE_MAX_BYTES = 256 * 1024 * 1024;

/**
 * Options for every remote fetch: no cookies or HTTP auth, no Referer (the
 * viewer's own URL lists every document it was asked to open), and a CORS
 * request, which the serving host must allow.
 *
 * @type {RequestInit}
 */
export const REMOTE_FETCH_INIT = {
  mode: 'cors',
  credentials: 'omit',
  referrerPolicy: 'no-referrer',
  redirect: 'follow'
};

/**
 * The file name to show for a document URL: the last path segment, decoded,
 * or the host when the path ends with a slash.
 *
 * @param {URL} url
 * @returns {string}
 */
export function remoteFileName(url) {
  const last = url.pathname.split('/').pop() || '';
  if (!last) return url.hostname;
  try {
    return decodeURIComponent(last);
  } catch {
    return last;
  }
}

/**
 * Reads the `url` parameters of a query string.
 *
 * Returns null when there are none, so the caller can tell "no remote request"
 * from "a request whose URLs were all refused". Duplicates collapse to one.
 *
 * @param {string} search - location.search, with or without the leading '?'
 * @returns {{files: Array<{name: string, url: string, host: string}>,
 *            hosts: string[], refused: string[]}|null}
 */
export function parseRemoteRequest(search) {
  const raw = new URLSearchParams(search || '').getAll('url');
  if (!raw.length) return null;
  /** @type {Array<{name: string, url: string, host: string}>} */
  const files = [];
  /** @type {string[]} */
  const refused = [];
  const seen = new Set();
  for (const value of raw) {
    /** @type {URL|null} */
    let url = null;
    try {
      url = new URL(value);
    } catch {
      url = null;
    }
    if (!url || url.protocol !== 'https:' || url.username || url.password) {
      refused.push(value);
      continue;
    }
    if (seen.has(url.href)) continue;
    seen.add(url.href);
    files.push({ name: remoteFileName(url), url: url.href, host: url.host });
  }
  if (files.length > REMOTE_MAX_FILES) {
    refused.push(...files.splice(0).map((f) => f.url));
  }
  const hosts = [...new Set(files.map((f) => f.host))];
  return { files, hosts, refused };
}

/**
 * The query string with every `url` parameter removed, '?' included when
 * anything is left.
 *
 * @param {string} search
 * @returns {string}
 */
export function withoutRemoteUrls(search) {
  const params = new URLSearchParams(search || '');
  params.delete('url');
  const rest = params.toString();
  return rest ? `?${rest}` : '';
}
