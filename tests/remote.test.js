import assert from 'node:assert/strict';
import test from 'node:test';

import {
  parseRemoteRequest,
  remoteFileName,
  REMOTE_FETCH_INIT,
  REMOTE_MAX_FILES,
  withoutRemoteUrls
} from '../src/lib/remote.js';
import { loadingMixin } from '../src/app/loading.js';

const q = (...urls) => '?' + urls.map((u) => `url=${encodeURIComponent(u)}`).join('&');

test('no url parameter is no remote request', () => {
  assert.equal(parseRemoteRequest(''), null);
  assert.equal(parseRemoteRequest('?s=zephyr'), null);
});

test('https documents are kept, in order, with their file names and hosts', () => {
  const r = parseRemoteRequest(
    q(
      'https://www.ztap.cc/sbom/04f3d65/app.jsonld',
      'https://www.ztap.cc/sbom/04f3d65/zephyr.jsonld'
    )
  );
  assert.deepEqual(
    r?.files.map((f) => f.name),
    ['app.jsonld', 'zephyr.jsonld']
  );
  assert.deepEqual(r?.hosts, ['www.ztap.cc']);
  assert.deepEqual(r?.refused, []);
});

test('only https URLs without credentials are fetched', () => {
  const r = parseRemoteRequest(
    q(
      'http://example.com/a.jsonld',
      'javascript:alert(1)',
      'data:application/json,{}',
      'file:///etc/passwd',
      'https://user:pw@example.com/b.jsonld',
      '/relative.jsonld',
      'https://example.com/ok.jsonld'
    )
  );
  assert.deepEqual(
    r?.files.map((f) => f.url),
    ['https://example.com/ok.jsonld']
  );
  assert.equal(r?.refused.length, 6);
});

test('a request whose URLs are all refused is still a request', () => {
  const r = parseRemoteRequest(q('http://example.com/a.jsonld'));
  assert.ok(r, 'the landing screen must say why nothing opens');
  assert.deepEqual(r.files, []);
  assert.deepEqual(r.hosts, []);
});

test('duplicates collapse, and an oversized list is refused as a whole', () => {
  const dup = parseRemoteRequest(q('https://a.example/x.jsonld', 'https://a.example/x.jsonld'));
  assert.equal(dup?.files.length, 1);

  const many = Array.from(
    { length: REMOTE_MAX_FILES + 1 },
    (_, i) => `https://a.example/${i}.jsonld`
  );
  const r = parseRemoteRequest(q(...many));
  assert.deepEqual(r?.files, []);
  assert.equal(r?.refused.length, REMOTE_MAX_FILES + 1);
});

test('file names come from the last path segment', () => {
  assert.equal(
    remoteFileName(new URL('https://a.example/dir/my%20sbom.jsonld?x=1')),
    'my sbom.jsonld'
  );
  assert.equal(remoteFileName(new URL('https://a.example/dir/')), 'a.example');
  assert.equal(remoteFileName(new URL('https://a.example/%E0%A4%A')), '%E0%A4%A');
});

test('withoutRemoteUrls keeps the other parameters', () => {
  assert.equal(withoutRemoteUrls('?url=https%3A%2F%2Fa.example%2Fx&debug=1'), '?debug=1');
  assert.equal(withoutRemoteUrls(q('https://a.example/x')), '');
});

test('remote fetches send no cookies and no Referer', () => {
  assert.equal(REMOTE_FETCH_INIT.credentials, 'omit');
  assert.equal(REMOTE_FETCH_INIT.referrerPolicy, 'no-referrer');
  assert.equal(REMOTE_FETCH_INIT.mode, 'cors');
});

// A Response whose body arrives in the given chunks, with an optional
// Content-Length header that may understate the body (a compressed transfer).
function chunkedResponse(chunks, contentLength) {
  const body = new ReadableStream({
    start(controller) {
      for (const c of chunks) controller.enqueue(new TextEncoder().encode(c));
      controller.close();
    }
  });
  const headers = contentLength === undefined ? {} : { 'Content-Length': String(contentLength) };
  return new Response(body, { headers });
}

test('_readResponseWithProgress caps the bytes it reads', async (t) => {
  const read = loadingMixin._readResponseWithProgress.bind(loadingMixin);

  await t.test('under the cap, the body comes back whole', async () => {
    const text = await read(chunkedResponse(['{"a":', '1}']), () => {}, 0, 100);
    assert.equal(text, '{"a":1}');
  });

  await t.test('a body without Content-Length is counted as it arrives', async () => {
    await assert.rejects(
      read(chunkedResponse(['x'.repeat(60), 'x'.repeat(60)]), () => {}, 0, 100),
      /larger than/
    );
  });

  await t.test('a Content-Length that understates the body does not get it through', async () => {
    await assert.rejects(
      read(chunkedResponse(['x'.repeat(150)], 10), () => {}, 0, 100),
      /larger than/
    );
  });

  await t.test('an announced oversize body is refused before reading', async () => {
    await assert.rejects(
      read(chunkedResponse(['x'], 1000), () => {}, 0, 100),
      /larger than/
    );
  });

  await t.test('no cap leaves samples as they were', async () => {
    const text = await read(chunkedResponse(['x'.repeat(150)], 150), () => {}, 0, 0);
    assert.equal(text.length, 150);
  });
});

test('_downloadFiles tags remote documents with url, not src', async (t) => {
  const realFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = realFetch;
  });
  /** @type {Array<[string, RequestInit|undefined]>} */
  const calls = [];
  globalThis.fetch = async (input, init) => {
    calls.push([String(input), init]);
    return chunkedResponse(['{}'], 2);
  };
  const files = await loadingMixin._downloadFiles.call(
    loadingMixin,
    [
      { name: 'app.jsonld', path: 'https://a.example/app.jsonld', expectedSize: 0, remote: true },
      { name: 'zephyr.jsonld', path: 'samples/zephyr/zephyr.jsonld', expectedSize: 0 }
    ],
    () => {},
    undefined
  );
  assert.equal(files[0].url, 'https://a.example/app.jsonld');
  assert.equal(files[0].src, undefined, 'a remote document is not a bundled sample');
  assert.equal(files[1].src, 'samples/zephyr/zephyr.jsonld');
  assert.equal(calls[0][1]?.credentials, 'omit');
  assert.equal(calls[1][1]?.credentials, undefined, 'same-origin samples keep the defaults');
});

test('_downloadFiles explains a refused cross-origin fetch', async (t) => {
  const realFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = realFetch;
  });
  globalThis.fetch = async () => {
    throw new TypeError('Failed to fetch');
  };
  await assert.rejects(
    loadingMixin._downloadFiles.call(
      loadingMixin,
      [{ name: 'app.jsonld', path: 'https://a.example/app.jsonld', expectedSize: 0, remote: true }],
      () => {},
      undefined
    ),
    /app\.jsonld: could not fetch it from a\.example.*Access-Control-Allow-Origin/
  );
});
