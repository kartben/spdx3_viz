/* File loading and parse orchestration: reading files/samples, driving the
   progress bar, and applying the worker's parsed result to component state. */

import {
  parseRemoteRequest,
  parseShareHash,
  REMOTE_FETCH_INIT,
  REMOTE_MAX_BYTES,
  REMOTE_MAX_FILES,
  withoutRemoteUrls
} from '../lib/index.js';
import { STREAM_THRESHOLD } from '../parser/limits.js';
import { nextPaint } from './paint.js';

/* A single long-lived parser worker, kept off the reactive state so it is never
   proxied; parsing runs here to keep the main thread responsive.
   latestParseReqId lets us ignore stale results when a newer load supersedes an
   in-flight one. */
let parserWorker = null;
let parseReqSeq = 0;
let latestParseReqId = 0;

/* Cancellation handles, module-scoped like the worker so Alpine never proxies
   them (calling a platform object's methods through a reactive proxy throws).
   downloadAbort cancels an in-flight sample download; loadSession invalidates
   the pending FileReader continuations of a canceled drop. */
let downloadAbort = null;
let loadSession = 0;

/* Every loaded file gets a process-unique id. Names collide across samples
   (zephyr/app.jsonld vs zephyr-experimental/app.jsonld) and indexes shift as
   files come and go, so the Files dialog identifies a loaded file by its uid. */
let fileUidSeq = 0;

// Stamps a freshly loaded {name, text, src?} with its uid and load time. The
// timestamp is what the Files dialog shows next to a user's own files, which
// carry no sample path to identify them by.
export function tagLoadedFile(file) {
  return { ...file, uid: ++fileUidSeq, addedAt: Date.now() };
}

// Past this size a loaded file keeps only its Blob and the worker does the
// reading; below it we also hold the decoded text, which is what the Raw JSON-LD
// view renders.
//
// Decoding a large file into a string is one uninterruptible task, and doing it
// here means paying it on the main thread and then structured-cloning the whole
// string into the worker on top. Measured on the 62 MB Kubernetes sample that is
// ~500 ms of frozen UI before parsing even starts (~50 ms at 24 MB, ~120 ms at
// 48 MB, nothing below ~16 MB); handing the Blob over instead costs nothing.
//
// The cut-off is where the Raw view stops inlining a file anyway (it offers a
// download past this point, see rawTooLarge), so no file loses anything on
// screen by being kept as a Blob. Compared against a byte count here and a
// character count there; for JSON-LD the two are within a few percent, and
// erring either way only shifts which of the two equivalent paths a borderline
// file takes.
export const INLINE_TEXT_MAX = 50 * 1000 * 1000;

// VEX edges and the Vulnerabilities node type default to off since a large VEX
// set can swamp the graph; when there are fewer than this many VEX edges we
// enable the vuln node type and all four VEX edge types at load time.
const VEX_AUTO_SHOW_MAX = 200;
export const VEX_FILTER_KEYS = new Set([
  'vulnerability',
  'fixedIn',
  'doesNotAffect',
  'affects',
  'underInvestigation'
]);

// Decides where a parse runs. The worker is the default: it keeps the main
// thread responsive, and a Blob posts to it by reference, for free. Only an
// SBOM at streaming scale starts on the main thread, because its parsed model
// is what can be too big to structured-clone back out of the worker; letting
// the worker try anyway would parse the whole document twice. Exported for
// tests.
export function parseInWorker(files) {
  const total = (files || []).reduce((sum, f) => sum + (f?.blob?.size || f?.text?.length || 0), 0);
  return total < STREAM_THRESHOLD;
}

function getParserWorker() {
  if (!parserWorker) {
    parserWorker = new Worker(new URL('../parser/parser.worker.js', import.meta.url), {
      type: 'module'
    });
  }
  return parserWorker;
}

/* Marks an object so Alpine's reactivity leaves it untouched: the parsed SBOM is
   large and immutable, so deep-proxying only adds per-access overhead. `__v_skip`
   is the flag @vue/reactivity checks; set non-enumerable so it never leaks into
   iteration. */
export function markRaw(value) {
  if (
    value &&
    typeof value === 'object' &&
    !Object.prototype.hasOwnProperty.call(value, '__v_skip')
  ) {
    Object.defineProperty(value, '__v_skip', { value: true, configurable: true });
  }
  return value;
}

/* Marks every object-valued property of a payload raw, then returns it.
   Marking the top-level containers (Maps/arrays) is enough: reading them no
   longer returns a proxy, so their elements aren't proxied on access either. */
function markPayloadRaw(payload) {
  Object.keys(payload || {}).forEach((key) => markRaw(payload[key]));
  return payload;
}

// Human-readable size for a byte count using decimal (1000-based) units.
// Returns '' for anything that isn't a positive, finite number.
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '';
  const units = ['B', 'KB', 'MB', 'GB'];
  let n = bytes;
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  const rounded = i === 0 ? n : n >= 100 ? Math.round(n) : Math.round(n * 10) / 10;
  return `${rounded} ${units[i]}`;
}

// The bar's opening slice, earned by getting the request away and the first
// bytes back rather than by any byte count. The download's own share of the bar
// begins above it, so nothing has to be given back later.
export const STARTUP_FLOOR = 0.08;
// Time constant of the ease across that slice. The wait it covers has no known
// length — a cache miss on the 950 MB sample takes GitHub Pages 9-15s to answer,
// during which there is nothing to measure — so the ease is asymptotic rather
// than finishing on a deadline: quick enough to read as started (a third of the
// slice in 2s), slow enough to still be moving fifteen seconds later.
const STARTUP_RAMP_MS = 5000;
// How long to wait with no bytes before saying so.
const SERVER_WAIT_MS = 2500;

// How much of the progress bar the download phase owns, from the sample's size.
// Both the transfer and the parse grow with size, but only the transfer also
// depends on the link, and on a slow one it dwarfs everything else: the 950 MB
// sample spends minutes downloading and would otherwise creep across a fixed
// 30% while reading "0%". Ramps from 15% of the bar at or below 5 MB to 60% at
// or above 250 MB.
export function downloadShareFor(size) {
  const MB = 1000 * 1000;
  if (!size || size <= 5 * MB) return 0.15;
  if (size >= 250 * MB) return 0.6;
  const t = (size - 5 * MB) / (245 * MB);
  return 0.15 + t * 0.45;
}

export const loadingMixin = {
  // True once any of the user's own files is merged in, which the header chip
  // flags: from the parsed data alone there is no telling a sample apart from
  // something the user dropped on top of it.
  get hasOwnLoadedFiles() {
    return this.loadedFiles.some((f) => !f.src);
  },
  // The `?url=` card's heading and its note on the URLs it will not fetch.
  get remoteRequestSummary() {
    const request = this.remoteRequest;
    if (!request) return '';
    const n = request.files.length;
    if (!n) return 'This link names no SBOM document that can be opened.';
    return `This link opens ${n} SBOM document${n === 1 ? '' : 's'} from ${request.hosts.join(', ')}:`;
  },
  get remoteRefusedSummary() {
    const n = this.remoteRequest?.refused.length || 0;
    if (!n) return '';
    return (
      `${n} URL${n === 1 ? '' : 's'} left out: only https:// URLs without credentials, ` +
      `at most ${REMOTE_MAX_FILES} documents.`
    );
  },
  // The header chip's tooltip: every loaded file, the user's own ones marked.
  get loadedFilesTooltip() {
    const names = this.loadedFiles.map((f) => {
      if (f.src) return f.name;
      if (f.url) return `${f.name} (from ${new URL(f.url).host})`;
      return `${f.name} (your file)`;
    });
    return `${names.join('\n')}\n\nClick to view the raw JSON-LD`;
  },

  // Bundled demo SBOMs — listed in samples/samples.json, loaded over fetch
  async loadSampleManifest() {
    try {
      const res = await fetch('samples/samples.json');
      if (res.ok) {
        this.samples = (await res.json()).filter((s) => !s.disabled);
        // Sizes come from the manifest (uncompressed totals) so the label
        // reflects the real download rather than a gzipped Content-Length.
        this.samples.forEach((s) => {
          if (s.size) s.sizeLabel = formatBytes(s.size);
        });
      }
    } catch {
      /* demos just won't show if the manifest is missing */
    }
  },
  // Startup: `?url=` documents wait on the landing screen for the user to open
  // them; otherwise a share link in the URL auto-loads its sample, then
  // _applyDeepLink restores the view/element once parsing completes.
  _maybeLoadFromUrl() {
    const request = parseRemoteRequest(location.search);
    if (request) {
      this.remoteRequest = request;
      return;
    }
    this._followShareHash();
  },
  // Fetches the `?url=` documents the user agreed to open. A link alone never
  // gets this far: fetching names the viewer's IP to every host in the list,
  // and the documents are as untrusted as any dropped file, so the landing
  // screen shows the hosts and waits for a click.
  async loadRemote() {
    const request = this.remoteRequest;
    if (!request || !request.files.length || this.loadingRemote) return;
    const label = request.hosts.join(', ');
    this.loadingRemote = true;
    this.remoteError = '';
    this.parseError = '';
    this._beginParseSession();
    this.progressPhase = 'Downloading…';
    this.progressDetail = label;
    this._downloadShare = downloadShareFor(0);
    this._startStartupRamp();
    downloadAbort = new AbortController();
    try {
      const loaded = await this._downloadFiles(
        request.files.map((f) => ({
          name: f.name,
          path: f.url,
          expectedSize: 0,
          remote: true
        })),
        (fraction, received, total) =>
          this._onDownloadProgress({ name: label }, fraction, received, total),
        downloadAbort.signal
      );
      this.remoteRequest = null;
      this.loadedFiles = loaded;
      this.loadedSampleId = null;
      this.rebuildFromLoadedFiles();
    } catch (err) {
      if (err && err.name === 'AbortError') return; // canceled: cancelParse reset the UI
      this._stopStartupRamp();
      this.parsing = false;
      this.progressEta = null;
      this.remoteError = err?.message || 'Download failed';
    } finally {
      this.loadingRemote = false;
    }
  },
  // Declines the `?url=` documents and drops them from the address bar, so a
  // reload does not ask again.
  dismissRemote() {
    this.remoteRequest = null;
    this.remoteError = '';
    history.replaceState(
      history.state,
      '',
      location.pathname + withoutRemoteUrls(location.search) + location.hash
    );
  },
  // Applies the current location.hash: loads its sample if needed, or restores
  // the spot when that sample is already open. Used on startup and when the
  // user pastes a saved URL into an already-open tab (hashchange, no reload).
  _followShareHash() {
    const link = parseShareHash(location.hash);
    if (!link) return;
    const sample = this.samples.find((s) => s.id === link.sample);
    if (!sample) return;
    if (this.loadingSample === sample.id) {
      this._pendingDeepLink = link;
      return;
    }
    if (this.dataLoaded && this.loadedSampleId === link.sample) {
      this._applyDeepLink(link);
      return;
    }
    this._pendingDeepLink = link;
    this.loadSample(sample);
  },
  async loadSample(sample) {
    this.loadingSample = sample.id;
    this.sampleError = '';
    this._beginParseSession(); // show the overlay during download too
    this.progressPhase = 'Downloading…';
    this.progressDetail = sample.sizeLabel ? `${sample.name} · ${sample.sizeLabel}` : sample.name;
    this._downloadShare = downloadShareFor(sample.size);
    this._startStartupRamp();
    downloadAbort = new AbortController();
    try {
      // The manifest size is the uncompressed total; use it as the download
      // denominator (see _readResponseWithProgress). Split evenly when a
      // sample has several files (per-file sizes aren't in the manifest).
      const expectedSize = sample.size ? sample.size / sample.files.length : 0;
      const loaded = await this._downloadFiles(
        sample.files.map((fname) => ({
          name: fname,
          path: `${sample.dir}/${fname}`,
          expectedSize
        })),
        (fraction, received, total) => this._onDownloadProgress(sample, fraction, received, total),
        downloadAbort.signal
      );
      this.loadedFiles = loaded; // replace: the drop zone starts empty
      this.loadedSampleId = sample.id; // pure sample content: the URL can link back to it
      this.rebuildFromLoadedFiles(); // existing merge + parse path (session continues)
      // dataLoaded flips in _applyParsedResult, once the parse has actually
      // succeeded; committing it here would tear down the landing screen and
      // strand a failed parse in an empty app shell.
    } catch (err) {
      if (err && err.name === 'AbortError') return; // canceled: cancelParse reset the UI
      this._stopStartupRamp();
      this.parsing = false;
      this.progressEta = null;
      this.sampleError = `Could not load ${sample.name}: ${err.message}`;
    } finally {
      this.loadingSample = null;
    }
  },

  // Eases the bar across the opening slice while the request is in flight. Real
  // download progress overtakes it as soon as bytes land — _setProgress only
  // ever moves the bar forward, so the two cannot fight — and the ramp stops on
  // its own once it reaches the floor.
  _startStartupRamp() {
    this._stopStartupRamp();
    const t0 = performance.now();
    const step = () => {
      if (!this.parsing) return this._stopStartupRamp();
      const elapsed = performance.now() - t0;
      // Approaches the floor without ever arriving, so the bar keeps easing for
      // as long as the answer takes instead of parking on a number.
      const v = STARTUP_FLOOR * (1 - Math.exp(-elapsed / STARTUP_RAMP_MS));
      if (v > this.progress) this.progress = v;
      // Nothing has been received yet and it has been a while: name the wait,
      // rather than leaving a stalled bar to imply the app is stuck. The first
      // byte replaces this with the download's own label.
      if (elapsed >= SERVER_WAIT_MS && !this._downloadStart) {
        this.progressPhase = 'Waiting for the server…';
      }
      this._startupRamp = requestAnimationFrame(step);
    };
    this._startupRamp = requestAnimationFrame(step);
  },

  _stopStartupRamp() {
    if (this._startupRamp) cancelAnimationFrame(this._startupRamp);
    this._startupRamp = null;
  },

  // Download progress, reported per chunk. The transferred byte count goes in
  // the detail line because it is the only part of a big download that visibly
  // moves: the download owns the first 30% of the bar, so a 950 MB sample sits
  // on "0%" for the first few seconds however fast the bytes arrive.
  //
  // The ETA comes from the measured byte rate rather than the bar's own rate.
  // Extrapolating the bar across phase boundaries mixes a network transfer with
  // synchronous parse work and reads far too low -- a load that then ran for
  // another minute was advertising "about 2s remaining" at the end of its
  // download.
  _onDownloadProgress(sample, fraction, received = 0, total = 0) {
    this._setProgress('download', fraction);
    if (!total) return;

    this.progressDetail = `${sample.name} · ${formatBytes(received)} of ${formatBytes(total)}`;

    // Rate averaged over the whole transfer, not a recent window. A window
    // seeded by the first chunks — which arrive out of the HTTP cache or a warm
    // edge far faster than the link sustains — starts the ETA far too low and
    // then makes it climb as it corrects. The cumulative average only ever
    // settles toward the real rate.
    const now = performance.now();
    if (!this._downloadStart) this._downloadStart = now;
    const elapsed = now - this._downloadStart;

    // Wait for enough of a sample to be worth showing: a figure that appears
    // instantly and then triples is worse than none at all.
    if (elapsed >= 1000 && received >= total * 0.01 && received < total) {
      const rate = (received * 1000) / elapsed; // bytes/second
      if (rate > 0) this.progressEta = (total - received) / rate;
    }
  },

  // Downloads a batch of sample files concurrently and returns them tagged, in
  // the order given. Serial fetches cost one round trip each, which the
  // multi-file samples (six for zephyr-experimental, three for linux) paid in
  // full before the parse could start. Samples list a handful of files at most,
  // so the requests all go out at once rather than through a pool.
  //
  // `onFraction` receives the batch's overall 0..1 progress. It is summed from
  // the per-file fractions because overlapping requests have no "file 2 of 3"
  // position to report. A rejected fetch rejects the batch, which is what every
  // caller already treats as a failed load.
  //
  // An entry with `remote` is a `?url=` document on another site: it is fetched
  // with REMOTE_FETCH_INIT, capped at REMOTE_MAX_BYTES, and tagged with `url`
  // rather than `src`, since it is not one of the bundled samples.
  async _downloadFiles(entries, onFraction, signal) {
    const fractions = new Array(entries.length).fill(0);
    const bytesIn = new Array(entries.length).fill(0);
    const bytesOf = new Array(entries.length).fill(0);
    const sum = (a) => a.reduce((x, y) => x + y, 0);
    const advance = (i, f, received = 0, total = 0) => {
      fractions[i] = f;
      bytesIn[i] = received;
      bytesOf[i] = total;
      onFraction(sum(fractions) / (entries.length || 1), sum(bytesIn), sum(bytesOf));
    };
    return Promise.all(
      entries.map(async ({ name, path, expectedSize, remote = false }, i) => {
        let res;
        try {
          res = await fetch(path, remote ? { ...REMOTE_FETCH_INIT, signal } : { signal });
        } catch (err) {
          if (!remote || (err && err.name === 'AbortError')) throw err;
          // A CORS refusal and a network failure look the same from here.
          throw new Error(
            `${name}: could not fetch it from ${new URL(path).host}. The site must be ` +
              'reachable and allow cross-origin requests (Access-Control-Allow-Origin).'
          );
        }
        if (!res.ok) throw new Error(`${name} (HTTP ${res.status})`);
        const result = await this._readResponseWithProgress(
          res,
          (f, received, total) => advance(i, f, received, total),
          expectedSize,
          remote ? REMOTE_MAX_BYTES : 0
        );
        const where = remote ? { url: path } : { src: path };
        return tagLoadedFile(
          typeof result === 'string'
            ? { name, text: result, ...where }
            : { name, blob: result, ...where, size: result.size }
        );
      })
    );
  },

  // Streams a fetch response, reporting this file's own 0..1 progress through
  // `onFraction` (the caller folds it into the overall download band).
  // Falls back to a plain read when the body/total size isn't available.
  // Returns a string for normal files, or the raw Blob for ones past
  // INLINE_TEXT_MAX; callers await it and branch on the type. Awaiting a Blob is
  // a no-op, so the two shapes unify at the call site.
  //
  // `expectedSize` is the file's uncompressed size (from the manifest). Prefer
  // it over Content-Length: hosts like GitHub Pages gzip large files, so
  // Content-Length is the *compressed* size (~72 MB for the 988 MB Yocto SBOM)
  // while the body reader yields decompressed bytes, which would peg the bar at
  // 100% after ~7% of the real download and then look stuck.
  //
  // A nonzero `maxBytes` caps the body: the read stops, and the load fails, as
  // soon as more has arrived. Content-Length is only a hint here (compressed,
  // or absent), so the count is of the bytes actually read.
  async _readResponseWithProgress(res, onFraction, expectedSize = 0, maxBytes = 0) {
    const total = expectedSize || Number(res.headers.get('Content-Length')) || 0;
    const tooLarge = () =>
      new Error(`${res.url || 'The document'} is larger than ${formatBytes(maxBytes)}`);
    if (maxBytes && total > maxBytes) throw tooLarge();
    if (!res.body || (!total && !maxBytes)) {
      const blob = await res.blob();
      if (maxBytes && blob.size > maxBytes) throw tooLarge();
      onFraction(1, blob.size, blob.size);
      return blob.size >= INLINE_TEXT_MAX ? blob : blob.text();
    }
    const reader = res.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (maxBytes && received > maxBytes) {
        reader.cancel().catch(() => {});
        throw tooLarge();
      }
      chunks.push(value);
      onFraction(total ? Math.min(1, received / total) : 0, received, total);
    }
    // A finished file is a finished file, whatever `total` predicted. Sample
    // sizes are split evenly across a multi-file sample, so a file smaller than
    // its share would otherwise leave the download band permanently short.
    onFraction(1, received, Math.max(total, received));
    const blob = new Blob(chunks);
    return blob.size >= INLINE_TEXT_MAX ? blob : blob.text();
  },

  // File handling — supports multiple files
  handleFileDrop(e) {
    e.target.closest?.('.drop-zone')?.classList.remove('drag-over');
    const files = [...(e.dataTransfer.files || [])];
    if (files.length) this.readFiles(files);
  },
  handleFileInput(e) {
    const files = [...(e.target.files || [])];
    if (files.length) this.readFiles(files);
    e.target.value = ''; // reset so same file can be re-added
  },
  // A share link replays a sample by id, so the URL is only honest while the
  // loaded set is exactly one sample's files. Recomputed after every add/remove
  // rather than latched, so dropping an extra file un-shares the session and
  // removing it again restores the link.
  _recomputeLoadedSampleId() {
    const srcs = this.loadedFiles.map((f) => f.src);
    // An empty document matches no sample: `[].every()` is true, so without the
    // length check a zero-file sample would claim it.
    this.loadedSampleId =
      srcs.length > 0 && srcs.every(Boolean)
        ? (this.samples.find(
            (s) =>
              s.files.length === srcs.length && s.files.every((f) => srcs.includes(`${s.dir}/${f}`))
          )?.id ?? null)
        : null;
  },
  readFiles(fileList) {
    this.loadedSampleId = null; // user files (even added to a sample) aren't linkable
    this._beginParseSession(); // show the overlay during file reads too
    this.progressPhase = 'Reading files…';
    this.progressDetail = this._fileSetLabel(fileList);
    const session = ++loadSession; // canceled: pending FileReader results are dropped
    const total = fileList.length;
    const loaded = new Array(total); // preserve input order
    const fileProgress = new Array(total).fill(0);
    let remaining = total;
    const finishOne = () => {
      if (session !== loadSession) return; // canceled while files were reading
      remaining--;
      if (remaining === 0) {
        loaded.forEach((f) => this.loadedFiles.push(f));
        this.rebuildFromLoadedFiles(); // session continues into the worker
        // dataLoaded flips in _applyParsedResult, once the parse succeeds.
      }
    };
    fileList.forEach((file, i) => {
      // Big enough that reading it here would stall the UI: keep the Blob and
      // let the worker do the read. No FileReader pass, so it contributes its
      // full weight to the bar at once (the real cost moves to the json phase).
      if (file.size >= INLINE_TEXT_MAX) {
        loaded[i] = tagLoadedFile({ name: file.name, blob: file, size: file.size });
        fileProgress[i] = 1;
        this._setProgress('download', fileProgress.reduce((a, b) => a + b, 0) / total);
        finishOne();
        return;
      }
      const reader = new FileReader();
      reader.onprogress = (ev) => {
        if (!ev.lengthComputable) return;
        fileProgress[i] = ev.loaded / ev.total;
        const sum = fileProgress.reduce((a, b) => a + b, 0);
        this._setProgress('download', sum / total);
      };
      reader.onload = (ev) => {
        // Store the raw text; JSON.parse happens in the worker so the main
        // thread never blocks on large files.
        loaded[i] = tagLoadedFile({ name: file.name, text: ev.target.result, size: file.size });
        fileProgress[i] = 1;
        finishOne();
      };
      reader.readAsText(file);
    });
  },
  // Swaps in a new loaded set (the Files dialog's add + remove result) and
  // re-parses. An empty set means everything was removed, which is the same
  // state as never having loaded anything.
  applyLoadedFiles(files) {
    this.loadedFiles = files;
    this._recomputeLoadedSampleId();
    if (files.length === 0) {
      this.dataLoaded = false;
      return;
    }
    // Keep the Raw view's selected file in range after a removal.
    if (this.rawActiveFile >= files.length) this.rawActiveFile = 0;
    this.rebuildFromLoadedFiles();
  },

  // Begins a load/parse session: shows the overlay and resets the progress
  // bar + ETA timer. Callers (loadSample/readFiles) start this before the
  // download phase so the bar covers download + parse; parseData only starts
  // it if a session isn't already running (e.g. removing a file re-parses
  // from cached text with no download).
  _beginParseSession() {
    this.parsing = true;
    this.parseError = '';
    this.progress = 0;
    this.progressPhase = '';
    this.progressEta = null;
    this.progressAnimateMs = 150; // snappy transitions for the frequent phases
    this.progressDetail = ''; // what is loading (file names + size), shown in the overlay
    this._progressMark = null; // last {t, p} used to measure the rate
    this._progressRate = null; // smoothed bar-fraction/second of recent progress
    this._downloadStart = null; // first-byte timestamp, for the transfer rate
    this._downloadShare = 0.3; // portion of the bar the download owns
    this._stopStartupRamp();
  },

  // One line naming what is being loaded, so the overlay says which files (and
  // how much data) a wait is for; a mis-click on a 1 GB sample is recognizable
  // before it completes. Long file lists elide past the second name.
  _fileSetLabel(files) {
    const names = (files || []).map((f) => f.name).filter(Boolean);
    const label =
      names.length > 2
        ? `${names.slice(0, 2).join(', ')} +${names.length - 2} more`
        : names.join(', ');
    const total = (files || []).reduce(
      (sum, f) => sum + (f.size || f.blob?.size || f.text?.length || 0),
      0
    );
    const size = formatBytes(total);
    return size && label ? `${label} · ${size}` : label;
  },

  // Abandons an in-flight load: supersedes the request id so a straggling
  // result is ignored, kills the worker mid-parse, aborts any sample download,
  // and drops pending file reads. A canceled first load returns to the landing
  // screen; canceling a re-parse keeps the already-open document (its model was
  // never touched), though the Files dialog's pending add/remove is kept too,
  // so the loaded-files list may not match the model until the next re-parse.
  cancelParse() {
    latestParseReqId = ++parseReqSeq;
    loadSession++;
    if (parserWorker) {
      parserWorker.terminate();
      parserWorker = null;
    }
    if (downloadAbort) {
      downloadAbort.abort();
      downloadAbort = null;
    }
    this.loadingSample = null;
    this._stopStartupRamp();
    this.parsing = false;
    this.progressEta = null;
    if (!this.dataLoaded) {
      this.loadedFiles = [];
      this.loadedSampleId = null;
    }
  },

  // Maps a phase + within-phase fraction (0..1) onto the overall bar and
  // updates the ETA. The estimate uses a smoothed *recent* progress rate, not
  // the average since the start: the phases move at very different speeds (a
  // streamed file's download is instant, then parsing crawls), so an
  // average-since-start ETA is anchored to the fast early phases and reads far
  // too low. A recent-rate estimate re-converges within a second or two.
  _setProgress(phase, value) {
    // The download's share of the bar scales with how much there is to fetch.
    // A fixed share cannot suit both ends: at 30% a 950 MB sample reads "0%"
    // for the first seconds of a transfer that dominates the whole load, while
    // a 30 KB sample would spend most of the bar on a download that is over
    // before it paints. The parse bands divide what is left, in their original
    // proportions.
    const dl = this._downloadShare ?? 0.3;
    const rest = (lo, hi) => [
      dl + (lo - 0.3) * ((0.99 - dl) / 0.69),
      dl + (hi - 0.3) * ((0.99 - dl) / 0.69)
    ];
    const bands = {
      download: [STARTUP_FLOOR, dl],
      json: rest(0.3, 0.5),
      graph: rest(0.5, 0.78),
      index: rest(0.78, 0.99)
    };
    const labels = {
      download: 'Downloading…',
      json: 'Reading JSON…',
      graph: 'Building graph…',
      index: 'Indexing relationships…'
    };
    const [lo, hi] = bands[phase] || [0, 1];
    const v = Math.max(0, Math.min(1, value));
    const overall = Math.min(0.99, lo + v * (hi - lo));
    // Progress only moves forward (phases can briefly overlap across files).
    if (overall >= this.progress) this.progress = overall;
    this.progressPhase = labels[phase] || '';

    const now = performance.now();
    const p = this.progress;
    const mark = this._progressMark;
    if (!mark) {
      this._progressMark = { t: now, p };
    } else if (p > mark.p && now - mark.t >= 50) {
      // Measure over >=50ms windows so bursts of near-instant updates can't
      // spike the rate; stalls fold in naturally (the window just grows).
      const inst = (p - mark.p) / ((now - mark.t) / 1000);
      this._progressRate =
        this._progressRate == null ? inst : this._progressRate * 0.6 + inst * 0.4;
      this._progressMark = { t: now, p };
    }
    // The download reports a real byte-rate ETA of its own (see
    // _onDownloadProgress); only the estimated parse phases fall back to
    // extrapolating the bar.
    if (phase === 'download') return;
    if (this._progressRate > 0 && p > 0.02 && p < 0.985) {
      this.progressEta = (1 - p) / this._progressRate;
    } else if (p >= 0.985) {
      this.progressEta = null;
    }
  },

  // Merge all loaded files and re-parse (off the main thread)
  rebuildFromLoadedFiles() {
    this.parseData(this.loadedFiles);
  },

  // Parse the loaded files, then apply the result. Normally this runs in
  // parser.worker.js so the UI never freezes on large SBOMs; a Blob is
  // structured-cloned by reference, so posting one into the worker costs
  // nothing. Only an SBOM at streaming scale (see parseInWorker) starts on the
  // main thread: its parsed model is what can genuinely be too big to clone
  // back out of the worker (postMessage OOMs), and a doomed worker attempt
  // would just parse the whole thing twice. If the worker's result still turns
  // out too big to post back, or the worker dies trying, the main-thread path
  // runs as the fallback.
  parseData(files) {
    const reqId = ++parseReqSeq;
    latestParseReqId = reqId;
    if (!this.parsing) {
      this._beginParseSession(); // re-parse path (no download)
      this.progressDetail = this._fileSetLabel(files);
    }

    if (!parseInWorker(files)) {
      this._parseOnMainThread(files, reqId);
      return;
    }

    const worker = getParserWorker();
    worker.onmessage = (event) => {
      const msg = event.data || {};
      if (msg.id !== latestParseReqId) return; // a newer load superseded this one

      if (msg.type === 'progress') {
        this._setProgress(msg.phase, msg.value);
        return;
      }

      // type === 'done'
      if (!msg.ok && msg.tooBig) {
        // Parsed fine, but the model couldn't be cloned across the worker
        // boundary: re-parse here. The bar only ever moves forward, so the
        // repeated phases don't visibly rewind it.
        this._parseOnMainThread(files, reqId);
        return;
      }

      this._stopStartupRamp();
      this.parsing = false;
      this.progress = 1;
      this.progressEta = null;

      if (!msg.ok) {
        this._onParseError(msg.error);
        return;
      }

      this._applyParsedResult(msg.parsed, msg.indexes);
    };

    worker.onerror = (err) => {
      if (latestParseReqId !== reqId) return;
      // A crashed worker (typically OOM posting a huge result, but also a
      // worker script that failed to load) still leaves the main-thread path,
      // which either succeeds or surfaces the real parse error.
      console.warn('Parser worker failed, retrying on the main thread:', err && err.message);
      worker.terminate();
      parserWorker = null;
      this._parseOnMainThread(files, reqId);
    };

    worker.postMessage({
      id: reqId,
      files: files.map((f) => ({ name: f.name, text: f.text, blob: f.blob }))
    });
  },

  // Parse on the main thread (see parseData). Used for streaming-scale SBOMs
  // whose result can't be cloned out of the worker, and as the fallback when
  // the worker's attempt failed. The streaming (json) phase yields
  // periodically so the progress bar animates from real byte progress. The graph
  // and index phases each run as one synchronous block that would freeze the
  // bar, so instead of reporting their (unpaintable) fractions we hand the bar a
  // compositor-driven sweep toward the phase's end over roughly its expected
  // duration, started just before the block via onPhase. A brief stall on those
  // is the accepted cost of loading a multi-hundred-MB SBOM without a worker.
  async _parseOnMainThread(files, reqId) {
    // nextPaint waits for a committed, painted frame, so the progress bar's
    // transform transition is handed to the compositor before the next
    // synchronous phase blocks the main thread; it gives up on the frame in a
    // hidden tab, which never paints and would otherwise strand the parse there.
    await nextPaint(); // let the overlay paint before any blocking work
    try {
      const { parseFiles } = await import('../parser/parse-files.js');
      const { parsed, indexes } = await parseFiles(
        files,
        // Only the streaming (json) phase reports fractions; its yields let them
        // paint. Graph/index fractions can't paint (the thread is blocked), so
        // the sweep set up in onPhase drives the bar instead. A superseded
        // request (a newer load, or Cancel) throws to unwind the parse at its
        // next progress tick; the catch below sees the stale reqId and returns.
        (phase, value) => {
          if (reqId !== latestParseReqId) throw new Error('canceled');
          if (phase === 'json') this._setProgress(phase, value);
        },
        (phase, count) => this._beginParsePhaseSweep(phase, count)
      );
      if (reqId !== latestParseReqId) return; // superseded

      // Applying the result and Alpine's first dashboard render is itself a
      // synchronous block (hundreds of ms to a couple of seconds on a huge
      // SBOM). Sweep the bar across the reserved tail (0.90 → 0.99) while it
      // runs, and only complete + hide the overlay once that render has painted
      // (nextTick) so the bar never freezes at 99%.
      this.progressPhase = 'Finalizing…';
      this.progressEta = null;
      this.progressAnimateMs = this._estParsePhaseMs('finalize', parsed?.elementMap?.size || 0);
      this.progress = 0.99;
      await nextPaint(); // commit the tail sweep before the render blocks
      this._applyParsedResult(parsed, indexes);
      this.$nextTick(() => {
        this.progressAnimateMs = 150;
        this.progress = 1;
        this._stopStartupRamp();
        this.parsing = false;
      });
    } catch (err) {
      if (reqId !== latestParseReqId) return;
      this._stopStartupRamp();
      this.parsing = false;
      this.progressEta = null;
      this._onParseError(err && err.message ? err.message : String(err));
    }
  },

  // Rough per-phase duration estimate (ms) from item count, used only to size
  // the bar's sweep. Overshooting parks the bar near the phase end with the
  // sheen still moving; undershooting completes early and snaps forward.
  _estParsePhaseMs(phase, count) {
    const perItem = phase === 'graph' ? 0.0024 : phase === 'index' ? 0.003 : 0.0013;
    return Math.min(15000, Math.max(500, Math.round(count * perItem)));
  },

  // Sets the progress bar sweeping toward a phase's end over roughly how long
  // that phase will block, then yields once so the transition starts painting
  // before the synchronous work begins.
  async _beginParsePhaseSweep(phase, count) {
    const spec =
      phase === 'graph'
        ? { target: 0.75, label: 'Building graph…' }
        : { target: 0.9, label: 'Indexing relationships…' };
    const estMs = this._estParsePhaseMs(phase, count);
    this.progressPhase = spec.label;
    this.progressEta = estMs / 1000;
    this.progressAnimateMs = estMs;
    this.progress = spec.target;
    await nextPaint(); // start the transition before the block monopolizes the thread
  },

  // A failed first load keeps the user on the landing screen, which renders
  // parseError persistently next to the drop zone; the files are dropped so the
  // retry starts clean (they'd fail identically on the next merge otherwise).
  // A failure while a document is already open (re-parse after add/remove)
  // keeps that document on screen and falls back to a toast.
  _onParseError(error) {
    this.parseError = error || 'Failed to parse SBOM';
    console.error('SBOM parse failed:', this.parseError);
    if (!this.dataLoaded) {
      this.loadedFiles = [];
      this.loadedSampleId = null;
      return;
    }
    this.toastMsg = 'Error parsing SBOM: ' + this.parseError;
    setTimeout(() => (this.toastMsg = ''), 5000);
  },

  // Applies a freshly parsed model + indexes to component state and resets all
  // the per-SBOM view state. Shared by the worker and main-thread parse paths.
  _applyParsedResult(parsed, indexes) {
    Object.assign(this, markPayloadRaw(parsed));
    Object.assign(this, markPayloadRaw(indexes));
    // Only now is there a document to show: flipping this earlier (during
    // download or parse) would commit the app shell before knowing the parse
    // succeeds, leaving a failed load stranded in an empty app.
    this.dataLoaded = true;

    {
      // Fresh data: show vulnerabilities + their VEX edges by default only for a
      // small VEX set, otherwise keep them off. Reset deterministically per load.
      const showVex =
        this.vexRelationships.length > 0 && this.vexRelationships.length < VEX_AUTO_SHOW_MAX;
      this.graphFilters.forEach((f) => {
        if (VEX_FILTER_KEYS.has(f.key)) f.active = showVex;
      });
      // Fresh data: re-enable every lifecycle scope so a previous SBOM's
      // narrowed-to-runtime view doesn't silently hide edges in the new one.
      this.scopeFilters.forEach((f) => (f.active = true));
      this.relationshipScopeFilter = 'all';

      this.views.find((v) => v.id === 'packages').count = this.plainPackages.length;
      this.views.find((v) => v.id === 'ai').count = this.aiPackages.length;
      this.views.find((v) => v.id === 'dataset').count = this.datasetPackages.length;
      this.views.find((v) => v.id === 'files').count = this.files.length;
      this.views.find((v) => v.id === 'hardware').count = this.hardware.length;
      this.views.find((v) => v.id === 'supplychain').count = this.supplyChain.length;
      this.views.find((v) => v.id === 'requirements').count = this.requirements.length;
      this.views.find((v) => v.id === 'licenses').count = this.licenses.length;
      this.views.find((v) => v.id === 'security').count = this.vulnerabilities.length;
      this.views.find((v) => v.id === 'configs').count = this.buildConfigs.length;
      this.views.find((v) => v.id === 'build').count = this.builds.length;
      this.views.find((v) => v.id === 'agents').count = this.agents.length;
      this.views.find((v) => v.id === 'remediation').count = this.remediationFindings.length;
      this.requirementSearch = '';
      this.requirementKindFilter = 'Requirement';
      this.requirementStatusFilter = '';
      this.requirementAdequacyFilter = '';
      this.requirementSpecFilter = '';
      this.collapsedReqs = {};
      // Prefer Decomposition when the SBOM has tracedToDetail hierarchy.
      this.requirementLayout = this.hasSafetyDecomposition ? 'tree' : 'list';
      this.safetyViewMode = 'requirements';
      this.coverageKind = 'verification';
      this.coverageSearch = '';
      this.coverageGapsOnly = false;
      this.coverageHideEmptyCols = false;
      this.coverageHover = null;
      this._resetCoverageMemos?.();
      this.remediationCategoryFilter = '';
      this.remediationSeverityFilter = '';
      this.expandedClusters = new Set(); // fresh data: start fully collapsed
      this.graphNavTrail = [];
      this.graphSelectedNodeId = null;
      this.graphPreviewNodeId = null;
      this._resetGraphHeat(); // drop a heat lens the new SBOM can't honour
      this.cveDetails = {}; // drop cached CVE fetches from the previous SBOM
      this.resetOnlineSync(); // drop OSV online findings from the previous SBOM
      // If the CVE affected-files bundle is already loaded, link this SBOM's CVEs
      // to its files right away (resetOnlineSync cleared the previous edges).
      if (this.cveAffectedBundleStatus === 'done') this._rebuildAffectedFileLinks();
      this.impactFocus = null; // drop any Impact-tab focus from the previous SBOM
      this.impactSearch = '';
      this._impactHookOpenId = null;
      this._resetListMemos(); // invalidate the build + vulnerability sort memos for new data
      this._resetSearchMemos(); // and the global-search corpus / results memos
      this._resetImpactMemos(); // and the impact ranking / blast-radius caches
      this._resetCompatMemos(); // and the license compatibility report / matrix
      this._resetSecurityScopeMemo(); // and the security scope walk
      // Drop the previous SBOM's compatibility choices: its outbound license and
      // scoped package mean nothing here.
      this.compatOutbound = '';
      this.compatOutboundTouched = false;
      this.compatScope = '';
      this.compatEdgeFilter = 'all';
      this.compatStatusFilter = '';
      this.licenseViewMode = 'inventory';
      // Same for the Security view's scope: it names an element of the SBOM
      // that was just replaced.
      this.securityScope = '';
      this.securityScopeReach = 'compiled';
      this.securityScopeSearch = '';
      // Fresh data: reset the streaming cursors so every list view streams its
      // (new) content on next visit, and kick the one currently shown.
      this._resetStreaming();

      // A share link's target can only be applied now that the data exists.
      if (this._pendingDeepLink) {
        const link = this._pendingDeepLink;
        this._pendingDeepLink = null;
        this.$nextTick(() => this._applyDeepLink(link));
      }

      // Re-render D3 views if currently active (they don't auto-update from
      // Alpine reactivity).
      this.$nextTick(() => {
        if (this.currentView === 'graph') this.renderGraph();
      });
    }
  }
};
