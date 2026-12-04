// What every viewer shares: the file it shows, how to fetch it, and a list
// that only draws the rows in sight.
export const $ = id => document.getElementById(id);
export const esc = s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const query = new URLSearchParams(location.search);
// A capture is named by its ID and by nothing else: the name goes into the
// addresses that the viewers fetch, and a link that puts a path there could
// have a viewer take a recorded file for the capture itself.
const named = query.get('capture') || '';
export const capture = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(named) ? named : '', file = query.get('file') || '';
export const filePath = file.split('/').map(encodeURIComponent).join('/');
export const address = `/api/captures/${capture}/artifacts/${filePath}`;
// A token typed into the console lives in this tab; a single sign-on session is a cookie.
const token = sessionStorage.getItem('token');
export const headers = token ? {Authorization: 'Bearer ' + token} : {};

// notice replaces the viewer with a message, show brings the viewer back.
export function notice(text, retry) {
  $('root').hidden = true; $('notice').hidden = false; $('notice').classList.remove('opening');
  $('notice').innerHTML = esc(text) + (retry ? '<br><button id="retry">Open again</button>' : '');
  if (retry) $('retry').onclick = () => location.reload();
}
export function show() { $('notice').hidden = true; $('root').hidden = false; }

// Capture links use decimal Unix seconds. Compare integer nanoseconds so that
// adjacent events in logs and packet captures keep their recorded order.
const billion = 1000000000n;
export function timeNanos(seconds, fraction = '') {
  return BigInt(seconds) * billion + BigInt(fraction.slice(0, 9).padEnd(9, '0'));
}
export function timestampNanos(time) {
  const ms = Date.parse(time);
  if (!Number.isFinite(ms)) return null;
  return timeNanos(Math.floor(ms / 1000), /\.(\d+)/.exec(time)?.[1]);
}
export function epochNanos(text) {
  if (!text || !Number.isFinite(Number(text))) return null;
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(text);
  if (m) {
    const n = timeNanos(m[2], m[3]);
    return m[1] ? -n : n;
  }
  // Earlier links could spell small numbers in exponential notation.
  const scaled = Number(text) * 1e9;
  return Number.isFinite(scaled) ? BigInt(Math.round(scaled)) : null;
}
export function epochSeconds(nanos) {
  const n = nanos < 0n ? -nanos : nanos;
  const fraction = String(n % billion).padStart(9, '0').replace(/0+$/, '');
  return (nanos < 0n ? '-' : '') + String(n / billion) + (fraction ? '.' + fraction : '');
}

// After "#", a viewer's address names the spot it shows, so that a copied
// link leads to the same packet, line or call.
export const spot = {
  read: () => Object.fromEntries(new URLSearchParams(location.hash.slice(1))),
  // Log and trace links name a one-based row, or the first row at or
  // after a moment. A moment after the recording leads to the last row.
  row(key, rows, nanosOf) {
    const named = spot.read(), number = Number(named[key]);
    if (Number.isInteger(number) && number >= 1 && number <= rows.length) return number - 1;
    const at = epochNanos(named.at);
    if (at === null) return -1;
    const i = rows.findIndex(row => {
      const n = nanosOf(row);
      return n !== null && n >= at;
    });
    return i < 0 ? rows.length - 1 : i;
  },
  write(values) {
    const named = new URLSearchParams();
    for (const [key, value] of Object.entries(values)) if (value !== '' && value !== null && value !== undefined) named.set(key, value);
    history.replaceState(null, '', location.pathname + location.search + (named.size ? '#' + named : ''));
  },
};

// A viewer tells the moment of what is selected, in seconds since 1970, or
// null. The page then offers the capture's other files at that moment; a
// viewer that is opened with "at" in its address shows what happened then.
let told = () => {};
export const onMoment = listener => { told = listener; };
export const moment = nanos => told(nanos === null ? null : epochSeconds(nanos));

// signIn is what a viewer says whose session has ended, or that never had one.
export const signIn = 'Your session has ended, or you are not signed in. Sign in to the console, then open the file again.';

// openView has the hub open the file with its tool and calls opened with
// the view's ID. The hub keeps the file open as long as this stream lasts.
export function openView(opened, query = '') {
  const views = `/api/captures/${capture}/views/${filePath}${query}`, stream = new EventSource(views);
  // Leaving the viewer releases its tool even when the browser caches the document.
  // Back reopens the file at the location named in its URL.
  addEventListener('pagehide', e => {
    if (stream.readyState === EventSource.CLOSED) return;
    stream.close();
    if (e.persisted) addEventListener('pageshow', () => location.reload(), {once: true});
  }, {once: true});
  let view = null;
  stream.onmessage = async e => {
    view = e.data;
    try {
      await opened(view);
    } catch (err) {
      stream.close();
      // A viewer may already have explained that its view expired.
      if ($('notice').hidden || $('notice').classList.contains('opening')) {
        notice('Could not read the open view.' + (err.message ? ' ' + err.message : ''), true);
      }
    }
  };
  stream.onerror = async () => {
    stream.close();
    if (view) return notice('This view has closed. Open the file again to continue.', true);
    // The stream gives no reason; asking again without it does, unless it works this time. Asked as the
    // stream asks, with the browser's session and no header of its own, so that the answer is the stream's.
    const again = new AbortController(), res = await fetch(views, {signal: again.signal}).catch(() => null);
    const reason = res && !res.ok ? (await res.json().catch(() => null))?.error : '';
    again.abort();
    // The session has ended, as a single sign-on session does after its time: the file is as it was.
    if (res?.status === 401) return notice(signIn);
    // A file that is not what its name says stays so: trying again is not offered, the download is in the bar.
    const itself = res?.status === 422;
    notice('The hub could not open this file' + (reason ? ': ' + reason : '') + '.' + (itself ? ' Download it to look at it with your own tools.' : ''), !itself);
  };
}

// The browser holds a text file and an index of its lines in memory, so a
// text viewer reads at most this much and says so when a file is longer.
const textLimit = 64 << 20;
export async function loadText(from = address) {
  const res = await fetch(from, {headers});
  if (!res.ok) throw Object.assign(new Error('Could not read the file.'), {status: res.status});
  return textPreview(res.body, textLimit);
}

export async function textPreview(body, limit) {
  const reader = body.getReader(), parts = [];
  let size = 0, truncated = false;
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    const remaining = limit - size;
    if (value.length > remaining) {
      parts.push(value.slice(0, remaining));
      truncated = true;
      await reader.cancel();
      break;
    }
    parts.push(value);
    size += value.length;
  }
  return {text: await new Blob(parts).text(), truncated};
}
export const truncatedNote = 'This file is larger than the viewer loads (64 MiB), so only its beginning is shown. Download it to see the rest.';

// virtual draws the rows of a long list that are in sight. The element
// scrolls; row(i, top) draws row i at the given pixel position.
export function virtual(scroller, rows, rowHeight, row) {
  let count = 0;
  // Browsers clamp very tall CSS boxes. Map the available scroll travel to
  // the full recording, keeping each visible row at its normal height.
  const scale = () => {
    const travel = scroller.scrollHeight - scroller.clientHeight;
    if (travel <= 0) return 1;
    const head = rows.previousElementSibling?.offsetHeight || 0;
    return Math.max(1, (count * rowHeight + head - scroller.clientHeight) / travel);
  };
  const draw = () => {
    // Before the viewer stylesheet arrives, the container can be as tall as the whole file.
    const height = Math.min(scroller.clientHeight, window.innerHeight);
    const scroll = scroller.scrollTop, offset = Math.round(scroll * (scale() - 1));
    const from = Math.max(0, Math.floor((scroll + offset) / rowHeight) - 10), to = Math.min(count, from + Math.ceil(height / rowHeight) + 20);
    let html = '';
    for (let i = from; i < to; i++) html += row(i, i * rowHeight - offset);
    rows.innerHTML = html;
  };
  scroller.addEventListener('scroll', draw);
  new ResizeObserver(draw).observe(scroller);
  return {
    draw,
    count(n) { count = n; rows.style.height = n * rowHeight + 'px'; draw(); },
    // reveal scrolls as little as needed to bring row i into sight, below a sticky head of the given height.
    reveal(i, head = 0) {
      const top = i * rowHeight, room = scroller.clientHeight - head;
      const ratio = scale(), scroll = scroller.scrollTop * ratio;
      if (top < scroll) scroller.scrollTop = Math.floor(top / ratio);
      else if (top + rowHeight > scroll + room) scroller.scrollTop = Math.ceil((top + rowHeight - room) / ratio);
    },
  };
}
