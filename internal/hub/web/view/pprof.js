// A profile is shown by pprof itself: the hub holds the pages of pprof's web
// interface for the open file, and this page frames them. Against a base,
// another profile of the same kind, pprof shows what changed.
import {$, capture, file, headers, openView, show, spot} from './common.js';

const markup = `
  <div id="compare" class="narrow">
    <label>Compare with <select id="base"><option value="">nothing (show this profile only)</option></select></label>
    <button id="olderProfiles" type="button" hidden>Load older captures</button>
    <span id="comparing" role="status"></span>
    <span class="hint" title="pprof draws each box as wide as its share, so a small box cannot fit its name">Hover over a box for its full name and share · click it to see its callers and callees at full width</span>
  </div>
  <iframe id="pprof" title="pprof"></iframe>
`;

export default async function (root, {capture: mine}) {
  root.innerHTML = markup;
  const base = spot.read().base || '';
  const select = $('base'), older = $('olderProfiles'), status = $('comparing');
  const name = file.split('/').pop(), pageSize = 50;
  const linked = base ? new Option(base, base, true, true) : null;
  if (linked) select.add(linked);
  // PostgreSQL returns newest first. Insert each workload match before the
  // other workloads, retaining page order within both groups.
  let firstOther = null, last = null;
  async function loadBases() {
    older.disabled = true;
    try {
      const query = new URLSearchParams({limit: pageSize});
      if (last) {
        query.set('before', last.createdAt);
        query.set('beforeNumber', last.number);
      }
      const res = await fetch('/api/captures?' + query, {headers});
      if (!res.ok) throw new Error();
      const page = await res.json();
      for (const c of page) {
        const same = c.cluster === mine.cluster && c.namespace === mine.namespace && c.workload === mine.workload;
        for (const a of c.artifacts) {
          if (a.viewer !== 'pprof' || a.name.split('/').pop() !== name || (c.id === capture && a.name === file)) continue;
          const value = c.id + '/' + a.name, label = c.createdAt.slice(0, 19).replace('T', ' ') + ' UTC · ' + c.workload + ' · pod ' + a.name.split('/')[0];
          const option = new Option(label, value);
          if (value === base) linked.remove();
          select.add(option, same ? firstOther : null);
          if (!same && !firstOther) firstOther = option;
          if (value === base) select.value = base;
        }
      }
      last = page.at(-1);
      older.hidden = page.length < pageSize;
      older.textContent = 'Load older captures';
      status.textContent = base ? 'Showing this profile minus the selected one. Positive values mean the workload does more of that now.'
        : select.options.length > 1 ? '' : older.hidden ? `No other ${name} in your captures to compare with.` : `No other ${name} in the captures loaded so far.`;
    } catch {
      status.textContent = 'Could not load comparison profiles.';
      older.textContent = 'Retry comparison list';
      older.hidden = false;
    } finally {
      older.disabled = false;
    }
  }
  older.onclick = loadBases;
  select.onchange = () => { spot.write({base: select.value}); location.reload(); };
  openView(id => { $('pprof').src = `/api/views/${id}/pages/`; show(); }, base ? '?base=' + encodeURIComponent(base) : '');
  await loadBases();
}
