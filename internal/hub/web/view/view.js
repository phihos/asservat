// The viewer page: it finds the file and hands it to its viewer. A file of
// its own, so that the page can tell the browser to run no script from its markup.
import {$, esc, capture, file, address, headers, notice, onMoment, signIn} from '/view/common.js';

$('name').textContent = file.split('/').pop();
$('download').href = address;
document.title = file.split('/').pop() + ' – Asservat';

// Every table that a viewer draws has a name for a screen reader: the
// heading it stands under, else the tab that is open, else the file. The
// viewers draw their tables at many moments, also into a view that is not
// open yet, so a table is named when it comes into sight: then the open tab is its own.
function nameTables() {
  for (const table of document.querySelectorAll('#root table:not([aria-label]):not([aria-labelledby])')) {
    if (!table.offsetParent) continue;
    let heading = null;
    for (let at = table; at && at.id !== 'root' && !heading; at = at.parentElement) {
      for (let before = at.previousElementSibling; before && !heading; before = before.previousElementSibling) {
        if (/^H[1-6]$/.test(before.tagName)) heading = before;
      }
    }
    const tab = document.querySelector('#root [data-tab].on, #root [data-stat].on');
    table.setAttribute('aria-label', (heading?.textContent || tab?.textContent || $('name').textContent).trim());
  }
}
// A view that scrolls is scrolled with the keys as well: one that holds
// nothing to go to, as a page of text, can be gone to itself.
function reachViews() {
  for (const view of document.querySelectorAll('#root .tab:not([tabindex])')) view.tabIndex = 0;
}
new MutationObserver(() => { nameTables(); reachViews(); }).observe($('root'), {childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'class']});
// Where the keyboard stands in a pane that scrolls is seen. The pane's own
// ring lies under its rows and its heading, which left one or two of its
// sides: one is laid over the pane, and follows it when its size changes.
const ring = document.body.appendChild(Object.assign(document.createElement('div'), {id: 'ring', hidden: true}));
let ringed = null;
function placeRing() {
  const at = ringed?.getBoundingClientRect();
  ring.hidden = !at?.width;
  if (!ring.hidden) Object.assign(ring.style, {left: at.left + 'px', top: at.top + 'px', width: at.width + 'px', height: at.height + 'px'});
}
const paneSized = new ResizeObserver(placeRing);
function ringAt(pane) {
  paneSized.disconnect();
  ringed = pane;
  if (pane) paneSized.observe(pane);
  placeRing();
}
// With the keyboard only: a pane that is clicked into shows where it is by what is selected in it.
document.addEventListener('focusin', e => ringAt(e.target.matches?.('#root [tabindex="0"]:focus-visible') ? e.target : null));
document.addEventListener('focusout', () => ringAt(null));
addEventListener('resize', placeRing);

async function open() {
  if (!capture || !file) return notice('No file was specified.');
  const res = await fetch(`/api/captures/${capture}`, {headers}).catch(() => null);
  if (!res) return notice('Cannot reach the hub.', true);
  if (res.status === 401) return notice(signIn);
  // Not every refusal means that it is gone: a gateway answers for a hub that restarts.
  if (res.status >= 500) return notice(`The hub is not answering right now (${res.status}). It may be restarting; reload in a moment.`, true);
  if (!res.ok) return notice('This capture no longer exists, or is not yours to see.');
  const c = await res.json(), artifact = c.artifacts.find(a => a.name === file);
  $('number').textContent = String(c.number).padStart(4, '0'); $('number').title = `Go to capture ${c.number}`; $('number').href = `/#capture=${encodeURIComponent(c.id)}`; $('number').hidden = false;
  document.title = `${$('number').textContent} ${$('name').textContent} – Asservat`;
  $('origin').textContent = `pod ${file.split('/')[0]} · ${c.workload} in ${c.namespace} on ${c.cluster}`;
  if (!artifact) return notice('This file no longer exists.');
  if (!artifact.viewer) return notice('This file has no viewer. Download it instead.');
  otherFiles(c);
  sameMoment(c);
  const style = document.createElement('link');
  style.rel = 'stylesheet'; style.href = `/view/${artifact.viewer}.css`;
  document.head.append(style);
  const viewer = await import(`/view/${artifact.viewer}.js`);
  await viewer.default($('root'), {capture: c, artifact});
}
// The file's name becomes the choice among the capture's files that have a
// viewer, so that the way to another one does not lead back over the list.
// A core's description opens with its core and is not listed.
function otherFiles(c) {
  const shown = c.artifacts.filter(a => a.viewer && !a.name.endsWith('.analysis.json'));
  if (shown.length < 2) return;
  const pods = new Set(shown.map(a => a.name.split('/')[0]));
  $('files').innerHTML = shown.map(a => {
    const [pod, name] = a.name.split('/');
    return `<option value="${esc(a.name)}"${a.name === file ? ' selected' : ''}>${esc(name)}${pods.size > 1 ? ' · ' + esc(pod) : ''}</option>`;
  }).join('');
  $('files').onchange = () => { location.href = `/view?capture=${capture}&file=${encodeURIComponent($('files').value)}`; };
  // The heading stays for who does not see the page; the list of files takes its place for who does.
  $('name').classList.add('unseen'); $('files').hidden = false;
}
// The capture's other files that know when things happened, this pod's
// first. They are offered once the viewer tells the moment of a selection.
function sameMoment(c) {
  const pod = file.split('/')[0];
  const timed = c.artifacts.filter(a => a.name !== file && (a.recording === 'logs' || a.viewer === 'strace' || a.viewer === 'pcap'))
    .sort((a, b) => (b.name.startsWith(pod + '/') - a.name.startsWith(pod + '/')) || a.name.localeCompare(b.name));
  let at = null;
  $('moment').innerHTML = '<option value="">Jump to the same moment in …</option>' + timed.map(a => {
    const [where, name] = a.name.split('/');
    return `<option value="${esc(a.name)}">${esc(name)}${where === pod ? '' : ' of ' + esc(where)}</option>`;
  }).join('');
  onMoment(seconds => { at = seconds; $('moment').hidden = seconds === null || !timed.length; });
  $('moment').onchange = () => {
    if ($('moment').value) location.href = `/view?capture=${capture}&file=${encodeURIComponent($('moment').value)}#at=${at}`;
  };
}
$('copy').onclick = async () => {
  // Without the clipboard, the address bar holds the same link.
  try { await navigator.clipboard.writeText(location.href); $('copy').textContent = 'Copied'; } catch { $('copy').textContent = 'Copy it from the address bar'; }
};
open().catch(err => notice(err.message, true));
