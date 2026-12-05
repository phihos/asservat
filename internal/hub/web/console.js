// The console: everything the page at / does. It is a file of its own so
// that the page can tell the browser to run no script from its markup.
const $ = id => document.getElementById(id);
let me = null;
// sessionEnded says that a request was refused for want of a session that had been there, until someone signs in again.
let sessionEnded = false;
const token = () => sessionStorage.getItem('token') || '';
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));

const unreachable = 'The hub cannot be reached. Check your connection; the page follows again when it is back.';
async function call(method, path, body) {
  // Without a token the browser's single sign-on session applies.
  let res, text;
  try {
    res = await fetch(path, {method, headers: {...(token() ? {Authorization: 'Bearer ' + token()} : {}), ...(body ? {'Content-Type': 'application/json'} : {})}, body: body ? JSON.stringify(body) : undefined});
    text = await res.text();
  } catch {
    // The browser's own words for this differ and say little ("Failed to fetch").
    lost();
    throw new Error(me ? unreachable : 'The hub cannot be reached. Check your connection and try again.');
  }
  // What is no JSON is not the hub's answer but that of something before it, as a gateway's page while the hub restarts.
  let data = null, foreign = false;
  try { data = text ? JSON.parse(text) : null; } catch { foreign = true; }
  if (res.status === 401 && (me || sessionEnded)) {
    // The session has ended, as a single sign-on session does after its time: back to signing in, which says so.
    // Requests that were under way together all end here, each with the same word.
    if (sessionEnded) throw new Error('Your session has ended.');
    sessionEnded = true;
    me = null;
    // Nobody is signed in to follow the hub: the stream ends, and what was said of a lost connection with it.
    events?.close(); found();
    $('login').hidden = false; $('app').hidden = true; $('nav').hidden = $('newButton').hidden = $('signout').hidden = true;
    $('loginProblem').textContent = 'Your session has ended. Sign in again.';
    $('sso').hidden = !(await fetch('/api/login').then(r => r.json()).catch(() => ({}))).oidc;
    throw new Error('Your session has ended.');
  }
  if (!res.ok) {
    const message = data?.error || ([502, 503, 504].includes(res.status) ? `The hub is not answering right now (${res.status}). It may be restarting; try again in a moment.` : `${res.status} ${res.statusText}`.trim());
    throw Object.assign(new Error(message), {status: res.status});
  }
  if (foreign) throw new Error('The answer did not come from the hub: something between it and your browser answered instead.');
  return data;
}
// A failure is shown where it happened: every action names the element for
// its message, next to what the user just used.
// The buttons whose action still runs. On a slow line a button is pressed
// again before the hub has answered, and a second request makes a second
// capture, or shares what the first one shared and takes it back: such a
// button is not pressed again, and shows that it is at work.
// A button of a list is known by what it does and to what, not by itself:
// the lists are written anew while its request runs, with every change that
// the hub tells of, and another button stands in its place then.
const atWork = new Set();
const workOf = button => button.dataset.id ? `${button.dataset.path || ''} ${button.dataset.act || ''} ${button.dataset.id}` : button;
// showAtWork marks the buttons at work again where they were written anew.
const showAtWork = () => {
  for (const b of document.querySelectorAll('button[data-id]')) {
    if (atWork.has(workOf(b))) b.setAttribute('aria-busy', 'true'); else b.removeAttribute('aria-busy');
  }
};
// Only while something is at work is there anything to mark.
new MutationObserver(() => { if (atWork.size) showAtWork(); }).observe(document.documentElement, {childList: true, subtree: true});
const guard = (f, at = 'error') => async e => {
  // Only a form's own submit is replaced; a click on a link, such as a file to download, takes its course.
  if (e?.type === 'submit') e.preventDefault();
  const button = e?.submitter || e?.target?.closest?.('button'), work = button && workOf(button);
  if (work && atWork.has(work)) return;
  if (work) { atWork.add(work); button.setAttribute('aria-busy', 'true'); }
  $(at).textContent = '';
  try { await f(e); } catch (err) {
    $(at).textContent = err.message; $(at).scrollIntoView({block: 'nearest', behavior: 'smooth'});
    if (err.field) $(err.field).focus();
  } finally {
    if (work) { atWork.delete(work); button.removeAttribute('aria-busy'); showAtWork(); }
  }
};

// On a slow line the page would stand empty for seconds without a word: it
// says that it loads, in its markup, so that it does before this script is
// there, and its style shows that only after a moment, so that a quick
// start shows nothing. Here it is taken away, and put back for a start anew.
async function start(submittingToken = false) {
  $('loading').hidden = false;
  try { await begin(submittingToken); } finally { $('loading').hidden = true; }
}
// atForm says what loading the form of a new capture could not get where the form is: it is no matter of the
// page that is shown, and does not end what else is loaded with it. A session that ended is one, and goes on.
const atForm = loading => loading.catch(err => { if (sessionEnded) throw err; $('whereProblem').textContent = err.message; });
// The cookie that carries the token for what cannot send a header. Over https it is sent over https only
// (Secure), so that a request to the same name without it does not carry the token in the clear.
const sessionCookie = (value, protocol = location.protocol) => 'asservat_token=' + value + '; path=/; SameSite=Strict' + (protocol === 'https:' ? '; Secure' : '');
// What the hub says of a sign-in through the single sign-on that did not go through, by the word it names it with.
const signInProblems = {
  unreachable: 'The single sign-on cannot be reached right now. Try again in a moment; a token works meanwhile.',
  refused: 'The identity provider refused the sign-in.',
  stale: 'That sign-in was not begun in this browser, or took too long. Start it again.',
  failed: 'The sign-in did not go through: the identity provider\'s answer was not accepted. Start it again; if it stays so, the hub\'s log says why.',
};
// A time as the reader's clock has it, which says on request what it is in UTC: the recorded files, logs and
// traces and packets, say their times in UTC, and a capture is looked for in them by its time.
// A time that is none is shown as none and does not end the list it stands in.
const clock = t => { const at = new Date(t); if (isNaN(at)) return ''; const utc = at.toISOString(); return `<time datetime="${utc}" title="${utc.slice(0, 10)} ${utc.slice(11, 19)} UTC, as the recorded files say it">${at.toLocaleString()}</time>`; };
async function begin(submittingToken) {
  try { me = await call('GET', '/api/me'); } catch (err) {
    me = null;
    if (submittingToken) {
      if (err.status === 401) throw new Error('This token was not accepted.');
      throw err;
    }
    if (err.status !== 401) $('loginProblem').textContent = err.message;
  }
  $('login').hidden = !!me; $('app').hidden = !me; $('signout').hidden = !me;
  if (!me) {
    if (submittingToken) throw new Error('The hub returned no account details. Try signing in again.');
    // Without a hub, as while it restarts, the page still shows, and says so.
    let signIn = {};
    try { signIn = await call('GET', '/api/login'); $('sso').hidden = !signIn.oidc; } catch (err) { $('loginProblem').textContent = err.message; }
    // A sign-in through the single sign-on that did not go through ends here, with a word for what was the
    // matter. It is said once, and taken out of the address so that loading the page again does not repeat it.
    const failed = new URLSearchParams(location.search).get('signin');
    if (failed) {
      // Its own words only: "constructor" is a word of every object, and none of these.
      $('loginProblem').textContent = Object.hasOwn(signInProblems, failed) ? signInProblems[failed] : signInProblems.failed;
      history.replaceState(null, '', location.pathname + location.hash);
    }
    // After signing out of a single sign-on: what that did and did not end.
    let out = ''; try { out = sessionStorage.getItem('signedOut'); sessionStorage.removeItem('signedOut'); } catch { /* nothing to say */ }
    $('signedOut').hidden = out !== 'sso';
    // Where the single sign-on names the place to sign out of it, the words lead there.
    const there = /^https?:\/\//.test(signIn.signOutAt || '') ? signIn.signOutAt : '';
    $('signOutThere').hidden = !there; $('signOutThereSaid').hidden = !!there;
    if (there) $('signOutThere').href = there;
    return;
  }
  // Signed in: what an ended session left written is gone, and the hub has just answered.
  sessionEnded = false;
  found();
  for (const said of document.querySelectorAll('.problem')) said.textContent = '';
  // Downloads and the event stream cannot send a header.
  if (token()) document.cookie = sessionCookie(token());
  $('me').textContent = me.name + (me.admin ? ' (administrator)' : '');
  // For someone who approves their own requests, the badges only inform.
  document.body.classList.toggle('own', !!me.selfApproval);
  for (const badge of document.querySelectorAll('.badge')) badge.textContent = badgeText();
  $('nav').hidden = $('newButton').hidden = false;
  $('auditNav').hidden = !me.admin;
  const place = returnPlace();
  if (place?.list) {
    $('captureFind').value = place.list.search;
    setCaptureFilter(place.list.filter);
    pages = place.list.pages;
  }
  route();
  // The form can restore a saved draft while the independent lists load.
  // Wait for both before refreshing, so a retry cannot race draft restoration.
  const form = $('captureForm');
  form.inert = true;
  const loadingForm = loadClusters().then(restoreForm).finally(() => { form.inert = false; });
  const [, lists] = await Promise.allSettled([atForm(loadingForm), loadLists()]);
  if (!me) return;
  if (lists.status === 'rejected') $('error').textContent = lists.reason.message;
  // The word that the page loads goes first: the place where the page stood is measured without it.
  $('loading').hidden = true;
  if (place) scrollTo(0, place.at);
  follow('startup');
}
// The page follows the hub over one stream of events. When the hub cannot be
// reached, the page says so by itself: what it shows may be old from then
// on. It learns of it from the stream that breaks, as when the hub restarts,
// from the browser that says it has no line, and from a request that does
// not get through. No event tells when the hub is back, so the page asks
// every three seconds who it is, until it is answered: then it follows the
// stream anew, has anew what it missed, and takes back what was said of a
// hub that could not be reached. An answer that the session has ended leads
// to signing in, and ends the asking.
let events = null, away = false, asking = 0;
// One timer, armed anew with every sign that the hub is away and after every answer that did not bring it back.
const askLater = () => { clearTimeout(asking); asking = setTimeout(reach, 3000); };
function lost() {
  if (!me) return;
  away = true; $('away').hidden = false;
  askLater();
}
// found ends it: the hub is there again, or nobody is signed in to follow it.
function found() {
  away = false; $('away').hidden = true;
  clearTimeout(asking);
}
async function reach() {
  clearTimeout(asking);
  if (!me || !away) return;
  try {
    await call('GET', '/api/me');
    // The hub answers. A stream that the browser still tries to open is left to it; one that it gave up is opened anew.
    if (events?.readyState !== EventSource.CONNECTING) follow();
  } catch { /* still away */ }
  // Until the stream is open: it may not be yet although the hub answers, as behind a gateway that does not know all of it again.
  if (me && away) askLater();
}
addEventListener('offline', lost);
addEventListener('online', reach);
// Hints carry no data. If several arrive during a read, one more read after it
// sees all of them, including changes made after its snapshot was taken.
function onHints(read) {
  let reading = null, again = false;
  return () => {
    if (reading) { again = true; return reading; }
    reading = (async () => {
      try {
        do {
          again = false;
          try { await read(); }
          catch (err) { if (!again) throw err; }
        } while (again && me);
      } finally { reading = null; }
    })();
    return reading;
  };
}
function follow(refresh) {
  events?.close();
  events = new EventSource('/api/events');
  events.onmessage = guard(e => e.data === 'audit' ? followAudit() : e.data === 'agents' ? Promise.all([followWatches(), refreshClusterTable()]) : followLists());
  events.onerror = lost;
  events.onopen = guard(async () => {
    if (!away && !refresh) return;
    const refreshTargets = away || refresh === 'restore';
    refresh = undefined;
    found();
    for (const said of document.querySelectorAll('.problem, #error')) if (said.textContent === unreachable) said.textContent = '';
    // A snapshot read before subscribing may already be stale when the stream opens.
    // The target form needs new choices only after a disconnect or a cached navigation.
    await Promise.all([refreshTargets ? atForm(loadClusters()) : undefined, loadLists(), refreshClusterTable()]);
    if (me?.admin && !$('auditTable').closest('[data-view]').hidden) await loadAudit(true);
  });
}

// Who comes back with the browser's own way back, as from a file's viewer,
// or loads the page anew, finds the page where it stood. The browser cannot put it there itself:
// the lists are filled after the page has loaded.
history.scrollRestoration = 'manual';
addEventListener('pagehide', () => {
  events?.close();
  clearTimeout(asking);
});
function rememberPlace() {
  if (!me) return;
  const list = $('captures').closest('[data-view]').hidden ? undefined : {search: $('captureFind').value, filter: captureFilter, pages};
  try { sessionStorage.setItem('stood', JSON.stringify({at: scrollY, url: location.href, user: me.name, list})); } catch { /* then it starts at the top */ }
}
addEventListener('pagehide', rememberPlace);
addEventListener('pageshow', e => { if (e.persisted && me) follow('restore'); });
function returnPlace() {
  if (!['back_forward', 'reload'].includes(performance.getEntriesByType('navigation')[0]?.type)) return;
  try {
    const place = JSON.parse(sessionStorage.getItem('stood') || 'null');
    if (place?.url === location.href && place.user === me.name) return place;
    if (place?.view === location.hash) return {at: place.at}; // Scroll position saved by an earlier console.
  } catch { /* then it starts at the top */ }
}

// One view at a time, named by the address: #captures, #new, #watches, #clusters.
// sought is the capture that an address names (#capture=<id>), until the
// list has shown it: it is opened and brought into sight.
let sought = '';
function routeValue(prefix) {
  if (!location.hash.startsWith(prefix)) return '';
  try { return decodeURIComponent(location.hash.slice(prefix.length)); }
  catch { return ''; } // An incomplete percent escape can arrive in a pasted link.
}
function route() {
  const views = [...document.querySelectorAll('[data-view]')].map(v => v.dataset.view);
  const named = routeValue('#capture=');
  // The audit log is the administrators': its address leads anyone else to their captures, not to an empty table.
  // The audit log narrowed has an address too: #audit=capture:<id>, #audit=who:<name>.
  const previousFilter = auditNarrow();
  const narrowed = routeValue('#audit=');
  auditOf = narrowed.startsWith('capture:') ? {capture: narrowed.slice(8)} : narrowed.startsWith('who:') ? {actor: narrowed.slice(4)} : {};
  if (previousFilter !== auditNarrow()) {
    showAuditPage([], true);
    $('noAudit').hidden = true; // An empty result is known only after the new filter loads.
  }
  const asked = narrowed ? 'audit' : views.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'captures';
  const view = asked === 'audit' && me && !me.admin ? 'captures' : asked;
  sought = named;
  if (named) {
    toggled.set(named, true);
    // Whatever narrows the list could hide it.
    if (captureFilter !== 'all' || $('captureFind').value) pages = 1;
    setCaptureFilter('all'); $('captureFind').value = '';
  }
  for (const v of document.querySelectorAll('[data-view]')) v.hidden = v.dataset.view !== view;
  for (const a of document.querySelectorAll('[data-nav]')) a.classList.toggle('on', a.dataset.nav === view);
  // The button that led to the form goes away with it: the keyboard goes on at the form's heading, not at
  // the top of the page.
  const led = document.activeElement === $('newButton') && view === 'new';
  $('newButton').hidden = !me || view === 'new';
  if (led) document.querySelector('[data-view=new] h2').focus({preventScroll: true});
  if (view === 'clusters' && me) guard(refreshClusterTable)();
  if (view === 'new') showStep(step);
  if (view === 'audit' && me?.admin) guard(() => loadAudit(true), 'auditProblem')();
}
// The second click of a double click does nothing. What the first one did
// has by then changed what stands under the pointer: a double click on
// "Next" ticked a recording or chose a condition of the step it led to,
// unseen, and one on "Share" shared the capture and took it back. The
// browser counts the clicks of a double click, so no time is waited for and
// a click of its own is taken at once.
document.addEventListener('click', e => {
  if (e.detail > 1 && e.target.closest('button, label, input, select, a, summary, .line, [data-go]')) { e.preventDefault(); e.stopPropagation(); }
}, true);
// A capture that an address names while the page is open is looked for at
// once. At the start the list is loaded anyway, once, and finds it.
window.onhashchange = () => { route(); if (sought && me) guard(loadCapturePage, 'capturesProblem')(); };

const refreshClusterTable = onHints(async () => {
  if ($('clusterList').closest('[data-view]').hidden) return;
  const clusters = await call('GET', '/api/clusters');
  // What an agent runs is said where it is not what the hub runs: the hub's
  // cluster is upgraded first and the others after it, and here it shows
  // which are done. Versions are commits, shown by their first seven characters.
  const short = v => (v || '').slice(0, 7);
  const runs = (c, node) => { const v = c.versions?.[node]; return !me?.version || v === me.version ? '' : ` <span class="behind" title="${v ? `This agent runs ${esc(v)}, the hub ${esc(me.version)}. Upgrade this cluster's agents with the chart of the hub's version.` : 'This agent does not say what it runs: it is older than the hub.'}">${v ? 'runs ' + esc(short(v)) : 'older than the hub'}</span>`; };
  $('clusterList').innerHTML = clusters.map(c => `<tr><td>${esc(c.name)}</td><td>${c.nodes.length ? c.nodes.map(n => esc(n) + runs(c, n)).join(', ') : '<span class="muted">None. No agent of this cluster is connected.</span>'}</td></tr>`).join('')
    || '<tr><td colspan="2" class="muted">No clusters yet.</td></tr>';
  $('hubRuns').textContent = me?.version ? `The hub runs ${short(me.version)}.` : '';
});

async function loadClusters() {
  const clusters = await call('GET', '/api/clusters');
  const selected = $('cluster').value;
  const names = clusters.map(c => c.name);
  $('cluster').innerHTML = choice(names, 'a cluster');
  if (selected && names.includes(selected)) $('cluster').value = selected;
  else await loadNamespaces();
}

// Everything that exists in the cluster is offered, never typed: each list
// follows the choice before it.
const options = list => list.map(v => `<option>${esc(v)}</option>`).join('');
// Where there is a choice, the form makes none: the first of a list is not
// what its user wants more often than any other, and a request for it is
// one click away. A single thing to choose is chosen.
const choice = (list, what) => (list.length > 1 ? `<option value="">Choose ${what}</option>` : '') + options(list);
// A list that waits for the choice before it says so, and cannot be opened.
const waitsFor = (select, what) => { select.disabled = !!what; if (what) select.innerHTML = `<option value="">Choose ${what} first</option>`; };
const namespacePath = () => `/api/clusters/${encodeURIComponent($('cluster').value)}/namespaces/${encodeURIComponent($('namespace').value)}`;
const workloadQuery = () => 'workload=' + encodeURIComponent($('workload').value);
const target = () => [$('cluster').value, $('namespace').value, $('workload').value].join('/');
const picked = name => document.querySelector(`input[name=${name}]:checked`).value;
const size = bytes => bytes >= 1 << 30 ? (bytes / (1 << 30)).toFixed(1) + ' GiB' : Math.max(1, Math.round(bytes / (1 << 20))) + ' MiB';
const fileSize = bytes => bytes < 1024 ? bytes + ' B' : bytes < 1 << 20 ? Math.round(bytes / 1024) + ' KiB' : size(bytes);
// Who approves a sensitive request here: one administrator, or as many as the installation asks for.
const approvers = () => me?.approvalsNeeded > 1 ? `${me.approvalsNeeded} people who may approve here approve` : 'Someone who may approve here, an administrator or whom the cluster lets, approves';
const badgeText = () => me?.selfApproval ? 'sensitive' : 'needs approval';
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// A cluster can answer after the user has chosen another target. Only
// apply choices (or an error) if their request still belongs to the form.
async function currentChoices(address) {
  const path = address();
  if (!path) return [];
  try {
    const choices = await call('GET', path);
    if (path === address()) return choices;
  } catch (err) {
    if (path === address()) throw err;
  }
  return null;
}

async function loadNamespaces() {
  $('namespace').innerHTML = $('workload').innerHTML = '';
  waitsFor($('namespace'), $('cluster').value ? '' : 'a cluster');
  const namespaces = await currentChoices(() => $('cluster').value && `/api/clusters/${encodeURIComponent($('cluster').value)}/namespaces`);
  if (!namespaces) return;
  if ($('cluster').value) $('namespace').innerHTML = choice(namespaces, 'a namespace');
  // An empty list says nothing by itself: who may capture nowhere is told why.
  $('nowhere').hidden = !$('cluster').value || namespaces.length > 0;
  await loadWorkloads();
}

async function loadWorkloads() {
  $('workload').innerHTML = '';
  waitsFor($('workload'), $('namespace').value ? '' : 'a namespace');
  const workloads = await currentChoices(() => $('namespace').value && namespacePath() + '/workloads');
  if (!workloads) return;
  if ($('namespace').value) $('workload').innerHTML = choice(workloads, 'a workload');
  // A namespace in which nothing runs: the list says so and cannot be opened.
  if ($('namespace').value && !workloads.length) { $('workload').disabled = true; $('workload').innerHTML = '<option value="">No workloads in this namespace</option>'; }
  await workloadChanged();
}

// What was learned about a workload belongs to that workload only.
let containers = [], processesOf = '', profilesOf = '', flows = [];
async function workloadChanged() {
  containers = []; processesOf = profilesOf = '';
  $('logContainer').innerHTML = $('usageContainer').innerHTML = '<option value="">any container</option>';
  $('container').innerHTML = $('process').innerHTML = $('profileChoices').innerHTML = $('profilePort').innerHTML = '';
  $('profileState').textContent = $('profilePath').value = '';
  showFlows(null);
  $('sampleProblem').textContent = '';
  summarize();
  if (!$('workload').value) return;
  const found = await currentChoices(() => $('workload').value && namespacePath() + '/containers?' + workloadQuery());
  if (!found) return;
  containers = found;
  $('container').innerHTML = '<option value="">all containers</option>' + options(containers);
  $('logContainer').innerHTML = $('usageContainer').innerHTML = '<option value="">any container</option>' + options(containers);
  await Promise.all([loadProcesses(), loadProfiles()]);
}

// The profile endpoints are looked for in a pod when a profile is chosen.
async function loadProfiles() {
  const of = target();
  if (!kinds().includes('pprof') || !$('workload').value || profilesOf === of) return;
  profilesOf = of;
  $('profileChoices').innerHTML = '';
  $('profileState').className = 'muted';
  $('profileState').textContent = 'Looking for profile endpoints on the pod\'s ports…';
  let found;
  try { found = await call('POST', namespacePath() + '/profiles?' + workloadQuery()); } catch (err) {
    if (of !== target()) return;
    profilesOf = '';
    $('profileState').className = 'problem';
    $('profileState').textContent = `Could not look for profile endpoints: ${err.message}`;
    $('otherEndpoint').open = true;
    return showParams();
  }
  if (of !== target()) return; // another workload was chosen meanwhile
  const ports = found.ports || [];
  found.profiles ||= []; // left out when nothing was found
  $('profilePort').innerHTML = options(ports);
  // One group per runtime and port, or container for a JVM's own
  // diagnostics. The first profile over time is ticked; a JVM's
  // diagnostics are not, since they write into the container and signal.
  const groups = {}, where = p => p.container || p.port, served = found.profiles.filter(p => !p.container);
  for (const p of found.profiles) (groups[`${p.runtime} ${p.container ? 'in container' : 'on port'} ${where(p)}`] ||= []).push(p);
  const custom = !!$('profilePath').value.trim();
  const first = !custom && (served.find(p => p.timed && !p.sensitive) || served.find(p => !p.sensitive));
  $('profileChoices').innerHTML = Object.entries(groups).map(([title, list]) => `<div class="group"><div>${esc(title)}</div>${list.map(p =>
    `<label><input type="checkbox" data-endpoint="${esc(where(p))}/${esc(p.endpoint)}" ${p.timed ? 'data-timed' : ''} ${p.sensitive ? 'data-sensitive' : ''} ${p === first ? 'checked' : ''}>${esc(p.name)}${
      p.sensitive ? `<span class="badge">${badgeText()}</span>` : ''}${p.timed ? '<span class="muted">runs for the time frame</span>' : ''}</label>`).join('')}</div>`).join('');
  $('profileState').textContent = (found.profiles.length ? 'Found on the pod. Tick what to record; everything ticked is taken at once.'
    : `No known profile endpoint answers on ${ports.length ? `the pod's ${plural(ports.length, 'port')} (${ports.join(', ')})` : 'the pod, which listens on no TCP port'}. `
      + 'Asservat recognises Go (net/http/pprof, also served by libraries for other languages), C and C++ with gperftools or brpc, Java with Spring Boot Actuator, and .NET with dotnet-monitor. It asks a HotSpot JVM directly.'
      + (ports.length ? ' If the application serves a different endpoint, enter it below.' : '')
      + ' Without an endpoint, "CPU profile" and "Memory growth" in the previous step record from outside the application.')
    + (found.notes || []).map(note => ' ' + note).join('');
  $('otherEndpoint').open = custom || !found.profiles.length && ports.length > 0;
  showParams();
}
const profileBoxes = () => [...document.querySelectorAll('#profileChoices input:checked')];
// What the profile recording asks for: found endpoints, or another one.
function profileParams() {
  const ticked = profileBoxes(), path = $('profilePath').value.trim();
  if (ticked.length && path) throw new Error('Either tick endpoints above or enter a different endpoint, not both.');
  if (ticked.length) return {endpoints: ticked.map(box => box.dataset.endpoint).join(',')};
  if (path && $('profilePort').value) return {port: $('profilePort').value, path};
  throw new Error($('profileChoices').innerHTML ? 'Tick at least one profile, or untick "Profile endpoint" in the previous step.' : 'No profile endpoint is selected. Enter one under "Use a different endpoint", or untick "Profile endpoint" in the previous step.');
}

const kinds = () => [...document.querySelectorAll('input[name=kind]:checked')].map(box => box.value);
const kindNames = {'pod-state': 'pod state', logs: 'logs', pcap: 'network traffic', strace: 'system calls', pprof: 'profile endpoint', cpu: 'CPU profile', memory: 'memory growth', coredump: 'core dump'};
const list = words => words.length < 2 ? words.join('') : words.slice(0, -1).join(', ') + ' and ' + words.at(-1);
// A core dump on a crash is that of the crashed process: nothing to choose.
const wantsProcess = () => kinds().includes('strace') || kinds().includes('coredump') && picked('when') !== 'crash';
// What a watch can wait for, as the end of a sentence.
const conditions = {crash: 'when a container crashes', restart: 'when a container restarts', 'not-ready': 'when the pod becomes unready', log: 'when a log line matches',
  memory: 'when memory use is above', cpu: 'when CPU use is above', throttled: 'when CPU is throttled for more than', alert: 'when the alert fires:', event: 'when Kubernetes reports a warning', time: 'at', asked: 'when asked',
  'memory-growth': 'when memory grows by more than', pressure: 'when it stalls for more than', threads: 'when it has more threads than', 'open-files': 'when it has more open files than',
  'tcp-retransmits': 'when TCP retransmits per second exceed', 'tcp-failures': 'when failed TCP connections per second exceed'};
// The thresholds a usage condition takes, as an example in its field.
const thresholds = {memory: '80% of the limit, or 500Mi', cpu: '1.5 CPUs, or 90% of the limit', throttled: '25% of the time', 'memory-growth': '100Mi', pressure: '20% of the time',
  threads: '500', 'open-files': '1000', 'tcp-retransmits': '10 per second', 'tcp-failures': '1 per second'};
const repeatInterval = seconds => seconds % 60 === 0 ? `${seconds / 60} min` : `${seconds} s`;
// A watch's condition in full, with what it is given.
function told(when) {
  const given = when?.params || {}, where = given.container ? ' in ' + given.container : '';
  return (conditions[when?.kind] || when?.kind || '') + (when?.kind === 'log' ? ` "${given.pattern || ''}"${where}`
    : when?.kind in thresholds ? ` ${given.above}${given.of ? ' for ' + given.of : ''}${given.seconds > 0 ? ` ${when.kind === 'memory-growth' ? 'within' : 'for'} ${given.seconds} s` : ''}${where}` : when?.kind === 'alert' ? ` ${given.name || ''}` : when?.kind === 'event' ? (given.reason ? ': ' + given.reason : '')
    : when?.kind === 'time' ? ` ${new Date(given.at).toLocaleString()}${given.every ? `, again every ${repeatInterval(given.every)}` : ''}` : '');
}
// The condition that the form's last step describes.
// conditionFields is what the chosen condition asks for, if anything.
const conditionFields = () => ['logFields', 'usageFields', 'alertFields', 'eventFields', 'timeFields'].map($).find(fields => !fields.hidden);
// What the chosen condition asks for stands at the condition, not below all
// of them, a screen or more further down: below the row of conditions it
// is among, or right below it where they stand in one column. How they
// stand is only known while the step is shown, and changes with the
// window's width.
function placeConditionFields() {
  const fields = conditionFields(), mine = document.querySelector('input[name=when]:checked').closest('label');
  if (!fields || !mine.offsetParent) return;
  const among = mine.closest('.choice'), columns = getComputedStyle(among).gridTemplateColumns.split(' ').length;
  fields.classList.add('of');
  (columns > 1 ? among : mine).after(fields);
}
window.addEventListener('resize', placeConditionFields);
// missing is the problem of a field that is left empty: the cursor goes there.
const missing = (field, message) => Object.assign(new Error(message), {field});
function condition() {
  const kind = picked('when');
  if (kind === 'log') {
    const pattern = $('logPattern').value.trim();
    if (!pattern) throw missing('logPattern', 'Enter the pattern a log line has to match.');
    return {kind, params: {pattern, ...($('logContainer').value ? {container: $('logContainer').value} : {})}};
  }
  if (kind in thresholds) {
    const above = $('usageAbove').value.trim().replace(/\s+/g, '');
    if (!above) throw new Error(`Enter a threshold: ${thresholds[kind]}.`);
    if (kind === 'memory-growth' && !($('usageSeconds').value > 0)) throw missing('usageSeconds', 'Enter the number of seconds within which memory grows by that much.');
    return {kind, params: {above, ...(kind === 'pressure' ? {of: $('usageOf').value} : {}), ...($('usageSeconds').value > 0 ? {seconds: String(Math.round($('usageSeconds').value))} : {}), ...($('usageContainer').value ? {container: $('usageContainer').value} : {})}};
  }
  if (kind === 'event') {
    const reason = $('eventReason').value.trim();
    return {kind, params: reason ? {reason} : {}};
  }
  if (kind === 'time') {
    const at = new Date($('timeAt').value);
    if (isNaN(at)) throw missing('timeAt', 'Enter the time to record at.');
    return {kind, params: {at: at.toISOString().replace(/\.\d+Z$/, 'Z'), ...($('timeEvery').value > 0 ? {every: String(Math.round($('timeEvery').value * 60))} : {})}};
  }
  if (kind === 'alert') {
    const name = $('alertName').value.trim();
    if (!name) throw missing('alertName', 'Enter the name of the alert.');
    return {kind, params: {name}};
  }
  return {kind};
}

// The process list is read from the pods when a core dump or trace is
// chosen. If that fails, the containers' main processes remain as choices.
async function loadProcesses() {
  const of = target();
  if (!wantsProcess() || !$('workload').value || processesOf === of) return;
  processesOf = of;
  const selected = $('process').value;
  $('process').innerHTML = '<option>Looking at the running processes…</option>';
  $('process').disabled = true;
  $('processHint').textContent = '';
  let found = {pods: [], processes: []}, problem = '';
  try { found = await call('GET', namespacePath() + '/processes?' + workloadQuery()); } catch (err) { problem = err.message; }
  if (of !== target()) return; // another workload was chosen meanwhile
  if (problem) processesOf = '';
  found.processes ||= []; // left out when nothing runs
  const groups = [];
  // Keep the observed choices first, then offer containers that may be between restarts.
  for (const container of new Set([...found.processes.map(p => p.container), ...containers])) {
    const programs = found.processes.filter(p => p.container === container);
    const mains = programs.filter(p => p.main);
    // During a rollout the main process can be a different executable on each pod.
    const onlyMain = mains.length === 1 ? mains[0] : null;
    const largestMain = mains[0]; // the hub orders main programs by resident size
    const choice = (value, text, p) => `<option value="${esc(JSON.stringify(value))}" data-bytes="${p?.largestResidentBytes || 0}" data-count="${p ? Math.ceil(p.processes / p.pods) : 1}">${esc(text)}</option>`;
    let options = choice({container}, onlyMain ? `Main process: ${onlyMain.name}` : 'Main process', largestMain && {...largestMain, processes: largestMain.pods});
    for (const p of programs) {
      // Only omit a program already represented by the main-process choice.
      if (p === onlyMain && p.processes === p.pods) continue;
      const count = `${p.processes} ${p.processes === 1 ? 'process' : 'processes'} in ${plural(p.pods, 'pod')}`;
      options += choice({container, process: p.executable}, `Every ${p.name} process: ${p.executable} (${count})`, p);
    }
    groups.push(`<optgroup label="Container ${esc(container)}">${options}</optgroup>`);
  }
  $('process').innerHTML = groups.join('');
  if (selected && [...$('process').options].some(o => o.value === selected)) $('process').value = selected;
  $('process').disabled = false;
  $('process').dataset.note = problem ? `Could not list the processes (${problem}), so only the main processes are offered. `
    : found.notInspected?.length ? `${plural(found.notInspected.length, 'pod')} could not be inspected: no agent is connected on their node, or the pod is restarting. ` : '';
  showParams();
}

function processHint() {
  const chosen = $('process').selectedOptions[0], dump = kinds().includes('coredump') && picked('when') === 'now';
  let text = $('process').dataset.note || '';
  if (dump && chosen) {
    const bytes = Number(chosen.dataset.bytes), count = Number(chosen.dataset.count);
    if (bytes) text += `A core dump is about as large as the process's memory: ${size(bytes)}${count > 1 ? ` each, ${count} per pod` : ''}. `;
    text += 'The process pauses while the core dump is written. ';
  }
  if (kinds().includes('strace')) text += dump ? 'The trace starts once the core dump is written and slows the process down while it runs.' : 'Tracing slows the process down while it runs.';
  return text;
}

// The traffic sample: what the pods talk to right now, as rows to tick.
function showFlows(sample) {
  flows = sample?.flows || [];
  $('flowTable').hidden = !flows.length;
  if (!sample) $('filter').value = '';
  const most = Math.max(1, ...flows.map(f => f.bytes));
  const arrows = {in: ['←', 'incoming'], out: ['→', 'outgoing'], local: ['↻', 'inside the pod']};
  $('flows').innerHTML = flows.map((f, i) => {
    const notes = [sample.pods.length > 1 ? `${f.pods} of ${sample.pods.length} pods` : '',
      f.direction === 'out' && !f.peerName?.startsWith('Service') ? 'this address can change when the peer restarts' : ''].filter(Boolean).join(' · ');
    return `<tr><td><input type="checkbox" data-flow="${i}" aria-label="${esc(f.label)}"></td><td class="arrow" title="${arrows[f.direction][1]}">${arrows[f.direction][0]}</td>
      <td>${esc(f.label)}<div class="muted">${esc(notes)}</div></td><td>${f.packets.toLocaleString()}</td><td><div class="bar" style="width:${Math.round(100 * f.bytes / most)}%"></div></td></tr>`;
  }).join('');
  if (!sample) $('sampleState').textContent = 'Pick connections from what the pods are doing right now instead of writing a filter.';
  else {
    const where = `in ${plural(sample.seconds, 'second')} on ${plural(sample.pods.length, 'pod')}`;
    const missed = sample.notInspected?.length ? ` ${plural(sample.notInspected.length, 'pod')} could not be inspected: no agent is connected on their node, or the pod is restarting.` : '';
    $('sampleState').textContent = (flows.length ? `Seen ${where}. Tick the connections you want to record.` : `No packets ${where}. The workload may still have connections: sample again, or record all traffic.`) + missed;
  }
  filterChanged(true);
}

// Ticked rows become the filter. Typing a filter instead unticks them.
function filterChanged(typed) {
  const chosen = typed ? [] : [...document.querySelectorAll('#flows input:checked')].map(box => flows[box.dataset.flow]);
  if (typed) for (const box of document.querySelectorAll('#flows input:checked')) box.checked = false;
  else $('filter').value = chosen.length > 1 ? chosen.map(f => `(${f.filter})`).join(' or ') : chosen[0]?.filter || '';
  $('chosen').textContent = chosen.length ? 'Records only: ' + chosen.map(f => f.label).join('; ') + '.'
    : $('filter').value ? 'Records what the filter below matches.' : 'Records all traffic to and from the pods.';
}

function showParams() {
  const chosen = kinds(), crash = picked('when') === 'crash', watching = picked('when') !== 'now', has = kind => chosen.includes(kind);
  for (const el of document.querySelectorAll('[data-kinds]')) el.hidden = !el.dataset.kinds.split(' ').some(has);
  $('processBlock').hidden = !wantsProcess();
  $('processTitle').textContent = 'Process for the ' + list(['coredump', 'strace'].filter(k => has(k) && (k !== 'coredump' || !crash)).map(k => kindNames[k]));
  // A crash watch reads both log instances.
  $('instanceLabel').hidden = crash;
  $('processHint').textContent = processHint();
  // One time frame for everything that runs over time.
  const otherProfile = has('pprof') && !profileBoxes().length && $('profilePath').value.trim();
  const profileRuns = has('pprof') && (otherProfile || profileBoxes().some(box => 'timed' in box.dataset));
  const timed = ['pcap', 'strace', 'cpu', 'memory', 'pprof'].filter(k => has(k) && (k !== 'pprof' || profileRuns)), follows = has('logs');
  $('frameBlock').hidden = !timed.length && !follows;
  $('duration').placeholder = timed.length ? '30' : '0';
  // The packet buffer of a watch reaches back; everything else runs forward.
  const running = timed.filter(k => !(k === 'pcap' && crash)).map(k => kindNames[k]);
  $('frameHint').textContent = [
    watching ? 'Recordings that the last step keeps running also reach back before that moment, by this many seconds unless you set a number there.' : '',
    running.length ? `The ${list(running)} ${running.length > 1 ? 'recordings run' : 'recording runs'} this long${crash ? ' after the crash' : watching ? ' from that moment' : ''}.` : '',
    follows ? (timed.length ? 'Logs are followed for the same time.' : 'With 0, the logs are saved as they are. Otherwise they are followed for this long.') : '',
  ].filter(Boolean).join(' ');
  $('nothing').hidden = !(chosen.length === 1 && has('pod-state'));
  $('crashHint').textContent = !chosen.length ? '' : 'For the crashed pod: ' + list(chosen.map(k => ({
    pcap: 'the packets from before the crash', logs: 'the logs of the crashed container and of its replacement',
    coredump: 'the core dump of the crashed process (requires the agents\' core handler)', 'pod-state': 'the pod with the crash reason',
    strace: 'a trace of the restarted container', pprof: 'a profile of the restarted container',
    cpu: 'a CPU profile of the restarted container', memory: 'a memory growth profile of the restarted container'}[k])));
  $('countLabel').hidden = !watching;
  $('logFields').hidden = picked('when') !== 'log';
  $('usageFields').hidden = !(picked('when') in thresholds);
  $('alertFields').hidden = picked('when') !== 'alert';
  $('eventFields').hidden = picked('when') !== 'event';
  $('timeFields').hidden = picked('when') !== 'time';
  placeConditionFields();
  // What a watch can keep running, of what is chosen.
  for (const label of document.querySelectorAll('[data-before]')) label.hidden = !has(label.dataset.before);
  $('beforeFields').hidden = !watching || !['pcap', 'cpu', 'memory', 'strace'].some(has);
  $('usageAbove').placeholder = thresholds[picked('when')] || '';
  $('pressureOf').hidden = picked('when') !== 'pressure';
  $('usageSecondsLabel').textContent = picked('when') === 'memory-growth' ? 'Within (seconds)' : 'For at least (seconds)';
  $('usageSeconds').placeholder = picked('when') === 'memory-growth' ? '300' : '0 = as soon as it is seen';
  const sensitive = [has('coredump') && 'the core dump', has('pcap') && picked('payload') && 'full packets', has('strace') && picked('strings') && 'the data in system calls',
    has('pprof') && profileBoxes().some(box => 'sensitive' in box.dataset) && 'a memory dump', otherProfile && 'a custom endpoint'].filter(Boolean);
  $('approvalNotice').hidden = !sensitive.length;
  // Someone who may approve their own requests is not asked to.
  const asks = sensitive.length && !me?.selfApproval;
  $('approvalNotice').textContent = !sensitive.length ? '' : !asks
    ? `Sensitive because of ${list(sensitive)}. It starts right away because you may approve your own requests. The audit log records it as approved by you.`
    : `Needs approval because of ${list(sensitive)}. ` + (watching
      ? `${approvers()} the watch once, before it starts. Its captures then need no further approval.`
      : chosen.length > 1 ? `${approvers()} the whole request at once. Nothing starts before that.` : `It starts once it is approved${me?.approvalsNeeded > 1 ? ` by ${me.approvalsNeeded} people` : ''}: by an administrator, or by someone who may approve in this namespace.`);
  // An installation can ask for the reason of every request that is sensitive.
  const must = !!(sensitive.length && me?.reasonRequired);
  $('reasonLabel').textContent = (asks ? 'Reason, shown to the approver' : 'Reason') + (must ? ' (required)' : '');
  $('reason').required = must;
  $('submit').textContent = watching ? (asks ? 'Request approval for this watch' : 'Start the watch') : asks ? 'Request approval' : 'Record now';
  $('done').textContent = $('formProblem').textContent = $('profileProblem').textContent = $('kindProblem').textContent = '';
  $('submit').disabled = false;
  if (!$('app').hidden) showStep(step);
}

// What a recording was asked with, in words: a setting by what it means and
// not by its name in the request, and the endpoints of a profile by their
// names and where they are ("CPU profile and Heap on port 6060"), not by
// the catalog's IDs. What a watch keeps running before its moment is not a
// setting of the recording and is left out.
function settings(params) {
  const words = {payload: () => 'full packets', strings: () => 'with the data read and written', previous: () => 'only before the last restart', tailLines: v => `the last ${v} lines`,
    container: v => `container ${v}`, filter: v => `filter ${v}`, before: () => '', endpoints: v => {
      // "<port>/<id>" for an endpoint, "<container>/<id>" for what a JVM is asked directly.
      const at = new Map();
      for (const one of v.split(',')) { const [where, id] = one.split('/'); at.set(where, [...(at.get(where) || []), me?.profileNames?.[id] || id]); }
      return [...at].map(([where, names]) => `${list(names)} ${/^\d+$/.test(where) ? 'on port' : 'in'} ${where}`).join(', ');
    }};
  return Object.entries(params || {}).map(([k, v]) => words[k] ? words[k](v) : `${k} ${v}`).filter(Boolean).join(' · ');
}
const describe = c => (c.recordings || []).map(r => `<div>${esc(kindNames[r.kind] || r.kind)}<span class="muted"> ${esc(settings(r.params))}</span></div>`).join('')
  + `<div class="muted">${c.durationSeconds ? `${c.durationSeconds} s` : ''}${c.durationSeconds && c.reason ? ' · ' : ''}${esc(c.reason)}</div>`;

// The audit log, a page at a time, newest first. An action is said in words;
// its detail is what the hub recorded with it.
const auditActions = {'capture.request': 'requested a capture', 'capture.approve': 'approved a capture', 'capture.deny': 'denied a capture', 'capture.cancel': 'withdrew a capture',
  'capture.stop': 'stopped a capture', 'capture.share': 'shared a capture', 'capture.unshare': 'stopped sharing a capture', 'capture.delete': 'deleted a capture', 'capture.expire': 'capture expired', 'capture.trigger': 'a watch recorded',
  'watch.create': 'created a watch', 'watch.approve': 'approved a watch', 'watch.delete': 'deleted a watch', 'watch.deny': 'refused a watch',
  'artifact.headers': 'requested file headers', 'capture.headers': 'requested archive headers',
  'artifact.download': 'downloaded a file', 'capture.download': 'downloaded all files of a capture', 'capture.keep': 'kept a capture beyond the retention', 'capture.release': 'stopped keeping a capture', 'artifact.view': 'opened a file in a viewer', 'artifact.read': 'read a file over MCP', 'artifact.describe': 'had a core dump described again',
  'profile.discover': 'looked for profile endpoints', 'traffic.sample': 'sampled live traffic'};
const auditPage = 100;
let auditEntries = [];
// The audit log follows what happens while it is shown and not paused: the
// hub hints at every entry, and the entries that are new go on top. Paused,
// it stands still to be read, and says how many it holds back.
// auditOf is what the log is narrowed to: one capture, or one person.
let auditOf = {};
const auditNarrow = () => (auditOf.capture ? `&capture=${encodeURIComponent(auditOf.capture)}` : '') + (auditOf.actor ? `&actor=${encodeURIComponent(auditOf.actor)}` : '');
let auditLive = true, auditHeld = 0;
const readLiveAudit = onHints(() => loadAudit(false));
function followAudit() {
  if (me?.admin && !$('auditTable').closest('[data-view]').hidden) return readLiveAudit();
}
// Navigation, reconnects and live hints can all request the newest page.
let auditRead = 0, auditApplied = 0;
async function loadAudit(fresh) {
  const read = ++auditRead, of = auditNarrow();
  const current = () => of === auditNarrow() && read > auditApplied;
  let page;
  try {
    page = await call('GET', `/api/audit?limit=${auditPage}${of}`);
  } catch (err) {
    if (current()) throw err;
    return;
  }
  if (!current()) return;
  // A paused hint only counts entries. It cannot replace a pending initial page.
  if (fresh || auditLive) auditApplied = read;
  if (fresh || (auditLive && !auditEntries.length)) return showAuditPage(page, true);
  const known = new Set(auditEntries.map(e => e.id));
  const news = page.filter(e => !known.has(e.id));
  // A whole page of new entries reaches none that is shown: more may lie between.
  const beyond = page.length === auditPage && news.length === page.length;
  // Paused, what waits is counted from the entries themselves, not from the hints, of which one can be missed.
  if (!auditLive) { auditHeld = beyond ? Infinity : news.length; return showAuditLive(); }
  if (beyond) return showAuditPage(page, true);
  if (!news.length) return;
  auditEntries = news.concat(auditEntries);
  drawAudit(news, true);
}
function showAuditLive() {
  $('auditLive').textContent = auditLive ? 'Pause' : auditHeld ? `Resume · ${auditHeld === Infinity ? `at least ${auditPage}` : auditHeld} new ${auditHeld === 1 ? 'entry' : 'entries'}` : 'Resume';
  $('auditLive').setAttribute('aria-pressed', String(!auditLive));
  $('auditLive').title = auditLive ? 'Hold the list still to read it. New entries wait until you resume.' : 'Show what happened meanwhile and follow again.';
  $('auditState').textContent = auditLive ? 'Live: new entries appear as they happen.' : 'Paused.';
  $('auditState').classList.toggle('live', auditLive);
}
async function loadOlderAudit() {
  // A page begins where the last one ended: at its moment, below its entry.
  const last = auditEntries.at(-1), before = !last ? '' : `&before=${encodeURIComponent(last.at)}&beforeId=${last.id}`;
  const of = auditNarrow();
  // A filter change or a live burst can replace the page while an older read is in flight.
  const current = () => of === auditNarrow() && last?.id === auditEntries.at(-1)?.id;
  let page;
  try {
    page = await call('GET', `/api/audit?limit=${auditPage}${of}${before}`);
  } catch (err) {
    if (current()) throw err;
    return;
  }
  if (current()) showAuditPage(page, false);
}
function showAuditPage(page, fresh) {
  auditEntries = fresh ? page : auditEntries.concat(page);
  if (fresh) {
    auditHeld = 0;
    $('auditRows').replaceChildren();
  }
  $('auditOlderLine').hidden = page.length < auditPage;
  showAuditLive();
  drawAudit(page);
}
function drawAudit(entries, prepend = false) {
  // What the log is narrowed to, and the way back to all of it.
  const number = auditOf.capture && auditEntries.find(e => e.number)?.number;
  $('auditOf').hidden = !auditOf.capture && !auditOf.actor;
  $('auditOf').innerHTML = auditOf.capture ? `Only what was done with ${number ? `capture <a href="#capture=${encodeURIComponent(auditOf.capture)}">${String(number).padStart(4, '0')}</a>` : auditEntries.length ? 'one capture, which is deleted or expired' : 'one capture'}. <a href="#audit">Show everything</a>`
    : auditOf.actor ? `Only what ${esc(auditOf.actor)} did. <a href="#audit">Show everything</a>` : '';
  // What an entry names is a link to it while it is there: the capture, its file, the watches.
  const linked = (e, k, v) => (k === 'name' || k === 'file') && e.number && typeof v === 'string' ? `<a href="/view?capture=${encodeURIComponent(e.capture)}&file=${encodeURIComponent(v)}" title="Look at the file">${esc(v)}</a>`
    : k === 'id' && e.action.startsWith('watch.') && !['watch.delete', 'watch.deny'].includes(e.action) ? `<a href="#watches" title="The watches">${esc(v)}</a>` : esc(typeof v === 'object' ? JSON.stringify(v) : v);
  // A request reads as a sentence, not as the fields it was sent with: what
  // of which workload, for how long, on what condition, and why. What else
  // an entry holds follows as it is, without what only the hub needs.
  const aside = ['cluster', 'namespace', 'workload', 'recordings', 'kind', 'params', 'durationSeconds', 'reason', 'when', 'requester', 'selector', 'remaining', 'createdAt', 'sensitive', 'approver', 'approvals', 'groups', 'count', 'beforeSeconds'];
  const detail = (d, e) => {
    if (!d || typeof d !== 'object') return esc(d ?? '');
    const recorded = d.recordings?.length ? d.recordings : d.kind ? [{kind: d.kind}] : [];
    const said = [
      recorded.length ? esc(list2(recorded.map(r => kindNames[r.kind] || r.kind))) + (d.durationSeconds ? ` for ${d.durationSeconds} s` : '') : '',
      d.workload ? `${esc(d.workload)} in ${esc(d.cluster || '')} / ${esc(d.namespace || '')}` : '',
      d.when?.kind ? esc(told(d.when)) + (d.count > 1 ? `, ${d.count} times` : '') : '',
      d.reason ? `“${esc(d.reason)}”` : '',
      ...Object.entries(d).filter(([k, v]) => !aside.includes(k) && v !== '' && v != null && v !== false).map(([k, v]) => `${esc(k === 'name' ? 'file' : k)}: ${linked(e, k, v)}`),
    ];
    return said.filter(Boolean).join(' · ');
  };
  const rows = $('auditRows');
  if (prepend) for (const row of rows.querySelectorAll('tr.fresh')) row.classList.remove('fresh');
  const html = entries.map(e => `<tr${prepend ? ' class="fresh"' : ''} data-entry="${e.id}"><td class="when">${clock(e.at)}</td><td>${e.actor ? `<a class="who" href="#audit=who:${encodeURIComponent(e.actor)}" title="Only what ${esc(e.actor)} did">${esc(e.actor)}</a>` : 'Asservat'}</td><td>${esc(auditActions[e.action] || e.action)}</td>
    <td>${e.capture ? (e.number ? `<a class="number" href="#capture=${encodeURIComponent(e.capture)}" title="Go to the capture"><b>${String(e.number).padStart(4, '0')}</b></a>` : `<span class="muted" title="${esc(e.capture)}">deleted or expired</span>`) : ''}</td><td class="muted">${detail(e.detail, e)}</td></tr>`).join('');
  rows.insertAdjacentHTML(prepend ? 'afterbegin' : 'beforeend', html);
  $('auditTable').hidden = !auditEntries.length; $('noAudit').hidden = !!auditEntries.length;
}

// Live lists replace their rows. A button is identified by its action or pod,
// and a link by its destination.
const controlKey = el => el.dataset.act || el.dataset.pod || el.getAttribute('href');
const matchingControl = (row, key) => [...row.querySelectorAll('a[href], button')].find(el => controlKey(el) === key);

// The watches first: a capture says whether its watch still waits.
async function loadLists(live = false) {
  try {
    await loadWatches(false);
  } finally {
    // Capture data remains available when only the watch list fails. A 401 ends the session.
    if (me) await loadCaptures(live);
  }
}
const followLists = onHints(() => loadLists(true)), followWatches = onHints(loadWatches);
// waiting holds the watches that still wait, by ID: a capture leads to its watch only while there is one.
let waiting = null; // No current watch list yet.
let watchesAsked = 0;
// redraw is false where the captures are loaded right after anyway.
async function loadWatches(redraw = true) {
  const mine = ++watchesAsked;
  const list = await call('GET', '/api/watches').catch(err => {
    if (mine === watchesAsked) {
      waiting = null;
      throw err;
    }
  });
  if (mine !== watchesAsked) return;
  const before = waiting && [...waiting].join();
  // A watch that was refused waits for nothing: it is there for who asked for it to learn of it.
  waiting = new Set(list.filter(w => !w.deniedBy).map(w => w.id));
  // A capture says whether its watch still waits: where that changed and the watches were loaded alone, the captures are written anew.
  if (redraw && before !== [...waiting].join()) guard(loadCaptures, 'capturesProblem')();
  const active = document.activeElement, held = active?.closest('#watches [data-watch]');
  $('watchTable').hidden = !list.length; $('noWatches').hidden = !!list.length;
  $('watchCount').textContent = waiting.size || '';
  $('watches').innerHTML = list.map(w => `<tr class="${freshClass(w.id)}" data-watch="${w.id}"><td>${clock(w.createdAt)}<div class="muted">${esc(w.requester)}</div></td>
    <td>${esc(w.cluster)} / ${esc(w.namespace)}<br>${esc(w.workload)}${w.agents === 0 && !w.deniedBy ? `<div class="unarmed" title="The hub holds no connection to an agent of ${esc(w.cluster)}. The watch is kept and is taken up when an agent returns.">Not watching: no agent of this cluster is connected.</div>` : ''}</td><td>${esc(told(w.when))}</td><td>${describe(w)}</td><td>${w.remaining}${w.captures?.length ? `<div class="made muted">recorded ${w.captures.map(c => `<a href="#capture=${encodeURIComponent(c.id)}" title="Go to the capture">${String(c.number).padStart(4, '0')}</a>`).join(', ')}</div>` : ''}${w.sensitive ? `<div class="muted">${w.deniedBy ? `<span class="state Denied">denied by ${esc(w.deniedBy)}</span>${w.deniedReason ? `<br>“${esc(w.deniedReason)}”` : ''}` : w.approver ? 'approved by ' + esc(w.approver) : `<span class="state PendingApproval" title="${whoApproves(w.namespace)}">awaits approval</span>${approvalsOf(w) ? '<br>' + approvalsOf(w) : ''}`}</div>` : ''}</td>
    <td>${w.sensitive && !w.approver && !w.deniedBy && canGiveAdminApproval(w) ? `<button data-id="${w.id}" data-act="approve">Approve</button><button data-id="${w.id}" data-act="deny" title="Refuse the watch. It will not run, and who asked for it is told that you refused it.">Deny</button>` : ''}${!w.sensitive || w.approver ? `<button data-id="${w.id}" data-act="record" title="Record all pods of the workload now. This counts as one of the watch's recordings.">Record now</button>` : ''}<button data-id="${w.id}"${w.deniedBy ? ' title="Remove the refused watch from the list."' : ''}>${w.deniedBy ? 'Remove' : 'Delete'}</button></td></tr>`).join('');
  if (held) {
    const row = $('watches').querySelector(`[data-watch="${CSS.escape(held.dataset.watch)}"]`);
    const target = row && matchingControl(row, controlKey(active));
    (target || $('watchesHeading')).focus();
  }
}

// How a recording gets on, as a mark before its name.
// What a file is, for someone who did not name it.
const whatIs = name => name === 'capture.pcap' ? 'packet capture, for Wireshark' : name === 'pod.json' ? 'the pod object from Kubernetes' : name === 'events.json' ? 'the pod\'s events'
  : name.endsWith('.previous.log') ? 'container log from before the last restart' : name.endsWith('.log') ? 'container log' : name.endsWith('.strace') ? 'system call trace, in strace format'
  : name === 'sampled-cpu.pprof' ? 'CPU profile, for pprof' : name === 'sampled-memory.pprof' ? 'memory growth profile, for pprof'
  : name.endsWith('.analysis.json') ? 'description of the core dump: stacks and variables' : name.endsWith('.files.tar') ? 'program files for a debugger: unpack into a directory, then gdb -iex "set sysroot <directory>" <directory>/<program> <core>'
  : name.startsWith('core.') ? 'core dump, for gdb or Delve' : name.endsWith('.pprof') ? 'profile, for pprof' : name.endsWith('.hprof') ? 'Java heap dump' : name.endsWith('.jfr') ? 'Java flight recording; all of it opens in JDK Mission Control' : name.endsWith('threaddump.txt') ? 'stacks of all threads' : name.endsWith('histogram.txt') ? 'object counts and sizes by class' : name.endsWith('.nettrace') ? '.NET trace'
  : name.endsWith('.gcdump') ? '.NET heap summary' : name.endsWith('.dmp') ? '.NET memory dump' : name === 'trace.out' ? 'Go execution trace' : name === 'goroutines.txt' ? 'stacks of all goroutines' : name === 'threads.txt' ? 'stacks of all threads' : '';
// How long a capture took: from when its first recording began, where one did. The time
// it waited for approval or for an agent is not what recording it took.
function captureDuration(c) {
  if (!c.finishedAt || inProgress(c) || c.state === 'Denied') return '';
  let first = Infinity;
  for (const task of c.tasks || []) {
    for (const recording of task.recordings || []) {
      const start = Date.parse(recording.startedAt);
      if (start < first) first = start;
    }
  }
  const elapsed = Date.parse(c.finishedAt) - (first === Infinity ? Date.parse(c.createdAt) : first);
  if (!(elapsed > 0)) return '';
  const seconds = Math.round(elapsed / 1000);
  return 'took ' + (seconds < 1 ? 'under a second' : seconds < 90 ? `${seconds} s` : `${Math.round(seconds / 60)} min`);
}
const marks = {Waiting: ['○', 'waits'], Running: ['●', 'runs'], Completed: ['✓', 'done'], Failed: ['✗', 'failed']};
function progressOf(c) {
  if (c.state !== 'Running') return '';
  if (c.stoppedAt) return '<div class="progress"><div class="muted">stopping…</div></div>';
  // The countdown runs in the browser from what the hub said was left.
  if (c.remainingSeconds == null) return '<div class="progress"><div class="muted">working…</div></div>';
  return `<div class="progress" data-ends="${Date.now() + c.remainingSeconds * 1000}" data-total="${c.durationSeconds}"><div class="track"><div class="bar"></div></div><div class="muted left"></div></div>`;
}
function countdown() {
  for (const el of document.querySelectorAll('.progress[data-ends]')) {
    const left = Math.max(0, Math.round((el.dataset.ends - Date.now()) / 1000)), total = Number(el.dataset.total) || 1;
    el.querySelector('.bar').style.width = Math.min(100, 100 * (1 - left / total)) + '%';
    el.querySelector('.left').textContent = left ? `about ${left} s left` : 'finishing: writing the files';
  }
}
setInterval(countdown, 1000);

// What was just created is highlighted for a few seconds, also when the list is drawn again meanwhile.
let fresh = {id: '', until: 0};
const freshClass = id => id === fresh.id && Date.now() < fresh.until ? ' fresh' : '';
// made is the capture that was just requested, until the keyboard stands at it: the list may be drawn
// with it only a moment after the form is left, as when the hub tells of the new capture at the same time.
let made = '';
function standAtMade() {
  if (!made) return;
  // Only while the keyboard stands nowhere, or at what is not shown any more, as the form's button: someone
  // who has gone on meanwhile is not taken away from there.
  const at = document.activeElement;
  if (at && at !== document.body && at.getClientRects().length) { made = ''; return; }
  const details = document.querySelector(`.capture[data-capture="${CSS.escape(made)}"] .chev`);
  if (!details?.offsetParent) return;
  details.focus({preventScroll: true});
  made = '';
}

// Which captures are opened: those in progress by themselves, any other by a click.
// What the user opened stays open over a visit to one of its files and the
// way back, for which the browser loads this page anew: it is kept with
// the session, as the token is.
const kept = name => { try { return new Map(JSON.parse(sessionStorage.getItem(name) || '[]')); } catch { return new Map(); } };
const keep = (name, map) => { try { sessionStorage.setItem(name, JSON.stringify([...map])); } catch { /* a session that keeps nothing forgets it */ } };
const toggled = kept('openCaptures');
// A capture of more pods than these lists them a line each, and a pod's
// files when it is opened: more of them with their files fill screen after
// screen. podsToggled says which pods the user opened or closed.
const podsOpen = 5, podsToggled = kept('openPods');
let captureFilter = 'all';
function setCaptureFilter(filter) {
  captureFilter = filter;
  for (const b of $('states').children) b.classList.toggle('on', b.dataset.filter === filter);
}
const inProgress = c => ['PendingApproval', 'Queued', 'Running'].includes(c.state);
// Where a request needs several approvals: how far it is, and whether this user has given theirs.
// keeping asks an administrator for how long to keep a capture and why:
// what to send, or null where it was called off.
async function keeping() {
  const said = await ask({title: 'Keep this capture longer', text: `Beyond the retention, for at most ${me.maxKeepDays} days from today. The audit log records it, and everyone who sees the capture reads why.`, ok: 'Keep it',
    fields: [{name: 'days', label: 'Days from today', type: 'number', min: 1, max: me.maxKeepDays, value: Math.min(30, me.maxKeepDays), required: true},
      {name: 'reason', label: 'Why it is kept', required: true, placeholder: 'What is it still needed for?'}]});
  return said && {days: Number(said.days), reason: said.reason.trim()};
}
// denial asks who denies a request for the reason, which the requester reads
// and the audit log keeps: an object to send, with or without one, or null
// where the denial was called off.
async function denial() {
  const said = await ask({title: 'Deny this request', text: 'It will not start. The requester reads your reason, and the audit log keeps it.', ok: 'Deny',
    fields: [{name: 'reason', label: 'Reason (optional)', placeholder: 'What should the requester know?'}]});
  return said && {reason: said.reason.trim()};
}
// ask puts a question in the console's own dialog: a title, what it means,
// the fields it needs filled, and the word for going on. It answers with
// the fields' values, or null where the question was called off (Cancel,
// Escape). Fields that are required or out of their range keep it open.
function ask({title, text = '', fields = [], ok = 'OK'}) {
  const dialog = $('ask');
  dialog.querySelector('h2').textContent = title;
  dialog.querySelector('p').textContent = text;
  dialog.querySelector('button[value=ok]').textContent = ok;
  dialog.querySelector('.fields').innerHTML = fields.map(f => `<label>${esc(f.label)}<input name="${f.name}" type="${f.type || 'text'}" value="${esc(f.value ?? '')}" placeholder="${esc(f.placeholder || '')}"${f.min != null ? ` min="${f.min}"` : ''}${f.max != null ? ` max="${f.max}"` : ''}${f.required ? ' required' : ''} autocomplete="off"></label>`).join('');
  dialog.returnValue = 'cancel';
  dialog.showModal();
  // A question without fields stands before something is deleted for good: the keyboard starts at the way
  // out, so that Enter pressed twice on "Delete" deletes nothing.
  (dialog.querySelector('.fields input') || dialog.querySelector('button[value=cancel]')).focus();
  return new Promise(answer => dialog.addEventListener('close', () => answer(dialog.returnValue === 'ok' ? Object.fromEntries(new FormData(dialog.querySelector('form'))) : null), {once: true}));
}
// Who may approve a request for a namespace, as far as the hub knows it by name, and that they have to be asked.
const whoApproves = namespace => `${me.approverGroups?.length ? `Members of ${esc(list(me.approverGroups))}` : 'Administrators'} may approve this, and anyone whom the cluster lets approve in ${esc(namespace)}. Asservat tells nobody that it waits: ask one of them.`;
const approvalsOf = r => me.approvalsNeeded > 1 ? `${(r.approvals || []).length} of ${me.approvalsNeeded} approvals${(r.approvals || []).length ? ': ' + esc(r.approvals.join(', ')) : ''}` : '';
const approvedByMe = r => (r.approvals || []).includes(me.name);
const canGiveAdminApproval = r => me.admin && (r.requester !== me.name || me.selfApproval) && !approvedByMe(r);

// The hub lists captures a page at a time, the newest first; pages is how
// many of them the list shows.
let pages = 1;
const pageSize = 50;
// The requests of others that wait for this user's word. An administrator
// has them in the list of captures and of watches; for someone whom a
// cluster lets approve in a namespace they are shown here.
let approvalsAsked = 0;
async function loadApprovals() {
  const mine = ++approvalsAsked;
  let waiting = {captures: [], watches: []}, problem = '';
  if (!me.admin) {
    try { waiting = await call('GET', '/api/approvals'); }
    catch (err) { problem = 'Pending approvals could not be loaded. ' + err.message; }
  }
  if (mine !== approvalsAsked) return;
  $('approvalsProblem').textContent = problem;
  // What still waits for this user's word comes first; what they have approved and that waits for others after it.
  const asks = [...waiting.captures.map(c => ({...c, path: 'captures', is: `capture ${String(c.number).padStart(4, '0')}`})), ...waiting.watches.map(w => ({...w, path: 'watches', is: `a watch (${told(w.when)})`}))]
    .sort((a, b) => approvedByMe(a) - approvedByMe(b));
  const focused = document.activeElement?.closest('#approvals button');
  $('approvals').hidden = !asks.length;
  // What has this user's approval waits for at least one more, also after the number needed was lowered: its next approval starts it.
  $('approvals').innerHTML = !asks.length ? '' : `<h3>${asks.some(a => !approvedByMe(a)) ? 'Awaiting your approval' : 'Awaiting the approval of others'}</h3>` + asks.map(a => `<div class="ask">
    <span class="what"><b>${esc(a.requester)}</b> asks for ${esc(a.is)}: ${esc(list((a.recordings || []).map(r => (kindNames[r.kind] || r.kind) + (settings(r.params) ? ` (${settings(r.params)})` : ''))))} of ${esc(a.workload)} in ${esc(a.cluster)} / ${esc(a.namespace)}
      <div class="muted">${a.reason ? `“${esc(a.reason)}”` : 'No reason given.'}${approvalsOf(a) ? ' · ' + approvalsOf(a) : ''}</div></span>
    <span class="acts">${approvedByMe(a) ? `<span class="muted">You approved. It waits for ${plural(Math.max(1, me.approvalsNeeded - a.approvals.length), 'more approval')}.</span>`
      : `<button class="primary" data-path="${a.path}" data-id="${a.id}" data-act="approve" title="${me.approvalsNeeded > 1 ? 'Give your approval. It starts with the last one it needs.' : 'Let it start'}">Approve</button><button data-path="${a.path}" data-id="${a.id}" data-act="deny" title="Refuse the request. It will not start.">Deny</button>`}</span></div>`).join('');
  if (focused) {
    const same = [...$('approvals').querySelectorAll('button')].find(button => workOf(button) === workOf(focused));
    (same || $('captureFind')).focus();
  }
}
let capturesAsked = 0, countsAsked = 0;
function loadCount() {
  const mine = ++countsAsked;
  return call('GET', '/api/captures/progress').then(said => {
    if (mine === countsAsked) $('captureCount').textContent = said.active || '';
  }).catch(() => { /* Keep the last count until the next refresh. */ });
}
const readApprovals = guard(loadApprovals, 'approvalsProblem');
const followApprovals = onHints(readApprovals), followCount = onHints(loadCount);
function loadCaptures(live = false) {
  // Either badge can still be waiting on a cluster after the capture page is ready.
  if (live) { followApprovals(); followCount(); }
  else { readApprovals(); loadCount(); }
  return loadCapturePage();
}

let capturePageEnd = null;
async function loadCapturePage(older = false) {
  // The hub looks for the words, among all captures: the pages that are loaded here are the newest of what it found.
  // So it does with those in progress and those that have ended.
  const words = $('captureFind').value.split(/\s+/).filter(Boolean), asked = new URLSearchParams(words.length ? {q: words.join(' ')} : {});
  if (captureFilter !== 'all') asked.set('state', captureFilter);
  // Every letter of a search asks anew, and an answer may come after that to a later question: only the last one asked is shown.
  // Append only to the current snapshot. A search or live refresh already in flight
  // needs to finish with all the requested pages, including the newly requested one.
  const append = older && !sought && capturePageEnd?.read === capturesAsked;
  const previousPages = pages;
  if (older) pages++;
  const mine = ++capturesAsked;
  const list = [];
  let last = append ? capturePageEnd : null, lookingFor = sought, more = false;
  for (let i = append ? previousPages : 0; i < pages; i++) {
    if (last) {
      asked.set('before', last.createdAt);
      asked.set('beforeNumber', last.number);
    }
    const page = await call('GET', '/api/captures' + (asked.size ? '?' + asked : '')).catch(err => {
      if (mine === capturesAsked) {
        if (older) pages = previousPages;
        throw err;
      }
    });
    if (mine !== capturesAsked) return;
    list.push(...page);
    last = page.at(-1);
    more = page.length === pageSize;
    if (!more) { pages = i + 1; break; }
    if (lookingFor && page.some(c => c.id === lookingFor)) lookingFor = '';
    if (lookingFor && sought === lookingFor && i + 1 === pages) pages++;
  }
  capturePageEnd = more ? {read: mine, createdAt: last.createdAt, number: last.number} : null;
  $('olderLine').hidden = !more;
  $('noCaptures').hidden = append || !!list.length;
  $('noCaptures').innerHTML = words.length ? 'No captures match.' : captureFilter === 'active' ? 'No captures in progress.' : captureFilter === 'done' ? 'No finished captures yet.'
    : 'No captures yet. <a href="#new">Start one</a>: pick a workload, choose what to record, and the files show up here.';
  // The list is written anew with every change: who works it with the keyboard stays where they were.
  // They stay on the same control of the same capture (a button by what it does, a link by where it leads), or,
  // when that capture has gone, at its place in the list.
  // A control is told by what it does, the pod it opens or where it leads.
  const held = !append && document.activeElement?.closest?.('#captures .capture');
  const focused = held && {id: held.dataset.capture, control: controlKey(document.activeElement), place: [...$('captures').children].indexOf(held)};
  const cards = list.map(c => {
    const open = toggled.has(c.id) ? toggled.get(c.id) : inProgress(c);
    // Each pod's recordings, in the order they were asked for, and under
    // each the files it made. A file of no recording that names its files
    // is one of the profile endpoint's.
    const asked = c.recordings.map(r => r.kind);
    const fileLine = a => {
      // A file with a viewer opens in the browser; every file downloads in its own format.
      const address = `/api/captures/${c.id}/artifacts/${a.name.split('/').map(encodeURIComponent).join('/')}`, name = a.name.split('/')[1];
      const open = a.viewer && a.size ? `<a class="open" href="/view?capture=${c.id}&file=${encodeURIComponent(a.name)}" title="Look at the file here">Open</a>` : '<span></span>';
      return `<div class="file${a.size ? '' : ' nothing'}"><span class="name" title="sha256 ${a.sha256}">${a.size ? `<a href="${a.viewer ? `/view?capture=${c.id}&file=${encodeURIComponent(a.name)}` : address}">${esc(name)}</a>` : esc(name)}</span><span class="is">${esc(a.size ? whatIs(name) : 'empty: nothing was recorded')}</span><span class="size"${a.stored ? ` title="${fileSize(a.size)} to download. The hub stores ${fileSize(a.stored)} of it: a core dump is as large as the memory its process mapped, and what the process never used is not stored."` : ''}>${fileSize(a.size)}</span>${open}<a href="${address}" title="A copy in the file's own format, for your tools">Download</a></div>`;
    };
    const filesByPod = Object.create(null);
    let totalBytes = 0;
    for (const artifact of c.artifacts) {
      const slash = artifact.name.indexOf('/');
      if (slash >= 0) (filesByPod[artifact.name.slice(0, slash)] ||= []).push(artifact);
      totalBytes += artifact.size;
    }
    const folds = c.tasks.length > podsOpen;
    // Once a capture has ended, the pods on which something failed stand first, in their order: among a
    // hundred they are not looked for. While it runs the pods stay where they are.
    const failedOn = t => t.state === 'Failed' || (t.recordings || []).some(r => r.state === 'Failed');
    const tasks = inProgress(c) ? c.tasks : [...c.tasks].sort((a, b) => failedOn(b) - failedOn(a));
    const pods = tasks.map(t => {
      const mine = filesByPod[t.pod] || [];
      // A file whose recording was not asked for, which should not be, is shown all the same.
      const from = a => { const kind = a.recording || (asked.includes('pprof') ? 'pprof' : ''); return asked.includes(kind) ? kind : ''; };
      const of = kind => mine.filter(a => from(a) === kind);
      const states = new Map((t.recordings || []).map(r => [r.kind, r]));
      const groups = asked.map(kind => {
        const r = states.get(kind) || {state: t.recordings?.length ? 'Waiting' : t.state === 'Failed' ? 'Failed' : 'Waiting'};
        const given = settings(c.recordings.find(q => q.kind === kind)?.params);
        return `<div class="rec rec-${esc(r.state)}"><div class="of"><span class="mark" title="${marks[r.state]?.[1] || ''}">${marks[r.state]?.[0] || ''}</span><b>${esc(kindNames[kind] || kind)}</b>${given ? `<span class="given">${esc(given)}</span>` : ''}${r.message ? `<span class="said">${esc(r.message)}</span>` : ''}</div>${of(kind).map(fileLine).join('')}</div>`;
      }).join('');
      const others = of('').map(fileLine).join('');
      const head = `<span>${esc(t.pod)}</span><span class="muted">on ${esc(t.node || 'no node')}${t.recordings?.length ? '' : ' · ' + (c.state === 'PendingApproval' ? 'waits for the approval' : esc(t.state))}</span>`;
      const body = `${groups}${others ? `<div class="rec"><div class="of"><b>Other files</b></div>${others}</div>` : ''}`
        + (t.message && !t.recordings?.some(r => r.message) ? `<div class="muted">${esc(t.message)}</div>` : '');
      if (!folds) return `<div class="podbox open"><div class="pod">${head}</div>${body}</div>`;
      // The line of a folded pod says how each recording went on it and what it left.
      const key = c.id + '/' + t.pod, shown = !!podsToggled.get(key);
      const went = asked.map(kind => { const state = states.get(kind)?.state || (t.state === 'Failed' ? 'Failed' : 'Waiting'); return `<span class="rec-${esc(state)}"><span class="mark" title="${marks[state]?.[1] || ''}">${marks[state]?.[0] || ''}</span>${esc(kindNames[kind] || kind)}</span>`; }).join('');
      return `<div class="podbox folds${shown ? ' open' : ''}"><button class="pod" data-pod="${esc(key)}" aria-expanded="${shown}">${head}<span class="went">${went}</span><span class="muted">${mine.length ? `${plural(mine.length, 'file')}, ${fileSize(mine.reduce((n, a) => n + a.size, 0))}` : 'no files'}</span></button><div class="podbody">${body}</div></div>`;
    }).join('') || '<div class="muted">No pods were recorded.</div>';
    const watchLabel = !c.watch || !waiting ? 'a watch'
      : waiting.has(c.watch) ? '<a href="#watches" title="The watch still waits: go to the watches">a watch</a>' : '<span title="The watch has ended: it made all its recordings, or was deleted.">a watch that has ended</span>';
    const facts = [c.reason && `“${esc(c.reason)}”`, c.durationSeconds ? `time frame ${c.durationSeconds} s` : '', c.watch ? `recorded by ${watchLabel}${c.on ? ' (' + esc(conditions[c.on] || c.on) + ')' : ''}` : '',
      c.approver ? (c.state === 'Denied' ? 'denied by ' + esc(c.approver) : c.approver === c.requester ? '' : 'approved by ' + esc(c.approver)) : c.sensitive ? (c.state === 'PendingApproval' && approvalsOf(c) || 'needs approval') : '', captureDuration(c),
      c.artifacts.length ? `${plural(c.artifacts.length, 'file')}, ${fileSize(totalBytes)}, ${c.keptBy ? `kept until ${new Date(c.expiresAt).toLocaleDateString()} by ${esc(c.keptBy)}: “${esc(c.keptReason)}”` : `deleted on ${new Date(c.expiresAt).toLocaleDateString()}`}` : ''].filter(Boolean).join(' · ');
    // Its requester and administrators may change a capture; others see one that is shared with them.
    const mine = me.admin || c.requester === me.name;
    const sharing = c.shared ? `Shared with everyone who may capture in ${esc(c.namespace)}.` : mine && !(!inProgress(c) && !c.artifacts.length) ? `Only you${me.admin && c.requester !== me.name ? ', ' + esc(c.requester) : ''} and administrators see this capture.` : '';
    // Nothing to share: a request that ended without a file, as a denied one, and that is not shared.
    const empty = !inProgress(c) && !c.artifacts.length && !c.shared;
    const share = !mine || empty ? '' : `<button data-act="share" data-id="${c.id}" data-shared="${c.shared ? '' : '1'}" title="${c.shared ? 'Make it visible to you and administrators only again' : `Let everyone who may capture in ${esc(c.namespace)} look at this capture and download its files. They cannot change or delete it.`}">${c.shared ? 'Stop sharing' : 'Share with the namespace'}</button>`;
    // An administrator keeps a finished capture beyond the retention, or gives it back to it.
    const keeping = !me.admin || inProgress(c) ? ''
      : c.keptBy ? `<button data-act="release" data-id="${c.id}" title="Give it back to the retention. If its time has passed, it is deleted at once.">Stop keeping it</button>`
      : me.maxKeepDays && c.artifacts.length ? `<button data-act="keep" data-id="${c.id}" title="Keep this capture beyond the retention, for up to ${me.maxKeepDays} days, with a reason that the audit log records.">Keep longer</button>` : '';
    // For an administrator, the way to what was done with this capture.
    const audited = me.admin ? `<a class="audited" href="#audit=capture:${encodeURIComponent(c.id)}" title="Who requested, approved, opened and downloaded: the audit log, narrowed to this capture">Audit log of this capture</a>` : '';
    // Whom to ask about a request that waits: nobody is told of it but who looks here.
    const whom = c.state !== 'PendingApproval' ? '' : `<div class="whom muted">${whoApproves(c.namespace)}</div>`;
    // The whole capture in one piece, once it has more than one file and has ended.
    const all = c.artifacts.length > 1 && !inProgress(c) ? `<a class="all" href="/api/captures/${c.id}/archive" title="One tar file with all ${c.artifacts.length} files as they are, and the list of their checksums. Like every download it is outside Asservat's control from then on.">Download all ${c.artifacts.length} files</a>` : '';
    const button = (act, text, title, primary) => `<button data-act="${act}" data-id="${c.id}" title="${title}"${primary ? ' class="primary"' : ''}>${text}</button>`;
    const actions = !mine ? '' : c.state === 'PendingApproval' ? (me.admin ? (canGiveAdminApproval(c) ? button('approve', 'Approve', me.approvalsNeeded > 1 ? 'Give your approval. It starts with the last one it needs.' : 'Let it start', true) : '') + button('deny', 'Deny', 'Refuse the request. It will not start.') : '') + button('cancel', 'Withdraw', 'Withdraw the request')
      : c.state === 'Running' && c.stoppedAt ? button('delete', 'Delete', 'Stop it and delete what it has recorded')
      : c.state === 'Running' ? button('stop', 'Stop and keep', 'Stop recording now and keep the files so far', true) + button('delete', 'Delete', 'Stop it and delete what it has recorded')
      : button('delete', 'Delete', 'Delete the capture and its files');
    const state = {PendingApproval: 'Awaiting approval'}[c.state] || c.state;
    const count = c.artifacts.length ? ` · ${plural(c.artifacts.length, 'file')}, ${fileSize(totalBytes)}` : '';
    // Evidence does not go unnoticed: within two days of its deletion the line says when, which is a working
    // day's notice to download it or have it kept; a kept capture says until when.
    const left = (new Date(c.expiresAt) - Date.now()) / 3600e3;
    const holdAdvice = !me.maxKeepDays ? '' : me.admin ? ', or keep the capture longer' : ', or ask an administrator to keep the capture longer';
    const fate = inProgress(c) || !c.artifacts.length ? '' : c.keptBy ? `<div class="kept" title="Kept beyond the retention by ${esc(c.keptBy)}: ${esc(c.keptReason)}">kept until ${new Date(c.expiresAt).toLocaleDateString()}</div>`
      : left < 48 ? `<div class="soon" title="Its files are deleted on ${new Date(c.expiresAt).toLocaleString()}, when the retention ends. Download them${holdAdvice}.">${left < 1 ? 'deleted within the hour' : left < 24 ? `deleted in ${Math.floor(left)} hours` : `deleted on ${new Date(c.expiresAt).toLocaleDateString('en', {weekday: 'long'})}`}</div>` : '';
    // What tells this capture from the others like it: why it was made.
    const why = c.reason || (c.watch ? 'recorded by a watch' : '');
    return `<div class="capture${open ? ' open' : ''}${freshClass(c.id)}" data-capture="${c.id}">
      <div class="line">
        <span class="number${c.artifacts.length ? ' filed' : ''}" title="Capture ${c.number}${c.artifacts.length ? '' : inProgress(c) ? ': no files yet' : ': no files'}">${String(c.number).padStart(4, '0')}</span>
        <span><span class="pill state ${c.state}">${state}</span>${c.state === 'Running' ? progressOf(c) : `<div class="muted${c.message && !inProgress(c) ? ' error' : ''}" title="${esc(c.message || '')}">${inProgress(c) ? (c.state === 'PendingApproval' ? approvalsOf(c) : '') : esc(c.message) || count.slice(3) || 'no files'}</div>`}${fate}</span>
        <span class="what" title="${esc(c.recordings.map(r => kindNames[r.kind] || r.kind).join(', '))}${why ? '\n' + esc(why) : ''}">${esc(list2(c.recordings.map(r => kindNames[r.kind] || r.kind)))}${why ? `<div class="muted why">${esc(why)}</div>` : ''}</span>
        <span class="where" title="${esc(c.cluster)} / ${esc(c.namespace)} / ${esc(c.workload)}">${esc(c.workload)}<div class="muted">${esc(c.cluster)} / ${esc(c.namespace)}</div></span>
        <span class="when muted">${clock(c.createdAt)}<div>${esc(c.requester)}</div></span>
        <span class="acts">${actions}</span><button class="chev" aria-expanded="${open}" aria-label="Details and files of capture ${c.number}"></button>
      </div>
      <div class="more">
        <div class="facts muted">${facts}</div>
        ${whom}${sharing || share || all || audited || keeping ? `<div class="sharing muted">${sharing} ${share}${keeping}${all}${audited}</div>` : ''}
        ${pods}
      </div></div>`;
  }).join('');
  if (append) $('captures').insertAdjacentHTML('beforeend', cards);
  else $('captures').innerHTML = cards;
  if (sought) {
    const card = document.querySelector(`.capture[data-capture="${CSS.escape(sought)}"]`);
    if (card) {
      card.scrollIntoView({block: 'center'}); card.classList.add('fresh'); sought = '';
    } else {
      sought = '';
      $('capturesProblem').textContent = 'This capture is not there any more, or not yours to see.';
    }
  }
  standAtMade();
  if (focused) {
    const card = document.querySelector(`.capture[data-capture="${focused.id}"]`), near = $('captures').children[Math.min(focused.place, $('captures').children.length - 1)];
    (card ? matchingControl(card, focused.control) || card.querySelector('.chev') : near?.querySelector('.chev') || $('captureFind')).focus();
  }
  countdown();
}
const list2 = words => words.length > 3 ? `${words.slice(0, 3).join(', ')} +${words.length - 3}` : words.join(', ');

$('loginForm').onsubmit = guard(async () => { sessionStorage.setItem('token', $('token').value.trim()); sessionEnded = false; await start(true); }, 'loginProblem');
$('signout').onclick = async () => {
  const sso = !token(); // signed in at the issuer, not with a token
  removeEventListener('pagehide', rememberPlace);
  sessionStorage.clear(); document.cookie = 'asservat_token=; path=/; max-age=0';
  await fetch('/auth/logout', {method: 'POST'}).catch(() => {}); // ends the hub's session of a single sign-on, if any
  // Said on the sign-in page that follows: the issuer's own session goes on.
  if (sso) try { sessionStorage.setItem('signedOut', 'sso'); } catch { /* then it is not said */ }
  location.reload();
};
$('cluster').onchange = guard(loadNamespaces, 'whereProblem');
$('namespace').onchange = guard(loadWorkloads, 'whereProblem');
$('workload').onchange = guard(workloadChanged, 'whereProblem');
$('captureForm').onchange = guard(async e => {
  showParams();
  // A condition that asks for something shows it: its fields come into sight.
  if (e.target.name === 'when') conditionFields()?.scrollIntoView({block: 'nearest', behavior: 'smooth'});
  if (e.target.name === 'when' && kinds().includes('coredump')) await loadProcesses();
  if (e.target.name === 'kind' && e.target.checked) {
    if (['strace', 'coredump'].includes(e.target.value)) await loadProcesses();
    if (e.target.value === 'pprof') await loadProfiles();
  }
}, 'formProblem');
$('profilePath').oninput = showParams;
$('sample').onclick = guard(async () => {
  if (!$('workload').value) return;
  const of = target(), seconds = $('sampleSeconds').value;
  const previous = $('sampleState').textContent;
  $('sample').disabled = true;
  $('sampleState').textContent = `Sampling traffic for ${seconds} seconds…`;
  try {
    const sample = await call('POST', `${namespacePath()}/traffic?${workloadQuery()}&seconds=${seconds}`);
    if (of === target()) showFlows(sample);
  } catch (err) {
    if (of !== target()) return;
    $('sampleState').textContent = previous;
    throw err;
  } finally {
    $('sample').disabled = false;
    $('sample').textContent = 'Look again';
  }
}, 'sampleProblem');
$('flows').onclick = e => {
  const box = e.target.closest('tr')?.querySelector('input');
  if (!box) return;
  if (e.target !== box) box.checked = !box.checked;
  filterChanged();
};
$('filter').oninput = () => filterChanged(true);
$('captureForm').onsubmit = guard(async () => {
  const crash = picked('when') === 'crash', watching = picked('when') !== 'now';
  // What is missing is said at its own step, not after a round trip.
  for (const n of [1, 2, 3]) {
    const problem = stepProblem(n);
    if (problem) return problemAt(...problem);
  }
  const profile = kinds().includes('pprof') ? profileParams() : {};
  // Each chosen kind becomes a recording with the parameters of its section.
  const recordings = kinds().map(kind => {
    const params = {};
    for (const el of document.querySelectorAll(`[data-of="${kind}"]`)) if (!el.closest('[hidden]') && el.value) params[el.dataset.param] = el.value;
    if (kind === 'pcap' && picked('payload')) params.payload = 'true';
    if (kind === 'strace' && picked('strings')) params.strings = 'true';
    if (kind === 'pprof') Object.assign(params, profile);
    if (watching && ['pcap', 'cpu', 'memory', 'strace'].includes(kind)) params.before = String($({pcap: 'beforePcap', cpu: 'beforeCpu', memory: 'beforeMemory', strace: 'beforeStrace'}[kind]).checked);
    if (['coredump', 'strace'].includes(kind) && wantsProcess() && !(kind === 'coredump' && crash) && $('process').value.startsWith('{')) Object.assign(params, JSON.parse($('process').value));
    return {kind, params};
  });
  const request = {cluster: $('cluster').value, namespace: $('namespace').value, workload: $('workload').value, recordings,
    durationSeconds: $('frameBlock').hidden ? 0 : Number($('duration').value || 0), reason: $('reason').value};
  const created = watching ? await call('POST', '/api/watches', {...request, when: condition(), count: Number($('count').value || 1), ...($('beforeSeconds').value > 0 && !$('beforeFields').hidden ? {beforeSeconds: Math.round($('beforeSeconds').value)} : {})}) : await call('POST', '/api/captures', request);
  const waits = created.sensitive && !created.approver && created.state !== 'Queued';
  $('done').textContent = watching ? (waits ? 'The watch is awaiting approval.' : `Watching. The capture will appear under Captures ${told(condition())}.`)
    : waits ? 'Requested. It starts once an administrator approves it.' : 'Started. Follow its progress in the first row below.';
  // Show where it went: the new capture, opened, in its list.
  if (!watching) { toggled.set(created.id, true); keep('openCaptures', toggled); }
  fresh = {id: created.id, until: Date.now() + 4000};
  // Whatever narrows the list could hide it.
  setCaptureFilter('all'); $('captureFind').value = '';
  const list = watching ? 'watches' : 'captures';
  location.hash = '#' + list;
  // The list is shown now, not when the browser gets to say that the address changed: what is not shown
  // cannot be gone to.
  route();
  showStep(1);
  // showStep saves the form. Discard its draft once the request is accepted.
  try { sessionStorage.removeItem('newCapture'); } catch { /* nothing was kept */ }
  const problem = $(list + 'Problem');
  problem.textContent = '';
  try {
    if (watching) await loadWatches();
    else await loadCaptures();
  } catch (err) {
    problem.textContent = `The ${watching ? 'watch' : 'capture'} was created. The list could not be refreshed. ${err.message}`;
    return;
  }
  const row = document.querySelector(watching ? `tr[data-watch="${created.id}"]` : `.capture[data-capture="${created.id}"]`);
  row?.scrollIntoView({block: 'nearest', behavior: 'smooth'});
  // The form went away with what it said last. The keyboard goes on at what was made, and a screen reader
  // says its name.
  if (watching) row?.querySelector('button')?.focus({preventScroll: true});
  else { made = created.id; standAtMade(); }
}, 'formProblem');
function problemAt(id, message) {
  showStep(Number($(id).closest('[data-step]').dataset.step));
  $(id).textContent = message;
  $(id).scrollIntoView({block: 'center', behavior: 'smooth'});
}

// What is entered in the form outlives a reload, as when a phone puts the
// page away and brings it back: it is kept for the browser's session with
// every change, and put back when the page starts. What depends on the
// cluster's answer (a container, a process, the endpoints found) is asked
// for anew and falls back to its first choice where it is gone.
function formKey(el) {
  if (el.dataset.endpoint) return 'endpoint=' + el.dataset.endpoint;
  if (el.type === 'radio' || el.name === 'kind') return el.name + '=' + el.value;
  return el.id || (el.dataset.param ? el.dataset.of + '.' + el.dataset.param : '');
}
const ticks = el => el.type === 'radio' || el.type === 'checkbox';
// Nothing is kept before what was kept is put back: the empty form of a page that starts would take its place.
let formRestored = false;
function keepForm() {
  if (!formRestored) return;
  const entered = {};
  for (const el of $('captureForm').elements) if (formKey(el)) entered[formKey(el)] = ticks(el) ? el.checked : el.value;
  try { sessionStorage.setItem('newCapture', JSON.stringify({step, entered})); } catch { /* then a reload starts the form anew */ }
}
async function restoreKept() {
  let kept = null;
  try { kept = JSON.parse(sessionStorage.getItem('newCapture')); } catch { /* nothing was kept */ }
  if (!kept?.entered) { formRestored = true; return; }
  const savedEndpoints = Object.keys(kept.entered).some(key => key.startsWith('endpoint='));
  const put = el => {
    const was = kept.entered[formKey(el)];
    if (was === undefined) {
      // A newly discovered default must not add another recording to the draft.
      if (el.dataset.endpoint && (savedEndpoints || kept.entered.profilePath)) el.checked = false;
      return false;
    }
    if (ticks(el)) el.checked = was;
    else if (el.tagName !== 'SELECT' || [...el.options].some(o => o.value === was)) el.value = was;
    return el.value === was && was !== '';
  };
  // The place first: each choice loads what the next one is chosen from.
  let missingTarget = '';
  for (const [field, load] of [['cluster', loadNamespaces], ['namespace', loadWorkloads], ['workload', workloadChanged]]) {
    if (put($(field))) await load();
    else if (kept.entered[field]) {
      missingTarget = field;
      break;
    }
  }
  // The recording kinds and trigger decide which lists to discover. Restore the
  // saved process, ports and endpoint checkboxes once those choices exist.
  for (const el of $('captureForm').querySelectorAll('[name=kind], [name=when]')) put(el);
  await Promise.all([loadProcesses(), loadProfiles()]);
  for (const el of $('captureForm').elements) if (formKey(el) && !['cluster', 'namespace', 'workload'].includes(el.id)) put(el);
  showParams();
  // At the step it was at, if what the steps before it need is there.
  let at = 1;
  while (!missingTarget && at < kept.step && !stepProblem(at)) at++;
  formRestored = true;
  showStep(at);
  if (missingTarget) $('whereProblem').textContent = 'The saved ' + missingTarget + ' is no longer available. Review the target before continuing.';
}
// What was kept may name a place that is gone or no longer this user's: the
// form then starts anew, and nothing of that keeps the page from starting.
async function restoreForm() {
  try { await restoreKept(); } catch {
    try { sessionStorage.removeItem('newCapture'); } catch { /* nothing was kept */ }
    // From the clusters on, with none chosen: what follows is loaded for the choice that is made then.
    $('cluster').innerHTML = '';
    // What cannot be loaded then is said where it is chosen.
    await loadClusters().catch(err => { $('whereProblem').textContent = err.message; });
    $('captureForm').reset();
    showParams();
    showStep(1);
  }
  formRestored = true;
}
$('captureForm').addEventListener('input', keepForm);
// The form is filled one step at a time. A step without anything to choose is passed over.
let step = 1;
const stepNeeded = n => n !== 3 || $('nothing').hidden;
function showStep(n) {
  step = n;
  for (const f of document.querySelectorAll('[data-step]')) f.hidden = Number(f.dataset.step) !== step;
  for (const li of $('steps').children) {
    const k = Number(li.dataset.go);
    li.className = k === step ? 'on' : !stepNeeded(k) ? 'skip' : k < step ? 'done' : '';
    li.title = li.className === 'skip' ? 'Nothing to set for what you chose to record. Choose a recording that has settings, such as network traffic, and this step opens.' : '';
  }
  $('back').hidden = step === 1;
  $('next').hidden = step === 4;
  $('submit').hidden = step !== 4;
  placeConditionFields();
  summarize();
  keepForm();
}
// What the step needs before the next one; the message appears at the step.
function stepProblem(n) {
  if (n === 1 && !$('nowhere').hidden) return ['whereProblem', 'There is no namespace here that you may capture in.'];
  if (n === 1 && !$('workload').value) return ['whereProblem', 'Choose a cluster, a namespace and a workload.'];
  if (n === 2 && !kinds().length) return ['kindProblem', 'Choose at least one recording.'];
  if (n === 3 && wantsProcess() && $('process').disabled) return ['processHint', 'The process list is loading. Choose a process when it is ready.'];
  if (n === 3 && kinds().includes('pprof')) try { profileParams(); } catch (err) { return ['profileProblem', err.message]; }
  return null;
}
function go(to) {
  // Going forward checks every step on the way.
  for (let n = step; n < to; n++) {
    const problem = stepProblem(n);
    if (problem) return problemAt(...problem);
  }
  while (!stepNeeded(to)) to += to > step ? 1 : -1;
  // There are four steps.
  showStep(Math.max(1, Math.min(4, to)));
  // The keyboard goes on at the step that came, and a screen reader says its name: "Next" stays where it
  // was, below what changed.
  document.querySelector(`fieldset[data-step="${step}"] legend`).focus({preventScroll: true});
  window.scrollTo({top: 0, behavior: 'smooth'});
}
$('next').onclick = () => go(step + 1);
$('back').onclick = () => go(step - 1);
$('steps').onclick = e => { const li = e.target.closest('li'); if (li && stepNeeded(Number(li.dataset.go))) go(Number(li.dataset.go)); };
// The choices so far, in one line above the steps.
function summarize() {
  const where = $('workload').value ? `${$('workload').value} in ${$('cluster').value} / ${$('namespace').value}` : '';
  const what = kinds().length ? list(kinds().map(k => kindNames[k])) : '';
  const when = step === 4 ? (picked('when') === 'time' ? 'at a time' : conditions[picked('when')] || 'now') : '';
  $('summary').textContent = [where, what, when].filter(Boolean).join('  ·  ');
}
$('watches').onclick = guard(async e => {
  if (!e.target.dataset.id) return;
  const why = e.target.dataset.act === 'deny' ? await denial() : undefined;
  if (why === null) return;
  if (['approve', 'deny'].includes(e.target.dataset.act)) await call('POST', `/api/watches/${e.target.dataset.id}/${e.target.dataset.act}`, why);
  else if (e.target.dataset.act === 'record') await call('POST', `/api/watches/${e.target.dataset.id}/record`);
  else await call('DELETE', `/api/watches/${e.target.dataset.id}`);
  await loadWatches();
}, 'watchesProblem');
// A search begins with its newest page.
$('captureFind').oninput = guard(() => { pages = 1; return loadCapturePage(); }, 'capturesProblem');
$('auditOlder').onclick = guard(loadOlderAudit, 'auditProblem');
$('auditLive').onclick = guard(async () => {
  auditLive = !auditLive;
  auditHeld = 0;
  showAuditLive();
  // What happened meanwhile is asked for anew: also what no hint told of.
  if (auditLive) await followAudit();
}, 'auditProblem');
$('older').onclick = guard(() => loadCapturePage(true), 'capturesProblem');
$('states').onclick = guard(async e => {
  if (!e.target.dataset.filter) return;
  setCaptureFilter(e.target.dataset.filter);
  // What is asked for anew begins with its newest page.
  pages = 1;
  await loadCapturePage();
}, 'capturesProblem');
$('approvals').onclick = guard(async e => {
  const {path, id, act} = e.target.dataset;
  if (!act) return;
  const why = act === 'deny' ? await denial() : undefined;
  if (why === null) return;
  await call('POST', `/api/${path}/${id}/${act}`, why);
  await loadCaptures();
}, 'capturesProblem');
$('captures').onclick = guard(async e => {
  const {act, id} = e.target.dataset, card = e.target.closest('.capture');
  if (!act) {
    // A click on the line of a folded pod opens or closes its files.
    const pod = e.target.closest('button.pod');
    if (pod) {
      podsToggled.set(pod.dataset.pod, pod.parentElement.classList.toggle('open'));
      keep('openPods', podsToggled);
      pod.setAttribute('aria-expanded', pod.parentElement.classList.contains('open'));
      return;
    }
    // A click on the line opens or closes the capture; links and text selection in the details are left alone.
    if (card && e.target.closest('.line')) {
      toggled.set(card.dataset.capture, card.classList.toggle('open'));
      keep('openCaptures', toggled);
      card.querySelector('.chev').setAttribute('aria-expanded', card.classList.contains('open'));
    }
    return;
  }
  const running = card.querySelector('.state.Running');
  if (act === 'delete' && running && !await ask({title: 'Abandon this capture?', text: 'What it has recorded is deleted. "Stop and keep" ends it and keeps the files.', ok: 'Abandon and delete'})) return;
  // Files that are deleted are gone for everyone.
  const number = card.querySelector('.number'), files = card.querySelectorAll('.file').length;
  if (act === 'delete' && !running && files && !await ask({title: `Delete capture ${number.textContent}?`, text: `Its ${files === 1 ? 'file is' : files + ' files are'} deleted for everyone. This cannot be undone.`, ok: 'Delete'})) return;
  const why = act === 'deny' ? await denial() : undefined;
  if (why === null) return;
  if (act === 'keep' || act === 'release') {
    const kept = act === 'keep' ? await keeping() : await ask({title: 'Stop keeping this capture?', text: 'It is the retention\'s again: if its time has passed, it is deleted at once.', ok: 'Stop keeping it'}) ? {days: 0} : null;
    if (kept) await call('POST', `/api/captures/${id}/keep`, kept);
    return kept ? loadCaptures() : undefined;
  }
  if (act === 'share') await call('POST', `/api/captures/${id}/share`, {shared: !!e.target.dataset.shared});
  else await call(act === 'delete' ? 'DELETE' : 'POST', `/api/captures/${id}` + (act === 'delete' ? '' : '/' + act), why);
  await loadCaptures();
}, 'capturesProblem');
showParams();
$('ssoButton').onclick = () => { location.href = '/auth/login'; };
start();
