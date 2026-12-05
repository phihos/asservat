// Opens the console and every viewer in a headless browser, as wide as a
// desk and as narrow as a phone, and fails on what a person would see as
// broken: a script's error, a failed request, a file that does not open, a
// page that runs out of the screen sideways. It drives Chromium over its
// DevTools protocol with what Node has, and needs no package.
//
//   node test/e2e/browser.mjs <hub URL> <token> [an administrator's token]
//
// With an administrator's token it also looks at what only administrators
// see: the audit log, and the list of everyone's captures.
//
// $WATCHES is how many watches wait at least: the page of watches then has to
// list them.
// $UNREADABLE names files, separated by commas, that are known not to be
// what their names say: of those the viewer must say that the hub could not
// open them. With $ONLY_NAMESPACES, a regular expression, it opens only the files of
// captures from namespaces that match: for a hub that holds more than tests.
//
// With $SHOTS, a directory, it saves a picture of every page it checked.
//
// The browser is $CHROME, or the first of the usual names that is installed.
import {spawn, spawnSync} from 'node:child_process';
import {mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const [hub, token, adminToken] = process.argv.slice(2);
const chrome = process.env.CHROME || ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable'].find(name => spawnSync('sh', ['-c', `command -v ${name}`]).status === 0);
if (!hub || !token) { console.error('usage: browser.mjs <hub URL> <token>'); process.exit(2); }
// 78 says that there is no browser, and nothing else does.
if (!chrome) { console.error('no Chromium or Chrome is installed'); process.exit(78); }

const env = {...process.env}; delete env.LD_LIBRARY_PATH;
// The browser's helpers write into the profile for a moment after the browser has ended.
const removed = dir => { try { rmSync(dir, {recursive: true, force: true, maxRetries: 25, retryDelay: 200}); } catch {} };
// Chromium says on its standard error where its DevTools listen. On a busy
// machine it was seen once to say nothing of the kind for half a minute,
// for a reason its output did not tell: a browser that does not start is
// ended and started again, twice at most, before the check gives up. Each
// start has a profile of its own, since a browser that is killed leaves its
// lock in the one it had.
const start = () => new Promise((found, failed) => {
  const profile = mkdtempSync(join(tmpdir(), 'asservat-browser-'));
  const browser = spawn(chrome, ['--headless=new', '--no-sandbox', '--disable-gpu', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'], {env, stdio: ['ignore', 'ignore', 'pipe']});
  let said = '', gone = false;
  // The next start waits until this browser has ended and its profile is removed.
  const giveUp = why => {
    clearTimeout(late);
    const over = () => { removed(profile); failed(new Error(why + ': ' + said.slice(-400))); };
    if (gone) return over();
    browser.once('exit', over);
    browser.kill('SIGKILL');
  };
  const late = setTimeout(() => giveUp('the browser did not start'), 30000);
  const ended = code => { gone = true; giveUp(`the browser ended with ${code}`); };
  browser.on('exit', ended);
  browser.stderr.on('data', d => {
    said += d;
    const m = /DevTools listening on ws:\/\/([^/]+)\//.exec(said);
    if (m) { clearTimeout(late); browser.off('exit', ended); found([browser, m[1], profile]); }
  });
});
let started;
for (let tries = 3; !started; tries--) {
  started = await start().catch(e => { if (tries === 1) throw e; console.error(e.message.split('\n')[0] + '; starting it again'); });
}
const [browser, listening, profile] = started;
const sleep = ms => new Promise(r => setTimeout(r, ms));
let target;
for (let i = 0; i < 50 && !target; i++) { target = (await (await fetch(`http://${listening}/json`).catch(() => null))?.json().catch(() => []) || []).find(t => t.type === 'page'); if (!target) await sleep(100); }
if (!target) { console.error('the browser shows no page'); browser.kill(); process.exit(1); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise(r => ws.onopen = r);
let id = 0, seen = [], signedOut = false, hostile = [];
const waiting = new Map();
ws.onmessage = m => {
  const d = JSON.parse(m.data);
  if (d.id) { waiting.get(d.id)?.(d); waiting.delete(d.id); }
  else if (d.method === 'Runtime.consoleAPICalled' && d.params.type === 'error') seen.push('console: ' + d.params.args.map(a => a.value ?? a.description).join(' '));
  // A request that is held up while hostile answers are on: answered with the hostile one for its address, or let go.
  else if (d.method === 'Fetch.requestPaused') {
    const answer = hostile.find(([at]) => at.test(new URL(d.params.request.url).pathname + new URL(d.params.request.url).search));
    if (answer) send('Fetch.fulfillRequest', {requestId: d.params.requestId, responseCode: answer[2] || 200, responseHeaders: [{name: 'Content-Type', value: 'application/json'}], body: Buffer.from(JSON.stringify(answer[1])).toString('base64')});
    else send('Fetch.continueRequest', {requestId: d.params.requestId});
  }
  // Before signing in the console asks who is there and is told nobody. What a
  // page had begun to ask when the check signed it out is refused as well,
  // and says so.
  else if (d.method === 'Runtime.exceptionThrown') { const said = d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text; if (!(signedOut && /sign in with a bearer token/.test(said))) seen.push('exception: ' + said); }
  else if (d.method === 'Network.responseReceived' && d.params.response.status >= 400 && !(signedOut && d.params.response.status === 401)) seen.push(`HTTP ${d.params.response.status} ${d.params.response.url}`);
};
// A browser that ends, or hangs up, answers nothing more: what waits for it fails.
ws.onclose = () => { for (const answer of waiting.values()) answer({result: {exceptionDetails: {text: 'the browser hung up'}}}); waiting.clear(); };
const send = (method, params = {}) => ws.readyState !== WebSocket.OPEN ? Promise.resolve({result: {exceptionDetails: {text: 'the browser hung up'}}}) : new Promise(r => { waiting.set(++id, r); ws.send(JSON.stringify({id, method, params})); });
const run = async expression => {
  const r = await send('Runtime.evaluate', {expression: `(async () => { ${expression} })()`, awaitPromise: true, returnByValue: true});
  if (r.result.exceptionDetails) throw new Error(r.result.exceptionDetails.exception?.description || 'the page could not be asked');
  return r.result.result.value;
};
// until asks the page again and again, for as long as a slow runner may take.
const until = async (what, expression, seconds = 30) => {
  for (let i = 0; i < seconds * 5; i++) { if (await run(expression).catch(() => false)) return; await sleep(200); }
  throw new Error('waited in vain for ' + what);
};
for (const domain of ['Runtime', 'Page', 'Network']) await send(domain + '.enable');

const widths = {desk: [1400, 900, false], phone: [390, 844, true]};
const failures = [];
// A check has a name; what the browser complains of meanwhile is its failure.
const check = async (name, steps) => {
  seen = [];
  try { await steps(); } catch (err) { seen.push(err.message); }
  // A page may be as wide as it likes inside its own scrolling parts, not as a whole.
  const wide = await run(`return document.documentElement.scrollWidth > innerWidth + 1 ? document.documentElement.scrollWidth + ' of ' + innerWidth : ''`).catch(() => '');
  if (wide) seen.push('the page is wider than the screen: ' + wide + ' px');
  if (process.env.SHOTS) {
    // The page as it stood when it was checked, for a person to look at.
    const shot = await send('Page.captureScreenshot', {format: 'png'});
    mkdirSync(process.env.SHOTS, {recursive: true});
    if (shot.result?.data) writeFileSync(join(process.env.SHOTS, name.replace(/[^a-z0-9.]+/gi, '-') + '.png'), Buffer.from(shot.result.data, 'base64'));
  }
  for (const problem of new Set(seen)) failures.push(`${name}: ${problem}`);
  console.log(`${seen.length ? 'FAIL' : 'ok  '} ${name}`);
};
const open = async url => { await send('Page.navigate', {url}); await until('the page', `return document.readyState === 'complete'`); };

// choose picks a workload in the form for a new capture, as its user does:
// the first cluster, a namespace that these checks may use, and the first workload in it. It
// says whether there was one.
const choose = async () => {
  // Of several clusters none is chosen for the user either.
  await until('clusters to choose from', `return !document.getElementById('captureForm').inert && [...document.getElementById('cluster').options].some(o => o.value)`);
  await run(`const c = document.getElementById('cluster'); if (!c.value) { c.value = [...c.options].find(o => o.value).value; c.dispatchEvent(new Event('change', {bubbles: true})); }`);
  await until('namespaces to choose from', `return [...document.getElementById('namespace').options].some(o => o.value)`);
  const namespace = (await run(`return [...document.getElementById('namespace').options].map(o => o.value)`)).find(n => n && new RegExp(process.env.ONLY_NAMESPACES || '').test(n));
  if (!namespace) return false;
  await run(`const n = document.getElementById('namespace'); if (n.value !== ${JSON.stringify(namespace)}) { n.value = ${JSON.stringify(namespace)}; n.dispatchEvent(new Event('change', {bubbles: true})); }`);
  await until('workloads to choose from', `return [...document.getElementById('workload').options].some(o => o.value)`);
  await run(`const w = document.getElementById('workload'); if (!w.value) { w.value = [...w.options].find(o => o.value).value; w.dispatchEvent(new Event('change', {bubbles: true})); }`);
  return true;
};
for (const [size, [width, height, mobile]] of Object.entries(widths)) {
  await send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile});
  await check(`${size}: signing in`, async () => {
    signedOut = true;
    await open(hub + '/');
    // As someone who has not signed in, also the second time round.
    await run(`sessionStorage.clear(); document.cookie = 'asservat_token=; path=/; max-age=0'; location.reload()`);
    await until('the sign-in form', `return !document.getElementById('login').hidden`);
    const off = await run(`const box = document.getElementById('login').getBoundingClientRect(); return Math.round(Math.abs(box.left + box.width / 2 - document.documentElement.clientWidth / 2))`);
    if (off > 2) throw new Error(`the sign-in form stands ${off} px off the middle of the page`);
    signedOut = false;
    await run(`sessionStorage.setItem('token', ${JSON.stringify(token)}); location.reload()`);
    await until('the list of captures', `return !document.getElementById('app').hidden && document.querySelector('.capture, #noCaptures:not([hidden])')`);
  });
  if (size === 'desk') await check('an unstyled viewer draws rows for the viewport', async () => {
    await run(`const {virtual} = await import('/view/common.js');
      const pane = document.body.appendChild(document.createElement('div'));
      const rows = pane.appendChild(document.createElement('div'));
      try {
        virtual(pane, rows, 20, () => '<div></div>').count(3000);
        if (rows.childElementCount > Math.ceil(innerHeight / 20) + 20)
          throw new Error('drew ' + rows.childElementCount + ' rows before layout');
      } finally { pane.remove(); }`);
  });
  if (size === 'desk') await check('a long recording scrolls to its last row', async () => {
    await run(`const {virtual} = await import('/view/common.js');
      const pane = document.body.appendChild(document.createElement('div'));
      pane.style.cssText = 'height:200px;overflow:auto;position:fixed;inset:0 auto auto 0;width:300px';
      const head = pane.appendChild(document.createElement('div'));
      head.style.cssText = 'height:26px;position:sticky;top:0';
      const rows = pane.appendChild(document.createElement('div'));
      rows.style.position = 'relative';
      const count = 1800000;
      try {
        const list = virtual(pane, rows, 20, (i, top) =>
          '<div data-i="' + i + '" style="position:absolute;top:' + top + 'px;height:20px">' + i + '</div>');
        list.count(count);
        const visible = i => {
          list.draw();
          const row = rows.querySelector('[data-i="' + i + '"]')?.getBoundingClientRect();
          const box = pane.getBoundingClientRect();
          if (!row || row.top < box.top + head.offsetHeight - 1 || row.bottom > box.bottom + 1)
            throw new Error('row ' + i + ' is outside the viewport');
        };
        pane.scrollTop = pane.scrollHeight;
        visible(count - 1);
        list.reveal(1200000, head.offsetHeight);
        visible(1200000);
        list.reveal(0, head.offsetHeight);
        visible(0);
      } finally { pane.remove(); }`);
  });
  if (size === 'desk') await check('text preview at the size limit', async () => {
    await run(`const {textPreview} = await import('/view/common.js');
      for (const tail of ['d', 'def']) {
        const stream = new ReadableStream({start(controller) {
          const encoder = new TextEncoder();
          controller.enqueue(encoder.encode('abc'));
          controller.enqueue(encoder.encode(tail));
          controller.close();
        }});
        const page = await textPreview(stream, 4);
        if (page.text !== 'abcd' || page.truncated !== (tail.length > 1))
          throw new Error('preview of abc' + tail + ' was ' + JSON.stringify(page));
      }
      const bytes = new TextEncoder().encode('猫é');
      for (const [limit, expected] of [[5, '猫é'], [4, '猫�']]) {
        const stream = new ReadableStream({start(controller) {
          controller.enqueue(bytes.subarray(0, 1));
          controller.enqueue(bytes.subarray(1));
          controller.close();
        }});
        const page = await textPreview(stream, limit);
        if (page.text !== expected || page.truncated !== (limit < bytes.length))
          throw new Error('UTF-8 preview at byte ' + limit + ' was ' + JSON.stringify(page));
      }`);
  });
  for (const view of ['captures', 'watches', 'clusters']) await check(`${size}: ${view}`, async () => {
    await run(`location.hash = '#${view}'`);
    await until('the page ' + view, `return !document.querySelector('[data-view=${view}]').hidden`);
    // Where the run says how many watches wait, the page lists them, each with its buttons on one line.
    if (view === 'watches' && process.env.WATCHES) {
      await until('the watches', `return document.querySelectorAll('#watches tr').length >= ${Number(process.env.WATCHES)}`);
      const stacked = await run(`return [...document.querySelectorAll('#watches tr')].some(row => { const tops = [...row.querySelectorAll('button')].map(b => Math.round(b.getBoundingClientRect().top)); return new Set(tops).size > 1; })`);
      if (stacked) throw new Error('the buttons of a watch stand above one another');
    }
    if (view === 'captures') {
      // A capture's details and files open with the keyboard alone.
      await run(`document.querySelector('.capture:not(.open) .chev')?.focus()`);
      for (const type of ['keyDown', 'keyUp']) await send('Input.dispatchKeyEvent', {type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: type === 'keyDown' ? '\r' : undefined});
      await sleep(300);
      const opened = await run(`return (() => { const b = document.activeElement; return !b.classList.contains('chev') || (b.closest('.capture').classList.contains('open') && b.getAttribute('aria-expanded') === 'true'); })()`);
      if (!opened) throw new Error('Enter on a capture did not open its details');
      // The list is written anew with every change: the focus stays on the link it was on.
      const kept = await run(`const link = document.querySelector('.capture.open a.open, .capture.open a[href*="/artifacts/"]'); if (!link) return true; link.focus(); const href = link.getAttribute('href'); await loadCaptures(); return document.activeElement.getAttribute('href') === href`);
      if (!kept) throw new Error('the focus left a file\'s link when the list was written anew');
    }
  });
  // The audit log's address shows someone who is no administrator their captures, not an empty table to pause.
  await check(`${size}: the audit log's address, for who is no administrator`, async () => {
    if (await run(`return me.admin`)) return;
    await run(`location.hash = '#audit'`); await sleep(600);
    const shown = await run(`return [...document.querySelectorAll('[data-view]')].filter(v => !v.hidden).map(v => v.dataset.view).join()`);
    if (shown !== 'captures') throw new Error('the audit log\'s address shows ' + shown);
    seen = seen.filter(problem => !problem.startsWith('HTTP 403 '));
  });
  await check(`${size}: a new capture, step by step`, async () => {
    await run(`location.hash = '#new'`);
    if (!await choose()) return;
    const next = `[...document.querySelectorAll('[data-view=new] button')].find(b => b.offsetParent && /Next/.test(b.innerText))?.click()`;
    await run(next); await sleep(300);
    // Every recording but the profile endpoint, which needs an endpoint chosen.
    await run(`for (const box of document.querySelectorAll('input[name=kind]')) if (!box.checked && box.value !== 'pprof') box.click()`);
    await run(next); await sleep(1500);
    await run(next); await sleep(300);
    await until('the last step', `return !!document.querySelector('input[name=when]')?.offsetParent`);
    // The fields of an endpoint of one's own stand in a line: their names at one height. They are shown for the look only.
    const apart = await run(`const step = document.querySelector('fieldset[data-step="3"]'), part = document.getElementById('profileSection'), other = document.getElementById('otherEndpoint'), was = [step.hidden, part.hidden, other.open];
      step.hidden = part.hidden = false; other.open = true;
      const top = id => document.getElementById(id).closest('label').firstChild, at = id => { const r = document.createRange(); r.selectNodeContents(top(id)); return r.getBoundingClientRect().top; };
      const apart = Math.abs(at('profilePort') - at('profilePath'));
      [step.hidden, part.hidden, other.open] = was; return apart`);
    if (size === 'desk' && apart > 1) throw new Error(`"Port" and "Path" of a custom endpoint stand ${apart} px apart in height`);
    // Every way to start shows its own fields.
    const ways = await run(`return [...document.querySelectorAll('input[name=when]')].map(i => i.value)`);
    for (const way of ways) { await run(`document.querySelector('input[name=when][value="${way}"]').click()`); await sleep(50); }
  });
  // The form chooses nothing for its user where there is a choice, says in
  // its line of choices what is chosen from the start, and shows what a
  // condition asks for at the condition, in sight, and not below all of them.
  await check(`${size}: the form chooses nothing by itself and asks at the condition`, async () => {
    // A form that nobody has filled in: what an earlier check entered is put away first.
    await run(`sessionStorage.removeItem('newCapture'); location.hash = '#new'; location.reload()`); await sleep(1500);
    await until('namespaces to choose from', `return document.getElementById('namespace')?.options.length > 0 && !document.getElementById('app').hidden`);
    await sleep(800);
    const begun = JSON.parse(await run(`const n = document.getElementById('namespace'), w = document.getElementById('workload');
      const none = document.querySelector('#steps li.skip .none'), text = document.createRange(); if (none) text.selectNodeContents(none.previousSibling);
      return JSON.stringify({namespaces: [...n.options].map(o => o.value), namespace: n.value, workload: w.value, summary: document.getElementById('summary').innerText,
        gap: none ? none.getBoundingClientRect().left - text.getBoundingClientRect().right : 0})`));
    if (begun.namespaces.filter(Boolean).length > 1 && (begun.namespace || begun.workload)) throw new Error(`with ${begun.namespaces.length} namespaces to choose from, the form began with ${begun.namespace} and ${begun.workload}`);
    if (begun.workload && !begun.summary.includes(begun.workload)) throw new Error(`the form began with ${begun.workload} chosen and its line of choices says "${begun.summary}"`);
    if (begun.gap > 2) throw new Error(`"none needed" stands ${begun.gap} px away from the step it belongs to`);
    // A namespace in which nothing runs says so in the list of workloads, and nothing goes wrong.
    const nothing = JSON.parse(await run(`const real = window.fetch, n = document.getElementById('namespace'), was = n.value, first = [...n.options].find(o => o.value)?.value;
      if (!first) return '{}';
      window.fetch = (url, options) => /\\/workloads$/.test(String(url)) ? Promise.resolve(new Response('[]', {headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { n.value = first; await loadWorkloads(); } finally { window.fetch = real; }
      const w = document.getElementById('workload'), out = {said: w.options[0]?.text, disabled: w.disabled, problem: document.getElementById('formProblem').innerText};
      n.value = was; await loadWorkloads(); return JSON.stringify(out)`));
    if (nothing.said !== undefined && (nothing.said !== 'No workloads in this namespace' || !nothing.disabled || nothing.problem)) throw new Error('a namespace without workloads: ' + JSON.stringify(nothing));
    // The rest is done where this check may: in a namespace of its own.
    if (!await choose()) return;
    await until('the workload in the line of choices', `return document.getElementById('summary').innerText.includes(document.getElementById('workload').value)`, 10);
    // A double click on "Next" is one step: its second click lands on what the next step puts under the pointer,
    // a recording or a condition, and must not choose it. A click a moment later does. Past the last step there is none.
    const twice = JSON.parse(await run(`const w = document.getElementById('workload'), n = document.getElementById('namespace');
      if (!w.value) return '{}';
      const next = document.getElementById('next'), b = next.getBoundingClientRect(), x = b.left + b.width / 2, y = b.top + b.height / 2;
      const ticked = () => [...document.querySelectorAll('input[name=kind]')].filter(i => i.checked).map(i => i.value).join();
      const before = ticked();
      // The second click of a double click is told from a click by its count, as the browser gives it.
      const second = el => el.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true, detail: 2}));
      next.click();
      const under = document.elementFromPoint(x, y)?.closest('label');
      if (under) second(under);
      const out = {step, under: !!under, before, after: ticked()};
      // Who went on by mistake goes back at once, and a click of its own is taken at once.
      document.getElementById('back').click(); out.back = step; next.click();
      under?.click(); out.later = ticked(); under?.click();
      // It holds for every button: what a double click on one does twice, it undoes, as sharing a capture and unsharing it.
      let pressed = 0; const button = document.createElement('button'); button.type = 'button'; button.onclick = () => pressed++;
      document.getElementById('captureForm').append(button); button.click(); second(button); button.remove(); out.pressed = pressed;
      // A button whose action still runs, as on a slow line, is not pressed again: a second request would make a
      // second capture. It shows that it is at work, and takes the next click once it is done.
      let begun = 0; const slow = document.createElement('button'); slow.type = 'button';
      slow.onclick = guard(async () => { begun++; await new Promise(r => setTimeout(r, 300)); }, 'formProblem');
      document.getElementById('captureForm').append(slow); slow.click(); await new Promise(r => setTimeout(r, 50)); slow.click();
      out.busy = slow.getAttribute('aria-busy'); out.begun = begun;
      await new Promise(r => setTimeout(r, 400)); out.idle = slow.getAttribute('aria-busy'); slow.click(); await new Promise(r => setTimeout(r, 350)); out.again = begun; slow.remove();
      // The lists are written anew while a request runs: the button that then stands in the place of the one
      // that was pressed does the same to the same thing, and is at work as well.
      let listed = 0; const list = document.createElement('div'), row = '<button type="button" data-act="record" data-id="w1">Record now</button><button type="button" data-act="record" data-id="w2">Record now</button>';
      list.onclick = guard(async () => { listed++; await new Promise(r => setTimeout(r, 300)); }, 'formProblem');
      document.getElementById('captureForm').append(list); list.innerHTML = row; list.firstChild.click();
      list.innerHTML = row; await new Promise(r => setTimeout(r, 50)); list.firstChild.click();
      out.redrawn = listed; out.marked = list.firstChild.hasAttribute('aria-busy'); out.other = list.lastChild.hasAttribute('aria-busy');
      list.lastChild.click(); out.another = listed;
      await new Promise(r => setTimeout(r, 400)); out.unmarked = list.firstChild.hasAttribute('aria-busy'); list.remove();
      go(9); out.last = step; out.shown = [...document.querySelectorAll('[data-step]')].filter(f => !f.hidden).length;
      go(1); return JSON.stringify(out)`));
    if (twice.step && (twice.step !== 2 || twice.after !== twice.before)) throw new Error('a double click on "Next" changed what is recorded: ' + JSON.stringify(twice));
    if (twice.step && twice.back !== 1) throw new Error('"Back" right after "Next" was not taken: ' + JSON.stringify(twice));
    if (twice.step && twice.pressed !== 1) throw new Error(`a double click pressed a button ${twice.pressed} times`);
    if (twice.step && (twice.begun !== 1 || twice.busy !== 'true' || twice.idle !== null || twice.again !== 2)) throw new Error('a button whose action still runs: ' + JSON.stringify(twice));
    if (twice.step && (twice.redrawn !== 1 || !twice.marked || twice.other || twice.another !== 2 || twice.unmarked)) throw new Error('a button of a list that is written anew while its action runs: ' + JSON.stringify(twice));
    if (twice.under && twice.later === twice.before) throw new Error('a click a moment after the step changed nothing: ' + JSON.stringify(twice));
    if (twice.step && (twice.last !== 4 || twice.shown !== 1)) throw new Error('past the last step the form shows: ' + JSON.stringify(twice));
    const next = `document.getElementById('next').offsetParent && document.getElementById('next').click()`;
    await run(next); await sleep(300);
    await run(`for (const box of document.querySelectorAll('input[name=kind]')) if (box.checked !== ['pod-state', 'cpu'].includes(box.value)) box.click()`);
    await run(next); await sleep(600); await run(next); await sleep(500);
    await until('the last step', `return !!document.querySelector('input[name=when]')?.offsetParent`);
    await run(`document.querySelector('input[name=when][value=log]').click()`);
    await until('what the chosen condition asks for, in sight', `const fields = document.getElementById('logFields').getBoundingClientRect(); return fields.bottom <= innerHeight + 1 && fields.top >= 0`, 5).catch(() => {});
    await sleep(300);
    // Wide, the conditions stand in rows and it is below them; narrow, right below the chosen one.
    const asked = JSON.parse(await run(`const fields = document.getElementById('logFields').getBoundingClientRect(), group = document.querySelector('input[name=when]:checked').closest(${JSON.stringify(size === 'phone' ? 'label' : '.choice')}).getBoundingClientRect();
      const name = document.createRange(); name.selectNodeContents([...document.querySelector('[data-before=cpu]').childNodes].find(n => n.nodeType === 3 && n.textContent.trim()));
      return JSON.stringify({below: fields.top - group.bottom, seen: fields.bottom <= innerHeight + 1 && fields.top >= 0, lines: name.getClientRects().length,
        pattern: document.getElementById('logPattern').getBoundingClientRect().right, container: document.getElementById('logContainer').getBoundingClientRect().right})`));
    if (asked.below < 0 || asked.below > 40) throw new Error(`what the condition asks for stands ${asked.below} px below its group`);
    // What a field suggests is read in full: a placeholder that is longer than its field is cut off.
    const cut = await run(`const out = new Set(), chosen = document.querySelector('input[name=when]:checked');
      for (const when of document.querySelectorAll('input[name=when]')) { when.click(); await new Promise(r => setTimeout(r, 120));
        for (const i of document.querySelectorAll('#captureForm input[placeholder]')) { if (!i.offsetParent) continue; const was = i.value; i.value = i.placeholder; if (i.scrollWidth > i.clientWidth + 1) out.add(i.id); i.value = was; } }
      chosen.click(); await new Promise(r => setTimeout(r, 300)); return [...out].join()`);
    if (cut && size === 'desk') throw new Error('placeholders that do not fit their fields: ' + cut);
    if (!asked.seen) throw new Error('what the chosen condition asks for is out of sight');
    // Where the fields stand is decided while the step is shown: they are there also after it was left with another kind of recording chosen.
    await run(`document.querySelector('input[name=when][value=cpu]').click()`); await sleep(200);
    await run(`document.getElementById('back').click()`); await sleep(300); await run(next); await sleep(400);
    const again = await run(`return document.getElementById('usageFields').getBoundingClientRect().top - document.querySelector('input[name=when]:checked').closest(${JSON.stringify(size === 'phone' ? 'label' : '.choice')}).getBoundingClientRect().bottom`);
    if (again < 0 || again > 40) throw new Error(`after the step was left and come back to, what the condition asks for stands ${again} px below it`);
    await run(`document.querySelector('input[name=when][value=log]').click()`); await sleep(400);
    if (asked.lines > 1) throw new Error(`the name of a recording to keep running is broken into ${asked.lines} lines`);
    if (size === 'phone' && Math.abs(asked.pattern - asked.container) > 1) throw new Error(`the fields of the condition end at ${asked.pattern} and ${asked.container} px`);
    // What is missing is said, and the cursor stands where it is to be entered.
    await run(`document.getElementById('submit').click()`); await sleep(500);
    const missing = JSON.parse(await run(`return JSON.stringify({said: document.getElementById('formProblem').innerText, at: document.activeElement.id})`));
    if (!/pattern/.test(missing.said) || missing.at !== 'logPattern') throw new Error(`without a pattern the form says "${missing.said}" and the cursor is in "${missing.at}"`);
    // What is entered outlives a reload, as when a phone puts the page away and brings it back: the place, what to record, the condition and what it asks for, at the step it was at.
    await run(`const p = document.getElementById('logPattern'); p.value = 'timeout|refused'; p.dispatchEvent(new Event('input', {bubbles: true}));
      const r = document.getElementById('reason'); r.value = 'why it hangs'; r.dispatchEvent(new Event('input', {bubbles: true}));
      document.querySelector('input[name=kind][value=logs]').click();
      const lines = document.querySelector('[data-of=logs][data-param=tailLines]'); lines.value = '200'; lines.dispatchEvent(new Event('input', {bubbles: true}));
      const instance = document.querySelector('[data-of=logs][data-param=previous]'); instance.value = 'true'; instance.dispatchEvent(new Event('input', {bubbles: true}))`);
    const entered = await run(`return JSON.stringify([document.getElementById('namespace').value, document.getElementById('workload').value])`);
    await run(`location.reload()`); await sleep(1500);
    await until('the form again', `return !document.getElementById('app').hidden && !!document.getElementById('workload').value`, 20).catch(() => {});
    await sleep(800);
    const back = JSON.parse(await run(`return JSON.stringify({place: JSON.stringify([document.getElementById('namespace').value, document.getElementById('workload').value]),
      kinds: [...document.querySelectorAll('input[name=kind]:checked')].map(b => b.value).join(), when: document.querySelector('input[name=when]:checked').value,
      pattern: document.getElementById('logPattern').value, logs: document.querySelector('[data-of=logs][data-param=tailLines]').value + ' ' + document.querySelector('[data-of=logs][data-param=previous]').value, reason: document.getElementById('reason').value, step: document.querySelector('#steps li.on')?.dataset.go, shown: !!document.getElementById('logPattern').offsetParent})`));
    if (back.place !== entered || back.kinds !== 'pod-state,logs,cpu' || back.logs !== '200 true' || back.when !== 'log' || back.pattern !== 'timeout|refused' || back.reason !== 'why it hangs' || back.step !== '4' || !back.shown)
      throw new Error('after a reload the form holds ' + JSON.stringify(back) + ', entered was ' + entered);
    // A place that is refused meanwhile does not keep the page from starting: what was kept is dropped and the form starts anew, with its lists to choose from.
    const anew = JSON.parse(await run(`const real = window.fetch;
      window.fetch = (url, options) => /\\/namespaces(\\/|$)/.test(String(url)) ? Promise.resolve(new Response('{"error":"you may not capture here any more"}', {status: 403, headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { await restoreForm(); } finally { window.fetch = real; }
      return JSON.stringify({kept: sessionStorage.getItem('newCapture') === null || !JSON.parse(sessionStorage.getItem('newCapture')).entered.logPattern, pattern: document.getElementById('logPattern').value,
        step: document.querySelector('#steps li.on')?.dataset.go, clusters: [...document.getElementById('cluster').options].filter(o => o.value).length})`));
    if (!anew.kept || anew.pattern || anew.step !== '1' || !anew.clusters) throw new Error('after a kept place was refused the form holds ' + JSON.stringify(anew));
    // And it is a form to choose in again: a cluster, a namespace, a workload.
    await run(`document.getElementById('cluster').dispatchEvent(new Event('change', {bubbles: true}))`);
    await choose();
    // Sent or put away, it is a form that nobody has filled in again.
    await run(`sessionStorage.removeItem('newCapture')`);
  });
  // One file per viewer and kind of file, of the captures that this user sees.
  const files = await run(`const list = await (await fetch('/api/captures', {headers: {Authorization: 'Bearer ' + sessionStorage.getItem('token')}})).json();
    const seen = new Set(), files = [];
    for (const c of list) if (new RegExp(${JSON.stringify(process.env.ONLY_NAMESPACES || '')}).test(c.namespace)) for (const a of c.artifacts) {
      const kind = a.viewer + ' ' + a.name.split('/').pop().replace(/^.*?([a-z]+\\.?[a-z]*)$/, '$1');
      if (a.viewer && a.size && !seen.has(kind)) { seen.add(kind); files.push({capture: c.id, name: a.name, viewer: a.viewer}); }
    }
    return files`);
  if (!files.length) failures.push(`${size}: no file with a viewer to open`);
  for (const file of files) await check(`${size}: ${file.viewer} viewer, ${file.name.split('/').pop()}`, async () => {
    const rowKey = size === 'desk' && ({log: 'l', strace: 'e'})[file.viewer];
    const fragment = rowKey ? '#' + rowKey + '=1.5' : '';
    await open(`${hub}/view?capture=${file.capture}&file=${encodeURIComponent(file.name)}${fragment}`);
    // The file is open when the viewer shows and the notice has gone; a notice that stays says why not.
    await until('the file to open', `const n = document.getElementById('notice'); return !document.getElementById('root').hidden || (!n.hidden && !/^Opening/.test(n.textContent.trim()))`, 120);
    const notice = await run(`const n = document.getElementById('notice'); return document.getElementById('root').hidden ? n.textContent.trim() : ''`);
    if ((process.env.UNREADABLE || '').split(',').includes(file.name.split('/').pop())) {
      // The hub refused the file, which is the request that failed.
      seen = seen.filter(problem => !problem.startsWith('HTTP 422 '));
      if (!notice.startsWith('The hub could not open this file')) throw new Error('a file that is not what its name says opened, or the viewer did not say why not: ' + notice);
      return;
    }
    if (notice) throw new Error('the file did not open: ' + notice);
    if (rowKey && !await run(`return document.getElementById('${rowKey === 'l' ? 'line' : 'call'}').hidden`)) {
      throw new Error('a fractional row number selected an entry in ' + file.viewer);
    }
    if (file.viewer === 'kube') {
      const reused = await run(`const root = document.getElementById('tree');
        if (root.firstChild) return false;
        const tab = name => document.querySelector('[data-tab="' + name + '"]').click();
        tab('json');
        const tree = root.querySelector('details');
        tab('overview'); tab('json');
        const same = tree && root.firstChild === tree;
        tab('overview'); return same;`);
      if (!reused) throw new Error('the JSON tree must be built on first use and retained across tab switches');
    }
    if (size === 'desk' && file.viewer === 'heap') {
      const kept = await run(`const tab = name => document.querySelector('[data-tab="' + name + '"]').click();
        tab('classes');
        const find = document.getElementById('find'); find.value = 'Order'; find.dispatchEvent(new Event('input'));
        document.querySelector('[data-sort=name]').click(); const link = location.hash;
        tab('overview'); tab('classes');
        const kept = location.hash === link && link.includes('find=Order') && link.includes('sort=name');
        find.value = ''; find.dispatchEvent(new Event('input')); document.querySelector('[data-sort=bytes]').click();
        tab('overview'); return kept;`);
      if (!kept) throw new Error('returning to the heap histogram lost its filter or sort in the copied link');
      // Exercise a cached return even on runners that evict the document from history.
      const summary = `performance.getEntriesByType('resource').find(r => new URL(r.name).pathname.endsWith('/pages/summary'))?.name`;
      const first = await run(`return ${summary}`);
      if (!first) throw new Error('the heap did not open a tool view');
      const address = await run('return location.href');
      await run(`dispatchEvent(new PageTransitionEvent('pagehide', {persisted:true}));
        dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true}))`);
      await until('the reopened heap', `const current = ${summary}; return location.href === ${JSON.stringify(address)} &&
        current && current !== ${JSON.stringify(first)} && document.getElementById('notice').hidden`);
    }
    // The pod's events are read on a phone without moving the page sideways: what happened stands below its reason.
    if (size === 'phone' && file.name.endsWith('/events.json')) {
      const wider = await run(`const page = document.querySelector('#overview .page'); return page.scrollWidth - page.clientWidth`);
      if (wider > 1) throw new Error(`the pod's events are ${wider} px wider than the phone's page`);
    }
    // What a core dump is of leaves the lists their room: a long command line is cut short until it is asked for.
    if (file.viewer === 'core' && !file.name.endsWith('.json')) {
      const share = await run(`const top = document.getElementById('stopped'); if (!top) return 0; const code = top.querySelector('code');
        if (code) code.textContent = '/usr/local/bin/app ' + '--an-option-with-a-long-name=and-a-long-value '.repeat(20); return top.getBoundingClientRect().height / innerHeight`);
      if (share > 0.3) throw new Error(`what the core dump is of takes ${Math.round(share * 100)} % of the window's height`);
      // Words in place of a value that the debugger could not read are not broken inside a word.
      const broken = await run(`const said = [...document.querySelectorAll('#root .value.dim')].find(v => v.offsetParent && v.textContent === 'optimised out'); if (!said) return 0;
        const r = document.createRange(); r.selectNodeContents(said); return r.getClientRects().length`);
      if (broken > 2) throw new Error(`"optimised out" is broken into ${broken} lines`);
    }
    // A viewer reads in order for who goes by headings: none is skipped below the file's name. And what is
    // chosen from a list says what the list is, not only when the pointer rests on it.
    // On each of its views: a view that is not open is not read.
    const read = JSON.parse(await run(`const out = {skipped: [], unnamed: new Set(), keyless: new Set()};
      for (const tab of [null, ...document.querySelectorAll('#root [data-tab]')]) { if (tab && (tab.hidden || !tab.offsetParent)) continue; if (tab) { tab.click(); await new Promise(r => setTimeout(r, 250)); }
        const levels = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')].filter(h => h.offsetParent || h.classList.contains('unseen')).map(h => Number(h.tagName[1]));
        if (levels.some((l, i) => l > (i ? levels[i - 1] : 0) + 1)) out.skipped.push((tab?.dataset.tab || 'first') + ': ' + levels.join(''));
        for (const s of document.querySelectorAll('select')) if (s.offsetParent && !(s.labels?.length || s.getAttribute('aria-label'))) out.unnamed.add(s.id);
        // What scrolls is scrolled with the keys as well: it holds something to go to, or can be gone to itself.
        for (const t of document.querySelectorAll('#root .tab')) if (t.offsetParent && t.tabIndex < 0 && !t.querySelector('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])')) out.keyless.add(t.id || 'a view'); }
      document.querySelector('#root [data-tab]')?.click(); return JSON.stringify({skipped: out.skipped, unnamed: [...out.unnamed].join(), keyless: [...out.keyless].join()})`));
    if (read.keyless) throw new Error(`views of the ${file.viewer} viewer that the keys cannot scroll: ${read.keyless}`);
    // Where the keyboard stands in a pane is seen on all four sides: gone to with Tab, as its user does, the
    // pane has a ring around it that its rows do not lie over.
    for (let i = 0; i < 40; i++) {
      for (const type of ['rawKeyDown', 'keyUp']) await send('Input.dispatchKeyEvent', {type, key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9});
      await sleep(60);
      const pane = JSON.parse(await run(`const e = document.activeElement; if (!e.matches('#root [tabindex="0"]')) return 'null';
        await new Promise(r => setTimeout(r, 100));
        const ring = document.getElementById('ring'), a = e.getBoundingClientRect(), b = ring?.getBoundingClientRect(), over = b && document.elementsFromPoint(b.left + 1, b.top + b.height / 2);
        return JSON.stringify({pane: e.id || e.className, ringed: !!ring && !ring.hidden && Math.abs(a.left - b.left) < 1 && Math.abs(a.top - b.top) < 1 && Math.abs(a.width - b.width) < 1 && Math.abs(a.height - b.height) < 1 && getComputedStyle(ring).outlineStyle === 'solid',
          passes: getComputedStyle(ring || e).pointerEvents === 'none'})`));
      if (pane && (!pane.ringed || !pane.passes)) throw new Error(`the ${file.viewer} viewer's pane ${pane.pane}, gone to with Tab: ${JSON.stringify(pane)}`);
    }
    if (read.skipped.length || read.unnamed) throw new Error(`the ${file.viewer} viewer's headings skip a level on ${read.skipped.join('; ') || 'no view'} and its lists without a name are: ${read.unnamed || 'none'}`);
    // Text without timestamps, as a class histogram, offers no switch for them.
    if (file.viewer === 'log') {
      // What a program writes for a terminal, colours and the like, is not shown as stray characters: a line reads
      // as it would there, and is found by its text. The file itself keeps every byte.
      const plain = JSON.parse(await run(`const {plain} = await import('/view/log.js');
        return JSON.stringify(['\\u001b[31mERROR\\u001b[0m red', '\\u001b[1;32mOK\\u001b[0m\\r', '\\u001b]0;title\\u0007shown', 'kept [31m as written', 'a\\u001b[2Kb'].map(plain))`));
      if (plain.join('|') !== 'ERROR red|OK|shown|kept [31m as written|ab') throw new Error('lines written for a terminal read: ' + JSON.stringify(plain));
      const details = await run(`const {logDetail} = await import('/view/log.js');
        return ['{"id":9007199254740993}', '{"tag":"first","tag":"last"}', '{"s":"two  words","n":1}', '{broken'].map(logDetail)`);
      if (details[0] !== '{"id":9007199254740993}' || details[1] !== '{"tag":"first","tag":"last"}' ||
          details[2] !== '{\n  "s": "two  words",\n  "n": 1\n}' || details[3] !== '{broken') {
        throw new Error('selected JSON log lines: ' + JSON.stringify(details));
      }
      const offered = JSON.parse(await run(`const s = document.getElementById('stamps'); return JSON.stringify({shown: !!s.offsetParent, stamped: !!document.querySelector('#root .l .ts')})`));
      if (offered.shown !== offered.stamped) throw new Error(`timestamps ${offered.stamped ? 'are there and no switch is offered' : 'are not there and a switch is offered'}`);
      if (size === 'desk') {
        const late = await run(`const view = (await import('/view/log.js')).default;
          const root = document.getElementById('root'), fetchFile = window.fetch;
          try {
            window.fetch = async () => new Response('context\\n'.repeat(20) + '2026-01-03T01:02:03Z fatal error');
            await view(root);
            return !document.getElementById('stamps').closest('label').hidden;
          } finally { window.fetch = fetchFile; }`);
        if (!late) throw new Error('a log with a timestamp after its preamble hides the timestamp switch');
        const linked = await run(`const view = (await import('/view/log.js')).default;
          const {onMoment} = await import('/view/common.js'), real = window.fetch;
          const second = Date.parse('2026-01-03T01:02:03Z') / 1000;
          let selected;
          try {
            onMoment(at => { selected = String(at); });
            history.replaceState(null, '', '#at=' + second + '.123700002');
            window.fetch = async () => new Response('2026-01-03T01:02:03.123700001Z before\\n2026-01-03T02:02:03.123700002+01:00 here\\n2026-01-03T01:02:04Z later');
            await view(document.getElementById('root'));
            return {line: document.getElementById('line').textContent, selected, expected: second + '.123700002'};
          } finally { window.fetch = real; }`);
        if (!linked.line.endsWith('here') || linked.selected !== linked.expected)
          throw new Error('subsecond moment across viewers: ' + JSON.stringify(linked));
      }
    }
    // A viewer whose session has ended says that, and not that the file could not be opened: the file is fine.
    if (size === 'desk' && file.viewer === 'pcap') {
      await run(`document.cookie = 'asservat_token=; path=/; max-age=0'; location.reload()`).catch(() => {});
      await until('the word of a viewer without a session', `const n = document.getElementById('notice'); return !n.hidden && !n.classList.contains('opening')`, 20);
      const said = await run(`const said = document.getElementById('notice').innerText; document.cookie = 'asservat_token=' + sessionStorage.getItem('token') + '; path=/; SameSite=Strict'; return said`);
      if (!/sign in/i.test(said) || /could not open/i.test(said)) throw new Error('a viewer without a session says: ' + said);
      seen = seen.filter(problem => !problem.startsWith('HTTP 401 '));
      await run(`location.reload()`).catch(() => {});
      await until('the viewer again', `return document.getElementById('notice').hidden`, 30);
    }
    // The tools of a packet capture go on to the right on a phone: the row fades out there, and its last tool can be moved clear of the fade.
    if (size === 'phone' && file.viewer === 'pcap') {
      const row = JSON.parse(await run(`const tools = document.querySelector('.narrow.onward'); tools.scrollLeft = 99999;
        const out = {fades: (getComputedStyle(tools).maskImage || getComputedStyle(tools).webkitMaskImage || '').includes('gradient'), last: innerWidth - tools.querySelector('button:last-of-type').getBoundingClientRect().right};
        tools.scrollLeft = 0; return JSON.stringify(out)`));
      if (!row.fades || row.last < 30) throw new Error(`the row of tools ${row.fades ? 'fades' : 'does not fade'} at its end and its last tool stops ${row.last} px before it`);
    }
    // Every table of a viewer has a name for a screen reader, on each of its views.
    const unnamed = await run(`let n = 0; for (const tab of [null, ...document.querySelectorAll('#root [data-tab]')]) { if (tab && (tab.hidden || !tab.offsetParent)) continue; if (tab) { tab.click(); await new Promise(r => setTimeout(r, 250)); }
      const others = [...document.querySelectorAll('#root [data-tab]:not(.on)')].map(t => t.textContent.trim());
      n += [...document.querySelectorAll('#root table')].filter(t => t.offsetParent && (!(t.getAttribute('aria-label') || '').trim() || others.includes(t.getAttribute('aria-label')))).length; }
      document.querySelector('#root [data-tab]')?.click(); return n`);
    if (unnamed) throw new Error(`${unnamed} tables of the ${file.viewer} viewer have no name for a screen reader, or that of another tab`);
    // How many system calls there are is said once while all of them are shown.
    if (file.viewer === 'strace') {
      const tally = await run(`return document.getElementById('shown').innerText`);
      if (!/^[\d,]+ entr(y|ies)$/.test(tally)) throw new Error(`with nothing narrowed the trace says "${tally}"`);
    }
    // Every view of the file, and the first row of its list.
    const tabs = await run(`return [...document.querySelectorAll('#root [data-tab]')].filter(b => !b.hidden).map(b => b.dataset.tab)`);
    for (const tab of tabs) {
      await run(`document.querySelector('#root [data-tab="${tab}"]').click()`); await sleep(150);
      // A summary says which call its numbers are of without scrolling sideways.
      const hidden = await run(`const name = document.querySelector('#summary:not([hidden]) tbody td.name'); if (!name) return false; const at = name.getBoundingClientRect(); return at.left < 0 || at.right > innerWidth`);
      if (hidden) throw new Error('the summary\'s numbers stand without the name of their call in sight');
      // A stack's frame begins on the line of its "at", however long it is.
      const alone = await run(`return [...document.querySelectorAll('#threads:not([hidden]) .frames div')].some(frame => { const text = frame.firstChild; if (!text || text.nodeType !== 3 || text.length < 5) return false; const start = document.createRange(); start.setStart(text, 0); start.setEnd(text, 5); return start.getClientRects().length > 1; })`);
      if (alone) throw new Error('a frame of a stack stands on the line below its "at"');
      // An address in a core's modules and mappings stands on one line.
      const broken = await run(`return [...document.querySelectorAll('#modules:not([hidden]) td.value, #map:not([hidden]) td.value')].some(cell => { const range = document.createRange(); range.selectNodeContents(cell); return range.getClientRects().length > 1; })`);
      if (broken) throw new Error('an address of a core is broken over several lines');
    }
    await run(`document.querySelector('#root .row, #root .c, #root .l, #root .g')?.click()`); await sleep(150);
    if (size === 'desk' && file.name.endsWith('/pod.json')) {
      const states = await run(`const {default: render} = await import('/view/kube.js'), real = window.fetch;
        const pod = {metadata: {name: 'starting'}, spec: {containers: [{name: 'web'}, {name: 'worker'}]},
          status: {phase: 'Pending', containerStatuses: [{name: 'web', state: {}, restartCount: 0}]}};
        window.fetch = async () => Response.json(pod);
        try {
          await render(document.getElementById('root'));
          return [...document.querySelectorAll('.container h3 .badge')].map(b => b.textContent);
        } finally { window.fetch = real; }`);
      if (states.join(', ') !== 'Waiting, Unknown') throw new Error('container states in a pending pod: ' + states);
    }
    if (file.name.endsWith('/jvm-threaddump.txt')) {
      const menus = await run(`return ['files', 'moment'].map(id =>
        [...document.getElementById(id).options].some(o => o.value.endsWith('/jvm-histogram.txt')))`);
      if (!menus[0] || menus[1]) throw new Error('the class histogram belongs in the file switcher only');
    }
    if (size === 'desk' && file.viewer === 'pcap') {
      for (const stage of ['frame', 'intervals']) {
        const current = await run(`const real = window.fetch;
          let release, started;
          const delayed = new Promise(resolve => { started = resolve; });
          window.fetch = async (url, opts) => {
            const p = JSON.parse(opts.body);
            if (url.endsWith('/' + ${JSON.stringify(stage)}) && (p.filter === 'older' || p.frame === 2)) {
              started(); await new Promise(resolve => { release = resolve; });
            }
            if (url.endsWith('/intervals')) return Response.json({frames: 1});
            if (url.endsWith('/frames')) return Response.json([{num: p.filter === 'older' ? 2 : 3, c: ['packet']}]);
            return Response.json({tree: [{l: 'packet ' + p.frame}], bytes: ''});
          };
          const apply = filter => {
            document.getElementById('filter').value = filter;
            return document.getElementById('filterForm').onsubmit(new Event('submit'));
          };
          try {
            const old = apply('older'); await delayed; await apply('newer'); release(); await old;
            return [document.getElementById('details').textContent, location.hash];
          } finally { window.fetch = real; }`);
        if (current[0] !== 'packet 3' || current[1] !== '#f=newer&p=3') throw new Error('packet selected after filtering: ' + current);
      }
    }
    // A thread without frames says so where its stack would stand.
    const silent = await run(`const kinds = [...document.querySelectorAll('#kinds button')].map(b => b.dataset.kind); for (const kind of kinds.length ? kinds : ['']) { if (kind) document.querySelector('#kinds [data-kind="' + kind + '"]').click(); for (const id of [...document.querySelectorAll('#threads [data-thread]')].slice(0, 50).map(r => r.dataset.thread)) { document.querySelector('#threads [data-thread="' + id + '"]').click(); if (!document.getElementById('stack').textContent.trim()) return (kind || 'threads') + ' ' + id; } } document.querySelector('#kinds button')?.click(); return ''`);
    if (silent) throw new Error('the stack of a thread without frames is left empty: ' + silent);
    if (size === 'desk' && file.name.endsWith('/events.json')) {
      const shown = await run(`const {default: render} = await import('/view/kube.js'), real = window.fetch;
        const events = [{eventTime: '2026-01-03T01:00:00Z', series: {count: 12, lastObservedTime: '2026-01-03T03:00:00.000002Z'}},
          {count: 2, lastTimestamp: '2026-01-03T03:00:00Z'},
          {series: {count: 3, lastObservedTime: '2026-01-03T03:00:00.000001Z'}}];
        window.fetch = async () => Response.json(events);
        try {
          await render(document.getElementById('root'));
          return [...document.querySelectorAll('.events tbody tr')].map(r => [r.dataset.at, r.cells[4].textContent]);
        } finally { window.fetch = real; }`);
      if (JSON.stringify(shown) !== JSON.stringify([['2026-01-03T03:00:00.000002Z', '12'], ['2026-01-03T03:00:00.000001Z', '3'], ['2026-01-03T03:00:00Z', '2']])) {
        throw new Error('latest event times and counts: ' + JSON.stringify(shown));
      }
    }
    if (size === 'desk' && ['heap', 'pcap'].includes(file.viewer)) {
      const handled = await run(`const kind = ${JSON.stringify(file.viewer)}, {default: render} = await import('/view/' + kind + '.js');
        const sources = window.EventSource, fetchFile = window.fetch;
        let stream, closed = false;
        window.EventSource = class {constructor() { stream = this; } close() { closed = true; }};
        window.fetch = async url => url.endsWith('/status') ? Response.json({frames: 1, columns: ['Time']}) : Response.json({error: 'packet detail unavailable'}, {status: 503});
        try {
          render(document.getElementById('root'));
          await stream.onmessage({data: 'synthetic'});
          if (kind === 'pcap') return !closed && document.getElementById('notice').hidden && document.getElementById('field').textContent === 'packet detail unavailable';
          return closed && !!document.getElementById('retry') && document.getElementById('notice').textContent.includes('503');
        } finally { window.EventSource = sources; window.fetch = fetchFile; }`);
      if (!handled) throw new Error('unexpected recovery after a failed ' + file.viewer + ' viewer request');
    }
    // A core's threads are gone through with the arrow keys.
    const second = await run(`const rows = document.querySelectorAll('#threads [data-thread]'); if (rows.length < 2) return ''; rows[0].click(); document.getElementById('threads').focus(); return rows[1].dataset.thread`);
    if (second) {
      for (const type of ['keyDown', 'keyUp']) await send('Input.dispatchKeyEvent', {type, key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40});
      await sleep(150);
      if (await run(`return document.querySelector('#threads .selected')?.dataset.thread`) !== second) throw new Error('the arrow key did not go to the next thread');
    }
    if (size === 'desk' && file.name.endsWith('.jfr')) {
      const result = await run(`const {default: render} = await import('/view/pprof.js');
        const real = window.fetch, stream = window.EventSource, at = '2026-01-02T03:04:05Z';
        let opened = false, calls = 0;
        window.EventSource = class { constructor() { opened = true; } };
        window.fetch = async path => {
          calls++;
          if (calls === 1) return Response.json(Array.from({length: 50}, (_, i) => ({number: 80-i, createdAt: at, artifacts: []})));
          const cursor = new URL(path, location.href).searchParams;
          if (cursor.get('before') !== at || cursor.get('beforeNumber') !== '31') throw Error('wrong cursor');
          if (calls === 2) return new Response('', {status: 503});
          return Response.json([{id:'older', workload:'test', createdAt:at, artifacts:[{name:${JSON.stringify(file.name)}, viewer:'pprof'}]}]);
        };
        try {
          await render(document.getElementById('root'), {capture: {workload: 'test'}});
          const older = document.getElementById('olderProfiles');
          if (!opened || older.hidden) return 'older page unavailable';
          await older.onclick();
          if (older.hidden || older.disabled) return 'cannot retry';
          await older.onclick();
          return older.hidden && document.getElementById('base').options[1]?.value === 'older/' + ${JSON.stringify(file.name)} ? 'found' : 'missing';
        } finally { window.fetch = real; window.EventSource = stream; }`);
      if (result !== 'found') throw new Error('an older comparison profile: ' + result);
    }
    if (size === 'desk' && file.viewer === 'strace') {
      const shown = await run(`const {default: render} = await import('/view/strace.js'), real = window.fetch;
        const pod = ${JSON.stringify(file.name.split('/')[0])}, name = ${JSON.stringify(file.name)};
        const capture = {createdAt: '2026-01-01T00:00:00Z', tasks: [{pod: 'other', recordings: []},
          {pod, recordings: [{kind: 'strace', startedAt: '2026-01-03T00:59:00Z'}]}]};
        history.replaceState(null, '', '#at=' + Date.parse('2026-01-03T01:02:03Z') / 1000);
        window.fetch = async () => new Response(['01:02:03 <... read resumed>) = -1 EINTR (Interrupted system call) <0.003000>', '01:02:04 write(1) = 0'].join('\\n'));
        try { await render(document.getElementById('root'), {capture, artifact: {name}}); return document.getElementById('call').textContent; }
        finally { window.fetch = real; }`);
      if (!shown.includes('read(…)') || !shown.includes('EINTR')) throw new Error('call at the selected recording time: ' + shown);
      await run(`document.querySelector('[data-tab=summary]').click();
        const button = document.querySelector('#summary tr[data-name=write] button');
        if (!button) throw new Error('the write summary has no keyboard control');
        button.focus()`);
      await send('Input.dispatchKeyEvent', {type:'keyDown', key:'Enter', code:'Enter', windowsVirtualKeyCode:13, text:'\r'});
      await send('Input.dispatchKeyEvent', {type:'keyUp', key:'Enter', code:'Enter', windowsVirtualKeyCode:13});
      const filtered = await run(`const syscall = document.getElementById('syscall');
        return !document.getElementById('calls').hidden && syscall.value === 'write' && document.activeElement === syscall`);
      if (!filtered) throw new Error('Enter on the write summary did not lead to the filtered calls');
      for (const empty of [false, true]) {
        await run(`const {default: render} = await import('/view/strace.js'), real = window.fetch;
          const stat = name => ({name, calls:1, errors:0, seconds:0});
          const whole = {calls:${empty} ? [] : [stat('read'), stat('write')], total:{calls:${empty ? 0 : 2}, errors:0, seconds:0}};
          const padding = new Uint8Array(1 << 20);
          window.fetch = async path => path.includes('/summaries/') ? Response.json(whole) : new Response(new ReadableStream({
            start(c) {
              c.enqueue(new TextEncoder().encode('01:02:03 read(1) = 0\\n'));
              for (let i = 0; i < 64; i++) c.enqueue(padding);
              c.close();
            }
          }));
          try { await render(document.getElementById('root'), {capture:{id:'demo'}, artifact:{name:'p/file.strace'}}); }
          finally { window.fetch = real; }`);
        await until('the whole trace summary', `return document.querySelector('#summary .said')?.textContent.includes('whole trace')`);
        const rows = await run(`return [...document.querySelectorAll('#summary tbody tr')].map(r =>
          [r.cells[0].textContent, r.dataset.name || '', !!r.querySelector('button')])`);
        const expected = empty ? [] : [['read','read',true], ['write (outside preview)','',false]];
        if (JSON.stringify(rows) !== JSON.stringify(expected)) throw new Error('whole trace rows: ' + JSON.stringify(rows));
        if (!empty) {
          const picked = await run(`document.querySelector('[data-tab=summary]').click();
            document.querySelector('#summary tr[data-name=read] td:last-child').click();
            return !document.getElementById('calls').hidden && document.getElementById('syscall').value === 'read'`);
          if (!picked) throw new Error('clicking the count for a syscall did not open its calls');
        }
      }
    }
    if (size === 'desk' && file.name.endsWith('/web.log')) {
      const range = await run(`const {default: render} = await import('/view/log.js'), real = window.fetch;
        window.fetch = async () => new Response(['2026-03-01T00:15:00.123456789+02:00 one', '2026-02-28T19:30:01-04:00 two'].join('\\n'));
        try { await render(document.getElementById('root')); return document.getElementById('span').textContent; }
        finally { window.fetch = real; }`);
      if (range !== '2 lines · 2026-02-28 22:15:00 to 2026-02-28 23:30:01 UTC') throw new Error('UTC range of offset timestamps: ' + range);
    }
  });
}
await check('desk: a saved capture cannot resume against a replacement target', async () => {
  await open(hub + '/?synthetic-replacement#new');
  await until('the form', `return formRestored && document.getElementById('loading').hidden`);
  const result = await run(`const real = window.fetch, previous = sessionStorage.getItem('newCapture');
    try {
      const current = {cluster:'demo', namespace:'apps', workload:'Pod/worker'};
      window.fetch = async path => Response.json(path.endsWith('/clusters') ? [{name:current.cluster, nodes:[]}]
        : path.endsWith('/namespaces') ? [current.namespace] : path.endsWith('/workloads') ? [current.workload] : []);
      for (const field of Object.keys(current)) {
        formRestored = false;
        $('captureForm').reset();
        $('cluster').innerHTML = '';
        await loadClusters();
        sessionStorage.setItem('newCapture', JSON.stringify({step:4, entered:{...current, [field]:'retired', reason:'old target'}}));
        await restoreForm();
        if (step !== 1 || $('reason').value !== 'old target' || !$('whereProblem').textContent.includes(field)) return field + ' at step ' + step + ' with ' + $('reason').value;
      }
      return 'reviewed';
    } finally {
      window.fetch = real;
      if (previous === null) sessionStorage.removeItem('newCapture'); else sessionStorage.setItem('newCapture', previous);
    }`);
  if (result !== 'reviewed') throw new Error('restored a draft against a replacement: ' + result);
});
await check('desk: a slow previous target does not replace the current choices', async () => {
  // The next check navigates back to the real form with its original choices.
  await open(hub + '/?synthetic-targets#new');
  await until('the form', `return formRestored && document.getElementById('loading').hidden && document.getElementById('cluster').options.length > 0`);
  const result = await run(`const real = window.fetch;
    try {
      for (const [field, next, load] of [['cluster', 'namespace', loadNamespaces], ['namespace', 'workload', loadWorkloads], ['workload', 'container', workloadChanged]]) {
        const select = document.getElementById(field);
        select.innerHTML = options(['previous', 'current']);
        let release;
        window.fetch = () => new Promise(resolve => { release = () => resolve(new Response(JSON.stringify(['old-a', 'old-b']))); });
        select.value = 'previous'; const previous = load();
        window.fetch = async () => new Response(JSON.stringify(['new-a', 'new-b']));
        select.value = 'current'; await load();
        release(); await previous;
        const values = [...document.getElementById(next).options].map(o => o.value);
        if (!values.includes('new-a') || values.includes('old-a')) return field + ': ' + values.join(', ');
      }
      $('cluster').innerHTML = options(['retired']);
      $('namespace').innerHTML = options(['old-namespace']);
      $('workload').innerHTML = options(['Pod/old']);
      window.fetch = async path => Response.json(path === '/api/clusters' ? [{name:'replacement', nodes:[]}]
        : path.endsWith('/namespaces') ? ['fresh-namespace'] : []);
      await loadClusters();
      if ($('cluster').value !== 'replacement' || $('namespace').value !== 'fresh-namespace' || $('workload').value) {
        return target();
      }
      window.fetch = async () => Response.json([]);
      await loadClusters();
      if ($('namespace').value || !$('namespace').disabled || !$('workload').disabled) return 'stale choices';
      return 'current';
    } finally { window.fetch = real; }`);
  if (result !== 'current') throw new Error('an earlier selection replaced the current one: ' + result);
});
await check('desk: sampling traffic preserves the packet filter until a flow is chosen', async () => {
  await open(hub + '/?synthetic-sample-error#new');
  await until('the form', `return formRestored && $('loading').hidden`);
  const result = await run(`const real = window.fetch;
    try {
      $('workload').innerHTML = '<option>Deployment/first</option><option>Deployment/next</option>';
      showFlows({pods:['one'], seconds:5, flows:[{direction:'in', packets:1, bytes:64, label:'HTTP', filter:'tcp port 80'}]});
      $('flows').querySelector('input').click();
      const previous = $('sampleState').textContent;
      let respond;
      window.fetch = () => new Promise(resolve => { respond = () => resolve(Response.json({error:'fixture unavailable'}, {status:503})); });
      const first = $('sample').onclick();
      respond(); await first;
      const kept = $('filter').value === 'tcp port 80' && $('flows').querySelector('input')?.checked &&
        $('sampleState').textContent === previous && $('sampleProblem').textContent.includes('fixture unavailable');
      const next = $('sample').onclick();
      $('workload').value = 'Deployment/next';
      showFlows(null);
      $('filter').value = 'udp port 53'; $('filter').oninput();
      respond(); await next;
      const afterFailure = $('filter').value;
      window.fetch = async () => Response.json({pods:['one'], seconds:5, flows:[{direction:'in', packets:1, bytes:64, label:'HTTP', filter:'tcp port 80'}]});
      await $('sample').onclick();
      const afterSuccess = $('filter').value;
      $('flows').querySelector('input').click();
      const selected = $('filter').value;
      showFlows(null);
      return {kept, afterFailure, afterSuccess, selected, reset:$('filter').value, error:$('sampleProblem').textContent, disabled:$('sample').disabled};
    } finally { window.fetch = real; }`);
  if (!result.kept || result.afterFailure !== 'udp port 53' || result.afterSuccess !== 'udp port 53' ||
      result.selected !== 'tcp port 80' || result.reset || result.error || result.disabled) throw new Error(JSON.stringify(result));
});
await check('desk: reselecting a recording retries discovery after a failed lookup', async () => {
  await open(hub + '/?synthetic-discovery-retry#new');
  await until('the form', `return formRestored && $('loading').hidden`);
  const result = await run(`const real = window.fetch, calls = {profiles:0, processes:0};
    try {
      $('workload').innerHTML = '<option>Deployment/fixture</option>';
      for (const box of document.querySelectorAll('input[name=kind]')) box.checked = false;
      containers = ['first', 'second'];
      window.fetch = async (url, opts) => {
        const op = new URL(url, location.href).pathname.split('/').pop();
        if (!Object.hasOwn(calls, op)) return real(url, opts);
        if (++calls[op] === 1) return Response.json({error:'fixture unavailable'}, {status:503});
        return Response.json(op === 'profiles' ? {ports:[6060], profiles:[{port:6060, endpoint:'heap', name:'Fixture profile'}]} :
          {processes:[{container:'first', name:'worker', executable:'/bin/worker', processes:1, pods:1},{container:'second', name:'side', executable:'/bin/side', processes:1, pods:1}]});
      };
      for (const kind of ['strace', 'pprof']) {
        const box = document.querySelector('input[name=kind][value=' + kind + ']');
        box.checked = true;
        await $('captureForm').onchange({target:box});
        if (kind === 'strace') $('process').value = JSON.stringify({container:'second'});
        else $('profilePath').value = '/fixture/profile';
        const logs = document.querySelector('input[name=kind][value=logs]');
        logs.checked = true; await $('captureForm').onchange({target:logs});
        if (calls[kind === 'strace' ? 'processes' : 'profiles'] !== 1) throw new Error('an unrelated recording retried ' + kind);
        logs.checked = false; await $('captureForm').onchange({target:logs});
        for (const checked of [false,true,false,true,false]) {
          box.checked = checked;
          await $('captureForm').onchange({target:box});
        }
      }
      return {calls, selected:$('process').value, custom:profileParams(), open:$('otherEndpoint').open, processes:$('process').textContent, profiles:$('profileChoices').textContent};
    } finally { window.fetch = real; }`);
  if (result.calls.profiles !== 2 || result.calls.processes !== 2 ||
      !result.open || result.custom.path !== '/fixture/profile' || result.custom.port !== '6060' ||
      result.selected !== JSON.stringify({container:'second'}) || !result.processes.includes('/bin/worker') || !result.profiles.includes('Fixture profile')) throw new Error(JSON.stringify(result));
});
await check('desk: a saved process and profile endpoint survive discovery on reload', async () => {
  await open(hub + '/?synthetic-discovery#new');
  await until('the form', `return formRestored && document.getElementById('loading').hidden`);
  const result = await run(`const real = window.fetch, previous = sessionStorage.getItem('newCapture');
    try {
      $('cluster').innerHTML = options(['demo']);
      const programs = [{container:'web', name:'worker', executable:'/worker', pods:1, processes:1}];
      const profiles = ['cpu', 'heap'].map(endpoint => ({runtime:'Go', port:8080, endpoint, name:endpoint}));
      window.fetch = async path => Response.json(path.endsWith('/namespaces') ? ['ns']
        : path.endsWith('/workloads') ? ['Pod/web'] : path.includes('/containers?') ? ['web']
        : path.includes('/processes?') ? {processes:programs} : {ports:[8080, 9090], profiles});
      for (const kind of ['strace','pprof']) document.querySelector('input[value=' + kind + '][name=kind]').checked = true;
      await loadNamespaces();
      const worker = JSON.stringify({container:'web', process:'/worker'});
      $('process').value = worker;
      for (const box of $('profileChoices').querySelectorAll('input')) box.checked = box.dataset.endpoint === '8080/heap';
      $('profilePort').value = '9090';
      showStep(4);
      profiles.unshift({runtime:'Go', port:8080, endpoint:'new', name:'new', timed:true});
      $('captureForm').reset();
      formRestored = false;
      await restoreKept();
      return JSON.stringify([$('process').value === worker, profileBoxes().map(b => b.dataset.endpoint), $('profilePort').value, step]);
    } finally {
      window.fetch = real;
      if (previous === null) sessionStorage.removeItem('newCapture'); else sessionStorage.setItem('newCapture', previous);
    }`);
  if (result !== JSON.stringify([true, ['8080/heap'], '9090', 4])) throw new Error('restored recording choices: ' + result);
});
// A step of the new capture that has nothing to set for what is chosen, as
// "Details" has for the pod state that is chosen at first, says so. Struck
// through, as it was, it read as something broken.
// With the keyboard alone: what Enter leads to is where the keyboard goes on. The button that opens the form
// goes away with that, and "Next" stays while the step above it changes; without a place to stand, the next Tab
// began at the top of the page and a screen reader said nothing of what had come.
for (const [when, list] of [['now', 'captures'], ['restart', 'watches']]) {
  await check(`desk: a created request opens its ${list} list even if refreshing fails`, async () => {
    // Give the mocked submission its own document so closing its stream cannot affect later navigation.
    await open(hub + '/?synthetic-created-' + list + '#new');
    if (!(await choose())) throw new Error('no workload to choose');
    const result = await run(`events?.close();
      for (const box of document.querySelectorAll('input[name=kind]')) box.checked = box.value === 'pod-state';
      document.querySelector('input[name=when][value="${when}"]').checked = true;
      const real = window.fetch, requests = [], opened = sessionStorage.getItem('openCaptures');
      window.fetch = async (url, options) => {
        requests.push(options.method + ' ' + url);
        return options.method === 'POST' ? Response.json({id: 'synthetic-request'}) :
          Response.json({error: 'Fixture list unavailable'}, {status: 503});
      };
      try {
        await $('captureForm').onsubmit(new Event('submit'));
        return {requests, hash: location.hash, draft: sessionStorage.getItem('newCapture'), message: $('${list}Problem').innerText, visible: !$('app').hidden && !document.querySelector('[data-view="${list}"]').hidden};
      } finally {
        window.fetch = real;
        if (opened === null) sessionStorage.removeItem('openCaptures'); else sessionStorage.setItem('openCaptures', opened);
      }`);
    if (result.requests.filter(r => r.startsWith('POST ')).join(',') !== 'POST /api/' + list || result.draft || result.hash !== '#' + list ||
        !result.requests.some(r => r.split('?')[0] === 'GET /api/' + list) ||
        !result.visible || !result.message.includes('Fixture list unavailable') || !/created/i.test(result.message)) {
      throw new Error('after the hub accepted the request: ' + JSON.stringify(result));
    }
  });
}
await check('desk: the keyboard goes on where Enter led to', async () => {
  await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
  await open(hub + '/#captures');
  await until('the list', `return document.getElementById('loading').hidden && !document.getElementById('app').hidden && !document.getElementById('newButton').hidden`);
  const press = async (key, code, text) => {
    await send('Input.dispatchKeyEvent', {type: text ? 'keyDown' : 'rawKeyDown', key, code: key, windowsVirtualKeyCode: code, ...(text ? {text} : {})});
    await send('Input.dispatchKeyEvent', {type: 'keyUp', key, code: key, windowsVirtualKeyCode: code});
    await sleep(150);
  };
  const stands = () => run(`const e = document.activeElement; return e.tagName + ' ' + e.textContent.replace(/\\s+/g, ' ').trim().slice(0, 30) + (e.offsetParent ? '' : ' (not shown)')`);
  await run(`document.getElementById('newButton').focus()`);
  await press('Enter', 13, '\r');
  await until('the form', `return !document.querySelector('[data-view=new]').hidden`);
  const opened = await stands();
  if (!(await choose())) throw new Error('no workload to choose');
  await run(`document.getElementById('next').focus()`);
  await press('Enter', 13, '\r');
  const second = await stands();
  await press('Tab', 9);
  const then = await run(`return document.activeElement.name || document.activeElement.id || document.activeElement.tagName`);
  await run(`document.getElementById('back').focus()`);
  await press('Enter', 13, '\r');
  const first = await stands();
  if (opened !== 'H2 New capture' || second !== 'LEGEND 2 · What to record' || then !== 'kind' || first !== 'LEGEND 1 · Where')
    throw new Error(`after opening the form the keyboard stands at "${opened}", after Next at "${second}" and one Tab on at "${then}", after Back at "${first}"`);
  // Sent, the form goes away: the keyboard stands at the capture that was made. The pod's state is recorded,
  // which holds nothing sensitive and is done at once; the capture is deleted again.
  await run(`for (const box of document.querySelectorAll('input[name=kind]')) box.checked = box.value === 'pod-state'; document.querySelector('input[name=kind]').dispatchEvent(new Event('change', {bubbles: true}));
    document.querySelector('#steps li[data-go="4"]').click()`);
  await sleep(300);
  const were = await run(`return [...document.querySelectorAll('.capture')].map(c => c.dataset.capture)`);
  await run(`document.querySelector('input[name=when][value=now]').click(); document.getElementById('submit').focus()`);
  await press('Enter', 13, '\r');
  // The list may be drawn with the new capture a moment after it is shown.
  await until('the new capture in the list', `const were = ${JSON.stringify(were)}; return !document.querySelector('[data-view=captures]').hidden && [...document.querySelectorAll('.capture')].some(c => !were.includes(c.dataset.capture))`, 30);
  await sleep(500);
  const sent = JSON.parse(await run(`const were = ${JSON.stringify(were)}, e = document.activeElement, card = [...document.querySelectorAll('.capture')].find(c => !were.includes(c.dataset.capture));
    return JSON.stringify({at: e.className + ' ' + (e.getAttribute('aria-label') || e.tagName), id: card.dataset.capture, own: e.closest('.capture') === card, open: card.classList.contains('open')})`));
  await until('the capture to end', `return /Completed|Failed/i.test(document.querySelector('.capture[data-capture="${sent.id}"]').innerText)`, 60).catch(() => {});
  await run(`await call('DELETE', '/api/captures/${sent.id}')`);
  if (!/^chev Details and files of capture \d+$/.test(sent.at) || !sent.own || !sent.open) throw new Error('after the request was sent the keyboard stands at: ' + JSON.stringify(sent));
});
await check('desk: a step with nothing to set says so', async () => {
  await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
  await open(hub + '/#new');
  await until('the steps', `return document.querySelector('#steps li.on')`);
  await run(`for (const box of document.querySelectorAll('input[name=kind]')) box.checked = box.value === 'pod-state'; document.querySelector('input[name=kind]').dispatchEvent(new Event('change', {bubbles: true}))`);
  await sleep(200);
  const details = await run(`const li = document.querySelector('#steps li[data-go="3"]'); return JSON.stringify({text: li.innerText.replace(/\s+/g, ' ').trim(), line: getComputedStyle(li).textDecorationLine, title: li.title, skipped: li.classList.contains('skip')})`);
  const {text, line, title, skipped} = JSON.parse(details);
  if (!skipped) throw new Error('the pod state has details to set: ' + details);
  if (line.includes('line-through')) throw new Error('the step is struck through');
  if (!/none needed/i.test(text) || !/nothing to set/i.test(title)) throw new Error('the step does not say why it is left out: ' + details);
  // It is read like the others: told from them by its border, not by being fainter than a text may be (4.5 to 1).
  const faint = JSON.parse(await run(`const li = document.querySelector('#steps li.skip'), text = li.querySelector('span') || li;
    const rgb = c => c.match(/[\\d.]+/g).slice(0, 3).map(Number), lum = c => { const [r, g, b] = rgb(c).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
    let ground = 'rgb(255, 255, 255)'; for (let p = text; p; p = p.parentElement) { const g = getComputedStyle(p).backgroundColor; if (!/rgba\\(.*, 0\\)|transparent/.test(g)) { ground = g; break; } }
    const a = lum(getComputedStyle(text).color), b = lum(ground);
    return JSON.stringify({opacity: getComputedStyle(li).opacity, contrast: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)})`));
  if (faint.opacity !== '1' || faint.contrast < 4.5) throw new Error('the step that is left out is too faint to read: ' + JSON.stringify(faint));
  // With something to set it is a step like the others.
  await run(`for (const box of document.querySelectorAll('input[name=kind]')) box.checked = box.value === 'pcap'; document.querySelector('input[name=kind]').dispatchEvent(new Event('change', {bubbles: true}))`);
  await sleep(200);
  const with_ = JSON.parse(await run(`const li = document.querySelector('#steps li[data-go="3"]'); return JSON.stringify({text: li.innerText.replace(/\s+/g, ' ').trim(), title: li.title, skipped: li.classList.contains('skip')})`));
  if (with_.skipped || /none needed/i.test(with_.text) || with_.title) throw new Error('a step with something to set: ' + JSON.stringify(with_));
});
// Who opens a capture, goes to one of its files and comes back with the
// browser's own way back finds the list as it was left: the capture open,
// and the page where it stood.
for (const [size, [width, height, mobile]] of Object.entries(widths)) await check(`${size}: back from a file to the capture that was open`, async () => {
  await send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile});
  await open(hub + '/#captures');
  await until('the list', `return document.querySelector('.capture')`);
  // The last capture with a file that opens in a viewer: far down, where there are several.
  // Closed first, and a moment later the one is opened: a button whose action still runs is not pressed again.
  await run(`for (const c of document.querySelectorAll('.capture.open .chev')) c.click()`);
  await sleep(300);
  const id = await run(`
    const with_ = [...document.querySelectorAll('.capture')].filter(c => c.querySelector('a.open'));
    const card = with_.at(-1); if (!card) return '';
    card.querySelector('.chev').click(); card.querySelector('a.open').scrollIntoView({block: 'center'});
    return card.dataset.capture`);
  if (!id) throw new Error('no capture with a file to open');
  await sleep(200);
  const before = await run(`return JSON.stringify({open: [...document.querySelectorAll('.capture.open')].map(c => c.dataset.capture), at: Math.round(scrollY)})`);
  await run(`document.querySelector('.capture[data-capture="${id}"] a.open').click()`);
  await until('the viewer', `return location.pathname === '/view'`);
  await sleep(500);
  await run(`history.back()`);
  await until('the list again', `return location.pathname === '/' && document.querySelector('.capture')`);
  await sleep(700);
  const after = await run(`return JSON.stringify({open: [...document.querySelectorAll('.capture.open')].map(c => c.dataset.capture), at: Math.round(scrollY)})`);
  if (!JSON.parse(before).open.includes(id)) throw new Error('the capture was not opened: ' + before);
  if (JSON.parse(after).open.join() !== JSON.parse(before).open.join()) throw new Error(`open before: ${before}, after coming back: ${after}`);
  if (Math.abs(JSON.parse(after).at - JSON.parse(before).at) > 40) throw new Error(`the page stood at ${JSON.parse(before).at} px and came back at ${JSON.parse(after).at} px`);
});

// What a cluster's agent or a workload can make the hub hand out is not
// trusted by the pages: values that carry script where numbers and states
// belong, and a link that names a recorded file as the capture, run none.
{
  const script = '<img src="data:image/png,x" onerror="window.scripted = 1">', made = '00000000-0000-4000-8000-00000000000a';
  const capture = {id: made, number: 9, cluster: 'c', namespace: 'n', workload: 'Deployment/w', requester: 'someone', state: 'Completed', createdAt: new Date().toISOString(), recordings: [{kind: 'logs'}],
    reason: script, message: script,
    tasks: [{pod: 'p', node: script, state: 'Completed', message: script, recordings: [{kind: 'logs', state: 'x"> ' + script, message: script}]}],
    artifacts: [{name: 'p/pod.json', size: 1, sha256: script, viewer: 'kube'}, {name: 'p/core.x', size: 1, sha256: 'a', viewer: 'core'}, {name: 'p/core.x.analysis.json', size: 1, sha256: 'a', viewer: 'core'}]};
  const pod = {metadata: {name: script, namespace: script, labels: {[script]: script}}, spec: {nodeName: script, containers: [{name: 'a', image: script, ports: [{containerPort: script, protocol: script}],
      livenessProbe: {tcpSocket: {port: script}, periodSeconds: script}}]},
    status: {phase: script, containerStatuses: [{name: 'a', restartCount: script, ready: true, state: {terminated: {exitCode: script, signal: script, reason: script}}}], conditions: [{type: script, status: script}]}};
  const frame = {level: script, function: script, file: script, line: script, pc: script, registers: [{name: script, value: script}], code: [{address: script, instruction: script}], arguments: [{name: script, value: script, type: script}]};
  const core = {describer: 99, executable: script, stopped: script, signal: script, threads: [{id: script, systemId: script, name: script, current: true, frames: [frame]}],
    goroutines: [{id: script, status: script, threadSystemId: script, function: script, frames: [frame]}], runtimeStacks: [{runtime: script, title: script, threads: [{id: script, threadSystemId: script, frames: [frame]}]}],
    modules: [{file: script, from: script, to: script}], mappings: [{start: script, end: script, size: script, offset: script, file: script}]};
  hostile = [[new RegExp(`^/api/captures/${made}$`), capture], [new RegExp(`^/api/captures/${made}/artifacts/p/pod\\.json$`), pod], [new RegExp(`^/api/captures/${made}/artifacts/p/core\\.x\\.analysis\\.json$`), core],
    [new RegExp(`^/api/captures/${made}/describe$`), {described: false}], [/^\/api\/captures(\?.*)?$/, [capture]]];
  await send('Fetch.enable', {patterns: [{urlPattern: '*/api/captures*'}, {urlPattern: '*/api/approvals*'}]});
  const scripted = () => run(`return window.scripted || document.querySelector('img[onerror]') ? 'script from hostile data reached the page' : ''`);
  for (const file of ['p/pod.json', 'p/core.x']) await check(`hostile data in the ${file.includes('pod') ? 'pod' : 'core'} viewer`, async () => {
    await open(`${hub}/view?capture=${made}&file=${encodeURIComponent(file)}`);
    await until('the viewer', `return !document.getElementById('root').hidden || !document.getElementById('notice').classList.contains('opening')`);
    await sleep(300);
    for (const tab of await run(`return [...document.querySelectorAll('#root [data-tab]')].filter(b => !b.hidden).map(b => b.dataset.tab)`)) { await run(`document.querySelector('#root [data-tab="${tab}"]').click()`); await sleep(100); }
    for (const kind of await run(`return [...document.querySelectorAll('#kinds button')].map((b, i) => i)`)) { await run(`document.querySelectorAll('#kinds button')[${kind}].click()`); await sleep(100); }
    const problem = await scripted();
    if (problem) throw new Error(problem);
  });
  await check('hostile data in the list of captures', async () => {
    await open(hub + '/#captures');
    await until('the list', `return document.querySelector('.capture')`);
    await run(`document.querySelector('.capture .chev').click()`); await sleep(200);
    const problem = await scripted();
    if (problem) throw new Error(problem);
  });
  await check('a link that names a file as the capture', async () => {
    await open(`${hub}/view?capture=${made}%2Fartifacts%2Fp%2Fpod.json%3F&file=p/pod.json`);
    await until('the refusal', `return !document.getElementById('notice').classList.contains('opening')`);
    if (!/No file was specified/.test(await run(`return document.getElementById('notice').innerText`))) throw new Error('the viewer took a path for a capture');
  });
  // A capture of a workload with many pods lists them a line each, and a
  // pod's files when it is opened: with all of them open, a capture of 200
  // pods was a page of 55,000 pixels.
  const kinds = ['logs', 'pod-state', 'pcap'], podsOf = n => Array.from({length: n}, (_, i) => `web-${String(i).padStart(3, '0')}`);
  const captureOf = pods => ({id: made, number: 9, cluster: 'c', namespace: 'n', workload: 'Deployment/w', requester: 'someone', state: 'Completed', createdAt: new Date().toISOString(), recordings: kinds.map(kind => ({kind})),
    tasks: pods.map((pod, i) => ({pod, node: 'node', state: 'Completed', recordings: kinds.map(kind => ({kind, state: i === 7 && kind === 'pcap' ? 'Failed' : 'Completed', message: i === 7 && kind === 'pcap' ? 'tcpdump said no' : ''}))})),
    artifacts: pods.flatMap(pod => [{name: pod + '/app.log', size: 100, sha256: 'a', recording: 'logs'}, {name: pod + '/pod.json', size: 100, sha256: 'a', recording: 'pod-state'}, {name: pod + '/capture.pcap', size: 100, sha256: 'a', recording: 'pcap'}])});
  const shown = () => run(`return [...document.querySelectorAll('.capture.open .file')].filter(f => f.offsetParent).length`);
  for (const [size, [width, height, mobile]] of Object.entries(widths)) await check(`${size}: a capture of many pods`, async () => {
    await send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile});
    hostile = [[/^\/api\/captures(\?.*)?$/, [captureOf(podsOf(40))]]];
    await open(hub + '/#captures');
    await until('the list', `return document.querySelector('.capture')`);
    // Asked for anew: the page may be at the list already, with the capture of few pods.
    await run(`document.getElementById('captureFind').dispatchEvent(new Event('input'))`); await sleep(400);
    await run(`document.querySelector('.capture:not(.open) .chev')?.click()`); await sleep(200);
    if (await shown()) throw new Error(`${await shown()} files are listed before a pod is opened`);
    const tall = await run(`return document.querySelector('.capture.open').getBoundingClientRect().height`);
    if (tall > 3 * height) throw new Error(`the capture is ${Math.round(tall)} px tall, more than three screens`);
    // The pod on which a recording failed, the eighth by name, stands first: among many it is not looked for.
    const first = await run(`return document.querySelector('.capture.open .podbox .pod').innerText`);
    if (!first.includes(podsOf(40)[7])) throw new Error('the first pod of a capture with a failure is ' + first.replace(/\s+/g, ' ').slice(0, 80));
    // The line of a pod says what failed on it, and opens its files.
    if (!/failed|✗/.test(await run(`return document.querySelectorAll('.capture.open .podbox')[0].querySelector('.pod').innerText`))) throw new Error('the line of a pod does not say that a recording failed on it');
    await run(`document.querySelectorAll('.capture.open .podbox .pod')[0].click()`); await sleep(100);
    if (await shown() !== 3) throw new Error(`${await shown()} files are listed for the opened pod, want 3`);
    if (!/tcpdump said no/.test(await run(`return document.querySelectorAll('.capture.open .podbox')[0].innerText`))) throw new Error('the opened pod does not say why its recording failed');
    // It stays open when the list is written anew, with the keyboard still on its line, and closes again.
    await run(`document.querySelectorAll('.capture.open .podbox .pod')[0].focus()`);
    await run(`loadCaptures()`); await sleep(400);
    if (await shown() !== 3) throw new Error('the opened pod closed when the list was written anew');
    if (!await run(`return document.activeElement === document.querySelectorAll('.capture.open .podbox .pod')[0]`)) throw new Error('the keyboard left the line of the pod when the list was written anew');
    await run(`document.querySelectorAll('.capture.open .podbox .pod')[0].click()`); await sleep(100);
    if (await shown()) throw new Error('the pod did not close');
    // A few pods are shown with their files, as before.
    hostile = [[/^\/api\/captures(\?.*)?$/, [captureOf(podsOf(3))]]];
    await run(`document.getElementById('captureFind').dispatchEvent(new Event('input'))`); await sleep(400);
    if (await shown() !== 9) throw new Error(`${await shown()} files are listed for three pods, want 9`);
    // And the whole capture goes home in one piece.
    const all = await run(`const a = document.querySelector('.capture.open a.all'); return a ? a.getAttribute('href') + ' ' + a.innerText : ''`);
    if (all !== `/api/captures/${made}/archive Download all 9 files`) throw new Error('the way to all files of the capture: ' + all);
  });
  // A recording that found nothing to record has not failed: it stands as
  // done with what it found, and its capture says that it has no files.
  await check('desk: a recording that found nothing has not failed', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    const found = 'no sample fell on the pod\'s processes: they used about 30ms of CPU time in 30s, and a CPU is looked at 99 times a second. Record for longer, or while the pod is busy';
    const idle = {...captureOf(podsOf(1)), recordings: [{kind: 'cpu'}], artifacts: []};
    idle.tasks[0].recordings = [{kind: 'cpu', state: 'Completed', message: found}];
    hostile = [[/^\/api\/captures(\?.*)?$/, [idle]]];
    await run(`toggled.set(${JSON.stringify(made)}, true); await loadCaptures()`); await sleep(400);
    const shown = JSON.parse(await run(`const said = document.querySelector('.capture .rec .said'), line = document.querySelector('.capture .line');
      return JSON.stringify({said: said?.innerText || '', red: said ? getComputedStyle(said).color === getComputedStyle(document.querySelector('.problem') || document.body).color : false, failed: !!document.querySelector('.capture .rec-Failed'), line: line.innerText})`));
    if (!shown.said.includes('30ms of CPU time')) throw new Error(`the recording says "${shown.said}"`);
    if (shown.failed) throw new Error('a recording that found nothing is shown as failed');
    if (!/no files/.test(shown.line) || /failed/.test(shown.line)) throw new Error(`the capture's line reads "${shown.line.replace(/\n+/g, ' | ')}"`);
  });
  // What a recording was asked with is said in words: the endpoints of a
  // profile by their names and where they are, not by the catalog's IDs,
  // and a setting by what it means, not by its name in the request.
  await check('desk: the settings of a recording are said in words', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    const asked = {...captureOf(podsOf(1)), recordings: [{kind: 'pprof', params: {endpoints: '6060/go-cpu,6060/go-heap,app/jvm-threads'}}, {kind: 'pcap', params: {payload: 'true', filter: 'tcp port 80', before: 'true'}},
      {kind: 'logs', params: {previous: 'true', tailLines: '200', container: 'app'}}, {kind: 'strace', params: {strings: 'true'}}]};
    asked.tasks[0].recordings = asked.recordings.map(r => ({kind: r.kind, state: 'Completed'}));
    hostile = [[/^\/api\/captures(\?.*)?$/, [asked]]];
    await run(`toggled.set(${JSON.stringify(made)}, true); await loadCaptures()`); await sleep(400);
    const said = await run(`return [...document.querySelectorAll('.capture .given')].map(g => g.innerText).join(' | ')`);
    for (const want of ['CPU profile and Heap on port 6060', 'Thread dump in app', 'full packets', 'filter tcp port 80', 'the last 200 lines', 'before the last restart', 'container app', 'with the data read and written'])
      if (!said.includes(want)) throw new Error(`the settings read "${said}", without "${want}"`);
    for (const raw of ['go-cpu', 'endpoints', 'payload', 'tailLines', 'previous', 'strings', 'true'])
      if (said.includes(raw)) throw new Error(`the settings read "${said}", with "${raw}" as it is in the request`);
  });
  // A request that waits says whom to ask: the hub tells nobody outside itself that it does.
  await check('desk: a request that waits says who may approve it', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    const waits = {id: made, number: 9, cluster: 'c', namespace: 'payments', workload: 'Deployment/w', requester: await run(`return me.name`), state: 'PendingApproval', sensitive: true, createdAt: new Date().toISOString(),
      recordings: [{kind: 'coredump'}], tasks: [{pod: 'p', node: 'node', state: 'Queued'}], artifacts: []};
    hostile = [[/^\/api\/captures(\?.*)?$/, [waits]]];
    const said = await run(`const groups = me.approverGroups; me.approverGroups = ['platform-admins', 'sre'];
      toggled.set(${JSON.stringify(made)}, true); await loadCaptures(); const said = document.querySelector('.capture.open .whom')?.innerText || ''; me.approverGroups = groups; return said`);
    for (const want of ['platform-admins and sre', 'approve in payments', 'ask one of them'])
      if (!said.includes(want)) throw new Error(`a request that waits says "${said}", without "${want}"`);
    // Its pods wait with it: nothing of it is queued before the approval.
    const pod = await run(`return document.querySelector('.capture.open .podbox, .capture.open .pods')?.innerText || document.querySelector('.capture.open').innerText`);
    if (/Queued/.test(pod) || !/waits for the approval/.test(pod)) throw new Error('a pod of a request that waits says: ' + pod.replace(/\n+/g, ' | ').slice(0, 200));
  });
  // Evidence does not go unnoticed: the line of a capture whose files are deleted within two days says when, without
  // being opened, and that of one that is kept says so. One that has a week left says nothing of it.
  await check('desk: a capture that expires soon says so in its line', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    const base = captureOf(podsOf(1)), hours = h => new Date(Date.now() + h * 3600e3).toISOString();
    const line = async more => { hostile = [[/^\/api\/captures(\?.*)?$/, [{...base, ...more}]]];
      return run(`toggled.set(${JSON.stringify(made)}, false); await loadCaptures(); return document.querySelector('.capture .line').innerText.replace(/\\n+/g, ' | ')`); };
    const soon = await line({expiresAt: hours(20)});
    if (!/deleted in (19|20) hours/.test(soon)) throw new Error('a capture with 20 hours left says: ' + soon);
    const last = await line({expiresAt: hours(0.6)});
    if (!/deleted within the hour/.test(last)) throw new Error('a capture with half an hour left says: ' + last);
    // Beyond a day it names the day, which "tomorrow" would get wrong in the evening.
    const day = await line({expiresAt: hours(40)});
    if (!/deleted on \S+day/.test(day)) throw new Error('a capture with 40 hours left says: ' + day);
    const later = await line({expiresAt: hours(150)});
    if (/deleted|kept/.test(later)) throw new Error('a capture with a week left says: ' + later);
    const kept = await line({expiresAt: hours(24 * 30), keptBy: 'root', keptReason: 'x'});
    if (!/kept until/.test(kept)) throw new Error('a kept capture says in its line: ' + kept);
    // How long it took is counted from when its first recording began: not the hours it waited for approval.
    // The clock moved back between the first and second recording.
    const waited = {...base, createdAt: '2026-11-01T04:00:00Z', finishedAt: '2026-11-01T06:00:03Z', expiresAt: hours(150),
      tasks: [{pod: 'p', state: 'Completed', recordings: [
        {kind: 'logs', state: 'Completed', startedAt: '2026-11-01T01:00:02-05:00'},
        {kind: 'cpu', state: 'Completed', startedAt: '2026-11-01T01:59:58-04:00'}
      ]}]};
    hostile = [[/^\/api\/captures(\?.*)?$/, [waited]]];
    const took = await run(`toggled.set(${JSON.stringify(made)}, true); await loadCaptures(); const said = document.querySelector('.capture').innerText; toggled.set(${JSON.stringify(made)}, false); return said`);
    // "Kept" is said of a capture that an administrator keeps: of any other, opened, when its files are deleted.
    if (!/deleted on/.test(took) || /kept until/.test(took)) throw new Error('an opened capture that nobody keeps says: ' + took.replace(/\n+/g, ' | '));
    if (!/took 5 s/.test(took)) throw new Error('a capture that waited two hours and recorded five seconds says: ' + took.replace(/\n+/g, ' | '));
    const empty = await line({expiresAt: hours(5), artifacts: []});
    if (/deleted in/.test(empty)) throw new Error('a capture without files warns of their deletion: ' + empty);
  });
  // An administrator keeps a finished capture beyond the retention; a kept one says by whom and why, and can be given back.
  await check('desk: a capture is kept beyond the retention, and says so', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    const done = captureOf(podsOf(1));
    const said = async (capture, admin, maxDays = 90) => { hostile = [[/^\/api\/captures(\?.*)?$/, [capture]]];
      return run(`const was = [me.admin, me.maxKeepDays]; me.admin = ${admin}; me.maxKeepDays = ${maxDays}; toggled.set(${JSON.stringify(made)}, true);
        try { await loadCaptures(); return document.querySelector('.capture.open').innerText + ' || ' + [...document.querySelectorAll('.capture.open [data-act]')].map(b => b.dataset.act).join(); } finally { [me.admin, me.maxKeepDays] = was; }`); };
    const offered = await said(done, true);
    if (!/\|\| .*\bkeep\b/.test(offered) || !offered.includes('Keep longer')) throw new Error('an administrator is not offered to keep a capture: ' + offered.slice(-200));
    if (/\bkeep\b/.test((await said(done, false)).split('||')[1])) throw new Error('someone who is no administrator is offered to keep a capture');
    const kept = await said({...done, keptBy: 'root', keptReason: 'the vendor looks at it next week'}, true);
    const previouslyHeld = await said({...done, keptBy:'root', keptReason:'investigating'}, true, 0);
    if (!previouslyHeld.includes('Stop keeping it')) throw new Error('an existing hold cannot be released after maxKeep is disabled');
    const expiring = await said({...done, expiresAt:new Date(Date.now()+3600e3).toISOString()}, true, 0);
    const advice = await run(`return document.querySelector('.capture.open .soon').title`);
    if (expiring.includes('Keep longer') || !advice.includes('Download') || advice.includes('keep the capture longer')) throw new Error('a disabled hold is offered: ' + advice);
    // Keeping asks in a dialog of the console's own, not in the browser's bare boxes: for how long, within what
    // the installation allows, and why, which it does not go on without. Called off, nothing is sent.
    hostile = [[/^\/api\/captures(\?.*)?$/, [done]]];
    const asked = JSON.parse(await run(`const was = [me.admin, me.maxKeepDays]; me.admin = true; me.maxKeepDays = 90; const real = window.fetch, sent = [];
      window.fetch = (url, options) => /\\/keep$/.test(String(url)) ? (sent.push(options.body), Promise.resolve(new Response('{}', {headers: {'Content-Type': 'application/json'}}))) : real(url, options);
      const wait = ms => new Promise(r => setTimeout(r, ms)), dialog = document.getElementById('ask'), out = {};
      try {
        await loadCaptures();
        document.querySelector('.capture.open [data-act=keep]').click(); await wait(300);
        out.open = dialog.open; out.title = dialog.querySelector('h2').innerText; out.stands = document.activeElement.name; out.most = dialog.querySelector('input[name=days]')?.max; out.must = dialog.querySelector('[name=reason]')?.required;
        dialog.querySelector('button[value=ok]').click(); await wait(300);
        out.withoutReason = dialog.open ? 'stays open' : 'closed'; out.sentWithout = sent.length;
        dialog.querySelector('button[value=cancel]').click(); await wait(300);
        out.calledOff = dialog.open ? 'stays open' : 'closed'; out.sentCalledOff = sent.length;
        document.querySelector('.capture.open [data-act=keep]').click(); await wait(300);
        dialog.querySelector('input[name=days]').value = '14'; dialog.querySelector('[name=reason]').value = 'the vendor looks at it';
        dialog.querySelector('button[value=ok]').click(); await wait(600);
        out.sent = sent.join();
        // A question without fields is one before something is deleted: Enter does not answer it with yes.
        const answer = ask({title: 'Delete capture 0001?', text: 'This cannot be undone.', ok: 'Delete'}); await wait(300);
        out.standsWithoutFields = document.activeElement.value; dialog.close(); out.answered = await answer;
      } finally { window.fetch = real; [me.admin, me.maxKeepDays] = was; if (dialog.open) dialog.close(); }
      return JSON.stringify(out)`));
    if (!asked.open || !/keep/i.test(asked.title) || asked.most !== '90' || !asked.must) throw new Error('what keeping asks: ' + JSON.stringify(asked));
    if (asked.withoutReason !== 'stays open' || asked.sentWithout || asked.calledOff !== 'closed' || asked.sentCalledOff) throw new Error('keeping without a reason, and called off: ' + JSON.stringify(asked));
    if (asked.sent !== '{"days":14,"reason":"the vendor looks at it"}') throw new Error('what keeping sent: ' + asked.sent);
    if (asked.stands !== 'days' || asked.standsWithoutFields !== 'cancel' || asked.answered !== null) throw new Error('where the keyboard stands in a question: ' + JSON.stringify(asked));
    if (!kept.includes('by root: “the vendor looks at it next week”') || !/\|\| .*\brelease\b/.test(kept) || kept.includes('Keep longer')) throw new Error('a kept capture says: ' + kept.replace(/\n+/g, ' | ').slice(0, 400));
  });
  // A request that was denied says by whom and why, and nothing about an approval or about how long it took.
  await check('desk: a denied request says by whom and why', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    const denied = {id: made, number: 9, cluster: 'c', namespace: 'payments', workload: 'Deployment/w', requester: 'alice', state: 'Denied', approver: 'carol', message: 'ask the data owner first', sensitive: true,
      createdAt: new Date(Date.now() - 120000).toISOString(), finishedAt: new Date().toISOString(), recordings: [{kind: 'coredump'}], tasks: [], artifacts: []};
    hostile = [[/^\/api\/captures(\?.*)?$/, [denied]]];
    await run(`toggled.set(${JSON.stringify(made)}, true); await loadCaptures()`); await sleep(400);
    const said = await run(`return document.querySelector('.capture.open').innerText`);
    if (!said.includes('denied by carol') || !said.includes('ask the data owner first')) throw new Error('a denied request says: ' + said.replace(/\n+/g, ' | ').slice(0, 300));
    if (/approved by|took /.test(said)) throw new Error('a denied request speaks of an approval or of its duration: ' + said.replace(/\n+/g, ' | ').slice(0, 300));
    // It has nothing to share, and offers no sharing.
    if (await run(`return !!document.querySelector('.capture.open [data-act=share]')`)) throw new Error('a denied request offers to be shared');
  });
  // The button of a capture's line that is the thing to do, as "Stop and
  // keep", is filled like every such button: without its ground, its dark
  // words stood on the dark page of a dark system and were hardly read.
  await check('dark: the button to stop a capture can be read', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    await send('Emulation.setEmulatedMedia', {features: [{name: 'prefers-color-scheme', value: 'dark'}]});
    // Its requester's to stop: this user's.
    const running = {id: made, number: 9, cluster: 'c', namespace: 'n', workload: 'Deployment/w', requester: await run(`return me.name`), state: 'Running', createdAt: new Date().toISOString(), durationSeconds: 600, remainingSeconds: 500,
      recordings: [{kind: 'pcap'}], tasks: [{pod: 'p', node: 'node', state: 'Running', recordings: [{kind: 'pcap', state: 'Running'}]}], artifacts: []};
    hostile = [[/^\/api\/captures(\?.*)?$/, [running]]];
    await open(hub + '/#captures');
    await until('the list', `return !document.getElementById('app').hidden`);
    await run(`loadCaptures()`); await sleep(400);
    // The luminance of the words against that of what they stand on (WCAG): 4.5 to 1 reads.
    const contrast = await run(`const b = [...document.querySelectorAll('.capture .acts button')].find(b => /Stop and keep/.test(b.innerText)); if (!b) return 0;
      const rgb = c => { const m = c.match(/[\\d.]+/g).map(Number); return m.length > 3 && m[3] === 0 ? null : m.slice(0, 3); };
      let ground = null; for (let e = b; e && !ground; e = e.parentElement) ground = rgb(getComputedStyle(e).backgroundColor);
      const lum = c => { const [r, g, bl] = c.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * bl; };
      const a = lum(rgb(getComputedStyle(b).color)), g = lum(ground || [255, 255, 255]); return (Math.max(a, g) + 0.05) / (Math.min(a, g) + 0.05)`);
    await send('Emulation.setEmulatedMedia', {features: []});
    if (!contrast) throw new Error('no button to stop the capture');
    if (contrast < 4.5) throw new Error(`"Stop and keep" stands out by ${contrast.toFixed(1)} to 1, less than 4.5`);
  });
  // Who may approve in a namespace, and is no administrator, is shown what
  // waits for them above their own captures, and decides it there.
  const waiting = {captures: [{id: made, number: 12, cluster: 'c', namespace: 'payments', workload: 'Deployment/api', requester: 'alice', reason: 'the api hangs after the deploy', state: 'PendingApproval', recordings: [{kind: 'coredump'}], approvals: []}],
    watches: [{id: made, cluster: 'c', namespace: 'payments', workload: 'Deployment/a-workload-with-a-long-name-that-has-to-wrap-on-a-phone', requester: 'bob', reason: '', when: {kind: 'crash'}, recordings: [{kind: 'coredump'}], approvals: []}]};
  for (const [size, [width, height, mobile]] of Object.entries(widths)) await check(`${size}: requests that await this user's approval`, async () => {
    await send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile});
    hostile = [[/^\/api\/approvals$/, waiting], [/^\/api\/captures(\?.*)?$/, []]];
    await open(hub + '/#captures');
    await until('the list', `return !document.getElementById('app').hidden`);
    // An administrator decides in the list itself, where every request that waits is shown: this is for who is none.
    if (await run(`return me.admin`)) return;
    await run(`loadCaptures()`); await sleep(400);
    const said = await run(`const a = document.getElementById('approvals'); return a.hidden ? '' : a.innerText`);
    for (const word of ['Awaiting your approval', 'alice', 'capture 0012', 'the api hangs after the deploy', 'payments', 'bob', 'a watch', 'No reason given']) {
      // The heading is shown in capitals.
      if (!said.toLowerCase().includes(word.toLowerCase())) throw new Error(`what awaits approval does not say "${word}": ${said}`);
    }
    const buttons = await run(`return [...document.querySelectorAll('#approvals button')].map(b => b.dataset.act + ' ' + b.dataset.path).join(', ')`);
    if (buttons !== 'approve captures, deny captures, approve watches, deny watches') throw new Error('the decisions offered: ' + buttons);
    // Where two approvals are needed, what has this user's stays, without a decision to make, and says whose is there;
    // the requester's own line says how far it is as well.
    const mine = await run(`return me.name`);
    hostile = [[/^\/api\/approvals$/, {captures: [{...waiting.captures[0], approvals: [mine]}], watches: []}], [/^\/api\/captures(\?.*)?$/, [{...captureOf(podsOf(1)), state: 'PendingApproval', sensitive: true, artifacts: [], approvals: ['carol']}]]];
    const given = JSON.parse(await run(`const needed = me.approvalsNeeded; me.approvalsNeeded = 2; await loadCaptures(); await new Promise(r => setTimeout(r, 400)); me.approvalsNeeded = needed;
      const a = document.getElementById('approvals'); return JSON.stringify({said: a.innerText, buttons: a.querySelectorAll('button').length, line: document.querySelector('.capture .line').innerText})`));
    if (!/approval of others/i.test(given.said) || !/You approved\. It waits for 1 more approval\./.test(given.said) || !given.said.includes('1 of 2 approvals: ' + mine) || given.buttons) throw new Error('a request that has this user\'s approval: ' + JSON.stringify(given));
    if (!given.line.includes('1 of 2 approvals: carol')) throw new Error('the line of a capture that awaits its second approval says: ' + given.line);
    // With nothing to decide there is nothing of it.
    hostile = [[/^\/api\/approvals$/, {captures: [], watches: []}], [/^\/api\/captures(\?.*)?$/, []]];
    await run(`loadCaptures()`); await sleep(400);
    if (!await run(`return document.getElementById('approvals').hidden`)) throw new Error('an empty list of approvals is shown');
  });
  await send('Fetch.disable');
  // Who asked for a watch that was refused learns of it: its line says by whom and why, offers nothing but to
  // remove it, and it is not counted among the watches that wait.
  await check('desk: a refused watch says by whom and why', async () => {
    await open(hub + '/#watches');
    await until('the watches', `return !document.getElementById('app').hidden && !document.querySelector('[data-view=watches]').hidden`);
    const refused = {id: 'w3', cluster: 'c', namespace: 'payments', workload: 'Deployment/api', requester: 'someone', createdAt: new Date().toISOString(), remaining: 1, sensitive: true, agents: 0,
      recordings: [{kind: 'coredump'}], when: {kind: 'crash'}, deniedBy: 'carol', deniedReason: 'one pod is enough <b>'};
    const row = JSON.parse(await run(`const real = window.fetch;
      window.fetch = (url, options) => String(url).endsWith('/api/watches') ? Promise.resolve(new Response(${JSON.stringify(JSON.stringify([refused]))}, {headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { await loadWatches(false); } finally { window.fetch = real; }
      const out = {said: document.querySelector('#watches tr').innerText, buttons: [...document.querySelectorAll('#watches button')].map(b => b.innerText).join(), count: document.getElementById('watchCount').innerText, bold: !!document.querySelector('#watches b')};
      await loadWatches(false); return JSON.stringify(out)`));
    if (!row.said.includes('denied by carol') || !row.said.includes('“one pod is enough <b>”') || row.bold) throw new Error('a refused watch says: ' + row.said);
    if (/awaits approval|Not watching/.test(row.said) || row.buttons !== 'Remove' || row.count) throw new Error('a refused watch offers ' + row.buttons + ', counts as ' + row.count + ' and says: ' + row.said);
  });
  await check('desk: a watch shows its exact repeat interval', async () => {
    await open(hub + '/?synthetic-repeat#watches');
    await until('the watches', `return !$('app').hidden && !document.querySelector('[data-view=watches]').hidden`);
    const labels = await run(`const real = window.fetch;
      const rows = ['15', '60', '90'].map(every => ({id:'interval-' + every, recordings:[], remaining:2,
        when:{kind:'time', params:{at:'2030-01-01T10:00:00Z', every}}}));
      window.fetch = (url, opts) => url === '/api/watches' ? Promise.resolve(Response.json(rows)) : real(url, opts);
      try {
        await loadWatches(false);
        return [...$('watches').rows].map(row => row.cells[2].textContent.split('again every ').pop());
      } finally { window.fetch = real; await loadWatches(false); }`);
    if (JSON.stringify(labels) !== JSON.stringify(['15 s','1 min','90 s'])) throw new Error('repeat intervals: ' + labels);
  });
  await check('desk: a live watch update keeps the focused action or capture link', async () => {
    await open(hub + '/#watches');
    await until('the watches', `return !document.getElementById('app').hidden && !document.querySelector('[data-view=watches]').hidden`);
    const result = await run(`
      const real = window.fetch;
      const watch = {id: 'waiting', cluster: 'edge', namespace: 'test', workload: 'Deployment/example', createdAt: new Date().toISOString(),
        remaining: 2, recordings: [{kind: 'logs'}], when: {kind: 'crash'}, captures: [{id: 'first', number: 1}, {id: 'second', number: 2}]};
      let rows = [watch];
      window.fetch = (url, opts) => url === '/api/watches' ? Promise.resolve(Response.json(rows)) : real(url, opts);
      try {
        for (const selector of ['button[data-act=record]', 'button:not([data-act])', 'a[href="#capture=second"]']) {
          rows = [watch];
          await loadWatches(false);
          const target = () => document.querySelector('#watches [data-watch=waiting] ' + selector);
          target().focus();
          rows = [{...watch, id: 'newer'}, watch];
          await loadWatches(false);
          if (document.activeElement !== target()) return selector;
        }
        rows = [];
        await loadWatches(false);
        if (document.activeElement !== document.querySelector('[data-view=watches] h2')) return 'empty list';
        return '';
      } finally { window.fetch = real; await loadWatches(false); }
    `);
    if (result) throw new Error('focus lost on watch update: ' + result);
  });
  // A watch is a line of the table at a desk: when it was made, its target
  // and how often it still records stand on one line each, and what is long,
  // the condition and the reason, takes the room that is left. The page
  // leads to the captures that it says appear.
  await check('desk: a watch is a line of its table', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    await open(hub + '/#watches');
    await until('the watches', `return !document.getElementById('app').hidden && !document.querySelector('[data-view=watches]').hidden`);
    const watch = {id: 'w1', cluster: 'production-eu', namespace: 'payments', workload: 'Deployment/payment-gateway', requester: 'someone', createdAt: new Date(2026, 10, 28, 20, 43, 57).toISOString(), remaining: 2,
      recordings: [{kind: 'pod-state'}, {kind: 'logs'}], durationSeconds: 30, reason: 'the gateway loses connections to the ledger every few hours', when: {kind: 'log', params: {pattern: 'connection (reset|refused) by ledger'}}};
    const lines = JSON.parse(await run(`const real = window.fetch;
      window.fetch = (url, options) => String(url).endsWith('/api/watches') ? Promise.resolve(new Response(${JSON.stringify(JSON.stringify([watch]))}, {headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { await loadWatches(); } finally { window.fetch = real; }
      const line = parseFloat(getComputedStyle(document.querySelector('#watches td')).lineHeight) || 20, cells = document.querySelectorAll('#watches tr td');
      const of = (node) => { const r = document.createRange(); r.selectNodeContents(node); return Math.round(r.getBoundingClientRect().height / line); };
      const out = {made: of(cells[0].firstChild), workload: of(cells[1].lastChild), head: Math.round(document.querySelector('#watchTable th:nth-child(5)').getBoundingClientRect().height),
        wide: document.getElementById('watchTable').scrollWidth > document.getElementById('watchTable').clientWidth + 1, link: document.querySelector('[data-view=watches] .lead a')?.getAttribute('href') || ''};
      await loadWatches(); return JSON.stringify(out)`));
    if (lines.made > 1 || lines.workload > 1) throw new Error(`a watch's date stands on ${lines.made} lines and its workload on ${lines.workload}`);
    if (lines.head > 40) throw new Error(`the heading "Times left" is ${lines.head} px high: broken into lines`);
    if (lines.wide) throw new Error('the table of watches is wider than its page');
    // Names as long as Kubernetes allows break and do not make the table wider than its page.
    const long = {...watch, id: 'w2', cluster: 'c'.repeat(60), namespace: 'n'.repeat(63), workload: 'Deployment/' + 'w'.repeat(120)};
    const wide = await run(`const real = window.fetch;
      window.fetch = (url, options) => String(url).endsWith('/api/watches') ? Promise.resolve(new Response(${JSON.stringify(JSON.stringify([watch, long]))}, {headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { await loadWatches(); } finally { window.fetch = real; }
      const wide = document.documentElement.scrollWidth > innerWidth + 1; await loadWatches(); return wide`);
    if (wide) throw new Error('a watch with long names makes the page wider than the window');
    // A watch whose cluster has no agent connected says that nothing is watched; one that has, says nothing of it.
    const armed = await run(`const real = window.fetch;
      window.fetch = (url, options) => String(url).endsWith('/api/watches') ? Promise.resolve(new Response(${JSON.stringify(JSON.stringify([{...watch, agents: 0}, {...watch, id: 'w3', agents: 3}]))}, {headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { await loadWatches(); } finally { window.fetch = real; }
      const said = [...document.querySelectorAll('#watches tr')].map(row => row.querySelector('.unarmed')?.innerText || '').join('|'); await loadWatches(); return said`);
    if (!/^Not watching: no agent of this cluster is connected\.\|$/.test(armed)) throw new Error('what two watches say about being watched: ' + armed);
    // A watch that has recorded leads to what it recorded.
    const made1 = await run(`const real = window.fetch;
      window.fetch = (url, options) => String(url).endsWith('/api/watches') ? Promise.resolve(new Response(${JSON.stringify(JSON.stringify([{...watch, captures: [{id: 'c-1', number: 7}, {id: 'c-2', number: 12}]}]))}, {headers: {'Content-Type': 'application/json'}})) : real(url, options);
      try { await loadWatches(); } finally { window.fetch = real; }
      const said = [...document.querySelectorAll('#watches .made a')].map(a => a.innerText + ' ' + a.getAttribute('href')).join(', '); await loadWatches(); return said`);
    if (made1 !== '0007 #capture=c-1, 0012 #capture=c-2') throw new Error('the captures that a watch made: ' + made1);
    if (lines.link !== '#captures') throw new Error(`the page says the captures appear under Captures and leads to "${lines.link}"`);
  });
  hostile = [];
}
if (adminToken) {
  await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
  await check('desk: an administrator signing in', async () => {
    signedOut = true;
    await open(hub + '/');
    await run(`sessionStorage.clear(); document.cookie = 'asservat_token=; path=/; max-age=0'; location.reload()`);
    await until('the sign-in form', `return !document.getElementById('login').hidden`);
    signedOut = false;
    await run(`sessionStorage.setItem('token', ${JSON.stringify(adminToken)}); location.reload()`);
    await until('the list of everyone\'s captures', `return !document.getElementById('app').hidden && document.querySelector('.capture')`);
    await run(`document.querySelector('.capture .where')?.click()`); await sleep(300);
  });
  for (const [size, [width, height, mobile]] of Object.entries(widths)) await check(`${size}: the audit log`, async () => {
    await send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile});
    await run(`location.hash = '#audit'`);
    await until('entries of the audit log', `return !document.querySelector('[data-view=audit]').hidden && document.querySelectorAll('#auditRows tr').length > 0`);
    // An entry says who did what to which capture without scrolling sideways.
    const cut = await run(`return [...document.querySelectorAll('#auditRows td')].some(cell => cell.textContent.trim() && cell.getBoundingClientRect().right > innerWidth + 1)`);
    if (cut) throw new Error('an entry of the audit log reaches beyond the screen');
    // A page of a hundred was shown: the next one is asked for.
    await run(`document.getElementById('auditOlder').offsetParent && document.getElementById('auditOlder').click()`); await sleep(500);
  });
  // The audit log follows what happens: an entry that is made while it is
  // shown goes on top without anyone asking for it. Paused, the list stands
  // still, says that something waits, and takes it up when it goes on.
  await check('desk: the audit log follows what happens, and can be held still', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    await run(`location.hash = '#audit'`);
    await until('entries of the audit log', `return document.querySelectorAll('#auditRows tr').length > 0`);
    const file = await run(`const list = await (await fetch('/api/captures', {headers: {Authorization: 'Bearer ' + sessionStorage.getItem('token')}})).json();
      const c = list.find(c => c.artifacts.some(a => a.size && a.size < 1e6)); if (!c) return '';
      return '/api/captures/' + c.id + '/artifacts/' + c.artifacts.find(a => a.size && a.size < 1e6).name.split('/').map(encodeURIComponent).join('/')`);
    if (!file) throw new Error('no small file to download for an entry');
    const download = `await (await fetch(${JSON.stringify(file)}, {headers: {Authorization: 'Bearer ' + sessionStorage.getItem('token')}})).arrayBuffer()`;
    const top = () => run(`return document.querySelector('#auditRows tr')?.dataset.entry || ''`);
    for (const [url, label] of [[file, 'requested file headers'], [file.split('/artifacts/')[0] + '/archive', 'requested archive headers']]) {
      await run(`await fetch(${JSON.stringify(url)}, {method: 'HEAD', headers: {Authorization: 'Bearer ' + sessionStorage.getItem('token')}})`);
      await until(label, `return document.querySelector('#auditRows tr td:nth-child(3)')?.textContent === ${JSON.stringify(label)}`, 10);
    }
    const first = await top();
    await run(download);
    await until('the new entry on top', `return (document.querySelector('#auditRows tr')?.dataset.entry || '') !== ${JSON.stringify(first)}`, 10);
    if (!/downloaded a file/.test(await run(`return document.querySelector('#auditRows tr').innerText`))) throw new Error('the entry on top is not the download');
    // Held still.
    await run(`document.getElementById('auditLive').click()`);
    const held = await top();
    await run(download);
    await until('word of what waits', `return /1 new entry/.test(document.getElementById('auditLive').innerText)`, 10);
    if (await top() !== held) throw new Error('the paused audit log moved');
    if (!/Paused/.test(await run(`return document.getElementById('auditState').innerText`))) throw new Error('the paused audit log does not say that it is paused');
    await run(`document.getElementById('auditLive').click()`);
    await until('the entry that waited', `return (document.querySelector('#auditRows tr')?.dataset.entry || '') !== ${JSON.stringify(held)}`, 10);
    if (!/^Pause$/.test(await run(`return document.getElementById('auditLive').innerText.trim()`))) throw new Error('the audit log does not follow again');
    // Two entries at the same moment are two rows, each once.
    const before = await run(`return document.querySelectorAll('#auditRows tr').length`);
    await run(`await Promise.all([0, 1].map(async () => { ${download} }))`);
    await until('both entries', `return document.querySelectorAll('#auditRows tr').length >= ${before} + 2`, 10);
    await sleep(600);
    const rows = await run(`return [...document.querySelectorAll('#auditRows tr')].map(row => row.dataset.entry)`);
    if (new Set(rows).size !== rows.length || rows.length !== before + 2) throw new Error(`two entries at once made ${rows.length - before} rows, ${rows.length - new Set(rows).size} of them twice`);
  });
  await check('desk: a full page of live audit entries is used once', async () => {
    await open(hub + '/?synthetic-audit-burst#audit');
    await until('the audit rows', `return document.querySelectorAll('#auditRows tr').length > 0`);
    const result = await run(`const real = window.fetch;
      let requests = 0;
      const newest = Array.from({length:auditPage}, (_, i) => ({id:auditPage + 1 - i, action:'capture.stop'}));
      try {
        auditEntries = [{id:1, action:'capture.request'}];
        window.fetch = async () => { requests++; return Response.json(newest); };
        auditLive = false;
        await followAudit();
        const paused = $('auditLive').textContent;
        auditLive = true;
        await followAudit();
        return JSON.stringify([paused, requests, auditEntries.length, auditEntries[0].id, $('auditOlderLine').hidden]);
      } finally { window.fetch = real; auditLive = true; }`);
    if (result !== JSON.stringify(['Resume · at least 100 new entries', 2, 100, 101, false])) throw new Error('audit burst: ' + result);
  });
  await check('desk: changing the audit filter removes rows from the previous filter', async () => {
    await open(hub + '/?synthetic-audit-filter#audit');
    await until('the console', `return formRestored && $('loading').hidden`);
    await run(`const old = Array.from({length:auditPage}, (_, i) => ({id:auditPage-i, actor:i ? 'bob' : 'alice', action:'capture.stop'}));
      showAuditPage(old, true);
      const real = window.fetch;
      window.fetch = (url, ...args) => {
        if (!String(url).startsWith('/api/audit?') || !String(url).includes('actor=alice')) return real(url, ...args);
        window.fetch = real;
        return Promise.resolve(Response.json({error:'fixture unavailable'}, {status:503}));
      };
      document.querySelector('#auditRows .who').click();`);
    await until('the audit error', `return $('auditProblem').textContent === 'fixture unavailable'`);
    const result = await run(`const afterError = [$('auditRows').children.length, $('auditOlderLine').hidden];
      const real = window.fetch;
      try {
        window.fetch = async () => Response.json([{id:101, actor:'alice', action:'capture.stop'}]);
        await followAudit();
        return [afterError, [...$('auditRows').children].map(row => row.dataset.entry)];
      } finally { window.fetch = real; }`);
    if (JSON.stringify(result) !== JSON.stringify([[0,true], ['101']])) throw new Error('audit rows after a filter change: ' + JSON.stringify(result));
  });
  await check('desk: a delayed audit refresh preserves newer live entries', async () => {
    await open(hub + '/?synthetic-audit-refresh#audit');
    await until('the console', `return formRestored && $('loading').hidden`);
    const rows = await run(`const real = window.fetch;
      const page = (...ids) => ids.map(id => ({id, action:'capture.stop'}));
      try {
        showAuditPage(page(1), true);
        let finish;
        window.fetch = () => new Promise(resolve => { finish = resolve; });
        const refresh = loadAudit(true);
        window.fetch = async () => Response.json(page(3, 2, 1));
        await followAudit();
        finish(Response.json(page(2, 1)));
        await refresh;
        return [...$('auditRows').children].map(row => row.dataset.entry);
      } finally { window.fetch = real; }`);
    if (rows.join() !== '3,2,1') throw new Error('audit entries after delayed refresh: ' + rows.join());
  });
  await check('desk: reading live and older audit entries preserves keyboard focus', async () => {
    await open(hub + '/?synthetic-audit-focus#audit');
    await until('the console', `return formRestored && $('loading').hidden`);
    const result = await run(`const real = window.fetch;
      const rows = (...ids) => ids.map(id => ({id, actor:'alice', action:'capture.stop'}));
      try {
        showAuditPage(rows(2), true);
        const link = $('auditRows').querySelector('.who');
        link.focus();
        window.fetch = async () => Response.json(rows(3, 2));
        await followAudit();
        const live = document.activeElement === link;
        const sameRow = $('auditRows').querySelector('[data-entry="2"] .who');
        sameRow.focus();
        window.fetch = async () => Response.json(rows(1));
        await loadOlderAudit();
        return [live, document.activeElement === sameRow, [...$('auditRows').children].map(r => r.dataset.entry)];
      } finally { window.fetch = real; }`);
    if (JSON.stringify(result) !== JSON.stringify([true,true,['3','2','1']])) throw new Error('audit focus and order: ' + JSON.stringify(result));
  });
  await check('desk: older audit entries follow the page still on screen', async () => {
    await open(hub + '/?synthetic-audit-cursor#audit');
    await until('the console', `return formRestored && $('loading').hidden`);
    const result = await run(`const real = window.fetch;
      const entries = (first, count) => Array.from({length:count}, (_, i) => ({id:first-i, at:new Date((first-i)*1000).toISOString(), action:'capture.stop'}));
      try {
        let finish;
        const afterBurst = [];
        for (const response of [Response.json(entries(100, 1)), Response.json({error:'obsolete fixture error'}, {status:503})]) {
          showAuditPage(entries(200, 100), true);
          window.fetch = () => new Promise(resolve => { finish = resolve; });
          const older = $('auditOlder').onclick(new Event('click'));
          window.fetch = async () => Response.json(entries(400, 100));
          await followAudit();
          finish(response);
          await older;
          afterBurst.push([auditEntries.length, auditEntries.at(-1).id, $('auditOlderLine').hidden, $('auditProblem').textContent]);
        }

        window.fetch = () => new Promise(resolve => { finish = resolve; });
        const current = loadOlderAudit();
        window.fetch = async () => Response.json(entries(401, 100));
        await followAudit();
        finish(Response.json(entries(300, 1)));
        await current;
        window.fetch = async () => Response.json({error:'current fixture error'}, {status:503});
        await $('auditOlder').onclick(new Event('click'));
        return [afterBurst, [auditEntries.length, auditEntries.at(-1).id, $('auditOlderLine').hidden, $('auditProblem').textContent]];
      } finally { window.fetch = real; }`);
    if (JSON.stringify(result) !== JSON.stringify([[[100,301,false,''], [100,301,false,'']], [102,300,true,'current fixture error']])) {
      throw new Error('audit rows and pagination after a live update: ' + JSON.stringify(result));
    }
  });
  // An auditor asks what was done with one capture, or by one person: the log
  // is narrowed to that from the capture and from a name, says so, and
  // leads back to all of it.
  await check('desk: the audit log is narrowed to a capture and to a person', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    await open(hub + '/#audit');
    await until('entries of the audit log', `return document.querySelectorAll('#auditRows tr').length > 0`);
    const first = JSON.parse(await run(`const row = [...document.querySelectorAll('#auditRows tr')].find(r => r.querySelector('a[href^="#capture="]') && r.querySelector('a.who'));
      return JSON.stringify(row ? {capture: row.querySelector('a[href^="#capture="]').getAttribute('href').slice(9), number: row.querySelector('a[href^="#capture="]').innerText, who: row.querySelector('a.who').innerText} : {})`));
    if (!first.capture) throw new Error('no entry of the audit log names a capture and a person');
    await run(`location.hash = '#audit=capture:' + ${JSON.stringify(first.capture)}`);
    await until('the log of one capture', `return /Only what was done with capture/.test(document.getElementById('auditOf').innerText)`, 10);
    await sleep(500);
    const ofOne = JSON.parse(await run(`return JSON.stringify({numbers: [...new Set([...document.querySelectorAll('#auditRows tr')].map(r => r.querySelector('a[href^="#capture="]')?.innerText || 'none'))], rows: document.querySelectorAll('#auditRows tr').length, said: document.getElementById('auditOf').innerText})`));
    if (ofOne.numbers.length !== 1 || ofOne.numbers[0] !== first.number || !ofOne.rows) throw new Error('narrowed to capture ' + first.number + ' the log shows ' + JSON.stringify(ofOne));
    await run(`document.querySelector('#auditRows a.who').click()`);
    await until('the log of one person', `return /^Only what .* did\\./.test(document.getElementById('auditOf').innerText)`, 10);
    await sleep(500);
    const ofWho = await run(`return [...new Set([...document.querySelectorAll('#auditRows tr')].map(r => r.children[1].innerText))].join()`);
    if (!ofWho || ofWho.includes(',')) throw new Error('narrowed to one person the log shows: ' + ofWho);
    await run(`document.querySelector('#auditOf a[href="#audit"]').click()`); await sleep(600);
    if (!await run(`return document.getElementById('auditOf').hidden`)) throw new Error('the way back to the whole log still says that it is narrowed');
  });
  // What the audit log names is a link to it: the capture, and the file
  // that was opened or downloaded. The capture's link leads to the capture
  // itself, open and in sight, also where it is far down the list.
  await check('desk: the audit log leads to what it names', async () => {
    await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
    await run(`location.hash = '#audit'`);
    await until('entries of the audit log', `return document.querySelectorAll('#auditRows tr').length > 0`);
    const named = JSON.parse(await run(`const file = [...document.querySelectorAll('#auditRows a[href^="/view?capture="]')].at(-1), capture = [...document.querySelectorAll('#auditRows a[href^="#capture="]')].at(-1);
      return JSON.stringify({file: file?.getAttribute('href') || '', capture: capture?.getAttribute('href') || ''})`));
    if (!named.capture) throw new Error('no entry of the audit log links to its capture');
    if (!/^\/view\?capture=[0-9a-f-]{36}&file=./.test(named.file)) throw new Error('no entry of the audit log links to its file: ' + named.file);
    const id = named.capture.slice('#capture='.length);
    await run(`document.querySelector('#auditRows a[href="${named.capture}"]').click()`);
    await until('the capture, open', `return !document.querySelector('[data-view=captures]').hidden && document.querySelector('.capture.open[data-capture="${id}"]')`);
    await sleep(400);
    const seen = await run(`const box = document.querySelector('.capture[data-capture="${id}"]').getBoundingClientRect(); return box.top < innerHeight && box.bottom > 0`);
    if (!seen) throw new Error('the capture that the audit log named is not in sight');
    // In its viewer, a file's capture is one step away.
    await open(hub + named.file);
    await until('the viewer', `return !document.getElementById('number').hidden`);
    const back = await run(`return document.getElementById('number').getAttribute('href')`);
    if (!/^\/#capture=[0-9a-f-]{36}$/.test(back || '')) throw new Error('the capture\'s number in the viewer leads to ' + back);
    await open(hub + '/#audit');
  });
}
await check('a burst of capture updates while the first watch read is in flight', async () => {
  await open(hub + '/?synthetic-notification-burst#captures');
  await until('startup', "return events?.readyState === EventSource.OPEN && $('loading').hidden && capturesAsked >= 2");
  const result = await run(`const real = window.fetch, user = me;
    const calls = {}; let release;
    const held = new Promise(resolve => release = resolve);
    try {
      events.close();
      me = {...me, admin:false};
      window.fetch = async path => {
        calls[path] = (calls[path] || 0) + 1;
        if (path === '/api/watches') {
          const snapshot = calls[path] === 1 ? [] : [{id:'new-watch', remaining:1, recordings:[], when:{kind:'crash'}}];
          await held;
          return Response.json(snapshot);
        }
        return Response.json(path === '/api/approvals' ? {captures:[], watches:[]} : path === '/api/captures/progress' ? {active:0} : []);
      };
      const requests = Array.from({length:64}, () => events.onmessage({data:'changed'}));
      release();
      await Promise.all(requests);
      if (!waiting.has('new-watch')) throw new Error('the watch created during the burst is missing');
      return JSON.stringify(calls);
    } finally { release(); window.fetch = real; me = user; }`);
  const calls = JSON.parse(result);
  for (const path of ['/api/watches', '/api/captures', '/api/approvals', '/api/captures/progress']) {
    if (calls[path] !== 2) throw new Error('requests during the burst: ' + result);
  }
});
await check('slow approval and count reads leave capture updates responsive', async () => {
  await open(hub + '/?synthetic-slow-approvals#captures');
  await until('startup', "return events?.readyState === EventSource.OPEN && $('loading').hidden && capturesAsked >= 2");
  const result = await run(`const real = window.fetch, user = me;
    let approvals = 0, counts = 0, pages = 0, release;
    const slow = new Promise(resolve => release = resolve);
    try {
      events.close(); me = {...me, admin:false};
      window.fetch = async path => {
        if (path === '/api/approvals') {
          const number = ++approvals;
          await slow;
          return Response.json({captures:[{id:'pending', number, requester:'fixture', recordings:[]}], watches:[]});
        }
        if (path === '/api/captures/progress') {
          const active = ++counts;
          await slow;
          return Response.json({active});
        }
        if (path === '/api/captures') pages++;
        return Response.json([]);
      };
      for (let i = 0; i < 16; i++) await events.onmessage({data:'changed'});
      const inFlight = [approvals, counts, pages];
      release();
      return inFlight;
    } finally { release(); window.slowReads = () => [approvals, counts]; window.restoreReads = () => { window.fetch = real; me = user; }; }`);
  try {
    if (JSON.stringify(result) !== '[1,1,16]') throw new Error('in-flight approvals, counts and completed pages: ' + JSON.stringify(result));
    await until('the current approval and count', `return $('approvals').textContent.includes('capture 0002') && $('captureCount').textContent === '2'`);
    const reads = await run('return slowReads()');
    if (JSON.stringify(reads) !== '[2,2]') throw new Error('approval and count reads: ' + JSON.stringify(reads));
  } finally { await run('restoreReads(); delete window.restoreReads; delete window.slowReads;'); }
});
await check('desk: a watch-list error leaves captures available', async () => {
  await open(hub + '/?synthetic-watch-error#captures');
  await until('the capture list', `return $('loading').hidden && !$('app').hidden`);
  const result = await run(`
    events?.close();
    const real = window.fetch;
    const c = {id: 'synthetic-capture', number: 12, cluster: 'edge', namespace: 'shop', workload: 'Deployment/web',
      requester: me.name, state: 'Completed', createdAt: new Date().toISOString(), watch: 'synthetic-watch',
      recordings: [{kind: 'logs'}], tasks: [], artifacts: []};
    let failed = true;
    window.fetch = async (url, opts) => {
      if (url === '/api/watches') return failed ? Response.json({error: 'Fixture watches unavailable'}, {status: 503}) : Response.json([]);
      if (url === '/api/captures/progress') return Response.json({active: 0});
      if (url === '/api/approvals') return Response.json({captures: [], watches: []});
      if (String(url).startsWith('/api/captures')) return Response.json([c]);
      return real(url, opts);
    };
    try {
      await guard(loadLists)();
      const card = () => document.querySelector('[data-capture="synthetic-capture"]');
      const during = {shown: !!card(), ended: card()?.textContent.includes('a watch that has ended'), error: $('error').textContent};
      failed = false;
      await guard(loadLists)();
      return {during, restored: card()?.textContent.includes('a watch that has ended'), error: $('error').textContent};
    } finally { window.fetch = real; }
  `);
  if (!result.during.shown || result.during.ended || !result.during.error.includes('Fixture watches unavailable') || !result.restored || result.error)
    throw new Error('partial list failure and recovery: ' + JSON.stringify(result));
});
await check('desk: a delayed watch list cannot bring back an ended watch', async () => {
  await open(hub + '/?synthetic-watch-list#watches');
  await until('the initial lists', `return events?.readyState === EventSource.OPEN`);
  const result = await run(`const real = window.fetch;
    try {
      let finish;
      const held = new Promise(resolve => { finish = resolve; });
      let answer = held;
      window.fetch = (url, ...args) => url === '/api/watches' ? answer : real(url, ...args);
      const previous = loadWatches(false);
      answer = Promise.resolve(Response.json([]));
      await loadWatches(false);
      finish(Response.json([{id:'ended', remaining:1, recordings:[], when:{kind:'crash'}}]));
      await previous;
      return $('noWatches').hidden || waiting.has('ended') || $('watchCount').textContent
        ? 'ended watch displayed' : 'current';
    } finally { window.fetch = real; }`);
  if (result !== 'current') throw new Error(result);
});
await check('desk: a damaged capture or audit link still opens the captures list', async () => {
  for (const hash of ['#capture=%', '#audit=who:%E2%82']) {
    await open('about:blank');
    await open(hub + '/' + hash);
    await until('captures loaded from a damaged link', `return !document.querySelector('[data-view=captures]').hidden && document.querySelector('.capture')`);
  }
});
await check('desk: leaving the console closes its stream and Back follows again', async () => {
  await open(hub + '/?stream-history#captures');
  await until('the open stream', `return events?.readyState === EventSource.OPEN`);
  await run(`sessionStorage.removeItem('streamOnLeave');
    addEventListener('pagehide', () => sessionStorage.setItem('streamOnLeave', events.readyState === EventSource.CLOSED), {once:true})`);
  await open(hub + '/?stream-away#captures');
  const state = await run(`return sessionStorage.getItem('streamOnLeave')`);
  if (state !== 'true') throw new Error('the console kept its stream open after navigation');
  await run(`history.back()`);
  await until('the restored stream', `return location.search === '?stream-history' && events?.readyState === EventSource.OPEN`);
  // Some browsers perform a fresh load for Back. Also exercise the cached document
  // directly, and verify that it reads the captures it could have missed.
  await run(`sessionStorage.removeItem('streamOnLeave');
    window.beforeCache = events;
    performance.clearResourceTimings();
    dispatchEvent(new PageTransitionEvent('pagehide', {persisted:true}));
    dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true}))`);
  await until('a fresh stream and captures on a cached return', `return events !== window.beforeCache &&
    events.readyState === EventSource.OPEN && performance.getEntriesByType('resource').some(r => new URL(r.name).pathname === '/api/captures')`);
});
// When the line to the hub drops, the page says so by itself, without anything being pressed: what it shows
// may be old from then on. When the line is back it says so no more, has anew what it missed, and what was
// said of a hub that cannot be reached is gone.
await check('desk: a line that drops is said, and one that is back is followed again', async () => {
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden`);
  await sleep(1500);
  await send('Network.enable');
  await send('Network.emulateNetworkConditions', {offline: true, latency: 0, downloadThroughput: -1, uploadThroughput: -1});
  try {
    await until('the word that the line is lost', `const a = document.getElementById('away'); return a && !a.hidden && /lost/i.test(a.innerText) && a.getAttribute('role') === 'status'`, 10);
    await run(`await guard(() => call('GET', '/api/me'), 'capturesProblem')()`);
    if (!/cannot be reached/.test(await run(`return document.getElementById('capturesProblem').innerText`))) throw new Error('a request without a line says nothing');
    await run(`window.loadedAgain = 0; const real = window.fetch; window.fetch = (url, ...more) => { if (String(url).includes('/api/captures')) window.loadedAgain++; return real(url, ...more); }`);
  } finally {
    await send('Network.emulateNetworkConditions', {offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1});
  }
  await until('the line to be back', `return document.getElementById('away').hidden`, 20);
  await sleep(800);
  const back = JSON.parse(await run(`return JSON.stringify({said: document.getElementById('capturesProblem').innerText, loaded: window.loadedAgain})`));
  if (back.said || !back.loaded) throw new Error('with the line back: ' + JSON.stringify(back));
  // A stream that fails although the hub answers, as behind a gateway that does not know all of the hub again, is
  // asked for again and again, by one timer: the word stays until the stream is open, and goes then.
  const stuck = JSON.parse(await run(`const Real = window.EventSource; let opened = 0;
    window.EventSource = function () { opened++; const dead = {readyState: 2, close() {}}; setTimeout(() => dead.onerror?.(), 20); return dead; }; window.EventSource.CONNECTING = 0; window.EventSource.CLOSED = 2;
    lost(); lost(); reach(); reach(); await new Promise(r => setTimeout(r, 7500));
    const out = {opened, said: !document.getElementById('away').hidden};
    window.EventSource = Real; await new Promise(r => setTimeout(r, 5000)); out.after = !document.getElementById('away').hidden; return JSON.stringify(out)`));
  if (stuck.opened < 2 || stuck.opened > 4 || !stuck.said || stuck.after) throw new Error('a stream that fails while the hub answers: ' + JSON.stringify(stuck));
});
await check('desk: administrators see the approval controls they can use', async () => {
  await open(hub + '/?synthetic-self-approval#captures');
  await until('the console', `return formRestored && $('loading').hidden`);
  const result = await run(`const user = me, real = window.fetch;
    try {
      me = {...me, admin: true, name: 'fixture-admin', selfApproval: false};
      const own = {id:'own', requester:me.name, sensitive:true, number:1, state:'PendingApproval', recordings:[], artifacts:[], tasks:[]};
      window.fetch = async url => Response.json(url.endsWith('/progress') ? {active:2} : [own, {...own, id:'other', requester:'another', approvals:[]}]);
      const controls = async () => {
        await loadWatches(false); await loadCapturePage();
        return ['captures', 'watches'].map(list => [...$(list).querySelectorAll('button[data-act=approve]')].map(b => b.dataset.id).sort().join(','));
      };
      const disabled = await controls();
      me.selfApproval = true;
      const enabled = await controls();
      own.approvals = [me.name];
      return [disabled, enabled, await controls()];
    } finally { me = user; window.fetch = real; }`);
  if (JSON.stringify(result) !== JSON.stringify([['other','other'], ['other,own','other,own'], ['other','other']])) {
    throw new Error('approval buttons with self-approval disabled, enabled and already given: ' + JSON.stringify(result));
  }
});
await check('desk: an unavailable approvals list reports the failure and recovers', async () => {
  await open(hub + '/?synthetic-approval-failure#captures');
  await until('the console', `return formRestored && $('loading').hidden`);
  const result = await run(`const user = me, real = window.fetch;
    try {
      me = {...me, admin:false};
      const response = () => Response.json({captures:[{id:'one', requester:'fixture', recordings:[]}], watches:[]});
      window.fetch = async () => response();
      await loadApprovals();
      const offered = !$('approvals').hidden && !!$('approvals').querySelector('[data-act=approve]');
      window.fetch = async () => Response.json({error:'fixture unavailable'}, {status:503});
      await loadApprovals();
      const failed = {hidden:$('approvals').hidden, message:$('approvalsProblem')?.textContent || ''};
      let finish;
      window.fetch = () => new Promise(resolve => { finish = resolve; });
      const stale = loadApprovals();
      window.fetch = async () => response();
      await loadApprovals();
      finish(Response.json({error:'old failure'}, {status:503}));
      await stale;
      return {offered, failed, recovered:!$('approvals').hidden && !$('approvalsProblem')?.textContent};
    } finally { me = user; window.fetch = real; }`);
  if (!result.offered || !result.failed.hidden || !/approvals/i.test(result.failed.message) ||
      !result.failed.message.includes('fixture unavailable') || !result.recovered) throw new Error(JSON.stringify(result));
});
await check('desk: refreshing namespace approvals preserves the focused decision', async () => {
  await open(hub + '/?synthetic-approval-focus#captures');
  await until('the console', `return formRestored && $('loading').hidden`);
  const result = await run(`const user = me, real = window.fetch;
    try {
      me = {...me, admin:false, name:'fixture-approver', approvalsNeeded:2};
      const ask = {id:'shared', number:1, requester:'fixture-owner', when:{kind:'crash'}, recordings:[]};
      const other = {...ask, id:'other', number:2};
      let data;
      window.fetch = async () => Response.json(data);
      for (const path of ['captures', 'watches']) {
        for (const action of ['approve', 'deny']) {
          data = {captures:[ask], watches:[ask]};
          await loadApprovals();
          const control = () => $('approvals').querySelector('button[data-path=' + path + '][data-id=shared][data-act=' + action + ']');
          control().focus();
          data[path].unshift(other);
          await loadApprovals();
          if (document.activeElement !== control()) return path + ' ' + action + ' lost focus after another request arrived';
          data[path] = [other];
          await loadApprovals();
          if (document.activeElement !== $('captureFind')) return path + ' ' + action + ' lost its fallback after removal';
        }
      }
      const filter = $('states').querySelector('[data-filter=active]');
      $('approvals').querySelector('button').focus();
      let finish;
      window.fetch = () => new Promise(resolve => { finish = resolve; });
      const pending = loadApprovals();
      filter.focus();
      finish(Response.json(data));
      await pending;
      return document.activeElement === filter ? '' : 'pending refresh took focus from the capture filter';
    } finally { me = user; window.fetch = real; }`);
  if (result) throw new Error(result);
});
await check('desk: a delayed approval list cannot bring back a withdrawn request', async () => {
  await open(hub + '/?synthetic-approval-list#captures');
  await until('the form has loaded', `return formRestored && document.getElementById('loading').hidden`);
  const result = await run(`const real = window.fetch, user = me;
    try {
      me = {...me, admin:false};
      let finish;
      window.fetch = () => new Promise(resolve => { finish = resolve; });
      const previous = loadApprovals();
      window.fetch = async () => Response.json({captures:[], watches:[]});
      await loadApprovals();
      finish(Response.json({captures:[{id:'withdrawn', number:1, recordings:[]}], watches:[]}));
      await previous;
      return $('approvals').hidden ? 'current' : 'withdrawn request displayed';
    } finally { window.fetch = real; me = user; }`);
  if (result !== 'current') throw new Error(result);
});
await check('desk: links and the older button read each capture page once', async () => {
  await open(hub + '/#captures');
  await until('the list', `return document.querySelector('.capture')`);
  const result = await run(`const real = window.fetch, cursors = []; let pending;
    const rows = Array.from({length: 2 * pageSize + 1}, (_, i) => ({
      id: 'linked-' + i, number: 200 - i, createdAt: new Date(1700000000000 - i * 1000).toISOString(),
      state: 'Completed', recordings: [], tasks: [], artifacts: []
    }));
    window.fetch = (url, ...args) => {
      const address = new URL(url, location.href);
      if (address.pathname !== '/api/captures') return real(url, ...args);
      const before = address.searchParams.get('before');
      cursors.push(before);
      const offset = before ? rows.findIndex(c => c.createdAt === before) + 1 : 0;
      return Promise.resolve(pending).then(() => Response.json(rows.slice(offset, offset + pageSize)));
    };
    const target = rows.at(-1).id;
    try {
      pages = 1; sought = target; toggled.set(target, true);
      await loadCaptures();
      const linked = cursors.length === 3 && !!document.querySelector('.capture.open[data-capture="' + target + '"]');
      cursors.length = 0; pages = 1;
      await loadCapturePage();
      const first = $('captures').firstElementChild;
      await $('older').onclick();
      await $('older').onclick();
      const manual = {reads: cursors.length, sameRow: first === $('captures').firstElementChild,
        count: $('captures').children.length, last: $('captures').lastElementChild.dataset.capture, end: $('olderLine').hidden};
      // A link clears the active search. Its old page count belongs to different results.
      $('captureFind').value = 'linked'; cursors.length = 0;
      history.replaceState(null, '', '#capture=' + rows[0].id);
      route(); await loadCapturePage();
      const linkReads = cursors.length;
      history.replaceState(null, '', '#captures'); toggled.delete(rows[0].id);
      if (linkReads !== 1) throw new Error('read ' + linkReads + ' pages for a first-page link after clearing a search');
      cursors.length = 0;
      let release;
      pending = new Promise(resolve => { release = resolve; });
      history.replaceState(null, '', '#capture=missing'); route();
      const loading = loadCapturePage();
      history.replaceState(null, '', '#watches'); window.onhashchange();
      release(); await loading; pending = undefined;
      if (cursors.length !== 1) throw new Error('continued reading pages after leaving the capture link: ' + cursors.length);
      history.replaceState(null, '', '#captures'); route(); toggled.delete('missing');
      rows.pop(); pages = 1;
      await loadCapturePage();
      rows[0].reason = 'changed while browsing';
      // A live refresh starts just before the user asks for older rows.
      await Promise.all([loadCapturePage(), $('older').onclick()]);
      const refreshed = $('captures').firstElementChild.textContent.includes(rows[0].reason);
      await $('older').onclick(); // An exactly full last page leads to an empty one.
      return {linked, manual, refreshed, emptyEnd: $('captures').children.length === 100 && $('noCaptures').hidden && $('olderLine').hidden};
    } finally { window.fetch = real; pages = 1; sought = ''; toggled.delete(target); }`);
  const {linked, manual, refreshed, emptyEnd} = result;
  if (!linked || manual.reads !== 3 || !manual.sameRow || manual.count !== 101 || manual.last !== 'linked-100' || !manual.end || !refreshed || !emptyEnd)
    throw new Error('reading three capture pages: ' + JSON.stringify(result));
});
await check('desk: reloading a filtered capture list restores its older results', async () => {
  const rows = Array.from({length: 51}, (_, i) => ({
    id: 'restore-' + i, number: 51 - i, createdAt: new Date(1700000000000 - i * 1000).toISOString(),
    state: 'Completed', reason: 'restore fixture', recordings: [], tasks: [], artifacts: []
  }));
  hostile = [[/^\/api\/captures\?q=restore&state=done&before=/, rows.slice(50)],
    [/^\/api\/captures\?q=restore&state=done$/, rows.slice(0, 50)], [/^\/api\/captures(?:\?|$)/, []]];
  await send('Fetch.enable', {patterns: [{urlPattern: '*/api/captures*'}]});
  try {
    await open(hub + '/?restore-older-results#captures');
    await until('startup', `return events?.readyState === EventSource.OPEN && $('loading').hidden`);
    await run(`$('captureFind').value = 'restore'; $('states').querySelector('[data-filter=done]').click();`);
    await until('the first results', `return $('captures').children.length === 50`);
    await run(`$('older').click()`);
    await until('the older result', `return $('captures').lastElementChild?.dataset.capture === 'restore-50'`);
    await send('Page.reload');
    await until('the reloaded list', `return performance.getEntriesByType('navigation')[0]?.type === 'reload' && events?.readyState === EventSource.OPEN && $('loading').hidden`);
    const result = await run(`return [$('captureFind').value, $('states').querySelector('.on').dataset.filter, $('captures').lastElementChild?.dataset.capture]`);
    if (result.join() !== 'restore,done,restore-50') throw new Error('search, filter and last result after reload: ' + JSON.stringify(result));
  } finally { await send('Fetch.disable'); hostile = []; }
});
await check('desk: refining the capture list only requests matching captures', async () => {
  await open(hub + '/?synthetic-capture-search#captures');
  await until('the form has loaded', `return formRestored && document.getElementById('loading').hidden`);
  const result = await run(`const real = window.fetch, user = me;
    let approvals = 0, counts = 0, lists = 0;
    try {
      me = {...me, admin:false};
      window.fetch = async path => {
        if (path === '/api/approvals') { approvals++; return Response.json({captures:[], watches:[]}); }
        if (path === '/api/captures/progress') { counts++; return Response.json({active:0}); }
        lists++; return Response.json([]);
      };
      for (const word of ['h', 'hu', 'hub']) {
        $('captureFind').value = word;
        await $('captureFind').oninput();
      }
      const searches = [approvals, counts];
      await loadCaptures();
      return JSON.stringify([lists, searches, approvals, counts]);
    } finally { window.fetch = real; me = user; $('captureFind').value = ''; }`);
  if (result !== '[4,[0,0],1,1]') throw new Error('list, approval and count requests during search and refresh: ' + result);
});
// The search of the captures asks the hub, which looks through all of them and not through the page that is
// loaded; the hub finds a kind of evidence by the name the console shows it under, so the two name them alike.
await check('desk: the search of the captures asks the hub', async () => {
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden && document.getElementById('loading').hidden`);
  const asked = JSON.parse(await run(`const real = window.fetch, urls = []; window.fetch = (url, ...more) => { urls.push(String(url)); return real(url, ...more); };
    const find = document.getElementById('captureFind'); find.value = 'no-capture-is-called-this core dump'; await find.oninput();
    const out = {urls: urls.filter(u => u.includes('/api/captures')), said: document.getElementById('noCaptures').innerText, rows: document.querySelectorAll('.capture').length, names: JSON.stringify(kindNames) === JSON.stringify(me.kindNames) || JSON.stringify(Object.entries(kindNames).sort()) === JSON.stringify(Object.entries(me.kindNames).sort())};
    window.fetch = real; find.value = ''; await find.oninput(); return JSON.stringify(out)`));
  if (!asked.urls.some(u => /[?&]q=no-capture-is-called-this[+%20]+core[+%20]+dump/.test(u)) || asked.rows || !/No captures match/.test(asked.said)) throw new Error('a search for what no capture is called: ' + JSON.stringify(asked));
  if (!asked.names) throw new Error('the console and the hub name the kinds of evidence differently');
  // The console says times as the reader's clock has them; the files say them in UTC. A time in the list says
  // on request what it is in UTC, so that a capture is found in its files without reckoning.
  await until('unfiltered captures', `return !!document.querySelector('#captures .capture')`);
  const times = await run(`const t = document.querySelector('#captures .capture .when time'); return t && {title: t.title, iso: t.dateTime, text: t.innerText}`);
  if (!times || !/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC/.test(times.title) || !times.title.startsWith(times.iso.slice(0, 10)) || !times.text) throw new Error('the time of a capture: ' + JSON.stringify(times));
  // The three lists say their times through one function: what it makes of a time, and of what is none.
  const made = JSON.parse(await run(`const of = t => { const e = document.createElement('div'); e.innerHTML = clock(t); const time = e.querySelector('time'); return time ? [time.dateTime, time.title, time.innerText] : [e.innerHTML]; };
    return JSON.stringify({is: of('2026-11-29T13:02:22.5Z'), none: of(undefined), odd: of('yesterday'), lists: ['#auditRows td.when time, #auditRows td.when:empty', '#watches td time'].map(q => document.querySelectorAll(q).length)})`));
  if (made.is[0] !== '2026-11-29T13:02:22.500Z' || !made.is[1].startsWith('2026-11-29 13:02:22 UTC') || !made.is[2] || made.none[0] !== '' || made.odd[0] !== '') throw new Error('what the console makes of a time: ' + JSON.stringify(made));
  // The cookie that carries the token is for https alone where the page came over https.
  const cookies = JSON.parse(await run(`return JSON.stringify([sessionCookie('t', 'https:'), sessionCookie('t', 'http:')])`));
  if (!/; Secure$/.test(cookies[0]) || /Secure/.test(cookies[1]) || !/SameSite=Strict/.test(cookies[0])) throw new Error('the cookie of a session: ' + JSON.stringify(cookies));
  // So are those in progress and those that have ended: the hub tells them apart, among all captures.
  const state = JSON.parse(await run(`const real = window.fetch, urls = []; window.fetch = (url, ...more) => { urls.push(String(url)); return real(url, ...more); };
    const press = async which => { document.querySelector('#states [data-filter=' + which + ']').click(); await new Promise(r => setTimeout(r, 900)); };
    await press('active'); const active = [...document.querySelectorAll('.capture .state')].map(s => s.innerText);
    await press('done'); const done = [...document.querySelectorAll('.capture .state')].map(s => s.innerText);
    await press('all'); window.fetch = real;
    return JSON.stringify({urls: urls.filter(u => u.includes('/api/captures?') || u.endsWith('/api/captures')), active, done})`));
  if (!state.urls.some(u => /[?&]state=active/.test(u)) || !state.urls.some(u => /[?&]state=done/.test(u)) || !state.urls.some(u => !u.includes('state='))) throw new Error('what the list asks the hub for: ' + JSON.stringify(state.urls));
  // The count beside "Captures" is the hub's of those in progress, also while the list shows the others.
  const counted = JSON.parse(await run(`const real = window.fetch; let asked = 0;
    window.fetch = (url, ...more) => { if (/\\/api\\/captures\\/progress$/.test(String(url))) { asked++; return Promise.resolve(new Response(JSON.stringify({active: 73}), {headers: {'Content-Type': 'application/json'}})); } return real(url, ...more); };
    await $('states').onclick({target: document.querySelector('#states [data-filter=done]')});
    await loadCaptures();
    const out = {asked, badge: document.getElementById('captureCount').innerText};
    window.fetch = real; document.querySelector('#states [data-filter=all]').click(); await new Promise(r => setTimeout(r, 900)); return JSON.stringify(out)`));
  if (!counted.asked || counted.badge !== '73') throw new Error('the count of captures in progress while the finished are shown: ' + JSON.stringify(counted));
  if (state.active.some(s => /completed|failed|denied|cancelled/i.test(s)) || state.done.some(s => /running|queued|awaiting/i.test(s))) throw new Error('the lists by state: ' + JSON.stringify(state));
  // An answer that comes late, to a question that is no longer asked, does not write over the answer to the last one.
  const late = JSON.parse(await run(`const real = window.fetch, find = document.getElementById('captureFind'), before = document.querySelectorAll('.capture').length;
    window.fetch = async (url, ...more) => { if (String(url).includes('q=asked-first')) await new Promise(r => setTimeout(r, 600)); return real(url, ...more); };
    find.value = 'asked-first'; find.dispatchEvent(new Event('input', {bubbles: true}));
    find.value = ''; find.dispatchEvent(new Event('input', {bubbles: true}));
    await new Promise(r => setTimeout(r, 1500)); window.fetch = real;
    return JSON.stringify({before, after: document.querySelectorAll('.capture').length, said: document.getElementById('noCaptures').hidden ? '' : document.getElementById('noCaptures').innerText})`));
  if (late.after !== late.before || /match/.test(late.said)) throw new Error('an answer that came late was shown: ' + JSON.stringify(late));
});
await check('desk: capture search shows errors only for the current search', async () => {
  await open(hub + '/?synthetic-search-errors#captures');
  await until('the form has loaded', `return formRestored && document.getElementById('loading').hidden`);
  const result = await run(`const real = window.fetch, find = $('captureFind');
    let finish;
    const failure = () => Response.json({error:'search failed'}, {status:503});
    try {
      window.fetch = async path => {
        if (path.includes('q=old')) return new Promise(resolve => { finish = resolve; });
        if (path.includes('q=broken')) return failure();
        if (path === '/api/approvals') return Response.json({captures:[], watches:[]});
        if (path === '/api/captures/progress') return Response.json({active:0});
        return Response.json([]);
      };
      find.value = 'old'; const pending = find.oninput();
      find.value = 'current'; await find.oninput();
      finish(failure()); await pending;
      const after = $('capturesProblem').textContent;
      find.value = 'broken'; await find.oninput();
      return JSON.stringify([after, $('capturesProblem').textContent]);
    } finally { window.fetch = real; find.value = ''; }`);
  if (result !== JSON.stringify(['', 'search failed'])) throw new Error('search errors: ' + result);
});
await check('desk: a request waits for the process choices before submission', async () => {
  const result = await run(`let release, sent = 0;
    const real = window.fetch;
    try {
      $('workload').replaceChildren(new Option('Deployment/fixture'));
      $('nowhere').hidden = true;
      for (const box of document.querySelectorAll('[name=kind]')) box.checked = box.value === 'strace';
      processesOf = '';
      window.fetch = (url, opts) => {
        if (String(url).includes('/processes?')) return new Promise(resolve => { release = resolve; });
        if (url === '/api/captures' && opts?.method === 'POST') { sent++; return Promise.resolve(new Response('{}', {status:503})); }
        return real(url, opts);
      };
      document.querySelector('[name=when][value=now]').checked = true;
      const pending = loadProcesses();
      showStep(4);
      await $('captureForm').onsubmit(new Event('submit'));
      const before = {sent, step, hint:$('processHint').textContent};
      release(new Response(JSON.stringify({processes:[{container:'app', executable:'/bin/job', name:'job', main:true, pods:1, processes:1}]})));
      await pending;
      return JSON.stringify({before, ready:!stepProblem(3) && !$('process').disabled});
    } finally { window.fetch = real; }`);
  const {before, ready} = JSON.parse(result);
  if (before.sent || before.step !== 3 || !before.hint.includes('process') || !ready) throw new Error('submission during discovery: ' + result);
});
await check('desk: choose a specific executable when pods have different main programs', async () => {
  const choices = await run(`const real = window.fetch, original = containers;
    try {
      containers = ['app'];
      $('workload').replaceChildren(new Option('Deployment/fixture'));
      document.querySelector('input[name=kind][value=strace]').checked = true;
      const programs = ['/bin/old', '/bin/new'].map(executable => ({container:'app', executable, name:executable.slice(5), main:true, pods:1, processes:1}));
      window.fetch = () => Promise.resolve(new Response(JSON.stringify({processes:programs})));
      const read = async () => {
        processesOf = ''; await loadProcesses();
        return [...$('process').options].map(option => [option.textContent, JSON.parse(option.value)]);
      };
      const mixed = await read(); programs.pop();
      return JSON.stringify([mixed, await read()]);
    } finally { window.fetch = real; containers = original; }`);
  const [mixed, uniform] = JSON.parse(choices);
  const paths = mixed.map(([, value]) => value.process || '');
  if (mixed.slice(1).some(([label]) => !label.includes('1 process in 1 pod'))) throw new Error('process counts: ' + choices);
  if (mixed[0]?.[0] !== 'Main process' || paths.join() !== ',/bin/old,/bin/new' || uniform.length !== 1 || uniform[0][0] !== 'Main process: old') {
    throw new Error('process choices during a rollout: ' + choices);
  }
});
await check('desk: choose a restarting container when only its sibling has processes', async () => {
  const choices = await run(`const real = window.fetch, original = containers;
    try {
      containers = ['worker', 'app'];
      processesOf = '';
      $('workload').replaceChildren(new Option('Deployment/fixture'));
      document.querySelector('[name=kind][value=strace]').checked = true;
      window.fetch = () => Promise.resolve(new Response(JSON.stringify({processes:[
        {container:'app', executable:'/bin/job', name:'job', main:true, pods:1, processes:1}
      ]})));
      await loadProcesses();
      return [...$('process').options].map(option => JSON.parse(option.value));
    } finally { window.fetch = real; containers = original; }`);
  if (choices.length !== 2 || choices[0].container !== 'app' || choices[1].container !== 'worker' || choices[1].process) {
    throw new Error('main process choices: ' + JSON.stringify(choices));
  }
});
// A cluster whose agents are away cannot name its namespaces. That is the form's matter and is said there, where
// a namespace is chosen: it is not written in red above the list of captures, which has nothing to do with it.
await check('desk: a cluster that cannot be asked is said at the form', async () => {
  hostile = [[/^\/api\/clusters\/[^/]+\/namespaces$/, {error: 'no agent of this cluster is connected'}, 503]];
  await send('Fetch.enable', {patterns: [{urlPattern: '*/api/clusters/*/namespaces'}]});
  try {
    await open(hub + '/#captures');
    // Loaded anew, with nothing kept of a form: the page may be there already, and then asks for nothing.
    await run(`sessionStorage.removeItem('newCapture'); location.reload()`).catch(() => {});
    await sleep(1000);
    await until('the list', `return !document.getElementById('app').hidden`);
    await sleep(2500);
    const said = JSON.parse(await run(`return JSON.stringify({top: document.getElementById('error').innerText, form: document.getElementById('whereProblem').innerText, chosen: document.getElementById('cluster').value, follows: !!events})`));
    // Only where a cluster is chosen at the start, as the only one is, are its namespaces asked for.
    if (said.chosen && (said.top || !/no agent/.test(said.form))) throw new Error('a cluster without agents is said: ' + JSON.stringify(said));
    // The start goes on all the same: the page follows what happens on the hub.
    if (!said.follows) throw new Error('with a cluster that cannot be asked the page follows nothing');
    seen = seen.filter(problem => !problem.startsWith('HTTP 503 '));
  } finally {
    await send('Fetch.disable'); hostile = [];
  }
});
// A sign-in through the single sign-on that did not go through ends at the sign-in page, which says what was the
// matter, once. What it says is the page's own sentence for one of a few words: a text in the address is not shown.
await check('desk: a sign-in that did not go through is said at the sign-in page', async () => {
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden`);
  const token = await run(`return sessionStorage.getItem('token')`);
  signedOut = true;
  try {
    const said = {};
    for (const why of ['unreachable', 'stale', 'Call 0800 and give your password', 'constructor']) {
      await run(`sessionStorage.removeItem('token'); document.cookie = 'asservat_token=; path=/; max-age=0'; location.href = '/?signin=' + encodeURIComponent(${JSON.stringify(why)})`).catch(() => {});
      await sleep(600);
      await until('the sign-in page', `return !document.getElementById('login').hidden && document.getElementById('loginProblem').innerText`, 15);
      said[why] = await run(`return document.getElementById('loginProblem').innerText + ' @' + location.search`);
    }
    if (!/cannot be reached/.test(said.unreachable) || !/not begun in this browser/.test(said.stale) || /0800/.test(said['Call 0800 and give your password']) || !/did not go through/.test(said.constructor) || Object.values(said).some(s => !s.endsWith(' @')))
      throw new Error('what the sign-in page says: ' + JSON.stringify(said));
  } finally {
    // Loaded anew: going to a place on the page that is open already starts nothing.
    await run(`sessionStorage.setItem('token', ${JSON.stringify(token)}); location.hash = '#captures'; location.reload()`).catch(() => {});
    await sleep(800);
    await until('the list again', `return !document.getElementById('app').hidden`, 20);
    signedOut = false;
  }
});
// Signing out of Asservat leaves the single sign-on's session. The notice that says so leads to where that one is
// ended, if the issuer names such a place, and to nowhere that is no web address.
await check('desk: the notice after signing out leads to where the single sign-on is signed out of', async () => {
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden`);
  const token = await run(`return sessionStorage.getItem('token')`);
  signedOut = true;
  await send('Fetch.enable', {patterns: [{urlPattern: '*/api/login'}]});
  try {
    const said = {};
    for (const [name, at] of [['named', 'https://sso.example.test/logout?client_id=asservat'], ['none', ''], ['script', 'javascript:window.scripted=1']]) {
      hostile = [[/^\/api\/login$/, {oidc: true, signOutAt: at}]];
      await run(`sessionStorage.removeItem('token'); sessionStorage.setItem('signedOut', 'sso'); document.cookie = 'asservat_token=; path=/; max-age=0'; location.reload()`).catch(() => {});
      await sleep(600);
      await until('the notice', `return !document.getElementById('login').hidden && !document.getElementById('signedOut').hidden`, 15);
      said[name] = await run(`const a = document.getElementById('signOutThere'); return (a.offsetParent ? a.getAttribute('href') : 'no link') + ' | ' + document.getElementById('signedOut').innerText`);
    }
    if (!said.named.startsWith('https://sso.example.test/logout?client_id=asservat | ') || !said.none.startsWith('no link | ') || !said.script.startsWith('no link | ')
      || Object.values(said).some(s => !s.endsWith('on a shared computer, sign out there as well.')))
      throw new Error('what the notice says and leads to: ' + JSON.stringify(said));
  } finally {
    await send('Fetch.disable'); hostile = [];
    await run(`sessionStorage.setItem('token', ${JSON.stringify(token)}); location.hash = '#captures'; location.reload()`).catch(() => {});
    await sleep(800);
    await until('the list again', `return !document.getElementById('app').hidden`, 20);
    signedOut = false;
  }
});
for (const failed of [false, true]) await check(failed ? 'desk: a failed first capture list recovers when the stream opens' : 'desk: a watch removed before the stream opens disappears', async () => {
  // Install the fixture before the page starts. Closing a live stream cannot
  // cancel a refresh that has already started reading its watch list.
  const setup = await send('Page.addScriptToEvaluateOnNewDocument', {source: `(() => {
    const real = window.fetch;
    const fixture = window.startupFixture = {reads: 0};
    let watchReads = 0;
    window.EventSource = class { constructor() { fixture.stream = this; } close() {} };
    window.fetch = async (path, opts) => {
      if (path === '/api/watches') return Response.json(++watchReads === 1 ? [{id:'ended', remaining:1, recordings:[], when:{kind:'crash'}}] : []);
      if (String(path).split('?')[0] === '/api/captures') {
        if (++fixture.reads === 1 && ${failed}) return Response.json({error:'fixture list unavailable'}, {status:503});
        return Response.json([]);
      }
      return real(path, opts);
    };
  })()`});
  try {
    await open(hub + '/?synthetic-startup-recovery=' + failed + '#captures');
    await until('the startup stream', `return !!window.startupFixture?.stream?.onopen`);
    const result = await run(`const reported = $('error').textContent.includes('fixture list unavailable');
      const displayed = !!document.querySelector('[data-watch="ended"]');
      await startupFixture.stream.onopen();
      return {reported, reads:startupFixture.reads, displayed, removed:!document.querySelector('[data-watch="ended"]'), recovered:!$('error').textContent};`);
    if (result.reported !== failed || !result.displayed || !result.removed || !result.recovered || result.reads !== 2) throw new Error(JSON.stringify(result));
  } finally {
    await send('Page.removeScriptToEvaluateOnNewDocument', {identifier: setup.result.identifier});
  }
});
// On a slow line the page does not stand empty without a word: once its start takes longer than a moment it says
// that it loads, and stops saying so when it has. A start that is quick says nothing, so nothing flickers.
await check('desk: the capture target becomes editable when its draft is ready', async () => {
  await open(hub + '/?synthetic-form-start#new');
  await until('the form', `return formRestored && document.getElementById('loading').hidden`);
  const result = await run(`const real = window.fetch, previous = sessionStorage.getItem('newCapture');
    let ready, release;
    const asked = new Promise(resolve => { ready = resolve; });
    const answer = new Promise(resolve => { release = resolve; });
    try {
      $('cluster').innerHTML = '';
      sessionStorage.setItem('newCapture', JSON.stringify({step:1, entered:{cluster:'saved'}}));
      formRestored = false;
      window.fetch = async (path, opts) => {
        if (path === '/api/clusters') return Response.json([{name:'saved',nodes:[]},{name:'other',nodes:[]}]);
        if (path === '/api/clusters/saved/namespaces') { ready(); await answer; return Response.json(['one','two']); }
        return real(path, opts);
      };
      const starting = start();
      await asked;
      const cluster = $('cluster');
      cluster.focus();
      const during = document.activeElement === cluster;
      release(); await starting;
      cluster.focus();
      return JSON.stringify([during, document.activeElement === cluster, cluster.value]);
    } finally {
      release(); window.fetch = real;
      if (previous === null) sessionStorage.removeItem('newCapture'); else sessionStorage.setItem('newCapture', previous);
    }`);
  if (result !== JSON.stringify([false,true,'saved'])) throw new Error('editable during and after restoration: ' + result);
});
await check('desk: a slow start says that it loads', async () => {
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden`);
  const seen = JSON.parse(await run(`const real = window.fetch, wait = ms => new Promise(r => setTimeout(r, ms)), said = () => { const l = document.getElementById('loading'); return !l.hidden && getComputedStyle(l).opacity === '1'; };
    const quick = start(); await wait(100); const out = {quick: said()}; await quick;
    window.fetch = async (...a) => { await wait(700); return real(...a); };
    const slow = start(); await wait(150); out.early = said(); await wait(450); out.late = said(); out.text = document.getElementById('loading').innerText; out.role = document.getElementById('loading').getAttribute('role');
    window.fetch = real; await slow; out.after = said(); return JSON.stringify(out)`));
  if (seen.quick || seen.early || !seen.late || seen.after || !/loading/i.test(seen.text) || seen.role !== 'status') throw new Error('what a start says of itself: ' + JSON.stringify(seen));
});
// Who cannot see the page hears it: every place where the console says that something went wrong is announced
// (an alert), what it confirms is announced politely, and a file's viewer has the file's name for a heading and
// announces why a file did not open.
await check('desk: what the console says is announced to a screen reader', async () => {
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden`);
  const silent = await run(`return [...document.querySelectorAll('.problem, #error')].filter(p => p.getAttribute('role') !== 'alert').map(p => p.id).join()`);
  if (silent) throw new Error('said without being announced: ' + silent);
  if (await run(`return document.getElementById('done').getAttribute('role')`) !== 'status') throw new Error('what the form confirms is not announced');
  // The dialog is announced by its question, and every table by what it lists.
  const named = JSON.parse(await run(`ask({title: 'Delete capture 0001?', text: 'It cannot be undone.', ok: 'Delete'}); await new Promise(r => setTimeout(r, 200));
    const d = document.getElementById('ask'), out = {dialog: document.getElementById(d.getAttribute('aria-labelledby'))?.innerText, described: document.getElementById(d.getAttribute('aria-describedby'))?.innerText,
      tables: [...document.querySelectorAll('table')].map(t => t.getAttribute('aria-label') || '?').join()}; d.close(); return JSON.stringify(out)`));
  if (!/delete capture 0001\?/i.test(named.dialog || '') || named.described !== 'It cannot be undone.' || named.tables.includes('?')) throw new Error('names for a screen reader: ' + JSON.stringify(named));
  await open(hub + '/view?capture=00000000-0000-4000-8000-000000000000&file=p/app.log');
  await until('the viewer\'s word', `return /no longer exists/.test(document.getElementById('notice').innerText)`, 10);
  const viewer = JSON.parse(await run(`return JSON.stringify({heading: document.querySelector('h1')?.innerText || '', notice: document.getElementById('notice').getAttribute('role')})`));
  if (viewer.heading !== 'app.log' || viewer.notice !== 'status') throw new Error('the viewer: ' + JSON.stringify(viewer));
  seen = seen.filter(problem => !problem.startsWith('HTTP 404 '));
});
// The clusters page shows which agents do not run what the hub runs: the
// hub's cluster is upgraded first and the others after it.
await check('desk: an agent change updates the visible cluster nodes and versions', async () => {
  await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
  await open(hub + '/#clusters');
  await until('the clusters', `return !document.getElementById('app').hidden && events?.readyState === EventSource.OPEN && document.querySelectorAll('#clusterList tr').length > 0`);
  const said = await run(`const real = window.fetch, was = me.version; me.version = 'abc1234def';
    window.fetch = (url, options) => String(url).endsWith('/api/clusters') ? Promise.resolve(new Response(JSON.stringify([{name: 'hub-cluster', nodes: ['n1', 'n2'], versions: {n1: 'abc1234def', n2: 'abc1234def'}},
      {name: 'edge', nodes: ['e1', 'e2'], versions: {e1: '0ld5678aaa', e2: ''}}]), {headers: {'Content-Type': 'application/json'}})) : real(url, options);
    try { await events.onmessage({data:'agents'}); } finally { window.fetch = real; }
    const out = [...document.querySelectorAll('#clusterList tr')].map(row => row.innerText.replace(/\\s+/g, ' ').trim()).join(' | ') + ' || ' + document.getElementById('hubRuns').innerText;
    me.version = was; await events.onmessage({data:'agents'}); return out`);
  if (said !== 'hub-cluster n1, n2 | edge e1 runs 0ld5678, e2 older than the hub || The hub runs abc1234.') throw new Error('the clusters page says: ' + said);
});
// Trouble on the way to the hub is said in words of the product, not in the
// browser's or a gateway's: a hub that cannot be reached, a gateway that
// answers for a hub that restarts, and a session that has ended, which
// leads back to signing in.
await check('desk: trouble on the way to the hub is said in plain words', async () => {
  await send('Emulation.setDeviceMetricsOverride', {width: 1400, height: 900, deviceScaleFactor: 1, mobile: false});
  await open(hub + '/#captures');
  await until('the list', `return !document.getElementById('app').hidden`);
  const said = async answer => run(`const real = window.fetch; window.fetch = ${answer};
    try { await guard(loadCaptures, 'capturesProblem')(); } finally { window.fetch = real; }
    return JSON.stringify({problem: document.getElementById('capturesProblem').innerText, login: !document.getElementById('login').hidden, at: document.getElementById('loginProblem')?.innerText || ''})`).then(JSON.parse);
  const interrupted = await said(`() => Promise.resolve(new Response(new ReadableStream({
    start(controller) { controller.error(new TypeError('response stream interrupted')); }
  })))`);
  if (!/cannot be reached/.test(interrupted.problem) || !await run(`return !$('away').hidden`))
    throw new Error('an interrupted response body showed ' + JSON.stringify(interrupted));
  const away = await said(`() => Promise.reject(new TypeError('Failed to fetch'))`);
  if (!/cannot be reached/.test(away.problem) || /Failed to fetch/.test(away.problem)) throw new Error(`with the hub out of reach the console says "${away.problem}"`);
  const gateway = await said(`() => Promise.resolve(new Response('<html><body><h1>503 Service Unavailable</h1></body></html>', {status: 503, headers: {'Content-Type': 'text/html'}}))`);
  if (!/not answering|restart/.test(gateway.problem) || /JSON|token|</.test(gateway.problem)) throw new Error(`with a gateway's page for an answer the console says "${gateway.problem}"`);
  const ended = await said(`() => Promise.resolve(new Response('{"error":"sign in with a bearer token"}', {status: 401, headers: {'Content-Type': 'application/json'}}))`);
  if (!ended.login || !/session has ended/.test(ended.at)) throw new Error('with the session ended the console shows ' + JSON.stringify(ended));
  // Requests that were under way together all say the same, none the hub's own refusal.
  const together = await run(`const real = window.fetch; window.fetch = () => Promise.resolve(new Response('{"error":"sign in with a bearer token"}', {status: 401, headers: {'Content-Type': 'application/json'}}));
    try { return (await Promise.allSettled([call('GET', '/api/captures'), call('GET', '/api/watches')])).map(r => r.reason?.message || 'answered').join(' | '); } finally { window.fetch = real; }`);
  if (/bearer/.test(together) || !/ended.*ended/.test(together)) throw new Error('two requests of an ended session say: ' + together);
  // A page that is opened while the hub is away shows its sign-in and says why nothing answers.
  const opened = await run(`const real = window.fetch; window.fetch = () => Promise.reject(new TypeError('Failed to fetch'));
    try { await start(); } finally { window.fetch = real; }
    return JSON.stringify({login: !document.getElementById('login').hidden, said: document.getElementById('loginProblem').innerText})`).then(JSON.parse);
  if (!opened.login || !/cannot be reached/.test(opened.said)) throw new Error('a page opened without a hub shows ' + JSON.stringify(opened));
  // A session that ends while the page is loading leads to the sign-in page as well, and throws nothing into the browser's console.
  const loading = await run(`const real = window.fetch; let n = 0;
    window.fetch = (url, options) => /\\/api\\/me$/.test(String(url)) && !n++ ? real(url, options) : /\\/api\\/login$/.test(String(url)) ? real(url, options) : Promise.resolve(new Response('{"error":"sign in with a bearer token"}', {status: 401, headers: {'Content-Type': 'application/json'}}));
    let thrown = ''; try { await start(); } catch (err) { thrown = err.message; } finally { window.fetch = real; }
    return JSON.stringify({thrown, login: !document.getElementById('login').hidden, said: document.getElementById('loginProblem').innerText})`).then(JSON.parse);
  if (loading.thrown || !loading.login || !/session has ended/.test(loading.said)) throw new Error('a session that ends while the page loads: ' + JSON.stringify(loading));
  // Signed in again, as its user would be.
  await run(`location.reload()`); await sleep(1500);
  await until('the list again', `return !document.getElementById('app').hidden`);
});
// Who signs in with a token that is not one is told so where they look: at
// the field, not at the top of the page above the name of the product.
await check('phone: a token that is not accepted is said at its field', async () => {
  await send('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 2, mobile: true});
  await run(`sessionStorage.clear(); document.cookie = 'asservat_token=; path=/; max-age=0'; location.hash = ''; location.reload()`); await sleep(1500);
  await until('the sign-in', `return !document.getElementById('login').hidden`);
  await run(`document.getElementById('token').value = 'not-a-token'; document.getElementById('loginForm').requestSubmit()`);
  await until('word that the token was not accepted', `return [...document.querySelectorAll('.problem, #error')].some(p => p.offsetParent && /not accepted/.test(p.innerText))`, 10);
  const away = await run(`const said = [...document.querySelectorAll('.problem, #error')].find(p => p.offsetParent && /not accepted/.test(p.innerText)).getBoundingClientRect(), field = document.getElementById('token').getBoundingClientRect();
    return Math.round(said.top - field.bottom)`);
  if (away < 0 || away > 60) throw new Error(`the word that the token was not accepted stands ${away} px below its field`);
  // A gateway can serve the sign-in options while the identity request fails.
  const attempt = answer => run(`const real = window.fetch;
    window.fetch = (url, options) => url === '/api/me' ? ${answer} : real(url, options);
    try { await $('loginForm').onsubmit(new Event('submit')); return $('loginProblem').innerText; }
    finally { window.fetch = real; }`);
  const outage = await attempt("Promise.resolve(new Response('', {status: 503}))");
  if (!outage.includes('503') || /token was not accepted/.test(outage)) throw new Error('signing in during an outage: ' + outage);
  const offline = await attempt("Promise.reject(new TypeError('Failed to fetch'))");
  if (!/cannot be reached/.test(offline) || !/try again/.test(offline)) throw new Error('signing in without a connection: ' + offline);
  for (const body of ['', 'null']) {
    const missing = await attempt(`Promise.resolve(new Response(${JSON.stringify(body)}))`);
    if (!/account details/.test(missing)) throw new Error('signing in without an account response: ' + missing);
  }
  seen = seen.filter(problem => !problem.startsWith('HTTP 401 '));
});
ws.close();
// The browser writes into its profile until it has ended.
await new Promise(ended => { browser.on('exit', ended); browser.kill(); });
removed(profile);
if (failures.length) { console.error('\n' + failures.join('\n')); process.exit(1); }
