// Minimal Chrome DevTools driver with no dependencies.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const c of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    try { return execFileSync('which', [c], { encoding: 'utf8' }).trim(); } catch {}
  }
  throw new Error('no Chrome found; set CHROME');
}

export async function launch() {
  const dir = mkdtempSync(join(tmpdir(), 'kw-chrome-'));
  const proc = spawn(findChrome(), ['--headless=new', '--no-sandbox', '--disable-gpu', '--hide-scrollbars', '--remote-debugging-port=0', '--user-data-dir=' + dir, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise((res, rej) => {
    let buf = '';
    proc.stderr.on('data', (d) => { buf += d; const m = buf.match(/ws:\/\/\S+/); if (m) res(m[0]); });
    proc.on('exit', () => rej(new Error('chrome exited: ' + buf)));
  });
  const ws = new WebSocket(wsUrl);
  await new Promise((r) => ws.addEventListener('open', r));
  let id = 0, sessionId; const pending = new Map(); const errors = [];
  ws.addEventListener('message', (m) => {
    const d = JSON.parse(m.data);
    if (d.id) { const p = pending.get(d.id); pending.delete(d.id); d.error ? p.rej(new Error(d.error.message)) : p.res(d.result); }
    else if (d.method === 'Runtime.exceptionThrown') errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
    else if (d.method === 'Log.entryAdded' && d.params.entry.level === 'error') errors.push(d.params.entry.text);
    else if (d.method === 'Page.javascriptDialogOpening') errors.push('dialog: ' + d.params.message);
  });
  const send = (method, params = {}) => new Promise((res, rej) => { pending.set(++id, { res, rej }); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  ({ sessionId } = await send('Target.attachToTarget', { targetId, flatten: true }));
  for (const d of ['Page', 'Runtime', 'Log']) await send(d + '.enable');
  const page = {
    errors, send,
    size: (width, height, mobile = false) => send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile }),
    goto: (url) => send('Page.navigate', { url }),
    async eval(expression) {
      const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    },
    async waitFor(expr, ms = 10000) {
      const end = Date.now() + ms;
      while (Date.now() < end) { if (await page.eval('!!(' + expr + ')').catch(() => false)) return; await sleep(100); }
      throw new Error('timed out waiting for ' + expr + ' ' + errors.join('; '));
    },
    async shot(path, full = false) {
      const params = { format: 'png' };
      if (full) { const { cssContentSize: s } = await send('Page.getLayoutMetrics'); params.captureBeyondViewport = true; params.clip = { x: 0, y: 0, width: s.width, height: s.height, scale: 1 }; }
      writeFileSync(path, Buffer.from((await send('Page.captureScreenshot', params)).data, 'base64'));
    },
    async close() {
      ws.close(); const done = new Promise((r) => proc.once('exit', r)); proc.kill(); await done;
      if (existsSync(dir)) rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    },
  };
  return page;
}

// Starts an agent replaying a file and returns its dashboard URL.
export async function serve(bin, file, extra = []) {
  const proc = spawn(bin, ['--replay', file, '--ui-addr', '127.0.0.1:0', '--node-name', 'worker-3', ...extra], { stdio: ['ignore', 'ignore', 'pipe'] });
  const url = await new Promise((res, rej) => {
    let buf = '';
    proc.stderr.on('data', (d) => { buf += d; const m = buf.match(/serving dashboard addr=(\S+)/); if (m) res('http://' + m[1]); });
    proc.on('exit', () => rej(new Error('agent exited: ' + buf)));
  });
  return { url, stop: () => proc.kill() };
}
