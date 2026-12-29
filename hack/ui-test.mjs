// Browser test: hostile event strings must render as text.
// Usage: node hack/ui-test.mjs path/to/kernelwatch
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { launch, serve, sleep } from './browser.mjs';

const bin = process.argv[2] || 'target/debug/kernelwatch';
const comm = '<svg onload=x>';
const file = '/tmp/<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';
const pod = '"><img src=x onerror=window.pwned=1>';
const ns = '<iframe src=javascript:parent.pwned=1>';
const uid = '8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', cid = 'a'.repeat(64);
const ev = (s) => ({ record: 'event', ktime_ns: s * 1e9, cgroup_id: 9, pid: 100 + s, tid: 100 + s, ppid: 1, uid: 0, gid: 0, comm, type: 'exec', filename: file });
const dir = mkdtempSync(join(tmpdir(), 'kw-ui-'));
const path = join(dir, 'xss.ndjson');
writeFileSync(path, [
  { record: 'cgroup', id: 9, path: '/kubepods/pod' + uid + '/' + cid },
  { record: 'pod', uid, name: pod, namespace: ns, containers: { [cid]: '<b>c</b>' } },
  ev(1), { ...ev(2), comm: 'nsenter', filename: '/usr/bin/nsenter', args: ['nsenter', file + '-arg'], args_truncated: true }, ev(5),
].map((r) => JSON.stringify(r)).join('\n'));

// The second event arrives over SSE after the page has loaded.
const agent = await serve(bin, path, ['--replay-speed', '1']);
const page = await launch();
try {
  await page.size(1440, 900);
  await page.goto(agent.url);
  await page.waitFor("document.querySelectorAll('#event-rows tr').length === 3");
  const text = (s) => page.eval('document.querySelector(' + JSON.stringify(s) + ').textContent');
  const inert = () => page.eval("!window.pwned && !document.querySelector('img, iframe, script:not([src]), [onload], [onerror], body b:not(.word b):not(.al-what b)')");
  assert.ok((await text('#event-rows')).includes(file));
  assert.ok((await text('#event-rows')).includes(comm));
  assert.ok((await text('#alert-list')).includes(pod));
  assert.ok((await text('#alert-list')).includes('nsenter ' + file + '-arg …'));
  assert.ok((await text('#f-ns')).includes(ns));
  assert.ok(await inert(), 'markup injected into the page');

  await page.eval("document.querySelector('#event-rows tr').click()");
  assert.equal(await text('#d-title'), comm);
  assert.equal(JSON.parse(await text('#d-json')).filename, file);
  assert.ok(await inert(), 'markup injected into details');
  await page.eval("document.getElementById('d-isolate').click()");
  assert.ok((await text('#scope-sub')).includes(pod));

  await page.eval("document.querySelector('[data-type=open]').click()");
  assert.equal(await page.eval("document.querySelectorAll('#event-rows tr').length"), 0);
  await page.eval("document.getElementById('f-clear').click()");
  assert.equal(await page.eval("document.querySelectorAll('#event-rows tr').length"), 3);
  await page.eval("document.getElementById('pause').click()");
  assert.equal(await page.eval("document.getElementById('pause').getAttribute('aria-pressed')"), 'true');
  const enf = await serve(bin, 'examples/replay/sample.ndjson', ['--rules', 'examples/enforce/rules.yaml', '--enforce']);
  try {
    await page.goto(enf.url);
    await page.waitFor("document.querySelectorAll('#alert-list .act-on').length === 2");
    const tags = await page.eval("[...document.querySelectorAll('#alert-list .act-on')].map((n) => n.textContent).sort().join()");
    assert.equal(tags, 'blocked,killed');
    await page.eval("document.querySelector('#alert-list .act-on').closest('li').click()");
    assert.match(await text('#d-fields'), /action(block|kill)blockedyes/);
  } catch (e) { enf.stop(); throw e; }
  await sleep(300);
  assert.deepEqual(page.errors, []);
  enf.stop();
  console.log('ui test passed');
} finally {
  await page.close(); agent.stop(); rmSync(dir, { recursive: true, force: true });
}
