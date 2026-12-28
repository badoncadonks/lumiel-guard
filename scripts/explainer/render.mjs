// Render docs/lumiel_guard_explainer.mp4 and .gif from explainer.html. Needs Node 22+, Chrome or Edge, and ffmpeg.
// Usage: node scripts/explainer/render.mjs            the video
//        node scripts/explainer/render.mjs 11 19 27   PNG stills at these seconds, in the folder $OUT
import {spawn, spawnSync} from 'node:child_process';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url)), docs = join(here, '..', '..', 'docs'), FPS = 30, LENGTH = 30, WORKERS = 4;
const chrome = [process.env.CHROME, 'C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', '/usr/bin/google-chrome', '/usr/bin/chromium'].find(p => p && existsSync(p));
const tmp = mkdtempSync(join(tmpdir(), 'lumiel-explainer-'));
const page = join(tmp, 'page.html');
writeFileSync(page, readFileSync(join(here, 'explainer.html'), 'utf8').replace('/*DECISIONS*/[]', readFileSync(join(here, 'decisions.json'), 'utf8').trim()));

const browser = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', '--hide-scrollbars', '--force-device-scale-factor=1', '--user-data-dir=' + join(tmp, 'profile'), 'about:blank'], {stdio: ['ignore', 'ignore', 'pipe']});
const address = await new Promise(ok => { let s = ''; browser.stderr.on('data', d => { s += d; const m = /ws:\/\/\S+/.exec(s); if (m) ok(m[0]); }); });
const base = 'http://' + new URL(address).host;

async function open() {
  const {webSocketDebuggerUrl} = await (await fetch(base + '/json/new?about:blank', {method: 'PUT'})).json();
  const ws = new WebSocket(webSocketDebuggerUrl), waiting = new Map();
  let id = 0;
  await new Promise(ok => { ws.onopen = ok; });
  ws.onmessage = e => { const m = JSON.parse(e.data); if (m.id) { waiting.get(m.id)(m.result); waiting.delete(m.id); } };
  const send = (method, params = {}) => new Promise(ok => { waiting.set(++id, ok); ws.send(JSON.stringify({id, method, params})); });
  await send('Emulation.setDeviceMetricsOverride', {width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false});
  await send('Page.navigate', {url: pathToFileURL(page).href + '#render'});
  for (;;) { const r = await send('Runtime.evaluate', {expression: 'typeof frame === "function" && document.readyState === "complete"'}); if (r.result.value) break; await new Promise(ok => setTimeout(ok, 50)); }
  return async t => {
    const r = await send('Runtime.evaluate', {expression: `frame(${t})`});
    if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
    return Buffer.from((await send('Page.captureScreenshot', {format: 'png', optimizeForSpeed: true})).data, 'base64');
  };
}

try {
  const stills = process.argv.slice(2).map(Number);
  if (stills.length) {
    const shot = await open(), out = process.env.OUT || tmpdir();
    mkdirSync(out, {recursive: true});
    for (const t of stills) writeFileSync(join(out, `still_${String(t).padStart(5, '0')}.png`), await shot(t));
  } else {
    const total = FPS * LENGTH;
    let next = 0;
    await Promise.all(Array.from({length: WORKERS}, async () => {
      const shot = await open();
      while (next < total) { const i = next++; writeFileSync(join(tmp, `f${String(i).padStart(4, '0')}.png`), await shot(i / FPS)); }
    }));
    const run = args => { const r = spawnSync('ffmpeg', ['-y', '-loglevel', 'error', '-framerate', String(FPS), '-i', join(tmp, 'f%04d.png'), ...args], {stdio: 'inherit'}); if (r.status) throw new Error('ffmpeg failed'); };
    run(['-c:v', 'libx264', '-crf', '18', '-preset', 'slow', '-pix_fmt', 'yuv420p', '-map_metadata', '-1', '-movflags', '+faststart', join(docs, 'lumiel_guard_explainer.mp4')]);
    run(['-vf', 'fps=15,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle', '-loop', '0', join(docs, 'lumiel_guard_explainer.gif')]);
  }
} finally {
  const gone = new Promise(ok => browser.on('exit', ok));
  browser.kill();
  await gone;
  await new Promise(ok => setTimeout(ok, 1500));  // helper processes let go of the profile a little later
  try { rmSync(tmp, {recursive: true, force: true, maxRetries: 10, retryDelay: 300}); } catch { console.error('Left behind: ' + tmp); }
}
