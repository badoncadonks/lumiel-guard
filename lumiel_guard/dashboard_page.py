"""Markup, styles and script of the local console. Self-contained: no external files, fonts or requests.

The script builds every node with ``textContent``. Nothing from the log is ever parsed as markup.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

_CSS = """
:root{color-scheme:dark;--ink:#0a0a0a;--panel:#141414;--raised:#202020;--line:#2a2a2a;--text:#f4f4f2;--muted:#b3b3b0;
--hold:#f0bd5a;--stop:#ff8d7f;--lit:#f4f4f2;
--ui:Bahnschrift,"DIN Alternate","DIN 2014","Barlow",system-ui,sans-serif}
*{box-sizing:border-box}
html{background:var(--ink);scrollbar-color:#4a4a48 transparent;scrollbar-width:thin}
body{margin:0;color:var(--text);font:15px/1.45 var(--ui);font-variant-numeric:tabular-nums;min-height:100vh;
display:grid;grid-template-columns:224px minmax(0,1fr);grid-template-rows:auto 1fr}
h1,h2,p{margin:0}
h2{font:400 20px/1.3 var(--ui)}
small{font-size:13px;color:var(--muted)}
button,input,select{font:inherit;color:inherit}
button{cursor:pointer;border:0;background:var(--raised);border-radius:12px;padding:0 18px;min-height:44px}
button:hover{background:#2d2d2d}
button:active{transform:scale(.98)}
button:disabled{opacity:.5;cursor:default}
input,select{background:var(--ink);border:1px solid #6b6b68;border-radius:12px;padding:0 13px;min-height:44px;min-width:0}
:focus-visible{outline:2px solid #fff;outline-offset:2px}
[hidden]{display:none!important}
.primary,.unlock button{background:var(--text);color:#0a0a0a;font-weight:600}
.primary:hover,.unlock button:hover{background:#fff}
.icon{width:20px;height:20px;flex:none;fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}

.lost{grid-column:1/-1;background:#3a2b0c;padding:10px 24px}
.side{grid-row:2;position:sticky;top:0;height:100vh;padding:22px 12px 16px;display:flex;flex-direction:column;gap:26px}
.brand{display:flex;align-items:center;gap:11px;padding:0 12px;font-size:16px;font-weight:600}
.star{width:28px;height:28px;fill:#fff}
nav{display:grid;gap:2px}
nav button{display:flex;align-items:center;gap:13px;background:none;color:var(--muted);padding:0 12px;text-align:left;position:relative}
nav button:hover{color:var(--text);background:#151515}
nav button[aria-current=page]{background:var(--raised);color:var(--text)}
nav button[aria-current=page]::before{content:"";position:absolute;left:0;top:13px;bottom:13px;width:3px;border-radius:2px;background:#fff}
.where-now{margin-top:auto;min-width:0}
#project-name{padding:0 12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis}

main{grid-row:2;min-width:0;padding:16px 16px 28px 4px;max-width:1360px;width:100%}
.plate{--glow:#3a3a39;--floor:#131313;border-radius:28px;padding:36px 44px;min-height:388px;display:grid;grid-template-columns:316px minmax(0,1fr);gap:52px;align-items:center;
background:radial-gradient(circle at 202px 50%,var(--glow) 0,#1f1f1f 260px,var(--floor) 640px)}
.plate[data-mode=FROZEN]{--glow:#7a2318;--floor:#170b09;--lit:#ff8d7f;background:radial-gradient(circle at 202px 50%,var(--glow) 0,#37120d 280px,var(--floor) 700px)}
.plate[data-mode=TAINTED],.plate[data-mode=PARTIAL],.plate[data-mode=OFF]{--glow:#5c4512;--floor:#14110a;--lit:#f0bd5a;background:radial-gradient(circle at 202px 50%,var(--glow) 0,#2b210d 280px,var(--floor) 700px)}
.emblem{display:block;width:100%;height:auto;overflow:visible}
.emblem .core{fill:var(--lit);transition:fill .3s}
.plate[data-mode=NOT_SET_UP] .core{fill:none;stroke:#8d8d8a;stroke-width:2.4}
.seg{fill:none;stroke-width:7;stroke:#474745;stroke-linecap:round}
.seg[data-s=on]{stroke:#f4f4f2}.seg[data-s=partial]{stroke:var(--hold)}
.plate[data-mode=FROZEN] .seg[data-s=on]{stroke:#d9a79f}
.plate .seg.hit[data-s]{stroke:var(--stop);stroke-width:11}
.sweep{fill:none;stroke:#fff;stroke-width:2;stroke-linecap:round;visibility:hidden}
.busy .sweep{visibility:visible;animation:turn 1.8s linear infinite}
@keyframes turn{to{transform:rotate(360deg)}}
.state{font:300 clamp(38px,4.6vw,60px)/1.05 var(--ui);letter-spacing:-.015em}
.plate[data-mode=FROZEN] .state{animation:settle .4s cubic-bezier(.2,.9,.25,1)}
@keyframes settle{from{transform:translateY(8px);opacity:.2}to{transform:none;opacity:1}}
.state-note{margin-top:10px;max-width:46ch;color:#d2d2ce;font-size:16px}
.freeze{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 18px;margin:16px 0 0}
.freeze dt{color:#dcc4bf}
.freeze dd{margin:0;overflow-wrap:anywhere}
.acts,.unlock{display:flex;flex-wrap:wrap;gap:8px 10px;margin-top:24px;align-items:center}
.acts button:not(.primary){background:#ffffff1c}
.acts button:not(.primary):hover{background:#ffffff30}
.unlock label{flex-basis:100%}
.unlock input{width:140px;font-size:19px;letter-spacing:.14em;background:#00000059;border-color:#ffffff99}
.msg{flex-basis:100%;margin-top:10px;font-size:14px;color:var(--stop)}
.msg:empty{display:none}
.under{margin-top:14px;color:var(--muted);font-size:14px}
.under:empty{display:none}

.areas{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:10px 0}
.areas button{display:grid;grid-template-columns:auto minmax(0,1fr);gap:2px 14px;text-align:left;background:none;padding:18px 16px;border-radius:18px;align-content:start}
.areas button:hover{background:var(--panel)}
.areas .icon{width:28px;height:28px;stroke-width:1.4;grid-row:span 2;margin-top:2px}
.areas b{font-weight:600;font-size:16px}
.areas small{font-size:14px;line-height:1.35}
.areas [data-s=partial] small{color:var(--hold)}.areas [data-s=off] small{color:var(--stop)}

.agents{margin-bottom:12px}
.agents ul{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0 28px}
.agents li{border-top:1px solid var(--line);padding:12px 0 14px;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 12px;align-content:start}
.agents b{font-weight:600}
.agents li>span{color:var(--muted);font-size:14px}
.agents small{grid-column:1/-1;line-height:1.35}
.agents [data-s=on]>span{color:var(--text)}.agents [data-s=waiting]>span,.agents [data-s=approve]>span{color:var(--hold)}.agents [data-s=off]>span{color:var(--stop)}
.agents [data-s=missing] b{color:var(--muted);font-weight:400}
.pair{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr);gap:12px;align-items:start}
.pair.even{align-items:stretch}
.sheet{background:var(--panel);border-radius:22px;padding:20px 24px;min-width:0}
.head{display:flex;flex-wrap:wrap;gap:8px 16px;justify-content:space-between;align-items:center;margin-bottom:10px;min-height:44px}
.quiet{background:none;color:var(--muted);padding:0 12px;margin-right:-12px}
.quiet:hover{color:var(--text)}
.sum{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 22px;margin-bottom:16px}
.total{font:300 46px/1 var(--ui);letter-spacing:-.02em}
.sum span{color:var(--muted)}
.sum span b{color:var(--text);font-weight:600;margin-left:6px}
.sum .c-stop b{color:var(--stop)}.sum .c-hold b{color:var(--hold)}
.gate{display:grid;grid-template-columns:repeat(24,minmax(0,1fr));height:104px}
.hour{display:grid;grid-template-rows:66px 1px 37px;justify-items:center}
.hour i{width:4px;border-radius:2px;background:#e9e9e6;align-self:end;min-height:3px}
.hour i.none{background:#575754}
.hour u{justify-self:stretch;background:#444442}
.hour i.down{align-self:start;margin-top:4px;background:var(--stop);min-height:0}
.hour:hover i{width:8px}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:13px}
.recent{list-style:none;padding:0;margin:0}
.recent li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:14px;padding:11px 0;border-top:1px solid var(--line)}
.recent span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.recent time{color:var(--muted)}

.scan-top{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:20px;align-items:center;padding:28px 30px;margin-bottom:12px}
.scan-top h1{font:300 40px/1.1 var(--ui);letter-spacing:-.01em}
.scan-top .acts{margin:0}
.scan-top p{margin-top:8px;color:#d2d2ce;max-width:60ch}
.track{grid-column:1/-1;height:3px;border-radius:2px;background:#333;overflow:hidden}
.track::before{content:"";display:block;height:100%;width:28%;border-radius:2px;background:#fff;animation:slide 1.6s ease-in-out infinite alternate}
@keyframes slide{to{transform:translateX(258%)}}

.more-files{margin:8px 0 0 -12px}
.filters{display:flex;gap:2px}
.filters button{background:none;padding:0 12px;color:var(--muted)}
.filters button[aria-pressed=true]{background:var(--raised);color:var(--text)}
.feed{list-style:none;margin:0;padding:0;max-height:calc(100vh - 150px);overflow:auto;scrollbar-width:thin}
.feed li{border-top:1px solid var(--line)}
.feed li.fresh{animation:flash 1.1s ease-out}
@keyframes flash{from{background:var(--raised)}}
.row{display:grid;grid-template-columns:70px 66px minmax(0,1fr) auto;gap:12px;width:100%;text-align:left;background:none;border-radius:0;padding:10px 4px;align-items:baseline}
.row.file{grid-template-columns:66px minmax(0,1fr) auto}
.row:hover{background:#1a1a1a}
.row:active{transform:none}
.row time,.row .where{color:var(--muted);font-size:14px}
.what{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.k[data-k=ALLOW],.k[data-k=INFO]{color:var(--muted)}.k[data-k=WARN]{color:var(--hold)}.k[data-k=BLOCK],.k[data-k=FREEZE]{color:var(--stop)}
.more{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 18px;margin:0;padding:2px 4px 16px 86px;font-size:14px}
.more dt{color:var(--muted)}
.more dd{margin:0;overflow-wrap:anywhere}
.empty{color:var(--muted);padding:12px 0}
.layers{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 28px}
.layers li{border-top:1px solid var(--line);padding:12px 0 12px 20px;position:relative}
.layers li::before{content:"";position:absolute;left:0;top:19px;width:8px;height:8px;border-radius:50%;background:#5c5c59}
.layers li[data-s=on]::before{background:var(--text)}.layers li[data-s=partial]::before{background:var(--hold)}
.layers li[data-s=off]::before,.layers li.hit::before{background:var(--stop)}
.layers strong{display:flex;justify-content:space-between;gap:10px;font-weight:600}
.layers strong span{color:var(--stop);font-weight:400;font-size:14px}
.layers small{display:block}
.layers small.about{color:#d2d2ce}
.list{list-style:none;margin:0;padding:0}
.list li{display:flex;gap:14px;align-items:center;border-top:1px solid var(--line);padding:10px 0;min-height:48px}
.grow{flex:1;min-width:0;overflow-wrap:anywhere}
.dot{flex:0 0 48px;color:var(--muted)}
.dot[data-s=warn]{color:var(--hold)}.dot[data-s=fail]{color:var(--stop)}
.warning{color:var(--hold)}
.locked{display:flex;flex-wrap:wrap;gap:12px 20px;align-items:center;margin-bottom:12px}
.line{display:flex;gap:8px;margin-top:10px}
.line input{flex:1}
dialog{background:var(--raised);color:var(--text);border:0;border-radius:22px;padding:26px;width:min(400px,calc(100vw - 32px))}
dialog::backdrop{background:#000000b3}
dialog form{display:grid;gap:12px}
dialog input{font-size:20px;letter-spacing:.14em;min-height:48px}
dialog .buttons{display:flex;justify-content:flex-end;gap:8px}
dialog #ask-cancel{background:none}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
@media (max-width:1080px){.plate{grid-template-columns:230px minmax(0,1fr);gap:34px;padding:30px}.areas,.agents ul{grid-template-columns:repeat(2,minmax(0,1fr))}.pair{grid-template-columns:minmax(0,1fr)}}
@media (max-width:760px){body{grid-template-columns:minmax(0,1fr);grid-template-rows:auto auto 1fr}
.side{position:static;height:auto;padding:12px;display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px}.where-now{margin:0}
nav{grid-column:1/-1;grid-row:2;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr)}nav button{flex-direction:column;gap:3px;justify-content:center;padding:6px 0;font-size:12px;min-height:54px}nav button[aria-current=page]::before{display:none}
main{grid-row:3;padding:0 12px 24px}.plate{grid-template-columns:minmax(0,1fr);padding:26px 22px;gap:24px;background:radial-gradient(circle at 50% 140px,var(--glow) 0,#1f1f1f 200px,var(--floor) 460px)}.emblem{width:210px;margin:auto}
.areas,.agents ul{grid-template-columns:minmax(0,1fr)}.areas button{padding:12px 10px}
.layers{grid-template-columns:minmax(0,1fr)}.sheet{padding:16px}.scan-top{grid-template-columns:minmax(0,1fr)}.row{grid-template-columns:62px minmax(0,1fr) auto}.row time{display:none}.more{padding-left:4px}
.filters{overflow:auto;max-width:100%}}
@media (prefers-reduced-motion:reduce){*,*::before{animation:none!important;transition:none!important}button:active{transform:none}}
"""

_BODY = """
<div class="lost" id="lost" role="status" hidden></div>
<header class="side">
  <div class="brand"><svg class="star" viewBox="0 0 200 200" aria-hidden="true"><path fill-rule="evenodd" d="M100 0 C108.9 66.7 133.3 91.1 200 100 C133.3 108.9 108.9 133.3 100 200 C91.1 133.3 66.7 108.9 0 100 C66.7 91.1 91.1 66.7 100 0 Z M100 77.8 L122.2 100 L100 122.2 L77.8 100 Z"/></svg>Lumiel Guard</div>
  <nav id="nav" aria-label="Pages"></nav>
  <span class="where-now" id="project-name"></span>
</header>
<main>
  <div id="page-home">
    <section class="plate" id="plate" data-mode="" aria-label="Status">
      <svg class="emblem" viewBox="-150 -150 300 300" role="img" id="emblem"><circle class="sweep" r="146" pathLength="100" stroke-dasharray="16 84"/>
        <g id="ring"></g><path class="core" fill-rule="evenodd" transform="translate(-88 -88) scale(.88)" d="M100 0 C108.9 66.7 133.3 91.1 200 100 C133.3 108.9 108.9 133.3 100 200 C91.1 133.3 66.7 108.9 0 100 C66.7 91.1 91.1 66.7 100 0 Z M100 77.8 L122.2 100 L100 122.2 L77.8 100 Z"/></svg>
      <div>
        <div role="status" aria-live="assertive">
          <h1 class="state" id="state">Connecting</h1>
          <p class="state-note" id="note"></p>
          <dl class="freeze" id="freeze" hidden></dl>
        </div>
        <form class="unlock" id="unlock" autocomplete="off" hidden>
          <label for="unlock-code" id="unlock-label">Code from your authenticator app</label>
          <input id="unlock-code" inputmode="numeric" maxlength="6" autocomplete="one-time-code">
          <button id="unlock-button">Unfreeze</button>
          <p class="msg" id="unlock-msg" role="alert"></p>
        </form>
        <div class="acts" id="plate-totp" hidden><button class="primary" id="plate-totp-go">Set up authenticator</button></div>
        <div class="acts" id="begin" hidden>
          <button class="primary" id="begin-protect">Protect this computer</button>
        </div>
        <div class="acts" id="quick" hidden><button class="primary" id="quick-scan">Scan a folder</button></div>
        <p class="under" id="scan-line"></p>
        <p class="msg" id="begin-msg" role="alert"></p>
      </div>
    </section>
    <div class="areas" id="areas"></div>
    <section class="sheet agents" id="agents-box" aria-labelledby="h-agents" hidden>
      <div class="head"><h2 id="h-agents">AI agents on this computer</h2><button class="quiet" id="disconnect">Disconnect all</button></div>
      <ul id="agents"></ul><p class="msg" id="agents-msg" role="alert"></p>
    </section>
    <div class="pair even">
      <section class="sheet" aria-labelledby="h-day">
        <div class="head"><h2 id="h-day">Last 24 hours</h2><small id="hour-text"></small></div>
        <div class="gate" id="gate" role="img" aria-label="Tool calls per hour"></div>
        <div class="axis" id="axis"></div>
      </section>
      <section class="sheet" aria-labelledby="h-recent">
        <div class="head"><h2 id="h-recent">Latest blocks</h2><button class="quiet" id="to-blocks">See all</button></div>
        <ol class="recent" id="recent"></ol><p class="empty" id="recent-empty" hidden></p>
      </section>
    </div>
  </div>
  <div id="page-scan" hidden>
    <section class="sheet scan-top">
      <div><h1 id="scan-title">Scan a folder</h1><p id="scan-note" role="status"></p></div>
      <div class="acts"><button class="primary" id="scan-go">Scan folder</button><button id="scan-choose">Choose folder</button></div>
      <div class="track" id="scan-track" hidden></div>
      <p class="msg" id="scan-msg" role="alert"></p>
    </section>
    <section class="sheet" id="scan-result" aria-labelledby="h-files" hidden>
      <div class="head"><h2 id="h-files">Files to review</h2><small id="files-note"></small></div>
      <ol class="feed" id="files"></ol>
      <button class="quiet more-files" id="files-more" aria-expanded="false" hidden></button>
      <ol class="feed" id="files-other" hidden></ol>
    </section>
  </div>
  <div id="page-activity" hidden><div class="pair">
    <section class="sheet" aria-labelledby="h-feed">
      <div class="head"><h2 id="h-feed">Tool calls</h2><div class="filters" id="filters" role="group" aria-label="Filter"></div></div>
      <div class="sum"><b class="total" id="total">0</b><span>checked on this computer</span><span id="counts"></span></div>
      <ol class="feed" id="feed" tabindex="0" aria-label="Tool calls, newest first"></ol>
      <p class="empty" id="feed-empty" hidden></p>
    </section>
    <section class="sheet" aria-labelledby="h-prov">
      <div class="head"><h2 id="h-prov">Untrusted sources</h2><small id="prov-total"></small></div>
      <ul class="list" id="prov"></ul>
    </section>
  </div></div>
  <div id="page-protection" hidden><div class="pair">
    <section class="sheet" aria-labelledby="h-layers">
      <div class="head"><h2 id="h-layers">Protection layers</h2><small id="n-layers"></small></div>
      <ol class="layers" id="layers"></ol>
    </section>
    <section class="sheet" aria-labelledby="h-doc">
      <div class="head"><h2 id="h-doc">Setup checks</h2></div>
      <ul class="list" id="doctor"></ul>
    </section>
  </div></div>
  <div id="page-settings" hidden>
    <section class="sheet locked" id="need-totp" hidden>
      <p class="grow" id="need-totp-text"></p><button class="primary" id="need-totp-go">Set up authenticator</button>
      <p class="msg" id="need-totp-msg" role="alert"></p>
    </section>
    <div class="pair">
    <section class="sheet" aria-labelledby="h-conf">
      <div class="head"><h2 id="h-conf">Settings</h2><small>Version <span id="version"></span></small></div>
      <ul class="list" id="conf"></ul>
      <p class="msg" id="conf-msg" role="alert"></p>
    </section>
    <section class="sheet" aria-labelledby="h-allow">
      <div class="head"><h2 id="h-allow">Allowed domains</h2></div>
      <ul class="list" id="allow"></ul>
      <form class="line" id="allow-form"><label class="sr" for="allow-new">Domain</label>
        <input id="allow-new" placeholder="api.example.com" autocomplete="off" spellcheck="false"><button>Add domain</button></form>
      <p class="msg" id="allow-msg" role="alert"></p>
    </section>
  </div></div>
</main>
<dialog id="ask"><form method="dialog" id="ask-form">
  <h2 id="ask-title"></h2>
  <label for="ask-code">Code from your authenticator app</label>
  <input id="ask-code" inputmode="numeric" maxlength="6" autocomplete="one-time-code">
  <div class="buttons"><button type="button" id="ask-cancel">Cancel</button><button class="primary" id="ask-ok">Confirm</button></div>
</form></dialog>
<noscript>This console needs JavaScript.</noscript>
"""

_JS = """
'use strict';
const $ = id => document.getElementById(id);
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const kid of kids) if (kid !== null && kid !== undefined && kid !== false) n.append(kid instanceof Node ? kid : String(kid));
  return n;
}
let token = location.hash.slice(1);
if (token) { sessionStorage.setItem('lumiel', token); history.replaceState(null, '', '/'); }
else token = sessionStorage.getItem('lumiel') || '';

let filter = 'ALL', data = null, open = new Set(), known = null;
const NAMES = {ALL: 'All', ALLOW: 'Allowed', WARN: 'Warned', BLOCK: 'Blocked', FREEZE: 'Froze', INFO: 'Admin'};
const STATES = {
  PROTECTED: ['Protected', 'Tool calls are checked before they run.'],
  TAINTED: ['Tainted', 'This session read untrusted content. Risky actions after that are blocked.'],
  FROZEN: ['Session frozen', 'Every tool call is blocked until you review this and unfreeze.'],
  PARTIAL: ['Partly protected', ''],
  OFF: ['Turned off', ''],
  NOT_SET_UP: ['Not set up', 'Run lumiel-guard init in this project to install the hooks.']
};

async function call(action, body) {
  const r = await fetch('/api/' + action, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Lumiel-Token': token},
    body: JSON.stringify(body)});
  const out = await r.json();
  if (!r.ok) throw new Error(out.error || 'The change was not saved');
  return out;
}
function askCode(title) {
  return new Promise(done => {
    $('ask-title').textContent = title; $('ask-code').value = '';
    const end = v => { $('ask').close(); $('ask-form').onsubmit = $('ask-cancel').onclick = $('ask').oncancel = null; done(v); };
    $('ask-form').onsubmit = e => { e.preventDefault(); end($('ask-code').value.trim()); };
    $('ask-cancel').onclick = () => end(null);
    $('ask').oncancel = () => end(null);
    $('ask').showModal();
  });
}
async function change(title, action, body, msg) {
  $(msg).textContent = '';
  if (!data.totp) { $(msg).textContent = 'Set up TOTP first: run lumiel-guard totp-init in a terminal.'; return false; }
  const code = await askCode(title);
  if (code === null) return false;
  try { await call(action, {...body, totp_code: code}); return true; }
  catch (e) { $(msg).textContent = e.message; return false; }
}
const names = list => list.length < 2 ? list.join("") : list.slice(0, -1).join(", ") + " and " + list[list.length - 1];
const clock = ts => { const d = new Date(ts); return isNaN(d) ? '' : d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false}); };
const words = s => String(s || '').split(',')[0].replaceAll('_', ' ');
const layerName = id => { const l = data.layers.find(x => x.id === id); return l ? l.name : ''; };

function plate() {
  let [title, note] = STATES[data.mode] || [data.mode, ''];
  const found = (data.agents || []).filter(a => a.status !== 'missing'), left = found.filter(a => a.status === 'off').map(a => a.name);
  const inside = found.flatMap(a => (a.off_in || []).slice(0, 3).map(p => a.name + ' in ' + p));
  if (data.app && data.mode === 'NOT_SET_UP') {
    title = 'Not protected';
    note = found.length ? 'Found ' + names(found.map(a => a.name)) + '. Lumiel Guard is not checking what they do yet.'
      : 'No supported AI agent was found on this computer. Install one and it appears here.';
  }
  if (data.mode === 'PARTIAL') note = left.length ? names(left) + (left.length === 1 ? ' is' : ' are') + ' not connected, so tool calls there are not checked.'
    : inside.length ? names(inside) + (inside.length === 1 ? ' is' : ' are') + ' not checked: the settings of that project switch hooks off. Remove that setting to protect it.'
    : 'Codex needs your approval before its calls are checked. Open Codex and run /hooks.';
  $('plate').dataset.mode = data.mode;
  if ($('state').textContent !== title) $('state').textContent = title;
  document.title = title + ' - Lumiel Guard';
  $('note').textContent = data.mode === 'OFF'
    ? 'Back on in ' + Math.ceil(data.disabled.seconds_left / 60) + ' min. Reason: ' + data.disabled.reason : note;
  $('version').textContent = data.version;
  $('project-name').hidden = !!data.app; $('project-name').textContent = data.project;
  $('begin').hidden = !left.length || !['NOT_SET_UP', 'PARTIAL'].includes(data.mode);
  $('begin-protect').textContent = data.mode === 'PARTIAL' ? 'Protect the rest' : 'Protect this computer';
  const f = data.mode === 'FROZEN' ? data.freeze : null;
  $('freeze').hidden = !f;
  $('freeze').replaceChildren(...(f ? [...(data.app && data.project ? [['Project', data.project]] : []), ['Stopped by', layerName(f.layer) || 'Content scanner'], ['Rule', words(f.rule)], ['Tool', f.tool],
    ['Time', clock(f.timestamp_utc)]].flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]) : []));
  $('unlock').hidden = data.mode !== 'FROZEN';
  $('plate-totp').hidden = !data.app || data.mode !== 'FROZEN' || data.totp;
  $('need-totp').hidden = data.totp; $('need-totp-go').hidden = !data.app;
  $('need-totp-text').textContent = data.app ? 'Set up your authenticator app once. After that you can change settings and domains here.'
    : 'Changes need a code. Run lumiel-guard totp-init in a terminal to set up your authenticator app.';
  $('allow-form').hidden = !data.totp;
  $('unlock-code').hidden = $('unlock-button').hidden = !data.totp;
  $('unlock-label').textContent = data.totp ? 'Code from your authenticator app' : data.app ? 'Unfreezing here needs a code. Set up your authenticator app once.' : 'Run lumiel-guard unfreeze in a terminal. To unfreeze here, set up TOTP with lumiel-guard totp-init.';
}
const PAGES = [['home', 'Home'], ['scan', 'Scan'], ['activity', 'Activity'], ['protection', 'Protection'], ['settings', 'Settings']];
const ICONS = {
  home: 'M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z',
  scan: 'M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M4 12h16',
  activity: 'M3 12h4l3-8 4 16 3-8h4',
  protection: 'M12 3l8 3v6c0 4.500-3.200 7.700-8 9-4.800-1.300-8-4.500-8-9V6z',
  settings: 'M4 7h9M19 7h1M4 17h1M11 17h9M16 4.500v5M8 14.500v5',
  commands: 'M4 5h16v14H4zM8 10l2.500 2L8 14M13 15h3',
  web: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  files: 'M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6',
  keys: 'M8 12a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM11 13l8-8M16 8l3 3'
};
const AREAS = [
  ['commands', 'Commands', ['L2', 'L9', 'L11']], ['web', 'Web and data', ['L1', 'L3', 'L4']],
  ['files', 'Files and mail', ['L5', 'L8', 'L10']], ['keys', 'Keys and settings', ['L6', 'L7', 'L12']]
];
function svg(tag, props) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(props)) n.setAttribute(k, v);
  return n;
}
function icon(name) {
  const n = svg('svg', {class: 'icon', viewBox: '0 0 24 24', 'aria-hidden': 'true'});
  n.append(svg('path', {d: ICONS[name]}));
  return n;
}
let page = 'home';
function go(to) {
  page = to;
  for (const [id] of PAGES) $('page-' + id).hidden = id !== page;
  $('nav').replaceChildren(...PAGES.filter(([id]) => id !== 'scan' || (data && data.app)).map(([id, name]) =>
    el('button', id === page ? {'aria-current': 'page'} : {onclick: () => { go(id); $('nav').querySelector('[aria-current]').focus(); }}, icon(id), name)));
  scrollTo(0, 0);
}
go('home');
async function press(action, button, msg) {
  $(msg).textContent = ''; button.disabled = true;
  try { await call(action, {}); } catch (e) { if (msg === 'begin-msg') go('home'); $(msg).textContent = e.message; }
  button.disabled = false;
}
$('begin-protect').onclick = e => data.totp ? change(e.currentTarget.textContent, 'app/protect', {}, 'begin-msg') : press('app/protect', e.currentTarget, 'begin-msg');
$('scan-choose').onclick = e => press('app/choose', e.currentTarget, 'scan-msg');
$('disconnect').onclick = e => data.totp ? change('Disconnect every agent', 'app/unprotect', {}, 'agents-msg') : press('app/unprotect', e.currentTarget, 'agents-msg');
$('plate-totp-go').onclick = e => press('app/authenticator', e.currentTarget, 'begin-msg');
$('need-totp-go').onclick = e => press('app/authenticator', e.currentTarget, 'need-totp-msg');
const busy = () => !!data.scan && data.scan.state === 'running';
$('scan-go').onclick = e => press(busy() ? 'app/scan-stop' : 'app/scan', e.currentTarget, 'scan-msg');
$('files-more').onclick = () => { open.has('other-files') ? open.delete('other-files') : open.add('other-files'); scan(); };
$('quick-scan').onclick = () => go('scan');
$('to-blocks').onclick = () => { filter = 'BLOCK'; feed(new Set()); go('activity'); };

function emblem() {
  const hit = data.mode === 'FROZEN' && data.freeze ? data.freeze.layer : '';
  const at = a => (128 * Math.sin(a)).toFixed(2) + ' ' + (-128 * Math.cos(a)).toFixed(2);
  $('ring').replaceChildren(...data.layers.map((l, i) => {
    const mid = i * Math.PI / 6 + Math.PI / 12, half = Math.PI / 12 - 0.06;
    const seg = svg('path', {class: 'seg' + (l.id === hit ? ' hit' : ''), 'data-s': l.status, d: 'M' + at(mid - half) + 'A128 128 0 0 1 ' + at(mid + half)});
    const tip = svg('title', {});
    tip.textContent = l.name + ': ' + l.note;
    seg.append(tip);
    return seg;
  }));
  const on = data.layers.filter(l => l.status === 'on').length;
  $('emblem').setAttribute('aria-label', on + ' of ' + data.layers.length + ' protection layers active');
  $('n-layers').textContent = on + ' of ' + data.layers.length + ' active';
  $('plate').classList.toggle('busy', busy());
}
function agents() {
  const list = data.agents || [], say = {on: 'Protected', waiting: 'Connected', approve: 'Needs approval', other: 'Connected by another copy', off: 'Not protected', missing: 'Not installed'};
  $('agents-box').hidden = !data.app;
  const linked = a => ['on', 'waiting', 'approve', 'other'].includes(a.status);
  $('disconnect').hidden = !list.some(linked);
  $('agents').replaceChildren(...list.map(a => el('li', {'data-s': (a.off_in || []).length ? 'off' : a.status}, el('b', {}, a.name), el('span', {}, (a.off_in || []).length ? 'Partly protected' : say[a.status]),
    linked(a) ? el('small', {}, a.note) : null)));
}
function areas() {
  $('areas').replaceChildren(...AREAS.map(([id, name, ids]) => {
    const own = data.layers.filter(l => ids.includes(l.id)), blocks = own.reduce((n, l) => n + l.blocks, 0);
    const bad = own.find(l => l.status === 'off') || own.find(l => l.status === 'partial');
    const text = !bad ? blocks ? 'On, ' + blocks + (blocks === 1 ? ' block' : ' blocks') : 'On, nothing blocked'
      : data.mode === 'NOT_SET_UP' ? data.app ? 'Off until you protect this computer' : 'Off until you protect a project' : bad.note;
    return el('button', {'data-s': !bad ? 'on' : data.mode === 'NOT_SET_UP' ? 'idle' : bad.status, onclick: () => go('protection')}, icon(id), el('b', {}, name), el('small', {}, text));
  }));
}
const plural = (n, one) => n.toLocaleString('en-US') + ' ' + one + (n === 1 ? '' : 's');
function scan() {
  const s = data.scan;
  $('quick').hidden = !s || ['NOT_SET_UP', 'PARTIAL', 'FROZEN'].includes(data.mode);
  $('quick-scan').textContent = busy() ? 'View scan' : 'Scan a folder';
  if (!s) return;
  const items = s.items || [];
  const review = s.flagged ? plural(s.flagged, 'file') + ' to review' : 'nothing to review';
  $('scan-line').textContent = busy() ? 'Scanning ' + data.folder + ' now'
    : s.state === 'done' ? 'Last scan at ' + clock(s.at).slice(0, 5) + ', ' + review : '';
  $('scan-title').textContent = busy() ? 'Scanning' : s.state === 'done' ? s.flagged ? plural(s.flagged, 'file') + ' to review' : 'Nothing found' : data.folder ? 'Scan ' + data.folder : 'Scan a folder';
  $('scan-note').textContent = !data.folder ? 'Looks for hidden instructions and traps in the files your agents will read. Nothing is changed.' : busy() ? 'Reading the files in ' + data.folder + '. Large folders can take a few minutes.'
    : s.state === 'done' ? plural(s.files, 'file') + ' checked in ' + data.folder + ' at ' + clock(s.at).slice(0, 5) + '.' + (s.partial ? ' Some files were skipped because of size limits.' : '')
    : s.state === 'failed' ? 'The last scan did not finish. Try again.' : 'Looks for hidden instructions and traps in the files your agents will read in ' + data.folder + '.';
  $('scan-go').hidden = !data.folder;
  $('scan-go').textContent = busy() ? 'Stop scan' : s.state === 'done' ? 'Scan again' : 'Scan folder';
  $('scan-choose').hidden = busy();
  $('scan-choose').className = data.folder ? '' : 'primary';
  $('scan-choose').textContent = data.folder ? 'Choose another folder' : 'Choose folder';
  $('scan-track').hidden = !busy();
  $('scan-result').hidden = !items.length;
  $('files-note').textContent = 'A match is a reason to look, not proof of an attack';
  const main = items.filter(f => f.group === 'review'), rest = items.filter(f => f.group !== 'review'), more = open.has('other-files');
  $('h-files').textContent = main.length ? 'Files to review' : 'Nothing to review';
  $('files-more').hidden = !s.other;
  $('files-more').setAttribute('aria-expanded', String(more));
  $('files-more').textContent = (more ? 'Hide ' : 'Show ') + plural(s.other || 0, 'file') + ' with matches in source code, tests and docs';
  $('files-other').hidden = !more || !s.other;
  const rows = list => list.map(f => {
    const id = 'file:' + f.file, on = open.has(id);
    const li = el('li', {}, el('button', {class: 'row file', 'aria-expanded': String(on), onclick: () => { on ? open.delete(id) : open.add(id); scan(); }},
      el('span', {class: 'k', 'data-k': f.verdict}, f.verdict === 'BLOCK' ? 'High' : 'Medium'), el('span', {class: 'what'}, f.file), el('span', {class: 'where'}, plural(f.matches, 'match').replace('matchs', 'matches'))));
    if (on) li.append(el('dl', {class: 'more'}, ...f.rules.flatMap(r => [el('dt', {}, r.line ? 'Line ' + r.line : 'File'), el('dd', {}, words(r.rule))])));
    return li;
  });
  $('files').replaceChildren(...rows(main)); $('files-other').replaceChildren(...rows(rest));
}
function gate() {
  const now = Date.now(), hours = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(now - i * 3600e3), [ok, stopped] = data.hours[d.toISOString().slice(0, 13)] || [0, 0];
    hours.push({at: String(d.getHours()).padStart(2, '0') + ':00', ok, stopped});
  }
  const sum = k => hours.reduce((n, h) => n + h[k], 0);
  const top = Math.max(1, ...hours.map(h => h.ok)), low = Math.max(1, ...hours.map(h => h.stopped));
  const all = sum('ok') + ' passed, ' + sum('stopped') + ' blocked';
  const say = h => { $('hour-text').textContent = h ? h.at + ', ' + h.ok + ' passed, ' + h.stopped + ' blocked' : all; };
  say(null);
  $('gate').replaceChildren(...hours.map(h => {
    const up = el('i', {class: h.ok ? '' : 'none'}), down = el('i', {class: 'down'});
    up.style.height = Math.round(62 * h.ok / top) + 'px';
    down.style.height = (h.stopped ? Math.max(4, Math.round(30 * h.stopped / low)) : 0) + 'px';
    return el('div', {class: 'hour', onmouseenter: () => say(h), onmouseleave: () => say(null)}, up, el('u'), down);
  }));
  $('gate').setAttribute('aria-label', 'Tool calls per hour, last 24 hours: ' + all);
  $('axis').replaceChildren(...[0, 6, 12, 18, 23].map(i => el('span', {}, i === 23 ? 'Now' : hours[i].at)));
}
const tries = e => e.attempts > 1 ? ' (' + e.attempts.toLocaleString('en-US') + ' attempts)' : '';
function counts() {
  const c = data.counts;
  $('total').textContent = (c.ALLOW + c.WARN + c.BLOCK + c.FREEZE).toLocaleString('en-US');
  $('counts').textContent = c.WARN + ' warned, ' + (c.BLOCK + c.FREEZE) + ' blocked, ' + plural(data.sessions, 'session');
  const stops = data.events.filter(e => e.kind === 'BLOCK' || e.kind === 'FREEZE').slice(0, 3);
  $('recent').replaceChildren(...stops.map(e => el('li', {}, el('span', {}, (e.rule ? words(e.rule) : e.reason || e.tool) + tries(e)), el('time', {}, clock(e.timestamp_utc)))));
  $('to-blocks').hidden = !stops.length;
  $('recent-empty').hidden = !!stops.length;
  $('recent-empty').textContent = 'Nothing has been blocked yet.';
}
function feed(fresh) {
  $('filters').replaceChildren(...['ALL', 'ALLOW', 'WARN', 'BLOCK', 'FREEZE'].map(k =>
    el('button', {'aria-pressed': String(filter === k), onclick: () => { filter = k; feed(new Set()); }}, NAMES[k])));
  const list = data.events.filter(e => filter === 'ALL' || e.kind === filter || (filter === 'BLOCK' && e.kind === 'FREEZE'));
  $('feed').hidden = !list.length; $('feed-empty').hidden = !!list.length;
  $('feed-empty').textContent = data.events.length ? 'No calls match this filter.' : 'No tool calls yet. They appear here as soon as your agent runs one.';
  $('feed').replaceChildren(...list.map(e => {
    const id = e.event_id, on = open.has(id);
    const main = e.kind === 'ALLOW' ? e.tool + (e.layer === 'posttool_hook' ? ' output' : '') : e.rule ? words(e.rule) : e.reason;
    const li = el('li', {class: fresh.has(id) ? 'fresh' : ''}, el('button', {class: 'row', 'aria-expanded': String(on),
      onclick: () => { on ? open.delete(id) : open.add(id); feed(new Set()); }},
      el('time', {}, clock(e.timestamp_utc)), el('span', {class: 'k', 'data-k': e.kind}, NAMES[e.kind]), el('span', {class: 'what'}, main + tries(e)),
      el('span', {class: 'where'}, e.guard_layer ? layerName(e.guard_layer) : e.kind === 'ALLOW' ? e.reason : e.tool)));
    if (on) li.append(el('dl', {class: 'more'}, ...[['Tool', e.tool], ['Reason', e.reason], ['Rule', e.rule], ['Checked by', words(e.layer)],
      ['Session', e.session_frozen ? 'frozen' : e.session_tainted ? 'tainted' : 'clean'], ['Attempts', e.attempts > 1 ? String(e.attempts) : ''], ['Time', e.timestamp_utc], ['Event', id]]
      .filter(([, v]) => v).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])));
    return li;
  }));
}
function layers() {
  const hit = data.mode === 'FROZEN' && data.freeze ? data.freeze.layer : '';
  $('layers').replaceChildren(...data.layers.map(l => el('li', {'data-s': l.status, class: l.id === hit ? 'hit' : ''},
    el('strong', {}, l.name, l.blocks ? el('span', {}, l.blocks + (l.blocks === 1 ? ' block' : ' blocks')) : null),
    el('small', {}, l.note), el('small', {class: 'about'}, l.about))));
}
function lists() {
  const words3 = {pass: 'OK', warn: 'Check', fail: 'Fix'};
  $('doctor').replaceChildren(...data.doctor.checks.map(c => el('li', {}, el('span', {class: 'dot', 'data-s': c.status}, words3[c.status] || c.status),
    el('span', {class: 'grow'}, words(c.name), el('br'), el('small', {}, c.detail)))));
  const p = data.provenance;
  $('prov-total').textContent = p.total > p.items.length ? 'Latest ' + p.items.length + ' of ' + p.total : '';
  $('prov').replaceChildren(...(p.problem ? [el('li', {class: 'warning'}, p.problem)] : []), ...(p.items.length ? p.items.map(i =>
    el('li', {}, el('span', {class: 'grow'}, i.label), el('small', {}, words(i.origin)), el('small', {}, clock(i.seen))))
    : [el('li', {class: 'empty'}, data.app ? 'Nothing untrusted has been read in the project used last.' : p.configured ? 'Nothing untrusted has been read in this project.' : 'Tracking is not configured. Run lumiel-guard init in this project.')]));
  const a = data.allowlist;
  $('allow').replaceChildren(...(a.problem ? [el('li', {class: 'warning'}, 'The stored list is ignored: ' + a.problem)] : []), ...(a.allowed_domains.length
    ? a.allowed_domains.map(d => el('li', {}, el('span', {class: 'grow'}, d), data.totp && el('button', {'aria-label': 'Remove ' + d,
      onclick: () => change('Remove ' + d, 'allowlist/remove', {domain: d}, 'allow-msg')}, 'Remove')))
    : [el('li', {class: 'empty'}, 'After an agent reads outside content, it cannot send data to any domain. Add the ones your work needs.')]));
  if (!$('conf').contains(document.activeElement)) $('conf').replaceChildren(...data.config.settings.map(s => {
    const off = !data.totp || s.source === 'environment' || s.name === 'totp_secret_path';
    const yes = ['strict_taint', 'strict_visual_ocr', 'desktop_alert', 'read_only'].includes(s.name);
    const opts = yes ? [['1', 'On'], ['0', 'Off']] : s.name === 'visible_mode' ? [['warn', 'Warn'], ['strict', 'Block']] : s.name === 'outside_content' ? [['work', 'Usual work goes on'], ['strict', 'Block commands']] : null;
    const label = opts ? (opts.find(o => o[0] === s.value) || [0, s.value])[1] : s.value || 'Default';
    let control = el('span', {}, label);
    if (opts && !off) {
      control = el('select', {'aria-label': s.description}, ...opts.map(([v, t]) => el('option', {value: v}, t)));
      control.value = s.value;
      control.onchange = async () => {
        const v = control.value;
        control.blur();
        if (!await change('Change setting', 'config/set', {name: s.name, value: v}, 'conf-msg')) control.value = s.value;
      };
    }
    return el('li', {}, el('span', {class: 'grow'}, s.description, s.source === 'environment' ? el('br') : null,
      s.source === 'environment' ? el('small', {}, 'Set by an environment variable') : null), control);
  }));
}
function show(next) {
  const fresh = new Set(known ? next.events.filter(e => !known.has(e.event_id)).map(e => e.event_id) : []);
  known = new Set(next.events.map(e => e.event_id));
  const first = !data;
  data = next;
  if (first) go(page);
  plate(); emblem(); areas(); agents(); scan(); gate(); counts(); feed(fresh); layers(); lists();
}
function lost(text) { $('lost').hidden = !text; $('lost').textContent = text || ''; }

$('unlock').onsubmit = async e => {
  e.preventDefault(); $('unlock-msg').textContent = ''; $('unlock-button').disabled = true;
  try { await call('unfreeze', {totp_code: $('unlock-code').value.trim(), target: data.target}); $('unlock-code').value = ''; }
  catch (err) { $('unlock-msg').textContent = err.message; }
  $('unlock-button').disabled = false;
};
$('allow-form').onsubmit = async e => {
  e.preventDefault();
  const d = $('allow-new').value.trim();
  if (d && await change('Allow ' + d, 'allowlist/add', {domain: d}, 'allow-msg')) $('allow-new').value = '';
};
async function follow() {
  for (;;) {
    try {
      const r = await fetch('/api/stream', {headers: {'X-Lumiel-Token': token}});
      if (r.status === 401) { lost('This address has expired. Open the one printed in the terminal.'); $('state').textContent = 'No access'; return; }
      if (!r.ok) throw new Error();
      lost('');
      const reader = r.body.getReader(), dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        buf += dec.decode(value, {stream: true});
        for (let i; (i = buf.indexOf('\\n\\n')) >= 0; buf = buf.slice(i + 2)) if (buf.startsWith('data: ')) show(JSON.parse(buf.slice(6, i)));
      }
    } catch (e) { /* reconnect below */ }
    lost('Connection lost. What you see may be out of date. ' + (data && data.app ? 'Close this window and open Lumiel Guard again.' : 'Start lumiel-guard ui again if this stays.'));
    await new Promise(r => setTimeout(r, 1500));
  }
}
follow();
"""


_ICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='-6 -6 212 212'%3E%3Cpath fill='%23fff'"
    " stroke='%23000' stroke-opacity='.35' stroke-width='5' fill-rule='evenodd' d='"
    "M100 0 C108.9 66.7 133.3 91.1 200 100 C133.3 108.9 108.9 133.3 100 200 C91.1 133.3 66.7 108.9 0 100 C66.7 91.1 91.1 66.7 100 0 Z M100 77.8 L122.2 100 L100 122.2 L77.8 100 Z'/%3E%3C/svg%3E"
)


def render_page(nonce: str) -> str:
    """The whole page. ``nonce`` must match the Content-Security-Policy header of the same response."""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Lumiel Guard</title><meta name="theme-color" content="#0a0a0a">'
        f'<link rel="icon" href="{_ICON}">'
        f'<style nonce="{nonce}">{_CSS}</style></head><body>{_BODY}'
        f'<script nonce="{nonce}">{_JS}</script></body></html>'
    )
