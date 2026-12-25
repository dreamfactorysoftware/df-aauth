<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<?php if (!empty($refresh)): ?><meta http-equiv="refresh" content="1;url=<?= $e($refresh) ?>"><?php endif; ?>
<title><?= $e($title ?? 'DreamFactory') ?></title>
<link rel="icon" href="/dreamfactory/dist/favicon.ico">
<style>
/* The admin app's own font files; without them the system fonts are used. */
@font-face{font-family:Figtree;font-weight:300 900;font-display:swap;src:url('/dreamfactory/dist/assets/fonts/Figtree/figtree-1.woff2') format('woff2')}
@font-face{font-family:'JetBrains Mono';font-weight:100 800;font-display:swap;src:url('/dreamfactory/dist/assets/fonts/JetBrainsMono/jetbrains-mono-1.woff2') format('woff2')}
/* The admin app's --df-* tokens (df-admin-interface src/styles/_tokens.scss), light then dark.
   Colour means a state: green allowed, orange denied or failed, amber waiting. */
:root{color-scheme:light;--bg:#f0f0ef;--surface:#fafafa;--surface-2:#e9e9e7;--field:#fff;--hover:rgba(20,20,20,.045);--text:#141414;--text-2:#5c5c59;--faint:#666662;--line:#d4d4d0;--line-2:#e4e4e0;--line-strong:#898984;--btn-hover:#34342f;--btn-ink:#fff;--danger:#bf380a;--danger-border:rgba(255,79,18,.45);--led-on:#17b35c;--led-open:#ff4f12;--led-busy:#e0b12a;--led-off:#b9b9b4;--led-housing:#dcdcd8;--font:Figtree,system-ui,-apple-system,'Segoe UI',sans-serif;--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#141414;--surface:#1e1e1c;--surface-2:#262624;--field:#1a1a18;--hover:rgba(255,255,255,.05);--text:#fff;--text-2:#a9a9a4;--faint:#9e9e99;--line:#34342f;--line-2:#2a2a27;--line-strong:#6e6e69;--btn-hover:#d4d4d0;--btn-ink:#141414;--danger:#ff7a4a;--danger-border:rgba(255,79,18,.5);--led-on:#3ddc84;--led-off:#4a4a45;--led-housing:#2e2e2b}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:400 14px/1.45 var(--font);-webkit-font-smoothing:antialiased}
main{min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:32px 16px}
.card{width:100%;max-width:440px;background:var(--surface);border:1px solid var(--line);border-radius:4px;padding:0 24px 24px}
.card.wide{max-width:640px}
h1,h2,p,ul{margin:0;padding:0;font-weight:400}
h1{font-size:24px;line-height:1.2;letter-spacing:-.02em;text-wrap:balance}
code,.mono{font-family:var(--mono);font-variant-ligatures:none}
ul{list-style:none}
svg{display:block;flex:none}
.muted{color:var(--text-2)}
[hidden]{display:none!important}

/* top row: the wordmark, and the code the person matches against the agent's */
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;height:52px;margin:0 -24px 24px;padding:0 24px;border-bottom:1px solid var(--line-2)}
.logo{height:18px;width:auto;fill:currentColor}
.code{color:var(--text-2);white-space:nowrap}
.code code{margin-left:4px;font-size:13px;color:var(--text)}

/* the request, read down one line: this agent, wants access to this API, as this person */
.node{position:relative;display:grid;grid-template-columns:40px minmax(0,1fr);column-gap:16px;padding-bottom:28px}
.node:last-child{padding-bottom:0}
.node:not(:last-child)::before{content:'';position:absolute;left:20px;top:40px;bottom:0;border-left:1px dashed var(--line-strong)}
.node-text{align-self:center;min-width:0;overflow-wrap:anywhere}
.tile,.avatar{position:relative;display:grid;place-items:center;width:40px;height:40px;border:1px solid var(--line-strong);border-radius:2px;background:var(--field);font-size:18px;line-height:1;user-select:none}
.tile svg{height:18px;fill:currentColor}
.avatar{border-radius:50%;font-size:15px}
.agent-name{font-size:22px;line-height:1.2;letter-spacing:-.02em}
.agent-name.mono{font-size:15px;line-height:1.4;letter-spacing:0}
.id{margin-top:2px;font-size:13px;color:var(--text-2);overflow-wrap:anywhere}
.id code{font-size:12px}
.host{display:inline-block;max-width:100%}
.why{margin:8px 0 0;white-space:pre-wrap}
.why::before{content:open-quote}
.why::after{content:close-quote}
.does{font-size:16px;line-height:1.35;overflow-wrap:anywhere}
.does span:first-child:not(.host){color:var(--text-2)}

/* the API as a port: the line runs into the socket, and is plugged in once approved */
.socket{width:32px;margin:7px 4px;overflow:visible;fill:none;stroke:var(--line-strong)}
.plug{display:none;fill:currentColor;stroke:none}
.node:has(+.node>.socket)::before{bottom:-8px}
.node:has(>.socket)::before{top:33px}

/* what the access covers */
.scopes{margin:12px 0 0;border-top:1px solid var(--line)}
.scopes li{border-bottom:1px solid var(--line-2)}
.scopes li:last-child{border-bottom-color:var(--line)}
.scopes label{display:flex;gap:12px;padding:12px 0;cursor:pointer}
.scopes li.no label{cursor:default}
.scope-text{min-width:0;display:grid;gap:2px}
.scope-text code{font-size:12px;color:var(--text-2)}
.scopes li.no .d{color:var(--text-2)}
.lacks{font-size:13px;color:var(--danger)}
input[type=checkbox]{appearance:none;flex:none;display:grid;place-items:center;width:18px;height:18px;margin:1px 0 0;border:1px solid var(--line-strong);border-radius:2px;background:var(--field);cursor:inherit}
input[type=checkbox]:checked{border-color:var(--text);background:var(--text)}
input[type=checkbox]:checked::before{content:'';width:10px;height:10px;background:var(--btn-ink);clip-path:polygon(12% 45%,0 57%,38% 94%,100% 20%,88% 9%,37% 70%)}
input[type=checkbox]:disabled{border-color:var(--line);background:none}
@media (forced-colors:active){input[type=checkbox]{appearance:auto}}

/* who is answering */
.who{display:flex;align-items:center;justify-content:space-between;gap:12px;min-width:0}
.who>div{min-width:0}
.who .id{margin-top:0}

/* actions */
.footer{margin:24px -24px 0;padding:16px 24px 0;border-top:1px solid var(--line-2)}
.check{display:inline-flex;align-items:center;gap:12px;min-height:24px;margin-bottom:16px;cursor:pointer}
.check input{margin:0}
.actions{display:flex;gap:8px}
.actions button{flex:1 1 0;min-width:fit-content}
button{height:44px;padding:0 20px;border:1px solid var(--line-strong);border-radius:2px;background:none;color:var(--text);font:500 12px/1 var(--mono);text-transform:uppercase;white-space:nowrap;cursor:pointer;transition:background-color .1s,border-color .1s}
button:hover{background:var(--hover);border-color:var(--text)}
button.primary{background:var(--text);border-color:var(--text);color:var(--btn-ink)}
button.primary:hover{background:var(--btn-hover);border-color:var(--btn-hover)}
button.full{width:100%}
button.link{flex:none;padding:0 8px;margin-right:-8px;border-color:transparent}
button.link:hover{border-color:transparent}
button[disabled],button[disabled]:hover{border-color:var(--line);background:none;color:var(--faint);cursor:not-allowed}
.deny-row{display:flex;justify-content:center;margin:8px 0 -8px}
.deny-row button.link{margin:0}
.sso-row{margin:8px 0 0}
:focus-visible{outline:2px solid var(--text);outline-offset:2px}

/* forms */
.request+.fields{margin-top:28px}
h1+.fields,.error+.fields{margin-top:24px}
.field{display:block;margin:0 0 16px}
.field>span{display:block;margin:0 0 6px;color:var(--text-2)}
input[type=text],input[type=email],input[type=password],select{display:block;width:100%;height:44px;padding:0 14px;border:1px solid var(--line-strong);border-radius:2px;background:var(--field);color:var(--text);font:inherit;font-size:16px}
input[type=text]:hover,input[type=email]:hover,input[type=password]:hover,select:hover{border-color:var(--text)}
input[type=text]:focus,input[type=email]:focus,input[type=password]:focus,select:focus{outline:none;border-color:var(--text);box-shadow:inset 0 0 0 1px var(--text)}
input::placeholder{color:var(--faint)}
input.code-input{height:64px;margin:0 0 16px;padding:0;font:400 26px/1 var(--mono);letter-spacing:.08em;text-align:center;text-transform:uppercase}

/* messages and states */
.error{display:flex;gap:12px;align-items:flex-start;margin:0 0 24px;padding:11px 16px;border:1px solid var(--danger-border);border-radius:4px}
h1+.error{margin:16px 0 0}
.request+.error{margin:28px 0 0}
.led{width:18px;margin-top:6px;fill:var(--led-housing)}
.led .lk,.led .ac{fill:var(--led-off)}
.led.bad .lk{fill:var(--led-open)}
.led.busy .ac{fill:var(--led-busy);animation:act 1s infinite}
@keyframes act{0%,55%{opacity:1}56%,100%{opacity:.2}}
.led.ok .lk{fill:var(--led-on)}
.state{display:grid;grid-template-columns:40px minmax(0,1fr);column-gap:16px;align-items:center;font-size:28px}
.state .led{width:32px;margin:2px 4px 0}
.note{margin:8px 0 0 56px;color:var(--text-2)}
.note:empty{display:none}
.state+.request,[role=status]+.request{margin-top:24px;padding-top:24px;border-top:1px solid var(--line-2)}
:is(.state,[role=status])+.request .agent-name:not(.mono){font-size:18px}
.approved .plug{display:block}
.approved .node::before{border-left:1px solid var(--text)}

/* /aauth/grants */
.signed{display:grid;grid-template-columns:40px minmax(0,1fr);column-gap:16px;align-items:center;margin-top:20px}
.grant-list{margin:24px 0 0;border-top:1px solid var(--line)}
.grant-list li{display:grid;grid-template-columns:40px minmax(0,1fr) auto;column-gap:16px;padding:20px 0;border-bottom:1px solid var(--line-2)}
.grant-list li:last-child{padding-bottom:0;border-bottom:0}
.grant-main{min-width:0;overflow-wrap:anywhere}
.grant-main .agent-name:not(.mono){font-size:18px}
.grant-main .does{margin-top:10px;font-size:14px}
.granted{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px}
.chip{padding:2px 6px;border-radius:2px;background:var(--surface-2);font-size:12px;overflow-wrap:anywhere}
.grant-list button{height:34px;padding:0 14px}
.empty{margin:24px 0 0;padding:24px 0 0;border-top:1px solid var(--line);color:var(--text-2)}

@media (max-width:480px){
  main{display:block;padding:0}
  .card{max-width:none;padding:0 20px 24px;border:0;background:none}
  .top,.footer{margin-left:-20px;margin-right:-20px;padding-left:20px;padding-right:20px}
  .node,.signed,.state{column-gap:12px}
  .state{font-size:26px}
  .note{margin-left:52px}
  .grant-list li{grid-template-columns:40px minmax(0,1fr);column-gap:12px}
  .grant-list form{grid-column:2;margin-top:12px}
  .grant-list button{height:44px}
  .check{min-height:44px;margin:-8px 0 8px}
}
@media (prefers-reduced-motion:reduce){
  .led .ac{animation:none!important}
  button{transition:none}
}
</style>
</head>
<body>
<main>
<div class="card<?= !empty($wide) ? ' wide' : '' ?>"<?= $attrs ?? '' ?>>
<div class="top">
<?php include __DIR__ . '/_logo.php'; ?>
<?php if (!empty($code)): ?><span class="code">Code <code><?= $e($code) ?></code></span><?php endif; ?>
</div>
<?= $content ?>
</div>
</main>
<?php if (!empty($script)): ?><script src="/aauth/assets/interact.js" defer></script><?php endif; ?>
</body>
</html>
