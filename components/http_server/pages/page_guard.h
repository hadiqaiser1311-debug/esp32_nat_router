/* NetGuard page: ad blocking and client controls */
#pragma once

#define GUARD_HEAD "<!DOCTYPE html><html><head><meta charset='utf-8'>\
<meta name='viewport' content='width=device-width,initial-scale=1'><title>NetGuard</title><style>\
body{font-family:sans-serif;background:#1a1a2e;color:#e0e0e0;max-width:760px;margin:auto;padding:16px}\
a{color:#00d9ff}h2{font-size:1.05rem;margin:1.2rem 0 .4rem}form{display:inline}\
button{margin:2px;padding:6px 10px;border-radius:6px;border:1px solid #555;background:#16213e;color:#ddd}\
button.on{background:#0a7d4f;border-color:#0a7d4f;color:#fff}\
input,textarea{background:#16213e;color:#eee;border:1px solid #555;border-radius:6px;padding:6px;box-sizing:border-box}\
pre{background:#0f1525;padding:10px;border-radius:6px;overflow-x:auto;font-size:.8rem}\
</style></head><body><p><a href='/'>&larr; Home</a></p><h1>NetGuard</h1>"

#define GUARD_FORMS "<h2>Run a command</h2>\
<form method='post' action='/guard'><input name='cmd' size='36' maxlength='120' \
placeholder='block ads.example.com'> <button>Run</button></form>\
<form method='post' action='/guard'><input type='hidden' name='cmd' value='help'><button>Help</button></form>\
<h2>Import blocklist</h2><p>Hosts file, domain list or ||domain^ lines. Replaces the previous import.</p>\
<input type='file' id='f'><br><textarea id='t' rows='5' style='width:100%'></textarea><br>\
<button onclick='imp()'>Import</button> <span id='r'></span>\
<script>async function imp(){const f=document.getElementById('f').files[0];\
const r=document.getElementById('r');r.textContent='Uploading...';\
try{const x=await fetch('/api/blocklist',{method:'POST',body:f?f:document.getElementById('t').value});\
r.textContent=await x.text()}catch(e){r.textContent='Failed: '+e}}</script></body></html>"
