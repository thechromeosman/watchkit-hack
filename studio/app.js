// Desktop bridge. An ordinary file:// open stays in preview mode.
const session = location.protocol==="http:" && location.hostname==="127.0.0.1" ?
  (location.hash.slice(1) || history.state?.watchkit || "") : "";
const desktop = /^[0-9a-f]{48}$/.test(session);
if(desktop) history.replaceState({watchkit:session},"","/");
$("powerBtn").hidden=!desktop;
$("connection").textContent=desktop?"On this PC":"Browser only";
let view="ext", ended=false;
async function api(action,data={}) {
  if (!desktop || ended) throw new Error("Start Watchkit to connect the desktop tools.");
  let r;
  try {
    r=await fetch("/action",{method:"POST",credentials:"omit",headers:{"Content-Type":"application/json","X-Watchkit":session},body:JSON.stringify({action,...data})});
    if (!r.ok) throw new Error();
  } catch {throw new Error("Local session unavailable. Reopen Watchkit.");}
  const result=await r.json();
  if($("connection")) $("connection").textContent="On this PC";
  if(result.error) throw new Error(result.error);
  return result;
}
if(desktop){
  const heartbeat=()=>{if(!ended)api("ping").catch(()=>{
    if(!ended && $("connection")) $("connection").textContent="Session offline · reopen app";
  });};
  setInterval(heartbeat,40000);
  document.addEventListener("visibilitychange",()=>{if(!document.hidden)heartbeat();});
  heartbeat();
}
function preview(){
  dialog("Desktop controls", "<p>Start <b>Watchkit.exe</b> on Windows or open <b>Watchkit</b> from Applications on Linux to choose a repository or adapter. Only extension files can be checked in this browser-only view.</p>");
}
function msg(id,s,error=false) {
  $(id).textContent=s;
  $(id).className=error?"error":"";
  $(id).hidden=!s;
}
function switchTo(next){
  if (next!=="net" && view==="net"){if(watching)stopWatch();else epoch++;}
  view=next;
  for(const button of $("tools").children) button.setAttribute("aria-pressed",String(button.dataset.view===view));
  $("screenExt").hidden=view!=="ext";$("screenGit").hidden=view!=="git";$("screenNet").hidden=view!=="net";
  $("toolInfo").textContent=({ext:"ExtRay  /  Browser extensions",git:"CommitGuard  /  Git security",net:"NetLantern  /  Local network"})[view];
  window.scrollTo({top:0});
}
for (const button of $("tools").children) button.onclick=()=>switchTo(button.dataset.view);
$("theme").onclick=()=>document.body.classList.toggle("dark");
$("powerBtn").onclick=()=>{
  if(gitBusy||busy){dialog("Action in progress","<p>Finish the current check or folder selection before quitting.</p>");return;}
  dialog("Quit Watchkit?",'<p>This will close the local session and discard its in-memory reports. Installed Git hooks will keep working.</p><button id="quitOK" class="primary">Quit Watchkit</button>');
  $("quitOK").onclick=async()=>{
    if(watching)stopWatch();
    try {await api("quit"); ended=true;document.body.innerHTML='<main class="wrap"><div class="hero"><div class="copy"><h1>Watchkit closed</h1><p>You can close this tab.</p></div></div></main>';}
    catch(e){dialog("Session unavailable","<p>"+escapeText(e.message)+"</p>");}
  };
};
function helpCenter(){
  dialog("Help center",`<p>Each tool waits for your selection before reading data. Clear report removes a result from the dashboard. Clearing a network report also stops monitoring. Installed hooks and saved files remain in place.</p>
   <button class="choice" id="helpExt">${icon("box")} ExtRay &nbsp;·&nbsp; Inspect and compare</button>
   <button class="choice" id="helpGit">${icon("branch")} CommitGuard &nbsp;·&nbsp; Protect a commit</button>
   <button class="choice" id="helpNet">${icon("network")} NetLantern &nbsp;·&nbsp; Review devices</button>
   <button class="choice" id="helpPrivacy">${icon("lock")} Privacy, exports and troubleshooting</button>
   <button id="runDiagnostics" class="primary">${icon("shield")} Run system checks</button>
   <p>Watchkit __WATCHKIT_VERSION__ &nbsp; / &nbsp; ${desktop?"Desktop":"Browser only"}</p>`);
  $("runDiagnostics").onclick=diagnose;
  $("helpExt").onclick=()=>{guide();backHelp();};
  $("helpGit").onclick=()=>{
    dialog("CommitGuard",`<ol><li>Install Git and stage the changes in a trusted project using a Git client.</li>
     <li>Open <b>CommitGuard → Choose repository</b>. Select the project folder. A scan starts immediately.</li>
     <li>Review each file and line. Move real secrets out of source code, stage the corrections, then choose <b>Scan again</b>.</li>
     <li>Choose <b>Manage hook → Install hook</b> for automatic checks on future commits. To remove it, select the same project and choose <b>Remove hook</b>.</li></ol>
     <p>CommitGuard scans added text lines and blocks staged environment files except common template names. It skips binary patches. It cannot certify that a repository is free of secrets or prevent all Git clients from bypassing local hooks.</p>
     <p>When an existing hook or a custom hook folder is present, installation stops. Both the script and helper must match their installed state for removal. Linked worktrees share the usual hook directory.</p>`);backHelp();};
  $("helpNet").onclick=()=>{
    dialog("NetLantern",`<ol><li>On an authorized network, select <b>Choose adapter</b>. Choose the private connection you want to review.</li>
    <li>Optionally enable passive mDNS service hints. Start observation and review changes every five seconds. Switching tools stops it.</li>
    <li>Verify each address before choosing <b>Mark known</b>. Use <b>Known devices</b> to save and reload a list between sessions.</li></ol>
    <p>Known lists are separate for each adapter and local IP. Verify the list again after changing networks. The cache may be stale or incomplete. A randomized MAC can appear as a new device. Service hints are guesses based on announcements.</p>
    <p><b>TCP 80?</b> flags a possible HTTP connection involving this PC. <b>HTTP event</b> comes from an imported local app log. Use one JSON object per line with a <code>peer</code> IPv4 string and a <code>scheme</code> of <code>http</code> or <code>https</code>. Only matching peers are shown. Clear the log to remove past events.</p>`);backHelp();};
  $("helpPrivacy").onclick=()=>{
    dialog("Privacy & troubleshooting",`<p>Analysis runs locally. The desktop dashboard connects to a temporary server on 127.0.0.1. The browser, operating system or Git installation may have their own policies.</p>
    <p>Reports can include paths, permissions, host names and local device addresses. Review exported JSON before sharing. Avoid public commits of reports and known-device lists.</p>
    <p>If the page disconnects, reopen the executable. If Git cannot be found, ensure Git is available on PATH and relaunch. If the cache is empty, verify the adapter. If adapters are unavailable, check local access settings in your desktop session. A restricted environment can block this feature. If mDNS is unavailable, cache review still works.</p>
    <p>Use the power button for immediate shutdown. Closing the tab also ends the service after a short idle timeout. Press <b>F1</b> for help and <b>Esc</b> to dismiss a dialog.</p>`);backHelp();};
}
async function diagnose(){
  dialog("System checks",'<p id="checking">Checking local components…</p>');
  const pending=$("checking");
  const report=[];
  report.push(["Extension analysis support",typeof Worker==="function" && typeof File.prototype.arrayBuffer==="function" && typeof analyze==="function"]);
  let decompress=false;
  try{decompress=!!new DecompressionStream("deflate-raw");}catch{}
  report.push(["Compressed extension support",decompress]);
  if(desktop){
    try{
      const d=await api("diagnostics");
      report.push(["Local dashboard connection",true],["CommitGuard self-test",d.scanner],
        ["Git available on PATH",d.git],["Desktop folder picker",d.folder],["Network table support",d.tables]);
    }catch{report.push(["Local dashboard connection",false]);}
  }
  if(!pending.isConnected || !$("modal").open)return;
  const checks=report.map(([label,ok])=>'<div class="weight"><span>'+label+'</span><b class="level '+(ok?"positive":"med")+'">'+(ok?"Ready":"Check")+'</b></div>').join("");
  const note=desktop?"These capability checks do not read a project or network. The scanner self-test runs in isolation and never creates a report. To fix a missing Git check, install Git and reopen the app.":"The browser-only view checks ExtRay. Open Watchkit to check Git and desktop components.";
  dialog("System checks",checks+'<p>'+note+'</p>');backHelp();
}
function backHelp(){
  const b=document.createElement("button");b.textContent="Back to Help";b.onclick=helpCenter;$("body").append(b);$("body").parentElement.scrollTop=0;
}
$("guide").onclick=helpCenter;
window.addEventListener("keydown",e=>{if(e.key==="F1"){e.preventDefault();helpCenter();}});

for (const [id,help] of [["extHelp","helpExt"],["gitHelp","helpGit"],["netHelp","helpNet"]]){
  $(id).onclick=()=>{helpCenter();$(help).click();};
}
if(!desktop){
  for (const name of ["git","net"]){
    $(name+"Ready").querySelector("h3").textContent="Open the desktop app";
    $(name+"Ready").querySelector("p").textContent="Run Watchkit.exe on Windows or launch Watchkit from Applications on Linux.";
  }
}

let repo=null, gitData=null, gitBusy=false, fallbackHook=null;
const hookLabels={absent:"Hook off",managed:"Managed hook installed",disabled:"Hook disabled",custom:"Custom hook folder",other:"Existing or changed hook",unavailable:"Hook status unavailable"};
function chips(values) {
  return '<div class="chips">'+values.map(([label,value])=>'<span><b>'+escapeText(value)+'</b>'+escapeText(label)+'</span>').join("")+'</div>';
}
function gitDraw(){
  const r=gitData;
  $("gitReady").hidden=!!repo||gitBusy;
  $("gitHead").hidden=$("gitClear").hidden=!repo;
  $("scanGit").disabled=$("gitClear").disabled=$("pickRepo").disabled=gitBusy;
  $("hook").disabled=gitBusy||!repo||(!r&&!["managed","disabled"].includes(fallbackHook));
  $("saveGit").hidden=!r;
  $("saveGit").disabled=gitBusy||!r;
  if(!repo){$("gitReport").replaceChildren();return;}
  const title=!r?"Scan incomplete":r.findings.length?"Review required":r.added_lines?"No matches":"No added text";
  const status='<div class="meta" id="hookState">'+(hookLabels[r?.hook_state||fallbackHook]||hookLabels.unavailable)+'</div>';
  const head=`<div class="envRow"><div class="grow"><h3>${gitBusy&&!r?"Checking…":title}</h3><div class="sub">${escapeText(repo.folder)}</div>${status}${r?'<div class="meta">Checked · '+escapeText(new Date(r.checked_at).toLocaleTimeString())+'</div>':""}</div>
    ${r?chips([["Lines added",r.added_lines],["Findings",r.findings.length+(r.findings_truncated?"+":"")],["Binary skipped",r.binary_skipped]]):""}</div>`;
  const rows=r?.findings.map(f=>`<details><summary><span class="points high">${icon("flag")}</span><div class="grow"><div class="key">${escapeText(f.rule)}</div><div class="sub">${escapeText(f.file)}${f.line?" · line "+f.line:""}</div></div>${icon("arrow","chev")}</summary><div class="description">${f.line?"Review this staged line locally. Replace exposed credentials with a reference to a secure value, then stage the change again.":"Keep local environment files outside the commit. Stage a template containing only placeholders when needed."}</div></details>`).join("")||"";
  $("gitReport").innerHTML='<div class="panel">'+head+(r?'<div class="note">'+(r.findings.length?"Review the flagged files and stage corrections before committing.":"No rules matched the inspected staged text. Review skipped and unstaged files separately.")+'</div>':"")+rows+'</div>';
}
async function gitAction(action){
  if(gitBusy)return;
  if(!desktop){preview();return;}
  gitBusy=true;gitDraw();
  const modify=action==="install"||action==="uninstall";
  try{
    msg("gitStatus",action==="pick"?"Choose a folder in the system dialog…":"Working locally…");
    if(action==="pick"){
      const chosen=await api("pick");
      if(chosen.cancelled){msg("gitStatus","");return;}
      repo=chosen;action="check";
    }
    if(action==="check"){fallbackHook=null;gitData=null;gitDraw();}
    const result=await api(action,{selection:repo.selection});
    if(modify){
      fallbackHook=action==="install"?"managed":"absent";
      if(gitData)gitData.hook_state=fallbackHook;
      msg("gitStatus",result.message);
    }
    else {gitData={...result,checked_at:new Date().toISOString()};msg("gitStatus","");}
  }catch(e){
    msg("gitStatus",e.message,true);
    // An incomplete scan must not prevent removal of an existing managed hook.
    if(repo && action==="check"){
      try {fallbackHook=(await api("status",{selection:repo.selection})).state;}catch{fallbackHook=null;}
    }
  }
  finally{gitBusy=false;gitDraw();}
}
$("pickRepo").onclick=()=>gitAction("pick");
$("scanGit").onclick=()=>gitAction(repo?"check":"pick");
$("hook").onclick=()=>{
  if(!repo)return;
  const state=gitData?.hook_state||fallbackHook;
  const install=state==="absent";
  const remove=state==="managed"||state==="disabled";
  dialog("Manage Git hook",`<p>Selected trusted project</p><code>${escapeText(repo.folder)}</code><p>Install creates a pre-commit script and a private copy of the checker in Git’s shared hooks folder. Existing hooks are preserved. Remove deletes only the matching managed pair.</p><p>${hookLabels[state]||hookLabels.unavailable}. ${!install&&!remove?"Watchkit will preserve this configuration. Check the Git settings and scan again.":""}</p><button id="install" class="primary" ${install?"":"disabled"}>Install hook</button><button id="uninstall" ${remove?"":"disabled"}>Remove hook</button>`);
  for(const id of ["install","uninstall"]) $(id).onclick=()=>{$("modal").close();gitAction(id);};
};
$("saveGit").onclick=()=>{if(repo&&gitData&&!gitBusy)download("CommitGuard-report.json",{sample:false,...gitData});};
$("gitClear").onclick=()=>{
  if(gitBusy)return;
  repo=gitData=fallbackHook=null;msg("gitStatus","");gitDraw();$("pickRepo").focus();
};
gitDraw();

let watching=false, devices=[], trusted=new Map(), trustByAdapter=new Map(), events=new Set();
let adapter="", adapterLabel="", useMDNS=false, nextPoll, epoch=0, snapshot=null, recent=[], previous=new Set();
function signals(d){
  return [trusted.has(d.mac)?"":"Unlisted MAC",events.has(d.ip)?"HTTP event":d.possible_http?"TCP 80?":""].filter(Boolean);
}
function updateEvents(){
  const currentSet=new Set();
  for(const d of devices) for(const label of signals(d)){
    const k=d.mac+" "+label;
    if(!previous.has(k)&&!currentSet.has(k))recent.unshift({time:new Date().toLocaleTimeString(),ip:d.ip,mac:d.mac,label});
    currentSet.add(k);
  }
  previous=currentSet;recent=recent.slice(0,6);
}
function drawNet(){
  $("screenNet").classList.toggle("live",watching && !!snapshot);
  // Illustrate at most 24 actual cache entries. Positions carry no location data.
  const n=snapshot?Math.min(devices.length,24):0;
  $("observedPoints").innerHTML=Array.from({length:n},(_,i)=>{
    const angle=2.4*i-.55, radius=52+76*((i*7+4)%13)/12;
    const x=Math.round(244+radius*Math.cos(angle)), y=Math.round(115+.65*radius*Math.sin(angle));
    return '<use href="#ping" x="'+x+'" y="'+y+'"/>';
  }).join("");
  $("startNet").innerHTML=icon("network")+(watching?"Stop monitoring":"Choose adapter");
  $("liveLabel").textContent=watching?(snapshot?"Live · refreshes every 5 seconds":"Reading local cache…"):(snapshot?"Monitoring paused":"Monitoring off");
  $("netReady").hidden=watching||!!snapshot;
  $("netHead").hidden=$("netClear").hidden=!snapshot;
  $("saveNet").disabled=$("knownBtn").disabled=$("logBtn").disabled=!snapshot;
  if(!snapshot){$("netReport").replaceChildren();return;}
  const last=adapterLabel+" · "+new Date(snapshot.time).toLocaleTimeString()+(snapshot.mdns?" · mDNS on":" · cache only");
  const count=devices.filter(d=>!trusted.has(d.mac)).length;
  const rows=devices.map((d,i)=>{
    const known=trusted.get(d.mac), web=events.has(d.ip)?"HTTP event":d.possible_http?"TCP 80?":"";
    return `<div class="row">${icon("network")}<div class="grow"><div class="key">${escapeText(known||"Unlisted device")}</div><div class="sub">${escapeText(d.ip)} &nbsp;·&nbsp; ${escapeText(d.mac)}</div></div><div class="side">${escapeText(d.hints.join(", ")||"No service hint")}</div>
      <div class="webcell">${web?'<span class="tag med">'+web+'</span>':""}</div><button class="small ${known?"known":""}" data-device="${i}" title="${known?"Remove from known list":"Mark this address as known"}">${known?"Forget":"Mark known"}</button></div>`;
  }).join("");
  const alerts=recent.map(e=>'<div class="row"><span class="tag med">'+escapeText(e.label)+'</span><code class="grow">'+escapeText(e.ip)+" · "+escapeText(e.mac)+'</code><span class="meta">'+escapeText(e.time)+'</span></div>').join("");
  $("netReport").innerHTML=`<div class="panel"><div class="netheading"><div><h3>${watching?"Observing":"Observation paused"}</h3><div class="meta">${escapeText(last)}</div></div>${chips([["Devices",devices.length],["Unlisted",count],["Web signals",devices.filter(d=>events.has(d.ip)||d.possible_http).length]])}</div>${rows||'<div class="note">No private IPv4 devices in this adapter’s cache. This view only includes devices this computer has recently seen.</div>'}</div>
   <div class="panel"><div class="netheading"><h3>Recent alerts</h3></div>${alerts||'<div class="note">No alerts this session.</div>'}</div>`;
  for(const b of $("netReport").querySelectorAll("[data-device]")) b.onclick=()=>{
    const d=devices[Number(b.dataset.device)];
    if(trusted.has(d.mac)) trusted.delete(d.mac);
    else trusted.set(d.mac,d.name||"Known device");
    updateEvents();drawNet();
  };
  $("logBtn").textContent=events.size?"HTTP log ("+events.size+")":"Load HTTP log";
}
function stopWatch(){
  epoch++;watching=false;clearTimeout(nextPoll);
  msg("netStatus","");
  drawNet();
  if(desktop)api("stop").catch(()=>{});
}
async function observe(id){
  if(!watching||epoch!==id)return;
  try{
    const data=await api("observe",{adapter,mdns:useMDNS});
    if(epoch!==id)return;
    devices=data.devices;snapshot={time:new Date().toISOString(),mdns:data.mdns};
    const fresh=devices.filter(d=>!trusted.has(d.mac)&&!previous.has(d.mac+" Unlisted MAC"));
    const banner=fresh.length?(fresh.length+" unlisted address"+(fresh.length===1?"":"es")+" detected. Review the inventory below."):"";
    msg("netStatus",[...data.warnings,banner].join(" ").trim(),!!data.warnings.length);
    updateEvents();drawNet();nextPoll=setTimeout(()=>observe(id),5000);
  }catch(e){if(epoch===id){stopWatch();msg("netStatus",e.message,true);}}
}
$("startNet").onclick=async()=>{
  if(watching){stopWatch();return;}
  if(!desktop){preview();return;}
  const intent=++epoch;
  try{
    msg("netStatus","");
    const choices=await api("adapters");
    if(view!=="net"||intent!==epoch)return;
    if(!choices.length)throw new Error("No active private IPv4 adapter found. Connect to a private Wi-Fi or Ethernet network and try again.");
    dialog("Choose a local adapter",`<p>Only observe a network you manage or have permission to review. The first snapshot flags any address outside the known list.</p>
     <select id="adapter" aria-label="Network adapter">${choices.map(a=>'<option value="'+escapeText(a.id)+'">'+escapeText(a.name+" · "+a.ip)+'</option>').join("")}</select>
     <label><input type="checkbox" id="mdns"> Listen for mDNS service hints</label>
     <p>Watchkit uses the local neighbor cache and TCP connection metadata. No probes are sent.</p>
     <button class="primary" id="begin">Start monitoring</button>`);
    $("begin").onclick=()=>{
      const next=$("adapter").value;
      if(adapter!==next){
        events=new Set();devices=[];recent=[];previous=new Set();
        if(!trustByAdapter.has(next))trustByAdapter.set(next,new Map());
        trusted=trustByAdapter.get(next);
      }
      const choice=choices.find(c=>c.id===next);
      adapterLabel=choice.name+" · "+choice.ip;
      msg("netStatus","");
      adapter=next;useMDNS=$("mdns").checked;watching=true;snapshot=null;devices=[];
      $("modal").close();drawNet();observe(++epoch);
    };
  } catch(e){if(view==="net"&&intent===epoch)msg("netStatus",e.message,true);}
};
$("netClear").onclick=()=>{
  if(watching)stopWatch();
  epoch++;snapshot=null;adapter=adapterLabel="";devices=[];recent=[];previous=new Set();events=new Set();trusted=new Map();
  $("logFile").value=$("knownFile").value="";
  msg("netStatus","");drawNet();$("startNet").focus();
};
$("knownBtn").onclick=()=>{
  dialog("Known devices",`<p>${trusted.size} known addresses for this adapter. Choose <b>Mark known</b> beside a verified device. Save the list for next time or load one to replace it.</p>
    <p>Lists stay in this session for the selected adapter and IP. Recheck known addresses after changing Wi-Fi.</p>
    <button id="exportKnown" class="primary">Save list</button><button id="importKnown">Load list</button>`);
  $("exportKnown").onclick=()=>download("known-devices.json",Object.fromEntries(trusted));
  $("importKnown").onclick=()=>{$("modal").close();$("knownFile").value="";$("knownFile").click();};
};
$("logBtn").onclick=()=>{
  dialog("Local HTTP events",'<p>Load a scheme-only JSON Lines file from a trusted app on this network. Each line needs a <code>peer</code> IPv4 address and a <code>scheme</code> of <code>http</code> or <code>https</code>. This replaces prior log signals.</p><button class="primary" id="importLog">Choose log</button><button id="clearLog">Clear log</button>');
  $("importLog").onclick=()=>{$("modal").close();$("logFile").value="";$("logFile").click();};
  $("clearLog").onclick=()=>{events.clear();updateEvents();drawNet();$("modal").close();};
};
for(const name of ["knownFile","logFile"]) $(name).onchange=async e=>{
  const file=e.target.files[0];if(!file)return;
  if(!snapshot)return;
  const id=epoch;
  try{
    if(file.size>1024*1024)throw new Error();
    const contents=await file.text();if(id!==epoch)return;
    if(name==="knownFile"){
      const parsed=JSON.parse(contents);
      if(!parsed||typeof parsed!=="object"||Array.isArray(parsed)||Object.keys(parsed).length>5000)throw new Error();
      const values=new Map();
      for(const [mac,label] of Object.entries(parsed)){
        if(!/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/i.test(mac)||typeof label!=="string"||!/^[ -~]{1,36}$/.test(label) || !label.trim() || (parseInt(mac.slice(0,2),16)&1) || mac==="00:00:00:00:00:00")throw new Error();
        if(values.has(mac.toLowerCase()))throw new Error();
        values.set(mac.toLowerCase(),label);
      }
      trusted=values;trustByAdapter.set(adapter,values);
    }else{
      const values=new Set();
      for(const row of contents.split(/\r?\n/).filter(x=>x.trim())){
        const ev=JSON.parse(row);
        if(!["http","https"].includes(ev.scheme)||typeof ev.peer!=="string"||!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ev.peer))throw new Error();
        const octets=ev.peer.split(".").map(Number);
        if(octets.some(x=>x>255)||octets.join(".")!==ev.peer)throw new Error();
        if(ev.scheme==="http")values.add(ev.peer);
      }
      events=values;
    }
    msg("netStatus","Loaded locally.");updateEvents();drawNet();
  }catch{msg("netStatus","Invalid input. Review the file format in Help. Maximum size is 1 MiB.",true);}
};
$("saveNet").onclick=()=>snapshot&&download("NetLantern-report.json",{sample:false,adapter:adapterLabel,observed_at:snapshot.time,mdns:snapshot.mdns,devices:devices.map(d=>({...d,name:trusted.get(d.mac)||null,signals:signals(d)})),recent});
drawNet();
