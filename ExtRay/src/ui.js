"use strict";
const $ = id => document.getElementById(id);
const escapeText = value => String(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icon = (name, extra="") => '<svg class="ico '+extra+'" aria-hidden="true"><use href="#'+name+'"/></svg>';
let current = null, prior = null, active = "Findings", target = "current", busy = false;
const signed = v => v > 0 ? "+" + v : String(v);
const risk = score => score >= 60 ? ["Elevated","#e56a43"] : score >= 25 ? ["Moderate","#ce8c15"] : ["Lower","#15917b"];

function dialog(title, html) {
  $("caption").textContent = title;
  $("body").innerHTML = html;
  if (!$("modal").open) $("modal").showModal();
}
$("close").onclick = () => $("modal").close();
$("modal").onclick = e => { if (e.target === $("modal")) $("modal").close(); };

function guide() {
  const weights = [...permissionRules].map(([key, v])=>[key,v[0]]).concat(patterns.map(x=>[x[3],x[2]]));
  dialog("ExtRay help", `<h3>Inspect an extension</h3>
  <p>Choose <b>Open package</b> or drop a CRX, XPI or ZIP onto the banner. Files stay in this browser. Select a finding for details and source locations. Use the tabs to see all declared permissions and literal hosts.</p>
  <h3>Compare versions</h3><p>Open the current release first. Choose <b>Compare versions</b> and open an older package. Changes cover permission declarations, host names and matched code categories. Source edits within a category may be invisible.</p>
  <h3>Reading the score</h3><p>Each matched rule adds points once. Optional permissions receive half weight rounded up. Broad access patterns share a rule. Host counts alone add no points. The score is capped at 100. Lower is 0–24, moderate is 25–59 and elevated is 60–100.</p>
  <details><summary>View all rule weights ＋</summary>${weights.map(([k,v])=>'<div class="weight"><span>'+escapeText(k)+'</span><b>+'+v+'</b></div>').join("")}</details>
  <p>The SHA-256 fingerprint identifies the exact package bytes when supported by the browser. Two different packages can declare the same name and version.</p>
  <p>A score is a review priority, never a safety guarantee. Comments and documentation can match. Dynamically constructed URLs, obfuscated code and binary behavior can be missed. Signatures and publisher identity are unverified.</p>
  <p><b>Limits</b> • 32 MiB archive, 3,000 entries, 96 MiB declared content, 8 MiB per text file and 32 MiB of inspected UTF-8 text. Reports can reveal host names and paths. Review before sharing.</p>`);
}
$("guide").onclick = guide;

$("extHelp").onclick=guide;
function overview() {
  const c = current, [level,color] = risk(c.score);
  $("artifact").hidden = false;
  $("artifact").textContent = "Current file  ·  "+c.fileName+(c.sha256?"   /   SHA-256  "+c.sha256:"");
  $("overview").innerHTML = `
    <div class="package"><div class="avatar">${icon("box")}</div>
    <div><h3>${escapeText(c.name)}</h3><div class="meta">v${escapeText(c.version)} &nbsp;·&nbsp; Manifest V${c.manifestVersion}</div></div></div>
    <div class="score"><div class="gauge" aria-label="${c.score} out of 100"><svg viewBox="0 0 60 60"><circle cx="30" cy="30" r="26" fill="none" stroke="currentColor" opacity=".1" stroke-width="5"/><circle cx="30" cy="30" r="26" pathLength="100" fill="none" stroke="${color}" stroke-width="5" stroke-dasharray="${c.score} 100" stroke-linecap="${c.score?"round":"butt"}"/></svg><strong>${c.score}</strong></div><div><small>Risk score</small><b>${level}</b></div></div>
    <div class="metric">${icon("shield")}<div><b>${c.permissions.length}</b><small>Permissions</small></div></div>
    <div class="metric">${icon("web")}<div><b>${c.domains.length}</b><small>Domains</small></div></div>`;
}
function rows() {
  if(!current)return;
  const c = current, q = $("filter").value.trim().toLowerCase();
  const match = v => !q || JSON.stringify(v).toLowerCase().includes(q);
  const locations = x => x.locations.map(s=>'<code>'+escapeText(s)+'</code>').join("");
  let lead = "", html = "";
  if (active === "Findings") {
    lead = '<div class="note">'+c.inspected+' text files inspected · '+c.skipped+' other files skipped. Select a finding to review the evidence.</div>';
    html = c.findings.filter(match).map(f=>`<details><summary><span class="points ${f.points>=14?"high":f.points>=8?"med":""}">+${f.points}</span>
      <div class="grow"><div class="key">${escapeText(f.title)}</div><div class="sub">${escapeText(f.locations[0])}${f.count>1?" · "+f.count+" matches":""}</div></div>
      <span class="tag">${f.type}</span>${icon("arrow","chev")}</summary><div class="description">${escapeText(f.description)}${locations(f)}${f.count>12?"Showing locations for the first 12 matches.":""}</div></details>`).join("");
  } else if (active === "Permissions") {
    lead = '<div class="note">Manifest declarations include optional requests and content-script matches. Granted access can differ.</div>';
    html = c.permissions.filter(match).map(p=>`<div class="row">${icon("shield")}<code class="grow">${escapeText(p.name)}</code><span class="tag">${escapeText(p.source)}</span></div>`).join("");
  } else if (active === "Domains") {
    lead = '<div class="note">Bars show literal URL references relative to the most frequent host. A reference alone does not establish a connection.</div>';
    html = c.domains.filter(match).map(d=>`<details><summary>${icon("web")}<span class="grow key">${escapeText(d.host)}</span><div class="domain"><i style="width:${100*d.count/c.domains[0].count}%"></i></div><span>${d.count}×</span>${icon("arrow","chev")}</summary><div class="description">Source locations for up to 12 references${locations(d)}</div></details>`).join("");
  } else if (!prior) {
    lead = '<div class="comparison">Choose an earlier package to reveal new access and removed signals.<button class="link" id="selectPrior">Compare versions</button></div>';
  } else {
    const diff = changes(prior,c);
    lead = `<div class="comparison"><strong>${escapeText(prior.name)} v${escapeText(prior.version)} → ${escapeText(c.name)} v${escapeText(c.version)}</strong><span>Score change ${signed(diff.delta)}</span><button class="link" id="removePrior">Clear comparison</button></div>` +
      (prior.sha256&&prior.sha256===current.sha256?'<div class="note">Both selected archives are byte-for-byte identical.</div>':"")+
      (diff.mismatch?'<div class="note">Names or IDs differ. Confirm that these packages belong together.</div>':"");
    html = ["added","removed"].map(k=>diff[k].filter(match).map(s=>`<div class="row"><span class="points ${k==="added"?"med":"positive"}" style="width:78px">${k==="added"?"Added":"Removed"}</span><div class="grow">${escapeText(s)}</div></div>`).join("")).join("");
  }
  $("results").innerHTML = lead + (html || (active==="Changes"&&!prior ? "" : '<div class="empty">'+(q?"No matching results.":active==="Changes"?"No category changes detected.":"No entries detected in the inspected content.")+"</div>"));
  if ($("selectPrior")) $("selectPrior").onclick = compare;
  if ($("removePrior")) $("removePrior").onclick = () => {prior=null; draw();};
}
function draw() {
  $("report").hidden=$("reset").hidden=!current;
  $("extReady").hidden=!!current;
  $("compareBtn").disabled=$("save").disabled=!current||busy;
  if(!current){
    for(const name of ["artifact","overview","results","tabs"]) $(name).replaceChildren();
    $("filter").value="";
    return;
  }
  overview();
  const diff = prior && changes(prior,current);
  const counts = {Findings:current.findings.length, Permissions:current.permissions.length, Domains:current.domains.length, Changes:diff ? diff.added.length + diff.removed.length : null};
  $("tabs").innerHTML = Object.entries(counts).map(([title,n])=>`<button data-tab="${title}" aria-pressed="${title===active}">${title}${n===null?"":"<span>"+n+"</span>"}</button>`).join("");
  for (const button of $("tabs").children) button.onclick = () => {
    active=button.dataset.tab;
    for (const el of $("tabs").children) el.setAttribute("aria-pressed",String(el===button));
    $("filter").value=""; rows();
  };
  $("filter").value=""; rows();
}
function notice(message="",error=false) {
  $("status").textContent=message; $("status").className=error?"error":"";
  $("status").hidden=!message;
}
function select(type) {
  if (busy) return;
  target=type; $("picker").value=""; $("picker").click();
}
function compare(){
  if(!current || busy)return;
  dialog("Compare versions",'<p>Current package: <b>'+escapeText(current.name)+' v'+escapeText(current.version)+'</b></p><p>Select an older version of the same extension. The report will list added and removed permissions, domains and code categories.</p><button class="primary" id="older">Choose earlier package</button>');
  $("older").onclick=()=>{$("modal").close();select("prior");};
}
async function inspect(file, mode) {
  if (!file || busy || (mode==="prior"&&!current)) return;
  const unchanged=current?" Previous report unchanged.":"";
  if (file.size>maxPackage) {notice("Package exceeds 32 MiB."+unchanged,true);return;}
  busy=true;
  const buttons=["open","compareBtn","save","reset"].map($);
  buttons.forEach(b=>b.disabled=true);
  let worker,url,timer;
  try {
    notice("Reading the package locally…");
    const buffer=await file.arrayBuffer();
    url=URL.createObjectURL(new Blob([$("engine").textContent],{type:"text/javascript"}));
    worker=new Worker(url);
    const report=await new Promise((resolve,reject)=>{
      timer=setTimeout(()=>reject(new Error("Analysis exceeded 25 seconds.")),25000);
      worker.onmessage=e=>e.data.error?reject(new Error(e.data.error)):resolve(e.data.result);
      worker.onerror=()=>reject(new Error("The analyzer could not run in this browser."));
      worker.postMessage(buffer,[buffer]);
    });
    report.fileName=file.name.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/gu," ").slice(0,255);
    if(mode==="prior"){prior=report;active="Changes";}
    else {current=report;prior=null;active="Findings";}
    notice();
  } catch(e){notice("Analysis failed. "+e.message.slice(0,240)+unchanged,true);}
  finally {clearTimeout(timer);worker?.terminate();if(url)URL.revokeObjectURL(url);buttons.forEach(b=>b.disabled=false);busy=false;draw();}
}
function download(name,obj) {
  const link=document.createElement("a");
  link.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:"application/json"}));
  link.download=name; link.click(); setTimeout(()=>URL.revokeObjectURL(link.href),5000);
}
$("open").onclick=()=>select("current");
$("picker").onchange=e=>inspect(e.target.files[0],target);
$("filter").oninput=rows;
$("compareBtn").onclick=compare;
$("save").onclick=()=>current&&!busy&&download("ExtRay-report.json",{tool:"ExtRay",sample:false,scope:"Static indicators only. No signature or runtime verification.",current,prior,changes:prior?changes(prior,current):null});
$("reset").onclick=()=>{
  if(busy)return;
  current=prior=null;target="current";active="Findings";$("picker").value="";
  notice();draw();$("open").focus();
};
for (const evt of ["dragover","drop"]) window.addEventListener(evt,e=>e.preventDefault());
$("drop").ondragover=()=>$("drop").classList.add("drag");
$("drop").ondragleave=()=>$("drop").classList.remove("drag");
$("drop").ondrop=e=>{
  $("drop").classList.remove("drag");
  if(e.dataTransfer.files.length!==1) {notice("Drop one package at a time.",true);return;}
  inspect(e.dataTransfer.files[0],"current");
};
draw();
