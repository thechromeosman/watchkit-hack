const {test} = require("node:test");
const assert = require("node:assert/strict");
const {unpack, analyze, changes} = require("./src/analyzer.js");
const fs = require("node:fs");
const path = require("node:path");
const sample = (v="new")=>fs.readFileSync(path.join(__dirname,"samples","tab-bloom-"+v+".zip"));
const arr = b=>Uint8Array.from(b).buffer;
const read = async data=>analyze((await unpack(arr(data))).files);
test("two deflated fixtures, deterministic score and differences", async()=>{
  const [a,b]=await Promise.all([read(sample("old")),read(sample())]);
  assert.equal(b.score,70);assert.equal(a.score,14);
  assert.equal(b.domains.length,3);assert.equal(b.permissions.length,6);
  const diff=changes(a,b);
  assert.equal(diff.delta,56);
  assert.ok(diff.added.includes("Domain · metrics.example.org"));
  assert.ok(diff.removed.includes("Host · https://app.example.org/*"));
  assert.equal(b.findings.find(x=>x.id==="code:clipboard").locations[0],"panel.js:3");
});
test("CRX2 and CRX3 envelope offsets",async()=>{
  for(const version of [2,3]){
    const header=Buffer.alloc(version===2?22:17);
    header.write("Cr24");header.writeUInt32LE(version,4);header.writeUInt32LE(5,8);
    if(version===2)header.writeUInt32LE(1,12);
    assert.equal((await read(Buffer.concat([header,sample()]))).version,"2.4.0");
  }
});
test("bad archives and malformed directories",async()=>{
  for(const b of [Buffer.alloc(0),Buffer.from("not a zip"),sample().subarray(0,-2)])await assert.rejects(read(b));
  const bad=sample();bad.writeUInt32LE(90000,bad.length-6);await assert.rejects(read(bad));
  const encrypted=sample();encrypted[encrypted.indexOf(Buffer.from("PK\x01\x02"))+8]=1;
  await assert.rejects(read(encrypted),/Encrypted/);
});
test("extraction limits, conflicting names and corrupt checksums",async()=>{
  const unsafe=sample();
  for(let i=0;(i=unsafe.indexOf("panel.js",i))>=0;i+=8)unsafe.write("../ok.js",i);
  await assert.rejects(read(unsafe),/unsafe/);
  const bad=sample();const offset=bad.indexOf(Buffer.from("PK\x01\x02"));
  bad.writeUInt32LE(12*1024*1024,22);bad.writeUInt32LE(12*1024*1024,offset+24);
  await assert.rejects(read(bad),/limits/);
  const checksum=sample();checksum[14]^=1;checksum[offset+16]^=1;
  await assert.rejects(read(checksum),/checksum/);
});
test("optional permission, duplicate scopes and code de-duplication",()=>{
  const manifest={name:"Sample",version:"1",manifest_version:2,optional_permissions:["cookies"],permissions:["<all_urls>","https://*/*"]};
  const r=analyze(new Map([["manifest.json",JSON.stringify(manifest)],["a.js","// onkeydown=\n// onkeypress="]]));
  assert.equal(r.score,38);
  assert.equal(r.findings.find(x=>x.id==="code:keyboard").count,2);
});
test("malformed manifest",()=>{
  for(const text of ["{","{}",'{"manifest_version":4}'])assert.throws(()=>analyze(new Map([["manifest.json",text]])));
});
test("wildcard host declarations are included in the domain view",()=>{
  const m={name:"Sample",version:"1",manifest_version:3,content_scripts:[{matches:["*://*.example.org/*"]}]};
  const r=analyze(new Map([["manifest.json",JSON.stringify(m)]]));
  assert.equal(r.domains[0].host,"example.org");
});
test("invalid or incomplete permission lists do not produce low scores",()=>{
  for(const extra of [{content_scripts:[null]},{content_scripts:[{matches:[]}]},{permissions:[" "]},{name:"  "},{browser_specific_settings:{gecko:{id:123}}}]){
    const m={name:"Demo",version:"1",manifest_version:3,...extra};
    assert.throws(()=>analyze(new Map([["manifest.json",JSON.stringify(m)]])));
  }
});
test("truncated ZIP data descriptors and invalid local records fail before analysis",async()=>{
  const b=sample();
  const cd=b.indexOf(Buffer.from("PK\x01\x02"));
  b[6]|=8;b[cd+8]|=8;
  await assert.rejects(read(b),/descriptor/);
  const conflict=sample();
  conflict[30]=0x7a;
  await assert.rejects(read(conflict));
});
test("bounded deterministic malformed inputs do not produce a report",async()=>{
  for(let n=0;n<2048;n+=9){
    const bytes=Buffer.alloc(n,0xab);
    if(n>=4)bytes.write("PK\x03\x04");
    await assert.rejects(read(bytes));
  }
});
