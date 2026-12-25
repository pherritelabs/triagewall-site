const test = require('node:test');
const assert = require('node:assert/strict');
const {analyze, sample} = require('../tools/alert-analyzer/analysis.js');
const log = (...rows) => new Blob([rows.map(row => typeof row==='string'?row:JSON.stringify(row)).join('\r\n')]);
const row = {timestamp:'2026-01-01T00:20:00.123456+0000',event_type:'alert',src_ip:'192.0.2.1',dest_ip:'10.0.0.1',alert:{signature_id:7,signature:'A <tag>',severity:2}};
test('mix of alert, non-alert, malformed, untimed and offset records',async()=>{
 const r=await analyze(log(row,{event_type:'dns'},'oops', {...row,timestamp:'2026-01-01T02:20:00+01:00'}, {...row,timestamp:'bad'}, null));
 assert.equal(r.total,3); assert.equal(r.invalid,2); assert.equal(r.ignored,1); assert.equal(r.untimed,1);
 assert.equal(r.patterns[0].count,3); assert.equal(r.signatures[0].label,'A <tag>');
 assert.deepEqual(r.severity,[0,3,0,0]); assert.equal(r.timeline.length,2);
 assert.equal(r.sources[0].count,3);
});
test('different destinations and missing addresses do not inflate repeats',async()=>{
 const r=await analyze(log(row,{...row,dest_ip:'10.0.0.2'},{...row,src_ip:null},{...row,src_ip:null}));
 assert.equal(r.patterns.length,0);assert.equal(r.destinations.length,2);
});
test('empty and long time ranges remain bounded',async()=>{
 assert.equal((await analyze(log(''))).total,0);
 const r=await analyze(log(row,{...row,timestamp:'2030-01-01T00:00:00Z'}));
 assert.ok(r.timeline.length<=96);assert.equal(r.timeline.reduce((a,b)=>a+b.count,0),2);
});
test('example counts reconcile',async()=>{
 const r=await analyze(sample());assert.ok(r.total>1000);
 assert.equal(r.severity.reduce((a,b)=>a+b),r.total);
 assert.equal(r.timeline.reduce((a,b)=>a+b.count,0),r.total);
});
test('reports repeated counts per signature and distinguishes rule generators',async()=>{
 const r=await analyze(log(row,row,{...row,alert:{...row.alert,gid:2}},{...row,alert:{...row.alert,signature_id:8}}));
 assert.equal(r.unique,3);
 assert.equal(r.patterns[0].count,2);
 assert.equal(r.patterns[0].share,1);
});
test('handles split UTF-8 records and a final line without newline',async()=>{
 const text=JSON.stringify(row).replace('A <tag>','Café');
 const prefix=' '.repeat(512*1024-text.indexOf('é')-1);
 const r=await analyze(new Blob([prefix,text]));
 assert.equal(r.signatures[0].label,'Café');
});
