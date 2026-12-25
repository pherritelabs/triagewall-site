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

const {indexFile, summarize} = require('../tools/alert-analyzer/analysis.js');
test('observed rate uses earliest and latest instants, including partial hours and offsets', async()=>{
 const r=await analyze(log({...row,timestamp:'2026-01-01T02:05:00.123456+0100'},row,{...row,timestamp:'bad'}));
 assert.equal(r.elapsed,2700);assert.equal(r.rate,2/.75);
 assert.equal((await analyze(log(row,row))).rate,null);
 assert.equal((await analyze(log({...row,timestamp:'bad'}))).rate,null);
 assert.equal((await analyze(log(row,{...row,timestamp:'2026-01-01T00:20:00.123457Z'}))).elapsed,0.000001);
});
test('filters intersect and recalculate timeline, severity, pattern and simulator baseline',async()=>{
 const data=await indexFile(log(row,row,{...row,dest_ip:'10.0.0.2'}, {...row,alert:{...row.alert,severity:1,signature_id:9}}, {...row,timestamp:'2026-01-01T04:00:00Z'}));
 const all=summarize(data);
 const filters={level:1,signature:all.signatures[0].id,src:all.sources[0].id,dst:all.destinations[0].id,range:[Date.UTC(2026,0,1),Date.UTC(2026,0,1,1)]};
 const r=summarize(data,{filters,excluded:[filters.signature,filters.signature]});
 assert.equal(r.total,2);assert.equal(r.timeline[0].count,2);assert.equal(r.patterns[0].count,2);
 assert.deepEqual(r.severity,[0,2,0,0]);assert.equal(r.removed,2);assert.equal(r.remaining,0);
 assert.equal(summarize(data,{filters:{level:2}}).total,0);
 assert.equal(summarize(data).remaining,5);
});
test('masked reports do not expose IPs, filenames or arbitrary signature text', async()=>{
 const data=await indexFile(log(row,row,{...row,src_ip:row.dest_ip,dest_ip:row.src_ip}));
 const r=summarize(data,{privacy:true});
 assert.doesNotMatch(JSON.stringify(r),/192\.0|10\.0|<tag>/);
 assert.equal(r.sources[0].label,r.destinations[1].label);
 assert.equal(summarize(data,{filters:{src:r.sources[0].id},privacy:true}).sources[0].label,r.sources[0].label);
});
test('simulation supports signatures below the top 20 and preserves observed counts',async()=>{
 const data=await indexFile(log(...Array.from({length:25},(_,i)=>({...row,alert:{...row.alert,signature_id:i+1}}))));
 const page=summarize(data,{offset:20});
 assert.equal(page.choices.length,5);
 const r=summarize(data,{excluded:[page.choices[0].id],query:'25'});
 assert.equal(r.remaining,24);assert.equal(r.total,25);assert.equal(r.choices[0].sid,'25');
});
test('a cancelled parse stops at a chunk boundary and ignores invalid calendar dates',async()=>{
 const file=log(row,{...row,timestamp:'2026-02-30T07:00:00Z'});
 assert.equal(await indexFile(file,()=>{},()=>true),null);
 const r=await analyze(file);
 assert.equal(r.untimed,1);assert.equal(r.rate,null);
});
test('filtered hourly rates exclude untimed alerts, even with reversed record order',async()=>{
 const data=await indexFile(log({...row,timestamp:'2026-01-01T00:50:00.123456Z'},row,
   {...row,timestamp:null},{...row,src_ip:'192.0.2.99',timestamp:'2026-01-02T00:00:00Z'}));
 const r=summarize(data,{filters:{src:1}});
 assert.equal(r.elapsed,1800);assert.equal(r.rate,4);assert.equal(r.total,3);
});
