// The worker keeps aggregates only. Stop rather than silently sample high-cardinality logs.
const hour = 3600000;
function sample() {
  const rules = [
    ['DNS query for a local service',3,53],['TLS certificate nearing expiry',2,443],
    ['SSH connection burst',2,22],['Outbound software update',3,443],
    ['Unexpected HTTP user agent',2,80],['Multiple failed logins',1,22],
    ['New outbound destination',2,443],['SMB access outside working hours',1,445],
  ];
  const rows=[];
  const loads=[102,84,57,45,62,104,183,285,432,652,414,309,365,493,684,978,812,584,470,328,297,201,156,130];
  loads.forEach((n,h)=>{
    for(let i=0;i<n;i++){
      const k=[42,64,76,85,91,95,98,100].findIndex(v=>i*37%100<v);
      const [signature,severity,dest_port]=rules[k];
      rows.push(JSON.stringify({event_type:'alert',timestamp:new Date(Date.UTC(2026,5,12,h,0,i*3600/n)).toISOString(),
        src_ip:'10.0.1.'+(10+(k===0?0:(i*7)%12)),dest_ip:'192.0.2.'+(k+1),dest_port,
        alert:{signature,signature_id:2100000+k,severity}}));
    }
  });
  return new Blob([rows.join('\n')]);
}

async function analyze(file, progress=()=>{}) {
  const signatures=new Map(),sources=new Map(),destinations=new Map(),patterns=new Map(),hours=new Map();
  const r={total:0,invalid:0,ignored:0,untimed:0,severity:[0,0,0,0],timeline:[]};
  const clean=v=>typeof v==='string'?v.trim().slice(0,240):'';
  function add(map,key,fields){
    if(!map.has(key)){
      if(map.size>=100000) throw Error('Too many distinct values. Try a shorter time range (100,000 unique entries per group).');
      map.set(key,{...fields,count:0});
    }
    map.get(key).count++;
  }
  function line(text){
    if(text.length>4*1024*1024)throw Error('A line exceeds 4 MiB. Use one event per line.');
    if(!text.trim())return;
    let v;
    try {v=JSON.parse(text);} catch {r.invalid++;return;}
    if(!v || typeof v.event_type!=='string'){r.invalid++;return;}
    if(v.event_type!=='alert'){r.ignored++;return;}
    const a=v.alert;
    if(!a || typeof a!=='object' || Array.isArray(a)){r.invalid++;return;}
    const sid=/^\d{1,12}$/.test(String(a.signature_id))?String(a.signature_id):'';
    const label=clean(a.signature)|| (sid?'Signature '+sid:'');
    if(!label){r.invalid++;return;}
    const gid=/^\d{1,12}$/.test(String(a.gid))?String(a.gid):'1';
    const key=sid?'sid:'+gid+':'+sid:'name:'+label;
    const src=clean(v.src_ip),dst=clean(v.dest_ip);
    const level=[1,2,3].includes(Number(a.severity))?Number(a.severity)-1:3;
    r.total++; r.severity[level]++;
    add(signatures,key,{label,sid,gid});
    if(src)add(sources,src,{label:src});
    if(dst)add(destinations,dst,{label:dst});
    if(src&&dst)add(patterns,JSON.stringify([key,src,dst]),{label,sid,gid,src,dst,key});
    const ms=typeof v.timestamp==='string' ? Date.parse(v.timestamp.replace(/(\.\d{3})\d+/, '$1').replace(/([+-]\d\d)(\d\d)$/,'$1:$2')) : NaN;
    if(!Number.isFinite(ms)){r.untimed++;return;}
    const h=Math.floor(ms/hour);
    add(hours,h,{});
    r.first=Math.min(r.first??h,h);r.last=Math.max(r.last??h,h);
  }
  const decoder=new TextDecoder();
  let pending='';
  const chunk=512*1024;
  for(let at=0;at<file.size;at+=chunk){
    const part=await file.slice(at,at+chunk).arrayBuffer();
    const lines=(pending+decoder.decode(part,{stream:true})).split('\n');
    pending=lines.pop();
    if(pending.length>4*1024*1024)throw Error('A line exceeds 4 MiB. Use uncompressed EVE JSON with one event per line.');
    for(const value of lines)line(value);
    progress(Math.min(100,Math.floor((at+chunk)/file.size*100)));
  }
  line(pending+decoder.decode());
  if(hours.size){
    r.span=r.last-r.first+1;
    r.step=Math.ceil(r.span/96);
    r.timeline=Array.from({length:Math.ceil(r.span/r.step)},(_,i)=>({time:(r.first+i*r.step)*hour,count:0}));
    for(const [h,value] of hours)r.timeline[Math.floor((h-r.first)/r.step)].count+=value.count;
  }
  const top=(map,n)=>Array.from(map.values()).sort((a,b)=>b.count-a.count).slice(0,n);
  r.unique=signatures.size;
  r.signatures=top(signatures,20);
  r.sources=top(sources,10);r.destinations=top(destinations,10);
  r.patterns=top(patterns,10).filter(v=>v.count>1).map(p=>({
    ...p, share:p.count/signatures.get(p.key).count,
  }));
  return r;
}

if(typeof module!=='undefined')module.exports={analyze,sample};
else self.onmessage=async ({data})=>{
  try{
    const report=await analyze(data||sample(),progress=>self.postMessage({progress}));
    self.postMessage({report});
  }catch(error){self.postMessage({error:error.message});}
};
