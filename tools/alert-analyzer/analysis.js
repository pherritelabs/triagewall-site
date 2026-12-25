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

// Parse Suricata timestamps as integer microseconds. Reject dates that would
// silently roll into a different month or depend on the browser's time zone.
function instant(value) {
  if(typeof value!=='string')return NaN;
  const m=/^(\d{4}-\d\d-\d\d)T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:?\d\d)$/.exec(value);
  if(!m)return NaN;
  const day=Date.parse(m[1]);
  if(!Number.isFinite(day)||new Date(day).toISOString().slice(0,10)!==m[1])return NaN;
  const zone=m[6].replace(/([+-]\d\d)(\d\d)$/,'$1:$2');
  const base=Date.parse(m[1]+'T'+m[2]+':'+m[3]+':'+m[4]+zone);
  const us=base*1000+Number((m[5]||'').padEnd(6,'0').slice(0,6));
  return Number.isSafeInteger(us)?us:NaN;
}

const blockSize=16384;
function capacity(){
  throw Error('Too many distinct values. Split the log into smaller time ranges.');
}
async function indexFile(file,progress=()=>{},cancelled=()=>false){
  const data={blocks:[],total:0,ignored:0,invalid:0,ips:[''],rules:[]};
  const ipIds=new Map(),ruleIds=new Map();
  const clean=v=>typeof v==='string'?v.trim().slice(0,240):'';
  function address(ip){
    if(!ip)return 0;
    if(!ipIds.has(ip)){
      if(ipIds.size>=200000)capacity();
      ipIds.set(ip,data.ips.push(ip)-1);
    }
    return ipIds.get(ip);
  }
  // 21 bytes per alert, plus shared labels. Never retain raw records or payloads.
  function line(text){
    if(text.length>4*1024*1024)throw Error('A line exceeds 4 MiB. Use one event per line.');
    if(!text.trim())return;
    let v;
    try {v=JSON.parse(text);} catch {data.invalid++;return;}
    if(!v||typeof v.event_type!=='string'){data.invalid++;return;}
    if(v.event_type!=='alert'){data.ignored++;return;}
    const a=v.alert;
    if(!a||typeof a!=='object'||Array.isArray(a)){data.invalid++;return;}
    const sid=/^\d{1,12}$/.test(String(a.signature_id))?String(a.signature_id):'';
    const label=clean(a.signature)||(sid?'Signature '+sid:'');
    if(!label){data.invalid++;return;}
    const gid=/^\d{1,12}$/.test(String(a.gid))?String(a.gid):'1';
    const key=sid?'sid:'+gid+':'+sid:'name:'+label;
    if(!ruleIds.has(key)){
      if(ruleIds.size>=100000)capacity();
      ruleIds.set(key,data.rules.push({label,sid,gid})-1);
    }
    const i=data.total++%blockSize;
    if(!i)data.blocks.push({size:0,src:new Uint32Array(blockSize),dst:new Uint32Array(blockSize),
      rule:new Uint32Array(blockSize),level:new Uint8Array(blockSize),us:new Float64Array(blockSize)});
    const b=data.blocks.at(-1);
    b.size++;
    b.src[i]=address(clean(v.src_ip));
    b.dst[i]=address(clean(v.dest_ip));
    b.rule[i]=ruleIds.get(key);
    b.level[i]=[1,2,3].includes(Number(a.severity))?Number(a.severity)-1:3;
    b.us[i]=instant(v.timestamp);
  }
  const decoder=new TextDecoder();
  let pending='';
  const chunk=512*1024;
  for(let at=0;at<file.size;at+=chunk){
    const part=await file.slice(at,at+chunk).arrayBuffer();
    if(cancelled())return null;
    const lines=(pending+decoder.decode(part,{stream:true})).split('\n');
    pending=lines.pop();
    if(pending.length>4*1024*1024)throw Error('A line exceeds 4 MiB. Use uncompressed EVE JSON with one event per line.');
    for(const value of lines)line(value);
    progress(Math.min(100,Math.floor((at+chunk)/file.size*100)));
  }
  line(pending+decoder.decode());
  return data;
}

function aggregate(data,{filters={},privacy=false}={}){
  const signatures=new Map(),sources=new Map(),destinations=new Map(),patterns=new Map(),hours=new Map();
  const r={original:data.total,ignored:data.ignored,invalid:data.invalid,total:0,untimed:0,
    severity:[0,0,0,0],timeline:[],earliest:null,latest:null,rate:null,elapsed:null};
  const ip=id=>privacy?'Host '+String(id).padStart(3,'0'):data.ips[id];
  const rule=id=>{
    const {label,sid,gid}=data.rules[id];
    return {id,sid,gid,label:privacy?'Signature '+(id+1):label};
  };
  function count(map,id){
    if(!map.has(id)&&map.size>=100000)capacity();
    map.set(id,(map.get(id)||0)+1);
  }
  const {src,dst,signature,level,range}=filters;
  for(const b of data.blocks){
    for(let i=0;i<b.size;i++){
      const s=b.src[i],d=b.dst[i],k=b.rule[i],l=b.level[i],us=b.us[i];
      if((src!=null&&s!==src)||(dst!=null&&d!==dst)||(signature!=null&&k!==signature)||
        (level!=null&&l!==level)||(range&&!(us>=range[0]*1000&&us<range[1]*1000)))continue;
      r.total++;
      r.severity[l]++;
      count(signatures,k);
      if(s)count(sources,s);
      if(d)count(destinations,d);
      if(s&&d)count(patterns,k+','+s+','+d);
      if(!Number.isFinite(us)){r.untimed++;continue;}
      r.earliest=Math.min(r.earliest??us,us);
      r.latest=Math.max(r.latest??us,us);
      count(hours,Math.floor(us/(hour*1000)));
    }
  }
  if(hours.size){
    r.elapsed=(r.latest-r.earliest)/1e6;
    if(r.elapsed>0)r.rate=(r.total-r.untimed)*3600/r.elapsed;
    r.first=Math.floor(r.earliest/(hour*1000));
    r.last=Math.floor(r.latest/(hour*1000));
    r.step=Math.ceil((r.last-r.first+1)/96);
    r.timeline=Array.from({length:Math.ceil((r.last-r.first+1)/r.step)},(_,i)=>({time:(r.first+i*r.step)*hour,count:0}));
    for(const [h,n] of hours)r.timeline[Math.floor((h-r.first)/r.step)].count+=n;
  }
  const ranked=map=>Array.from(map).sort((a,b)=>b[1]-a[1]);
  const rows=ranked(signatures).map(([id,count])=>({...rule(id),count}));
  r.unique=rows.length;
  r.signatures=rows.slice(0,20);
  for(const [name,map] of [['sources',sources],['destinations',destinations]]){
    r[name]=ranked(map).slice(0,10).map(([id,count])=>({id,label:ip(id),count}));
  }
  r.patterns=ranked(patterns).slice(0,10).filter(([,n])=>n>1).map(([key,count])=>{
    const [id,s,d]=key.split(',').map(Number);
    return {...rule(id),src:ip(s),dst:ip(d),sourceId:s,destId:d,count,share:count/signatures.get(id)};
  });
  r.active={};
  if(src!=null)r.active.src=ip(src);
  if(dst!=null)r.active.dst=ip(dst);
  if(signature!=null)r.active.signature=rule(signature).label;
  return {r,rows};
}

// Reuse the ranked snapshot for search, paging and simulation. Only filters
// and privacy changes need another pass through the numeric alert index.
function simulate({r:base,rows},{excluded=[],offset=0,query=''}={}){
  const r={...base};
  const term=query.trim().toLowerCase();
  const matches=term?rows.filter(v=>v.label.toLowerCase().includes(term)||v.sid.includes(term)):rows;
  r.matchCount=matches.length;
  r.choices=matches.slice(offset,offset+10);
  const selected=new Set(excluded);
  r.removed=rows.reduce((sum,v)=>sum+(selected.has(v.id)?v.count:0),0);
  r.remaining=r.total-r.removed;
  return r;
}

function summarize(data,options){
  return simulate(aggregate(data,options),options);
}

async function analyze(file,progress){return summarize(await indexFile(file,progress));}
if(typeof module!=='undefined')module.exports={analyze,indexFile,summarize,sample};
else {
  let index,snapshot,scope,generation=0;
  self.onmessage=async ({data:{action,file,options,seq}})=>{
    try{
      if(action==='clear'){
        generation++;
        index=snapshot=scope=null;
        return;
      }
      if(action==='load'){
        const job=++generation;
        index=snapshot=scope=null;
        const fresh=await indexFile(file||sample(),progress=>self.postMessage({progress,seq}),()=>job!==generation);
        if(job!==generation)return;
        index=fresh;
      }
      const key=JSON.stringify([options.filters,options.privacy]);
      if(scope!==key){
        snapshot=aggregate(index,options);
        scope=key;
      }
      self.postMessage({report:simulate(snapshot,options),seq});
    }catch(error){
      index=snapshot=scope=null;
      self.postMessage({error:options.privacy?'Could not analyze the file. Check the format or try a smaller sample.':error.message,seq});
    }
  };
}
