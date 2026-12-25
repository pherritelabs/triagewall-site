'use strict';
const $=id=>document.getElementById(id);
const num=n=>n.toLocaleString('en-US',{maximumFractionDigits:1});
const pct=(n,total)=>total?num(100*n/total)+'%':'—';
const time=ms=>new Date(ms).toISOString().slice(0,16).replace('T',' ');
const exact=us=>new Date(Math.floor(us/1e6)*1000).toISOString().slice(0,19).replace('T',' ')+
  (us%1e6?'.'+String((us%1e6+1e6)%1e6).padStart(6,'0'):'');
const levels=['High · 1','Medium · 2','Low · 3','Other / unknown'];
function duration(seconds){
  if(!seconds)return 'No measurable span';
  if(seconds<1)return Math.round(seconds*1e6)+' µs observed';
  return Math.floor(seconds/3600)+'h '+Math.floor(seconds/60%60)+'m '+Math.floor(seconds%60)+'s observed';
}
function element(tag,text){
  const node=document.createElement(tag);
  if(text!=null)node.textContent=text;
  return node;
}
function label(item){
  const name=element('span',item.label);
  if(item.sid)name.append(element('small','  SID '+(item.gid==='1'?'':item.gid+':')+item.sid));
  return name;
}
let updateSimulatorOnly=false,lastView=null;
let worker,report,filename='',seq=0,expanded=false,source=true,filters={},excluded=new Set(),offset=0;
const dynamic=['bars','severity','strip','signatures','addresses','patterns','review','start','end','reading',
  'total','rate','unique','share','interval','rank','chips','choices','window','duration','cumulative',
  'before','remaining','removed','reduction','page','selected'];
function scrub(){
  for(const id of dynamic)$(id).replaceChildren();
  $('source').textContent='';
  $('find').value='';
  $('results').hidden=true;
  report=null;
}
function prepare(){
  worker=new Worker('analysis.js?v=1.1');
  worker.onerror=()=>fail('The analyzer could not start. Reload the page and try again.');
  worker.onmessage=({data})=>{
    if(data.seq!==seq)return;
    if(data.error)return fail(data.error);
    if(data.progress!=null){$('progress').value=data.progress;return;}
    report=data.report;
    busy(false);
    render();
  };
}
function request(file,simOnly=false){
  const options={filters,privacy:$('mask').checked,excluded:[...excluded],query:$('find').value,offset};
  worker.postMessage({action:file===undefined?'filter':'load',seq:++seq,file,options});
  updateSimulatorOnly=simOnly&&!!report&&lastView===JSON.stringify([filters,options.privacy]);
}
function busy(active){
  $('progress').hidden=!active;
  $('clear').textContent=active?'Cancel':'Clear';
  $('browse').disabled=active;
  $('sample').disabled=active;
  $('mask').disabled=active;
}
function clear(){
  seq++;
  worker.postMessage({action:'clear'});
  busy(false);
  filename='';expanded=false;source=true;filters={};excluded.clear();offset=0;
  scrub();
  $('sample').hidden=false;
  $('status').textContent='Choose a file or load the synthetic example.';
}
function fail(message){
  busy(false);
  scrub();
  $('status').textContent=message;
  $('sample').hidden=false;
}
function run(file){
  clear();
  if(file&&file.size>512*1024*1024)return fail('File exceeds 512 MiB. Split the log into smaller time ranges.');
  if(file&&/\.(gz|zip|bz2|xz|zst)$/i.test(file.name))return fail('Uncompress the log first, then choose the EVE JSON file.');
  filename=file?.name||'';
  $('sample').hidden=!file;
  $('status').textContent='Reading events locally…';
  $('progress').value=0;
  busy(true);
  request(file||null);
}
function change(next){
  filters=next;
  offset=0;
  excluded.clear();
  $('find').value='';
  request();
}
function toggle(key,value){
  const next={...filters};
  if(next[key]===value)delete next[key];else next[key]=value;
  change(next);
}
function chips(r){
  $('chips').replaceChildren();
  const names={level:'Severity',signature:'Signature',src:'From',dst:'To',range:'UTC'};
  $('reset').hidden=!Object.keys(filters).length;
  if($('reset').hidden)$('chips').textContent='Filter by selecting a time bar, severity, signature or IP.';
  for(const key of Object.keys(filters)){
    const value=key==='range'?filters.range.map(time).join(' – '):key==='level'?levels[filters.level]:r.active[key];
    const btn=element('button',names[key]+' · '+value+' ×');
    btn.onclick=()=>toggle(key,filters[key]);
    $('chips').append(btn);
  }
}
function render(){
  const r=report;
  const focus=document.activeElement;
  const focusKey=focus?.dataset.focusKey;
  if(updateSimulatorOnly){
    simulator(r);
    if(focusKey)document.querySelector('[data-focus-key="'+focusKey+'"]')?.focus({preventScroll:true});
    return;
  }
  lastView=JSON.stringify([filters,$('mask').checked]);
  $('source').textContent=filename?($('mask').checked?'Local file':filename):'Synthetic example';
  $('status').textContent=[(r.total===r.original?'':num(r.total)+' of ')+num(r.original)+' alerts',
    num(r.ignored)+' non-alert events skipped',num(r.invalid)+' invalid records',
    num(r.untimed)+' matching alerts without a usable time'].join(' · ');
  if(!r.original){
    $('status').textContent+=' — Choose an uncompressed Suricata log containing alert events.';
    return;
  }
  $('results').style.visibility='';
  $('results').hidden=false;
  chips(r);
  $('total').textContent=num(r.total);
  $('rate').textContent=r.rate===null?'—':r.rate<.05?'<0.1':num(r.rate);
  $('duration').textContent=duration(r.elapsed);
  $('window').textContent=r.earliest===null?'No usable timestamps':
    'First to last alert · '+exact(r.earliest)+' – '+exact(r.latest)+' UTC';
  $('unique').textContent=num(r.unique);
  $('share').textContent=pct(r.signatures[0]?.count||0,r.total);
  $('cumulative').textContent=[3,5,10].filter(n=>n<=r.unique).map(n=>
    'Top '+n+' · '+pct(r.signatures.slice(0,n).reduce((sum,v)=>sum+v.count,0),r.total)).join('  /  ');
  for(const id of ['bars','severity','strip','patterns','reading','interval','start','end'])$(id).replaceChildren();
  chart(r);severity(r);signatures();addresses();patterns(r);simulator(r);
  if(focusKey)document.querySelector('[data-focus-key="'+focusKey+'"]')?.focus({preventScroll:true});
}
function chart(r){
  if(!r.timeline.length){$('reading').textContent='No timestamped alerts to plot.';return;}
  const max=Math.max(...r.timeline.map(b=>b.count));
  $('interval').textContent=r.step+'h buckets · UTC';
  $('start').textContent=time(r.timeline[0].time);
  $('end').textContent=time((r.last+1)*3600000);
  const bars=$('bars');
  const select=btn=>{
    for(const b of bars.children)b.setAttribute('aria-pressed',String(b===btn));
    $('reading').textContent=btn.getAttribute('aria-label');
  };
  for(const b of r.timeline){
    const btn=element('button');
    const end=Math.min(b.time+r.step*3600000,(r.last+1)*3600000);
    btn.setAttribute('aria-label',time(b.time)+' UTC · '+num(b.count)+' alerts'+(b.count===max?' · Peak':''));
    const bar=element('i');
    bar.style.height=b.count?Math.max(1,b.count/max*100)+'%':'0';
    btn.append(bar);
    btn.onfocus=btn.onmouseenter=()=>select(btn);
    btn.disabled=!b.count;
    btn.onclick=()=>change({...filters,range:[b.time,end]});
    bars.append(btn);
  }
  select(bars.children[r.timeline.findIndex(b=>b.count===max)]);
}
function filterButton(key,id,style){
  const btn=element('button');
  btn.className=style;
  btn.dataset.focusKey=key+id;
  btn.setAttribute('aria-pressed',String(filters[key]===id));
  btn.onclick=()=>toggle(key,id);
  return btn;
}
function severity(r){
  r.severity.forEach((count,i)=>{
    const color=['#ef858c','#e5b05e','#72c8a3','#9397ab'][i];
    const part=element('i');
    part.style.background=color;
    part.style.width=100*count/r.total+'%';
    $('strip').append(part);
    const row=filterButton('level',i,'severity-row'),dot=element('i');
    row.disabled=!count;
    dot.style.background=color;
    row.append(dot,levels[i],element('b',num(count)),element('small',pct(count,r.total)));
    $('severity').append(row);
  });
}
function list(id,items,key){
  $(id).replaceChildren();
  for(const item of items){
    const row=filterButton(key,item.id,'list-row'),name=label(item),count=element('b',num(item.count));
    count.append(element('small',pct(item.count,report.total)));
    if(id==='signatures'){
      const bar=element('i');
      bar.style.width=100*item.count/report.total+'%';
      name.append(bar);
    }
    row.append(name,count);
    $(id).append(row);
  }
  if(!items.length)$(id).textContent='No entries recorded.';
}
function signatures(){
  const rows=report.signatures,shown=expanded?rows:rows.slice(0,5);
  $('rank').textContent=shown.length+' of '+num(report.unique);
  list('signatures',shown,'signature');
  $('expand').hidden=rows.length<=5;
  $('expand').textContent=expanded?'Show fewer':'Show top '+rows.length;
}
function addresses(){
  $('src').setAttribute('aria-pressed',String(source));
  $('dst').setAttribute('aria-pressed',String(!source));
  list('addresses',source?report.sources:report.destinations,source?'src':'dst');
}
function patterns(r){
  const first=r.patterns[0];
  $('review').textContent=first?
    'The busiest pair accounts for '+pct(first.count,r.total)+' of matching alerts and '+pct(first.share,1)+' of this signature’s alerts. '+
    (first.share>=0.8?'Review this pair’s service and schedule first.':'Compare other hosts triggering this signature before tuning it.'):
    'No signature appeared twice with the same source and destination IPs.';
  for(const p of r.patterns){
    const row=element('button');
    row.className='list-row';
    row.append(element('span',p.label),element('small',p.src+' → '+p.dst),element('b',num(p.count)));
    row.onclick=()=>change({...filters,signature:p.id,src:p.sourceId,dst:p.destId});
    $('patterns').append(row);
  }
}
function simulator(r){
  $('before').textContent=num(r.total);
  $('remaining').textContent=num(r.remaining);
  $('removed').textContent=num(r.removed);
  $('reduction').textContent=pct(r.removed,r.total);
  $('meter').style.width=100*r.removed/r.total+'%';
  $('selected').textContent=excluded.size+' selected';
  $('undo').disabled=!excluded.size;
  $('choices').replaceChildren();
  for(const item of r.choices){
    const choice=element('label'),box=element('input');
    choice.className='choice';
    box.type='checkbox';
    box.dataset.focusKey='choice'+item.id;
    box.checked=excluded.has(item.id);
    box.onchange=()=>{
      if(box.checked)excluded.add(item.id);else excluded.delete(item.id);
      request(undefined,true);
    };
    choice.append(box,label(item),element('b',num(item.count)+' · '+pct(item.count,r.total)));
    $('choices').append(choice);
  }
  if(!r.choices.length)$('choices').textContent='No matching signatures.';
  $('prev').disabled=offset===0;
  $('next').disabled=offset+10>=r.matchCount;
  $('page').textContent=r.matchCount?(offset+1)+'–'+(offset+r.choices.length)+' of '+num(r.matchCount):'0 results';
}
$('find').oninput=()=>{offset=0;request(undefined,true);};
$('prev').onclick=()=>{offset=Math.max(0,offset-10);request(undefined,true);};
$('next').onclick=()=>{if(offset+10<report.matchCount){offset+=10;request(undefined,true);}};
$('undo').onclick=()=>{excluded.clear();request(undefined,true);};
for(const btn of document.querySelectorAll('[data-n]'))btn.onclick=()=>{
  excluded=new Set(report.signatures.slice(0,Number(btn.dataset.n)).map(v=>v.id));
  offset=0;$('find').value='';request(undefined,true);
};
$('reset').onclick=()=>change({});
$('mask').onchange=()=>{
  if(!report)return;
  $('source').textContent='';
  $('find').value='';
  // Hide the old snapshot immediately without losing the current scroll position.
  $('results').style.visibility='hidden';
  offset=0;
  request();
};
$('browse').onclick=()=>$('file').click();
$('file').onchange=e=>{
  if(e.target.files[0])run(e.target.files[0]);
  e.target.value='';
};
$('sample').onclick=()=>run(null);
$('clear').onclick=clear;
$('expand').onclick=()=>{expanded=!expanded;signatures();};
$('src').onclick=()=>{source=true;addresses();};
$('dst').onclick=()=>{source=false;addresses();};
for(const type of ['dragover','drop'])window.addEventListener(type,e=>e.preventDefault());
$('drop').ondragover=()=>$('drop').classList.add('drag');
$('drop').ondragleave=()=>$('drop').classList.remove('drag');
$('drop').ondrop=e=>{
  $('drop').classList.remove('drag');
  if(e.dataTransfer.files.length===1)run(e.dataTransfer.files[0]);
  else {clear();fail('Choose one EVE JSON file at a time.');}
};
prepare();
run(null);
