'use strict';
const $=id=>document.getElementById(id);
const num=n=>n.toLocaleString('en-US',{maximumFractionDigits:1});
const pct=(n,total)=>num(100*n/total)+'%';
const time=ms=>new Date(ms).toISOString().slice(0,16).replace('T',' ');
function element(tag,text){
  const node=document.createElement(tag);
  if(text!=null)node.textContent=text;
  return node;
}
let worker, report, expanded=false;
function prepare(){
  worker=new Worker('analysis.js');
  worker.onerror=()=>fail('The analyzer could not start. Reload the page and try again.');
  worker.onmessage=({data})=>{
    if(data.error)return fail(data.error);
    if(data.progress!=null){$('progress').value=data.progress;return;}
    report=data.report;
    busy(false);
    const r=report;
    $('status').textContent=[num(r.total)+' alerts',num(r.ignored)+' non-alert events skipped',
      num(r.invalid)+' invalid records',num(r.untimed)+' alerts without a usable time'].join(' · ');
    if(!r.total){
      $('status').textContent+=' — Choose an uncompressed Suricata log containing alert events.';
      return;
    }
    $('results').hidden=false;
    $('total').textContent=num(r.total);
    $('rate').textContent=r.span?num((r.total-r.untimed)/r.span):'—';
    $('unique').textContent=num(r.unique);
    $('share').textContent=pct(r.signatures[0].count,r.total);
    chart(r);
    severity(r);
    signatures();
    addresses(true);
    patterns(r);
  };
}
function busy(active){
  $('progress').hidden=!active;
  $('clear').textContent=active?'Cancel':'Clear';
  $('browse').disabled=active;
  $('sample').disabled=active;
}
function clear(){
  if(!$('progress').hidden){worker.terminate(); prepare();}
  busy(false);
  report=null; expanded=false;
  $('source').textContent='';
  $('sample').hidden=false;
  $('results').hidden=true;
  $('status').textContent='Choose a file or load the synthetic example.';
  for(const id of ['bars','severity','strip','signatures','addresses','patterns','review','start','end','reading','total','rate','unique','share','interval','rank']){
    $(id).replaceChildren();
  }
}
function fail(message){
  busy(false);
  $('status').textContent=message;
  $('sample').hidden=false;
}
function run(file){
  clear();
  if(file && file.size>512*1024*1024)return fail('File exceeds 512 MiB. Split the log into smaller time ranges.');
  if(file && /\.(gz|zip|bz2|xz|zst)$/i.test(file.name))return fail('Uncompress the log first, then choose the EVE JSON file.');
  $('source').textContent=file?file.name:'Synthetic example';
  $('sample').hidden=!file;
  $('status').textContent='Reading events locally…';
  $('progress').value=0;
  busy(true);
  worker.postMessage(file||null);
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
    $('reading').textContent=btn.title;
  };
  for(const b of r.timeline){
    const btn=element('button');
    btn.title=time(b.time)+' UTC · '+num(b.count)+' alerts'+(b.count===max?' · Peak':'');
    btn.setAttribute('aria-label',btn.title);
    const bar=element('i');
    bar.style.height=b.count?Math.max(1,b.count/max*100)+'%':'0';
    btn.append(bar);
    btn.onclick=btn.onfocus=btn.onmouseenter=()=>select(btn);
    bars.append(btn);
  }
  select(bars.children[r.timeline.findIndex(b=>b.count===max)]);
}
function severity(r){
  r.severity.forEach((count,i)=>{
    const color=['#ef858c','#e5b05e','#72c8a3','#9397ab'][i];
    const part=element('i');
    part.style.background=color;
    part.style.width=100*count/r.total+'%';
    $('strip').append(part);
    const row=element('div'),dot=element('i');
    row.className='severity-row';
    dot.style.background=color;
    row.append(dot,['High · 1','Medium · 2','Low · 3','Other / unknown'][i],element('b',num(count)),element('small',pct(count,r.total)));
    $('severity').append(row);
  });
}
function list(id,items){
  $(id).replaceChildren();
  for(const item of items){
    const row=element('div'),name=element('div',item.label),count=element('b',num(item.count));
    row.className='list-row';
    if(item.sid) name.append(element('small','  SID '+(item.gid==='1'?'':item.gid+':')+item.sid));
    count.append(element('small',pct(item.count,report.total)));
    if(id==='signatures'){
      const bar=element('i');
      bar.style.width=100*item.count/report.total+'%';
      name.append(bar);
    }
    row.append(name,count);
    $(id).append(row);
  }
  if(!items.length)$(id).textContent='No IP addresses recorded.';
}
function signatures(){
  const rows=report.signatures;
  const shown=expanded?rows:rows.slice(0,5);
  $('rank').textContent=shown.length+' of '+num(report.unique);
  list('signatures',shown);
  $('expand').hidden=rows.length<=5;
  $('expand').textContent=expanded?'Show fewer':'Show top '+rows.length;
}
function addresses(source){
  $('src').setAttribute('aria-pressed',String(source));
  $('dst').setAttribute('aria-pressed',String(!source));
  list('addresses',source?report.sources:report.destinations);
}
function patterns(r){
  const first=r.patterns[0];
  $('review').textContent=first?
    'The busiest pair accounts for '+pct(first.count,r.total)+' of all alerts and '+pct(first.share,1)+' of this signature’s alerts. '+
    (first.share>=0.8?'Review this pair’s service and schedule first.':'Compare other hosts triggering this signature before tuning it.')+
    ' Frequency alone does not establish a false positive.':
    'No signature appeared twice with the same source and destination IPs.';
  for(const p of r.patterns){
    const row=element('div');
    row.className='list-row';
    row.append(element('span',p.label),element('small',p.src+' → '+p.dst),element('b',num(p.count)));
    $('patterns').append(row);
  }
}
$('browse').onclick=()=>$('file').click();
$('file').onchange=e=>{
  if(e.target.files[0])run(e.target.files[0]);
  e.target.value='';
};
$('sample').onclick=()=>run(null);
$('clear').onclick=clear;
$('expand').onclick=()=>{expanded=!expanded;signatures();};
$('src').onclick=()=>addresses(true);
$('dst').onclick=()=>addresses(false);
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
