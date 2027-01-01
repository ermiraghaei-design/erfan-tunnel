'use strict';
let trafficData,groupEdit,trafficBusy=false,lastReport,testBusy=false,poll;
const volume=n=> {
  const units=['B','KB','MB','GB','TB','PB'];
  let i=0;
  while(n>=1000 && i<units.length-1){n/=1000;i++;}
  return (i===0?n:n.toFixed(2))+' '+units[i];
};
function element(tag,text='',cls=''){
  const el=document.createElement(tag);
  el.className=cls;
  el.textContent=text;
  return el;
}
function resetDashboard(){
  clearTimeout(poll);
  trafficData=groupEdit=lastReport=null;
  $('groupDialog').close();
  $('benchSecret').value='';
  $('benchServer').replaceChildren();
  for(const id of ['portRows','groups','compareRows'])$(id).replaceChildren();
  visible($('winner'),false);
  visible($('testProgress'),false);
  visible($('cancelTest'),false);
  $('compare').disabled=false;
}
function refreshDashboard(){
  if(tab==='home')refreshTraffic();
  if(tab==='tests'){
    const select=$('benchServer');
    const servers=state.servers.filter(s=>s.fingerprint);
    const current=select.value;
    if(servers.map(s=>s.id).join()!=Array.from(select.options,o=>o.value).join()){
      select.replaceChildren(...servers.map(s=>new Option(s.name===s.host?s.host:s.name+' · '+displayIP(s.host),s.id)));
      if(servers.some(s=>s.id===current))select.value=current;
    }
    updateBenchForm();
    if(!poll && !testBusy)refreshTest();
  }
}
async function refreshTraffic(){
  if(trafficBusy)return;
  trafficBusy=true;
  const current=epoch;
  try{
    const next=await api('traffic');
    if(current===epoch)renderTraffic(next);
  }catch(err){if(current===epoch)setError('notice',err.message);}
  finally{trafficBusy=false;}
}
function renderTraffic(data){
  trafficData=data;
  const {server,total,groups,ports}=data;
  $('serverTraffic').textContent=server?volume(server.upload+server.download):'در دسترس نیست';
  $('serverSplit').textContent=server?'ارسال '+volume(server.upload)+' · دریافت '+volume(server.download):'';
  $('portsTraffic').textContent=volume(total.upload+total.download);
  $('portsSince').textContent='از '+new Date(data.since*1000).toLocaleDateString('fa-IR');
  $('newGroup').disabled=!ports.some(p=>p.protocol && !p.owner);
  $('portRows').replaceChildren(...ports.map(p=>{
    const row=element('tr');
    const owner=groups.find(g=>g.id===p.owner);
    for(const value of [p.port+' '+(p.protocol?protocolLabel(p.protocol):'غیرفعال'),owner?.name||'آزاد',volume(p.upload),volume(p.download),volume(p.upload+p.download)]){
      row.append(element('td',value));
    }
    return row;
  }));
  if(!ports.length)$('portRows').append(element('tr','هنوز پورتی فوروارد نشده است.'));
  const list=$('groups');
  if(!groups.length){
    list.replaceChildren(element('p','برای تعیین سهمیه، پورت‌های هر مشتری را در یک گروه قرار دهید.'));
    return;
  }
  for(const card of Array.from(list.children)){
    if(!groups.some(g=>card.id==='group-'+g.id))card.remove();
  }
  for(const g of groups){
    let card=$('group-'+g.id);
    if(!card){
      card=element('article','','card customerCard');
      card.id='group-'+g.id;
      const top=element('div','','bar');
      const edit=element('button','ویرایش','secondary');
      edit.onclick=()=>openGroup(trafficData.groups.find(x=>x.id===g.id));
      top.append(element('h2'),edit);
      const copy=element('button','کپی لینک','secondary');
      const link=element('a','گزارش مشتری');
      link.target='_blank';
      link.rel='noopener noreferrer';
      copy.onclick=async()=>{
        try{await navigator.clipboard.writeText(link.href);copy.textContent='کپی شد';}
        catch{window.prompt('لینک گزارش مشتری',link.href);}
        setTimeout(()=>copy.textContent='کپی لینک',1800);
      };
      const actions=element('div','','actions');
      actions.append(link,copy);
      card.append(top,element('p'),document.createElement('progress'),element('small'),actions);
      list.append(card);
    }
    card.querySelector('h2').textContent=g.name;
    card.querySelector('p').textContent='پورت‌ها '+g.ports.join(', ');
    const bar=card.querySelector('progress');
    visible(bar,g.limit>0);
    if(g.limit){bar.max=g.limit;bar.value=Math.min(g.used,g.limit);}
    const left=g.limit?volume(Math.max(0,g.limit-g.used)):'نامحدود';
    card.querySelector('small').textContent='مصرف '+volume(g.used)+' · باقی‌مانده '+left+(g.limit?' · سقف '+volume(g.limit):'');
    card.querySelector('a').href='/sub/'+g.token;
  }
}
function openGroup(group){
  groupEdit=group || null;
  $('groupForm').reset();
  setError('groupError');
  $('groupTitle').textContent=group?'ویرایش گروه':'گروه جدید';
  $('groupName').value=group?.name || '';
  $('groupLimit').value=(group?.limit || 0)/1e9;
  visible($('rotateRow'),!!group);
  visible($('deleteGroup'),!!group);
  $('portPicker').replaceChildren(...trafficData.ports.filter(p=>p.owner===group?.id && p.owner || p.protocol && !p.owner).map(p=>{
    const label=element('label','','agree');
    const box=document.createElement('input');
    box.type='checkbox';
    box.value=p.port;
    box.checked=!!group?.ports.includes(p.port);
    label.append(box,element('bdi',String(p.port)));
    return label;
  }));
  $('groupDialog').showModal();
}
$('newGroup').onclick=()=>openGroup();
async function changeGroup(remove){
  const ports=Array.from($('portPicker').querySelectorAll('input:checked'),p=>Number(p.value));
  if(!remove && !ports.length){setError('groupError','حداقل یک پورت انتخاب کنید.');return;}
  const body={id:groupEdit?.id||'',name:$('groupName').value.trim(),limit:Math.round(Number($('groupLimit').value)*1e9),ports,rotate:$('rotateLink').checked};
  const buttons=$('groupForm').querySelectorAll('button');
  buttons.forEach(b=>b.disabled=true);
  try{
    const data=await api(remove?'group-remove':'group-save',body);
    $('groupDialog').close();
    renderTraffic(data);
  }catch(err){setError('groupError',err.message);}
  finally{buttons.forEach(b=>b.disabled=false);}
}
$('groupForm').onsubmit=e=>{e.preventDefault();changeGroup(false);};
$('deleteGroup').onclick=()=>{if(confirm('گروه حذف و لینک گزارش آن باطل شود؟'))changeGroup(true);};

function updateBenchForm(){
  const server=findServer($('benchServer').value);
  const busy=lastReport?.running || testBusy;
  $('benchServer').disabled=!!busy;
  $('compare').disabled=!!busy || !server || state.role!=='iran';
  visible($('cancelTest'),!!lastReport?.running);
  const needs=!!server && !server.ready && !busy;
  visible($('benchPassword'),needs);
  $('benchSecret').required=needs;
  $('benchSecret').disabled=!needs;
}
$('benchServer').onchange=()=>{ $('benchSecret').value='';updateBenchForm(); };
const testStatus={waiting:'در صف',running:'در حال تست',ok:'موفق',partial:'ناپایدار',failed:'ناموفق',unavailable:'غیرقابل اجرا',cancelled:'متوقف'};
const methodName=kind=>localKinds[kind] || streamKinds[kind] || (kind==='wireguard-reverse'?'WireGuard معکوس':'WireGuard مستقیم');
function compareScores(a,b){
  if(a.score!==b.score)return b.score-a.score;
  if(a.score>0)return a.rtt-b.rtt;
  return Number(b.status==='failed')-Number(a.status==='failed');
}
function showReport(report){
  lastReport=report;
  updateBenchForm();
  const rows=report.rows||[];
  if(!rows.length){
    $('compareStatus').textContent=state.role!=='iran'?'تست از پنل ایران اجرا می‌شود.':$('benchServer').value?'پورت آزمایشی به‌صورت خودکار انتخاب می‌شود.':'ابتدا سرور مقابل را ثبت کنید.';
    return;
  }
  const done=rows.filter(r=>!['waiting','running'].includes(r.status)).length;
  const progress=$('testProgress');
  visible(progress,true);
  progress.max=rows.length;
  progress.value=done;
  const active=rows.find(r=>r.status==='running');
  const address=findServer(report.server)?.host || '';
  $('compareStatus').textContent=displayIP(address)+' · '+fa(done)+' از '+fa(rows.length)+' روش · '+(report.running?(active?methodName(active.kind):'در حال اتصال به سرور'):'شروع تست '+new Date(report.started*1000).toLocaleTimeString('fa-IR'));
  const ranked=[...rows].sort(compareScores);
  const best=ranked.find(r=>r.success>0);
  visible($('winner'),!!best);
  if(best)$('winner').textContent=(report.running?'بهترین تا این لحظه':'بالاترین امتیاز')+' · '+methodName(best.kind)+' · '+fa(best.score)+' از ۱۰۰';
  $('compareRows').replaceChildren(...(report.running?rows:ranked).map(r=>{
    const item=element('div','','compareRow '+r.status);
    const top=element('div','','bar');
    top.append(element('strong',methodName(r.kind)),element('small',testStatus[r.status]));
    const chart=element('div','','scoreChart');
    const bar=document.createElement('progress');
    bar.max=100;
    bar.value=r.score;
    bar.setAttribute('aria-label',methodName(r.kind));
    chart.append(bar,element('b',r.status==='unavailable'||r.status==='waiting'||r.status==='running'||r.status==='cancelled'?'—':fa(r.score)));
    item.append(top,chart);
    if(r.success){
      const detail=fa(r.success)+' از ۵ پاسخ · '+fa(Math.round(r.rtt))+' ms · '+(r.mbps?fa(Math.round(r.mbps*10)/10)+' Mbps':'سرعت نامشخص');
      item.append(element('small',detail));
    }
    if(r.reason)item.append(element('p',r.reason,'testReason'));
    return item;
  }));
  clearTimeout(poll);
  poll=report.running?setTimeout(refreshTest,900):null;
}
async function refreshTest(){
  poll=null;
  if(testBusy || !state)return;
  const current=epoch;
  try{
    const report=await api('test-status');
    if(current===epoch && !testBusy)showReport(report);
  }catch(err){
    if(current===epoch){$('compareStatus').textContent=err.message;poll=setTimeout(refreshTest,3000);}
  }
}
$('benchForm').onsubmit=async e=>{
  e.preventDefault();
  if(testBusy)return;
  const current=epoch;
  testBusy=true;
  updateBenchForm();
  $('compareStatus').textContent='در حال آماده‌سازی آزمون…';
  const input={serverId:$('benchServer').value,password:$('benchSecret').value};
  $('benchSecret').value='';
  try{
    const report=await api('compare',input);
    if(current===epoch)showReport(report);
  }catch(err){if(current===epoch)$('compareStatus').textContent=err.message;}
  finally{testBusy=false;if(state)updateBenchForm();}
};
$('cancelTest').onclick=async()=>{
  try{showReport(await api('test-cancel'));}catch(err){setError('notice',err.message);}
};
