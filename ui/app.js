'use strict';
const $ = id => document.getElementById(id);
const fa = n => n.toLocaleString('fa-IR');
const metrics = new Map();
let state, pending, selected, running, editing, refreshing = false, epoch = 0;
const preset = '85,80,8080,2095,8880,2052,8443,443,2086,2087,2053,2020,2082,2054';
const protocolLabel = code => code==='both' ? 'TCP + UDP' : (code || 'tcp').toUpperCase();
const add = $('add'), fields = add.elements;
const setError = (id, message='') => { $(id).textContent = message; };
const visible = (el, yes) => { el.hidden = !yes; };

for (let i=0; i<42; i++) {
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  const dy = i*5;
  path.setAttribute('d', `M-20 ${260+dy} C240 ${-180+dy*2}, 400 ${710-dy}, 720 300 S1250 ${-90+dy*3}, 1480 ${320-dy*.5}`);
  path.setAttribute('opacity', .07+.14*Math.sin(Math.PI*i/42));
  $('waves').append(path);
}

function showLogin() {
  epoch++;
  state = null;
  pending = null;
  metrics.clear();
  $('addDialog').close();
  $('removeDialog').close();
  $('links').replaceChildren();
  $('password').value = '';
  $('password').type = 'password';
  visible($('dash'),false);
  visible($('login'),true);
}

async function api(action, body={}) {
  let res;
  try {
    res = await fetch('/api/'+action,{
      method:'POST', headers:{'Content-Type':'application/json','X-Erfan':'1'},
      body: JSON.stringify(body)
    });
  } catch { throw Error('ارتباط با پنل قطع شد. دوباره تلاش کنید.'); }
  const data = await res.json();
  if (res.status===401 && action!=='login') showLogin();
  if (!res.ok) throw Error(data.error || 'درخواست انجام نشد.');
  return data;
}

$('auth').onsubmit = async e => {
  e.preventDefault();
  const btn = e.submitter || $('auth').querySelector('.primary');
  setError('authError');
  btn.disabled = true;
  try {
    await api('login',{user:$('auth').elements.user.value, password:$('password').value});
    $('password').value = '';
    await refresh();
  } catch(err) { setError('authError',err.message); }
  finally { btn.disabled=false; }
};
$('reveal').onclick = () => {
  const show=$('password').type==='password';
  $('password').type=show?'text':'password';
  $('reveal').setAttribute('aria-label',show?'پنهان کردن رمز':'نمایش رمز عبور');
};
$('logout').onclick = async () => {
  try { await api('logout'); showLogin(); }
  catch(err) { setError('notice',err.message); }
};

function size(n) {
  const units=['B','KB','MB','GB','TB','PB'];
  let i=0;
  while(n>=1024 && i<units.length-1){ n/=1024; i++; }
  return (i===0? n : n.toFixed(1))+' '+units[i];
}
const connected = l => !l.issue && l.handshake && Date.now()/1000-l.handshake<180;
function age(ts) {
  if(!ts) return 'هنوز برقرار نشده';
  const s=Math.max(0,Math.floor(Date.now()/1000-ts));
  if(s<60) return fa(s)+' ثانیه پیش';
  if(s<3600) return fa(Math.floor(s/60))+' دقیقه پیش';
  return fa(Math.floor(s/3600))+' ساعت پیش';
}
function renderLink(l) {
  let el = $('link-'+l.id);
  if (!el) {
    el = $('row').content.firstElementChild.cloneNode(true);
    el.id='link-'+l.id;
    $('links').append(el);
    el.querySelector('.test').onclick = () => testLink(l.id);
    el.querySelector('.editPorts').onclick = () => openForm(state.links.find(link=>link.id===l.id));
    el.querySelector('.delete').onclick = () => {
      selected=l.id;
      $('removeCommand').textContent='sudo erfan-tunnel remove '+l.id;
      $('removeDialog').showModal();
    };
  }
  const find = cls => el.querySelector('.'+cls);
  const put = (cls,text) => { find(cls).textContent=text; };
  put('name',l.name);
  put('endpoint',l.host+'  ·  UDP '+l.port+'  ·  MTU '+l.mtu);
  put('local',l.local);
  put('remote',l.remote);
  put('when',age(l.handshake));
  put('traffic',size(l.received)+' / '+size(l.sent));
  const ports=l.ports ? l.ports.split(',') : [];
  const label=state.role==='iran' ? 'فوروارد از ایران به خارج' : 'آخرین تنظیم فوروارد ایران';
  put('portLabel',label+' · '+fa(ports.length)+' پورت');
  put('portList',ports.length ? protocolLabel(l.protocol)+' · '+ports.join(', ') : '');
  put('portIssue',l.forwardIssue ? 'فوروارد فعال نشد. '+l.forwardIssue : '');
  const ok=!!connected(l);
  put('status',ok?'متصل':l.issue?'خطای رابط':l.handshake?'قطع':'در انتظار اتصال');
  find('status').classList.toggle('online',ok);
  find('test').disabled=!!running || !!l.issue;
  find('delete').disabled=!!running;
  put('test span',running===l.id?'در حال سنجش…':'تست کیفیت');
  const m=metrics.get(l.id);
  put('issue',l.issue || m?.error || '');
  visible(find('results'),!!m && !m.error);
  if (m && !m.error) {
    const values=[['تأخیر',m.rtt.toFixed(1)+' ms'],['نوسان تأخیر',m.jitter.toFixed(1)+' ms'],
      ['افت بسته',(m.lost*12.5)+'%'],['دانلود',m.mbps?m.mbps.toFixed(1)+' Mbps':'—']];
    find('results').replaceChildren(...values.map(([label,value])=>{
      const item=document.createElement('div'),b=document.createElement('bdi');
      b.textContent=value;
      item.append(label,b);
      return item;
    }));
  }
}
function render() {
  if (!state) return;
  const {ip,links,role,version}=state;
  const iran=role==='iran';
  $('role').textContent='سرور '+(iran?'ایران':'خارج');
  $('ip').textContent=ip;
  $('version').textContent='Erfan Tunnel '+version;
  $('active').textContent=fa(links.filter(connected).length)+' از '+fa(links.length);
  $('rx').textContent=size(links.reduce((n,l)=>n+l.received,0));
  $('tx').textContent=size(links.reduce((n,l)=>n+l.sent,0));
  $('emptyText').textContent='برای شروع، سرور '+(iran?'خارج':'ایران')+' را با آدرس IP و مشخصات SSH اضافه کنید.';
  visible($('empty'),!links.length);
  for(const el of Array.from($('links').children)){
    if (!links.some(l=>'link-'+l.id===el.id)) el.remove();
  }
  links.forEach(renderLink);
  visible($('login'),false);
  visible($('dash'),true);
}
async function refresh() {
  if(refreshing) return;
  refreshing=true;
  const current=epoch;
  try {
    const next=await api('state');
    if(current!==epoch) return;
    state=next;
    render();
    $('sync').textContent='به‌روز در '+new Date().toLocaleTimeString('fa-IR');
  } catch(err) {
    if(!state) {
      if($('login').hidden) { showLogin(); setError('authError',err.message); }
    } else { $('sync').textContent='به‌روزرسانی ناموفق'; }
  } finally {refreshing=false;}
}
async function testLink(id) {
  running=id;
  metrics.delete(id);
  render();
  try { metrics.set(id,await api('test',{id})); }
  catch(err){ metrics.set(id,{error:err.message}); }
  finally { running=null; render(); await refresh(); }
}

function portValues() {
  const raw=fields.ports.value.trim().replace(/[۰-۹٠-٩]/g,digit=>String(digit.charCodeAt(0)&15));
  return raw ? raw.split(/[,،]/).map(p=>p.trim()) : [];
}
function countPorts() {
  const values=portValues();
  const invalid=values.findIndex(v=>!/^\d{1,5}$/.test(v) || +v===0 || +v>65535);
  const count=new Set(values.map(Number)).size;
  const error=invalid>=0 ? 'مورد '+fa(invalid+1)+' معتبر نیست.' : count>128 ? 'حداکثر ۱۲۸ پورت مجاز است.' : '';
  fields.ports.setCustomValidity(error);
  $('portCount').textContent=error || (count ? fa(count)+' پورت یکتا' : 'بدون فوروارد');
}
fields.ports.oninput=countPorts;
$('preset').onclick=()=>{
  fields.ports.value=[...new Set([...portValues(),...preset.split(',')])].join(', ');
  countPorts();
};
const localEdit=()=>editing && state?.role==='iran';
const submitLabel=verify=>localEdit() || (editing && verify) ? 'ذخیرهٔ پورت‌ها' : verify ? 'نصب و ساخت تونل' : 'بررسی هویت سرور';
function step(verify) {
  visible($('address'),!verify);
  visible($('verify'),verify);
  visible($('back'),verify);
  $('address').disabled=verify;
  $('verify').disabled=!verify;
  fields.secret.value='';
  fields.confirm.checked=false;
  $('next').textContent=submitLabel(verify);
  if (verify) {
    visible($('confirmPorts'),!!pending.ports);
    $('confirmPorts').textContent=protocolLabel(pending.protocol)+' · '+pending.ports;
  }
  $('addDialog').scrollTop=0;
  setError('addError');
}
function openForm(link=null){
  editing=link;
  setError('notice');
  add.reset();
  $('addTitle').textContent=link?'فوروارد پورت‌ها':'افزودن سرور '+(state.role==='iran'?'خارج':'ایران');
  for(const id of ['newTarget','wireFields','wireHint'])visible($(id),!link);
  visible($('sshFields'),!localEdit());
  $('sshHint').textContent=link ? (localEdit() ? 'مقصد در سرور خارج · '+link.remote :
    'برای جایگزینی فهرست روی سرور ایران، ورود دوباره به SSH لازم است. '+link.host) :
    'برای نصب خودکار، سرور باید دسترسی root یا sudo بدون رمز داشته باشد.';
  if(link){
    fields.host.value=link.host;
    fields.ports.value=(link.ports || '').split(',').join(', ');
    fields.protocol.value=link.protocol || 'tcp';
  }
  countPorts();
  step(false);
  if(state.role==='abroad'){
    let port=51820;
    while(state.links.some(l=>l.port===port) && port<65535)port++;
    fields.port.value=port;
  }
  $('addDialog').showModal();
}
$('open').onclick=()=>openForm();
$('back').onclick=()=>step(false);
document.querySelectorAll('.close').forEach(btn=>{btn.onclick=()=>btn.closest('dialog').close();});
$('addDialog').onclose=()=>{add.reset();pending=null;editing=null;};
$('addDialog').oncancel=e=>{if($('next').disabled)e.preventDefault();};
add.onsubmit=async e=>{
  e.preventDefault();
  const verify=!$('verify').hidden;
  const btn=$('next'),close=add.querySelector('.close');
  btn.disabled=close.disabled=$('back').disabled=true;
  setError('addError');
  btn.textContent=localEdit() || (editing && verify)?'در حال ذخیره…':verify?'در حال راه‌اندازی دو سرور…':'در حال بررسی…';
  try {
    const spec={ports:portValues().join(','),protocol:fields.protocol.value};
    if(localEdit()){
      await api('ports',{id:editing.id,...spec});
      $('addDialog').close();
      await refresh();
    }else if(!verify){
      pending={name:fields.name.value.trim(),host:fields.host.value.trim(),user:fields.user.value.trim(),
        sshPort:+fields.sshPort.value,port:+fields.port.value,mtu:+fields.mtu.value,...spec};
      const {fingerprint}=await api('fingerprint',pending);
      pending.fingerprint=fingerprint;
      $('fingerprint').textContent=fingerprint;
      $('remoteHost').textContent=pending.user+' @ '+pending.host;
      step(true);
    }else{
      const task=api(editing?'ports':'add',{...pending,id:editing?.id,password:fields.secret.value});
      fields.secret.value='';
      await task;
      $('addDialog').close();
      await refresh();
    }
  }catch(err){
    setError('addError',err.message);
    btn.textContent=submitLabel(verify);
  }finally{btn.disabled=close.disabled=$('back').disabled=false;}
};
$('remove').onsubmit=async e=>{
  e.preventDefault();
  $('removeDialog').close();
  setError('notice');
  try{await api('remove',{id:selected});metrics.delete(selected);await refresh();}
  catch(err){setError('notice',err.message);}
};
refresh();
setInterval(()=>{if(state && !document.hidden)refresh();},6000);
