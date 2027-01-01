'use strict';
const $ = id => document.getElementById(id);
const fa = n => n.toLocaleString('fa-IR');
const metrics = new Map();
let state, pending, selected, running, editing, refreshing = false, epoch = 0;
const preset = '85,80,8080,2095,8880,2052,8443,443,2086,2087,2053,2020,2082,2054';
const protocolLabel = code => code==='both' ? 'TCP + UDP' : (code || 'tcp').toUpperCase();
let tab, serverEdit, credentialServer;
const credentialForm=$('credentialForm');
const passwordDialog=$('passwordDialog'), passwordForm=$('passwordForm');
const httpsDialog=$('httpsDialog'), httpsForm=$('httpsForm');
let httpsPoll;
let toggling;
const serverForm=$('serverForm'), ssh=serverForm.elements;
const tunnelForm=$('tunnelForm'), fields=tunnelForm.elements;
const findServer=id=>state.servers.find(s=>s.id===id);
const displayIP=ip=>'\u2066'+ip+'\u2069';
const setError = (id, message='') => { $(id).textContent = message; };
const visible = (el, yes) => { el.hidden = !yes; };

for (let i=0; i<42; i++) {
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  const dy = i*5;
  path.setAttribute('d', `M-20 ${260+dy} C240 ${-180+dy*2}, 400 ${710-dy}, 720 300 S1250 ${-90+dy*3}, 1480 ${320-dy*.5}`);
  path.setAttribute('opacity', .07+.14*Math.sin(Math.PI*i/42));
  $('waves').append(path);
}

function showLogin(message='') {
  epoch++;
  state = null;
  pending = null;
  metrics.clear();
  resetDashboard();
  $('compareRows').replaceChildren();
  $('compareStatus').textContent='نتیجه بر اساس وضعیت فعلی اتصال‌هاست.';
  tab=null;
  $('serverDialog').close();
  $('credentialDialog').close();
  $('tunnelDialog').close();
  $('serverList').replaceChildren();
  $('removeDialog').close();
  passwordDialog.close();
  passwordForm.reset();
  httpsDialog.close();
  clearInterval(httpsPoll);
  $('links').replaceChildren();
  $('password').value = '';
  $('password').type = 'password';
  setError('authStatus',message);
  setError('authError');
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
  if (!res.ok) throw Object.assign(Error(data.error || 'درخواست انجام نشد.'),{needLogin:data.needLogin});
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

$('changePassword').onclick=()=>{
  passwordForm.reset();
  setError('passwordError');
  passwordDialog.showModal();
};
passwordDialog.onclose=()=>passwordForm.reset();
passwordDialog.oncancel=e=>{if($('savePassword').disabled)e.preventDefault();};
passwordForm.onsubmit=async e=>{
  e.preventDefault();
  const {currentPassword,newPassword,confirmPassword}=passwordForm.elements;
  const body={current:currentPassword.value,new:newPassword.value,confirm:confirmPassword.value};
  if(body.new!==body.confirm){setError('passwordError','رمز جدید و تکرار آن یکسان نیستند.');return;}
  setError('passwordError');
  const controls=passwordForm.querySelectorAll('input,button');
  controls.forEach(el=>el.disabled=true);
  try{
    await api('password-change',body);
    showLogin('رمز پنل تغییر کرد. با رمز جدید وارد شوید.');
  }catch(err){
    if(passwordDialog.open)setError('passwordError',err.message);
  }finally{controls.forEach(el=>el.disabled=false);}
};

function showHTTPS(info){
  const statuses={disabled:'گواهی عمومی تنظیم نشده',pending:'در صف صدور گواهی',issuing:'صدور یا تمدید در جریان است',active:'گواهی فعال است',failed:'صدور گواهی ناموفق بود','dns-key':'در انتظار کلید API آروان'};
  setError('httpsStatus',statuses[info.status] || '');
  const link=$('httpsLink');
  if(info.url){link.href=info.url;link.textContent=info.url;}
  visible(link,!!info.url);
  setError('httpsNames',info.names?.length?'نام‌های گواهی '+info.names.join(' · '):'');
  visible($('httpsNames'),!!info.names?.length);
  const dates=[];
  if(info.expires)dates.push('اعتبار تا '+new Date(info.expires).toLocaleDateString('fa-IR'));
  if(info.nextCheck)dates.push((info.error?'تلاش بعدی ':'زمان بررسی تمدید ')+new Date(info.nextCheck).toLocaleString('fa-IR'));
  setError('httpsDates',dates.join(' · '));
  visible($('httpsDates'),dates.length>0);
  setError('httpsIssue',info.error || '');
  visible($('httpsIssue'),!!info.error);
  visible($('retryHTTPS'),!!info.canRetry);
  setError('arvanKeyHint',info.arvanReady?'کلید ذخیره شده است. برای جایگزینی، کلید جدید را وارد کنید.':'برای تمدید خودکار، کلید ساخت و حذف رکورد DNS همین زون را وارد کنید.');
}
function showArvanFields(){
  const dns=httpsForm.elements.method.value==='dns-01';
  visible($('arvanFields'),dns);
  visible($('httpsHint'),!dns);
  httpsForm.elements.zone.required=dns;
}
async function refreshHTTPS(populate=false){
  try{
    const info=await api('https-status');
    if(!httpsDialog.open)return;
    if(populate){
      httpsForm.elements.domain.value=info.domain;
      httpsForm.elements.method.value=info.method || 'http-01';
      httpsForm.elements.zone.value=info.zone || '';
      httpsForm.elements.wildcard.checked=!!info.wildcard;
      showArvanFields();
    }
    showHTTPS(info);
  }catch(err){
    if(httpsDialog.open)setError('httpsError',err.message);
  }
}
$('openHTTPS').onclick=async()=>{
  httpsForm.reset();
  setError('httpsError');
  showHTTPS({status:''});
  showArvanFields();
  $('httpsFields').disabled=true;
  $('saveHTTPS').disabled=true;
  httpsDialog.showModal();
  await refreshHTTPS(true);
  $('httpsFields').disabled=false;
  $('saveHTTPS').disabled=false;
  if(httpsDialog.open)httpsPoll=setInterval(()=>refreshHTTPS(),3000);
};
httpsDialog.onclose=()=>{
  clearInterval(httpsPoll);
  httpsForm.reset();
};
httpsForm.elements.method.onchange=showArvanFields;
$('retryHTTPS').onclick=async()=>{
  const button=$('retryHTTPS');
  button.disabled=true;
  setError('httpsError');
  try{
    const info=await api('https-retry');
    if(httpsDialog.open)showHTTPS(info);
  }catch(err){
    if(httpsDialog.open)setError('httpsError',err.message);
  }finally{button.disabled=false;}
};
httpsForm.onsubmit=async e=>{
  e.preventDefault();
  const button=$('saveHTTPS');
  button.disabled=true;
  setError('httpsError');
  try{
    const fields=httpsForm.elements;
    const info=await api('https-configure',{
      domain:fields.domain.value,method:fields.method.value,zone:fields.zone.value,
      arvanKey:fields.arvanKey.value,wildcard:fields.wildcard.checked
    });
    if(!httpsDialog.open)return;
    httpsForm.elements.domain.value=info.domain;
    httpsForm.elements.arvanKey.value='';
    showHTTPS(info);
  }catch(err){
    if(httpsDialog.open)setError('httpsError',err.message);
  }finally{button.disabled=false;}
};

function size(n) {
  const units=['B','KB','MB','GB','TB','PB'];
  let i=0;
  while(n>=1024 && i<units.length-1){ n/=1024; i++; }
  return (i===0? n : n.toFixed(1))+' '+units[i];
}
const isSSH = l => l?.kind === 'ssh-ipv6';
const streamKinds={'tcp':'TCP ساده','tls-ipv4':'TLS روی IPv4','tls-ipv6':'TLS روی IPv6','http-connect':'HTTP CONNECT','https-connect':'HTTPS CONNECT',ws:'WebSocket · WS',wss:'WebSocket · WSS','ssh-direct':'SSH مستقیم','ssh-reverse':'SSH معکوس','tls-reverse':'TLS معکوس'};
const isTLS = l => Object.hasOwn(streamKinds,l?.kind);
const isTCP = l => isSSH(l) || isTLS(l);
const localKinds = {ipip:'لوکال IPv4 · IPIP',sit:'لوکال IPv6 روی IPv4 · SIT','ipip-sit':'لوکال IPv6 روی لوکال IPv4 · IPIP + SIT',gre:'لوکال IPv4 · GRE',gre6:'لوکال IPv6 · GRE'};
const isLocal = l => Object.hasOwn(localKinds,l?.kind);
const connected = l => isTCP(l) || isLocal(l) ? !!l.connected : !l.issue && l.handshake && Date.now()/1000-l.handshake<180;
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
    el.querySelector('.editPorts').onclick = () => openTunnel(l.serverId,state.links.find(link=>link.id===l.id));
    el.querySelector('.delete').onclick = () => askRemove('remove',l);
    el.querySelector('.toggleTunnel').onclick = () => toggleTunnel(l.id);
  }
  const find = cls => el.querySelector('.'+cls);
  const put = (cls,text) => { find(cls).textContent=text; };
  const sshTunnel = isSSH(l);
  const tlsTunnel = isTLS(l);
  const tcpTunnel = isTCP(l);
  const localTunnel = isLocal(l);
  const canToggle = tcpTunnel || localTunnel;
  put('name',l.name);
  const serverEndpoint=l.host.includes(':')?'['+l.host+']':l.host;
  put('endpoint',tcpTunnel ? serverEndpoint+'  ·  TCP '+l.port : l.host+(localTunnel?'':'  ·  UDP '+l.port)+'  ·  MTU '+l.mtu);
  put('peerLabel',(localKinds[l.kind] || streamKinds[l.kind] || (sshTunnel?'SSH روی IPv6':l.kind==='wireguard-reverse'?'WireGuard معکوس':'WireGuard مستقیم'))+' · '+(findServer(l.serverId)?.name || l.host));
  visible(find('details'),!tcpTunnel);
  visible(find('bottom'),!sshTunnel);
  visible(find('testLimit'),!tlsTunnel);
  visible(find('toggleTunnel'),canToggle);
  if(canToggle){
    put('toggleTunnel',toggling===l.id?'در حال تغییر…':l.enabled?'خاموش کردن':'روشن کردن');
    find('toggleTunnel').disabled=toggling===l.id;
  }
  put('local',l.local);
  put('remote',l.remote);
  put('whenLabel',localTunnel?'آخرین پاسخ':'آخرین دست‌دهی');
  put('when',age(l.handshake));
  put('traffic',size(l.received)+' / '+size(l.sent));
  const ports=l.ports ? l.ports.split(',') : [];
  const label=tcpTunnel ? 'ورودی TCP روی IPv4 ایران' : state.role==='iran' ? 'فوروارد از ایران به خارج' : 'آخرین تنظیم فوروارد ایران';
  put('portLabel',label+' · '+fa(ports.length)+' پورت');
  put('portList',ports.length ? protocolLabel(l.protocol)+' · '+ports.join(', ') : '');
  put('portIssue',l.forwardIssue ? 'فوروارد فعال نشد. '+l.forwardIssue : '');
  const ok=!!connected(l);
  put('status',ok?'متصل':canToggle?(l.issue?'خطای رابط':l.forwardIssue?'خطای فوروارد':l.enabled?'در انتظار اتصال':'خاموش'):
    l.issue?'خطای رابط':l.handshake?'قطع':'در انتظار اتصال');
  find('status').classList.toggle('online',ok);
  find('test').disabled=!!running || !!l.issue || canToggle && !l.enabled;
  find('delete').disabled=!!running;
  put('test span',running===l.id?'در حال سنجش…':tlsTunnel?'تست اتصال':'تست کیفیت');
  const m=metrics.get(l.id);
  put('issue',l.issue || m?.error || '');
  visible(find('results'),!!m && !m.error);
  if (m && !m.error) {
    const values=tlsTunnel?[['زمان برقراری اتصال',m.tlsMs.toFixed(1)+' ms']]:
      [['تأخیر',m.rtt.toFixed(1)+' ms'],['نوسان تأخیر',m.jitter.toFixed(1)+' ms'],
      ['افت بسته',(m.lost*12.5)+'%'],['دانلود',m.mbps?m.mbps.toFixed(1)+' Mbps':'—']];
    find('results').replaceChildren(...values.map(([label,value])=>{
      const item=document.createElement('div'),b=document.createElement('bdi');
      b.textContent=value;
      item.append(label,b);
      return item;
    }));
  }
}
function renderServers() {
  const list=$('serverList');
  for(const el of Array.from(list.children)){
    if(!state.servers.some(s=>'server-'+s.id===el.id))el.remove();
  }
  for(const s of state.servers){
    let el=$('server-'+s.id);
    if(!el){
      el=$('serverRow').content.firstElementChild.cloneNode(true);
      el.id='server-'+s.id;
      list.append(el);
    }
    const get=cls=>el.querySelector('.'+cls);
    get('name').textContent=s.name;
    const host=s.host.includes(':')?'['+s.host+']':s.host;
    get('endpoint').textContent=s.user+'@'+host+':'+s.sshPort;
    get('count').textContent=fa(s.count)+' تونل';
    get('status').textContent=s.ready?'آمادهٔ ساخت تونل':s.fingerprint?'ثبت‌شده':'نیاز به تأیید';
    get('status').classList.toggle('online',!!s.fingerprint);
    get('configure').textContent=s.fingerprint?'ویرایش':'تأیید سرور';
    get('configure').onclick=()=>openServer(s);
    visible(get('credentials'),!!s.fingerprint);
    get('credentials').onclick=()=>openCredentials(s);
    get('savedSSH').textContent=s.saved?'رمز SSH ذخیره شده است':'';
    visible(get('savedSSH'),s.saved);
    visible(get('createFor'),!!s.fingerprint);
    get('createFor').onclick=()=>{switchTab('tunnels');openTunnel(s.id);};
    visible(get('delete'),!s.count);
    get('delete').onclick=()=>askRemove('server-remove',s);
  }
}
function switchTab(next) {
  tab=next;
  setError('notice');
  render();
}
$('serversTab').onclick=$('goServers').onclick=()=>switchTab('servers');
$('tunnelsTab').onclick=()=>switchTab('tunnels');
$('homeTab').onclick=()=>switchTab('home');
$('testsTab').onclick=()=>switchTab('tests');

function render() {
  if (!state) return;
  const {ip,links,role,version,servers}=state;
  tab ||= 'home';
  const serverPage=tab==='servers';
  const tunnelPage=tab==='tunnels';
  const management=serverPage || tunnelPage;
  const available=servers.some(s=>s.fingerprint);
  for(const key of ['home','servers','tunnels','tests'])$(key+'Tab').setAttribute('aria-pressed',String(tab===key));
  $('serverCount').textContent=fa(servers.length);
  $('linkCount').textContent=fa(links.length);
  $('pageTitle').textContent={home:'مصرف ترافیک',servers:'مدیریت سرورها',tunnels:'مدیریت تونل‌ها',tests:'تست روش‌های اتصال'}[tab];
  visible($('open'),management);
  $('actionText').textContent=serverPage?'افزودن سرور':'ساخت تونل';
  $('open').disabled=!serverPage && !available;
  $('listTitle').textContent=serverPage?'سرورهای ثبت‌شده':'تونل‌های من';
  $('emptyTitle').textContent=serverPage?'هنوز سروری ثبت نکرده‌اید':'هنوز تونلی نساخته‌اید';
  $('footnote').textContent=serverPage?'هر سرور می‌تواند چند تونل داشته باشد.':'آمار ترافیک از آخرین راه‌اندازی هر تونل';
  visible($('serverList'),serverPage);
  visible($('overview'),tunnelPage);
  visible($('links'),tunnelPage);
  visible($('listHeader'),management);
  visible($('home'),tab==='home');
  visible($('comparison'),tab==='tests');
  visible($('goServers'),tunnelPage && !available);
  if(tab==='home' || tab==='tests')refreshDashboard();
  if(!management)$('footnote').textContent='';
  renderServers();
  const iran=role==='iran';
  $('role').textContent='سرور '+(iran?'ایران':'خارج');
  $('ip').textContent=ip;
  $('version').textContent='Erfan Tunnel '+version;
  $('active').textContent=fa(links.filter(connected).length)+' از '+fa(links.length);
  $('rx').textContent=size(links.reduce((n,l)=>n+l.received,0));
  $('tx').textContent=size(links.reduce((n,l)=>n+l.sent,0));
  $('emptyText').textContent=serverPage ? 'سرور '+(iran?'خارج':'ایران')+' را با IP و مشخصات SSH ثبت کنید.' :
    available?'برای ساخت تونل، یکی از سرورهای ثبت‌شده را انتخاب کنید.':'ابتدا در بخش سرورها یک سرور ثبت یا تأیید کنید.';
  visible($('empty'),management && (serverPage?!servers.length:!links.length));
  for(const el of Array.from($('links').children)){
    if (!links.some(l=>'link-'+l.id===el.id)) el.remove();
  }
  links.forEach(renderLink);
  visible($('login'),false);
  visible($('dash'),true);
}
async function refresh() {
  if(refreshing) { await refreshing; return refresh(); }
  let finish;
  refreshing=new Promise(resolve=>{finish=resolve;});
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
  } finally {refreshing=false;finish();}
}
async function testLink(id) {
  running=id;
  metrics.delete(id);
  render();
  try { metrics.set(id,await api('test',{id})); }
  catch(err){ metrics.set(id,{error:err.message}); }
  finally { running=null; render(); await refresh(); }
}
async function toggleTunnel(id) {
  const l=state.links.find(link=>link.id===id);
  if(!(isTCP(l)||isLocal(l)) || toggling) return;
  toggling=id;
  setError('notice');
  render();
  try {
    await api(isLocal(l)?'local-enabled':isTLS(l)?'tls-forward-enabled':'ssh-forward-enabled',{id,enabled:!l.enabled});
    await refresh();
  } catch(err) { if(state)setError('notice',err.message); }
  finally { toggling=null; render(); }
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
$('open').onclick=()=>tab==='servers'?openServer():openTunnel();
document.querySelectorAll('.close').forEach(btn=>{btn.onclick=()=>btn.closest('dialog').close();});

function serverStep(verify) {
  visible($('address'),!verify);
  visible($('verify'),verify);
  visible($('back'),verify);
  $('address').disabled=verify;
  $('verify').disabled=!verify;
  ssh.secret.value='';
  ssh.confirm.checked=false;
  $('next').textContent=verify?'تأیید و ثبت سرور':'بررسی هویت سرور';
  $('serverDialog').scrollTop=0;
  setError('addError');
}
function openServer(server=null) {
  serverEdit=server;
  serverForm.reset();
  ssh.remember.checked=!!server?.saved;
  $('addTitle').textContent=server?(server.fingerprint?'ویرایش سرور':'تأیید سرور'):'افزودن سرور '+(state.role==='iran'?'خارج':'ایران');
  ssh.host.readOnly=!!server;
  if(server){
    ssh.name.value=server.name;
    ssh.host.value=server.host;
    ssh.user.value=server.user;
    ssh.sshPort.value=server.sshPort;
  }
  serverStep(false);
  $('serverDialog').showModal();
}
$('back').onclick=()=>serverStep(false);
$('serverDialog').onclose=()=>{serverForm.reset();pending=null;serverEdit=null;};
$('serverDialog').oncancel=e=>{if($('next').disabled)e.preventDefault();};
serverForm.onsubmit=async e=>{
  e.preventDefault();
  const verify=!$('verify').hidden;
  const btn=$('next'),close=serverForm.querySelector('.close');
  btn.disabled=close.disabled=$('back').disabled=true;
  setError('addError');
  btn.textContent=verify?'در حال آماده‌سازی سرور…':'در حال بررسی…';
  try {
    if(!verify){
      pending={id:serverEdit?.id,name:ssh.name.value.trim(),host:ssh.host.value.trim(),user:ssh.user.value.trim(),sshPort:+ssh.sshPort.value};
      const {fingerprint}=await api('fingerprint',pending);
      pending.fingerprint=fingerprint;
      $('fingerprint').textContent=fingerprint;
      $('remoteHost').textContent=pending.user+' @ '+displayIP(pending.host);
      serverStep(true);
    }else{
      const task=api('server-save',{...pending,password:ssh.secret.value,remember:ssh.remember.checked});
      ssh.secret.value='';
      await task;
      $('serverDialog').close();
      await refresh();
    }
  }catch(err){
    setError('addError',err.message);
    btn.textContent=verify?'تأیید و ثبت سرور':'بررسی هویت سرور';
  }finally{btn.disabled=close.disabled=$('back').disabled=false;}
};

function openCredentials(server){
  credentialServer=server;
  credentialForm.reset();
  setError('credentialError');
  $('credentialHost').textContent=server.user+'@'+displayIP(server.host)+' · '+server.sshPort;
  visible($('forgetSSH'),server.saved);
  $('credentialDialog').showModal();
  credentialForm.elements.secret.focus();
}
$('credentialDialog').onclose=()=>{credentialForm.reset();credentialServer=null;};
$('credentialDialog').oncancel=e=>{if(credentialForm.querySelector('.primary').disabled)e.preventDefault();};
async function changeCredential(forget){
  const buttons=credentialForm.querySelectorAll('button');
  buttons.forEach(b=>b.disabled=true);
  setError('credentialError');
  const body={id:credentialServer.id};
  if(!forget)body.password=credentialForm.elements.secret.value;
  credentialForm.elements.secret.value='';
  try{
    await api(forget?'ssh-forget':'ssh-remember',body);
    $('credentialDialog').close();
    await refresh();
  }catch(err){
    setError('credentialError',err.message);
  }finally{buttons.forEach(b=>b.disabled=false);}
}
credentialForm.onsubmit=e=>{e.preventDefault();changeCredential(false);};
$('forgetSSH').onclick=()=>changeCredential(true);

function passwordBox(show){
  visible($('loginNeeded'),show);
  fields.password.value='';
  fields.password.required=show;
  fields.password.disabled=!show;
}
function destinationChanged() {
  const s=findServer(fields.serverId.value);
  for(const kind of Object.keys(streamKinds)){
    const option=fields.kind.querySelector('[value="'+kind+'"]');
    option.disabled=state.role!=='iran' || !s || (kind==='tls-ipv6' && !s.host.includes(':')) || (kind==='tls-ipv4' && s.host.includes(':'));
  }
  const localOK=state.role==='iran' && !state.ip.includes(':') && s && !s.host.includes(':');
  for(const kind of Object.keys(localKinds))fields.kind.querySelector('[value="'+kind+'"]').disabled=!localOK;
  if(fields.kind.selectedOptions[0]?.disabled)fields.kind.value='wireguard';
  const localEdit=editing && state.role==='iran';
  passwordBox(!localEdit && s && !s.ready);
  setError('tunnelError');
  suggestPort();
}
function suggestPort(){
  const tls=Object.hasOwn(streamKinds,fields.kind.value);
  const local=Object.hasOwn(localKinds,fields.kind.value);
  const reverse=fields.kind.value.endsWith('-reverse');
  const receiver=reverse?'iran':'abroad';
  $('wireHint').textContent=local?'آدرس داخلی و MTU خودکار تعیین می‌شوند. ترافیک این روش رمزگذاری نمی‌شود.':
    tls?'پورت TCP تونل باید روی سرور '+(reverse?'ایران':'خارج')+' در دسترس باشد.'+(['tcp','ws','http-connect'].includes(fields.kind.value)?' داده‌ها رمزگذاری نمی‌شوند.':''):
    'پورت UDP تونل را روی سرور '+(reverse?'ایران':'خارج')+' برای IP طرف مقابل باز کنید.';
  $('tunnelPortLabel').textContent=tls?'پورت TCP تونل':'پورت UDP تونل';
  visible($('portLabel'),!local);
  fields.port.disabled=local;
  visible($('mtuLabel'),!tls && !local);
  fields.mtu.disabled=tls || local;
  const tcp=tls || isTCP(editing);
  fields.protocol.disabled=tcp;
  if(tcp && !editing)fields.protocol.value='tcp';
  $('forwardHint').textContent=tcp ?
    'هر پورت TCP روی IPv4 ایران به همان پورت روی سرور خارج وصل می‌شود. می‌توانید پورت‌ها را با ویرگول جدا کنید.' :
    'هر پورت روی همهٔ آدرس‌های ایران به همان پورت در IP داخلی خارج وصل می‌شود. برای غیرفعال کردن فوروارد، فهرست را خالی بگذارید.';
  let port=tls?25183:51820;
  const used=state.links.filter(l=>(tls?isTLS(l) && l.kind.endsWith('-reverse')===reverse:l.kind===fields.kind.value) &&
    (receiver===state.role || l.serverId===fields.serverId.value));
  while(used.some(l=>l.port===port) && port<65535)port++;
  fields.port.value=port;
}
fields.serverId.onchange=destinationChanged;
fields.kind.onchange=suggestPort;
function openTunnel(serverId='',link=null){
  const options=state.servers.filter(s=>s.fingerprint);
  if(link && state.role==='abroad' && !findServer(serverId)?.fingerprint){
    switchTab('servers');
    setError('notice','برای تغییر پورت‌ها، ابتدا سرور ایران را تأیید کنید.');
    return;
  }
  editing=link;
  tunnelForm.reset();
  const title=link?'ویرایش تونل':'ساخت تونل';
  $('tunnelTitle').textContent=title;
  $('saveTunnel').textContent=link?'ذخیرهٔ تغییرات':title;
  visible($('tunnelSetup'),!link);
  $('tunnelSetup').disabled=!!link;
  visible($('editHint'),!!link);
  visible($('editName'),!!link);
  fields.editedName.disabled=!link;
  fields.serverId.replaceChildren(new Option('انتخاب سرور…',''),...options.map(s=>new Option(s.name===s.host?displayIP(s.host):s.name+' · '+displayIP(s.host),s.id)));
  fields.serverId.value=serverId || (options.length===1 ? options[0].id : '');
  if(link){
    $('editHint').textContent=displayIP(link.host);
    fields.editedName.value=link.name || link.host;
    fields.ports.value=(link.ports || '').split(',').join(', ');
    fields.protocol.value=link.protocol || 'tcp';
  }
  countPorts();
  destinationChanged();
  $('tunnelDialog').showModal();
}
$('tunnelDialog').onclose=()=>{editing=null;tunnelForm.reset();};
$('tunnelDialog').oncancel=e=>{if($('saveTunnel').disabled)e.preventDefault();};
tunnelForm.onsubmit=async e=>{
  e.preventDefault();
  const btn=$('saveTunnel'),close=tunnelForm.querySelector('.close');
  const spec={ports:portValues().join(','),protocol:fields.protocol.value,password:fields.password.value};
  fields.password.value='';
  const body=editing?{id:editing.id,name:fields.editedName.value.trim(),...spec}:{serverId:fields.serverId.value,name:fields.name.value.trim(),
    kind:fields.kind.value,port:+fields.port.value,mtu:+fields.mtu.value,...spec};
  btn.disabled=close.disabled=true;
  const label=btn.textContent;
  btn.textContent=editing?'در حال ذخیره…':'در حال ساخت تونل…';
  setError('tunnelError');
  try{
    await api(editing?'ports':'tunnels',body);
    $('tunnelDialog').close();
    await refresh();
  }catch(err){
    if(!state)return;
    if(err.needLogin || (!editing || state.role==='abroad') && fields.password.disabled){
      await refresh();
      if(state && (err.needLogin || !findServer(fields.serverId.value)?.ready))passwordBox(true);
    }
    setError('tunnelError',err.message);
    $('tunnelDialog').scrollTop=$('tunnelDialog').scrollHeight;
  }finally{btn.disabled=close.disabled=false;btn.textContent=label;}
};
function askRemove(op,item){
  selected={op,id:item.id};
  const server=op==='server-remove';
  $('removeTitle').textContent=server?'حذف سرور از فهرست':'حذف تونل از این سرور';
  $('removeMessage').textContent=server?'مشخصات «'+item.name+'» از این پنل پاک می‌شود. سرویس روی سرور مقابل باقی می‌ماند.':
    'ارتباط تونل قطع خواهد شد. برای حذف تنظیمات سمت مقابل، این دستور را روی همان سرور اجرا کنید.';
  visible($('removeCommand'),!server);
  $('removeCommand').textContent=server?'':'sudo erfan-tunnel remove '+item.id;
  $('remove').querySelector('.danger').textContent=server?'حذف از فهرست':'حذف از این سرور';
  $('removeDialog').showModal();
}
$('remove').onsubmit=async e=>{
  e.preventDefault();
  $('removeDialog').close();
  setError('notice');
  try{await api(selected.op,{id:selected.id});metrics.delete(selected.id);await refresh();}
  catch(err){setError('notice',err.message);}
};
document.addEventListener('DOMContentLoaded',refresh,{once:true});
setInterval(()=>{if(state && !document.hidden && !refreshing)refresh();},6000);
