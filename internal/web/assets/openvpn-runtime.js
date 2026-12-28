'use strict';
let ovpnRuntimeSnapshot=null,ovpnRuntimeState=null,ovpnRuntimeClients=[],ovpnRuntimeDirty=false,ovpnRuntimePolling=false;
function ovpnRuntimeMode(){const f=$('ovpn-runtime-form'),server=f.elements.mode.value==='server';$('ovpn-runtime-server').hidden=!server;$('ovpn-runtime-client').hidden=server;f.elements.bind_address.required=server;f.elements.remote.required=!server;f.elements.server_certificate_id.required=!server;ovpnRuntimeCertificateOptions();
 const site=f.elements.scenario.value==='site';
 const help=$('ovpn-site-guide');
 help.hidden=!site;
 f.elements.routes.required=site&&!server;
 f.elements.address.placeholder=server?'10.80.0.1/24':'10.80.0.2/24';
 help.textContent=server
   ? 'Пример для сервера. TUN 10.80.0.1/24, адрес филиала 10.80.0.2. Укажите сеть филиала 192.168.20.0/24 и нажмите «Добавить допуск клиента».'
   : 'Пример для филиала. TUN 10.80.0.2/24, удалённая сеть 192.168.10.0/24. На сервере привяжите локальную сеть филиала к сертификату этого клиента.';
}
function ovpnIsSite(i){
 return i.mode==='server'?i.clients?.some(c=>c.networks?.length):i.site_to_site===true;
}
for(const role of ['server','client']){
 $('ovpn-site-'+role).onclick=()=>{
   $('ovpn-runtime-form-site').click();
   const form=$('ovpn-runtime-form');
   if(!form.closest('dialog').open)return;
   form.elements.mode.value=role;
   ovpnRuntimeMode();
 };
}
$('ovpn-runtime-form').elements.scenario.onchange=ovpnRuntimeMode;
function ovpnRuntimeCertificateOptions(){
 const f=$('ovpn-runtime-form'),role=f.elements.mode.value==='server'?'server':'client';
 for(const[name,usage]of [['certificate_id',role],['server_certificate_id','server'],['add_client_certificate','client']]){const el=f.elements[name],old=el.value;el.replaceChildren();const empty=node('option','Выберите сертификат');empty.value='';el.append(empty);for(const c of ovpnCertificates.filter(c=>c.kind==='local'&&c.usage===usage&&(name!=='add_client_certificate'||!c.revoked_at&&Date.parse(c.not_after)>Date.now()))){const o=node('option',c.name+(c.revoked_at?' · отозван':Date.parse(c.not_after)<=Date.now()?' · истёк':''));o.value=c.id;el.append(o);}if([...el.options].some(x=>x.value===old))el.value=old;}
}
function ovpnRuntimeButtons(){
 const s=ovpnRuntimeState?.agent,p=s?.pending;
 $('ovpn-runtime-apply').disabled = ovpnBusy || ovpnRuntimeDirty || !canApplyRevision(ovpnRuntimeSnapshot, s);
 $('ovpn-runtime-confirm').disabled=ovpnBusy||p?.kind!=='openvpn'||p.status!=='pending'||Date.parse(p.deadline)<=Date.now();
 $('ovpn-runtime-rollback').disabled=ovpnBusy||p?.kind!=='openvpn';
 $('ovpn-runtime-plan').disabled=ovpnBusy||ovpnRuntimeDirty;
 $('ovpn-crl-sync').disabled=ovpnBusy||!s?.enabled;
}
function ovpnRuntimeMark(){ovpnRuntimeDirty=true;$('ovpn-runtime-dirty').textContent='Есть изменения в форме. Сохраните экземпляр или очистите форму перед применением.';ovpnRuntimeButtons();}
function ovpnRuntimeReset(){const f=$('ovpn-runtime-form');f.reset();f.elements.id.value='';ovpnRuntimeClients=[];ovpnRuntimeDirty=false;$('ovpn-runtime-dirty').textContent='';ovpnRuntimeMode();ovpnRuntimeRenderClients();ovpnRuntimeButtons();}
function ovpnRuntimeRenderClients(){const list=$('ovpn-runtime-clients');list.replaceChildren();for(const [index,p]of ovpnRuntimeClients.entries()){const row=node('div','','mt-2 flex gap-4 text-sm');row.append(node('span',`${[p.username, ovpnCertificates.find(c=>c.id===p.certificate_id)?.name || p.certificate_id, p.address,...(p.networks||[])].filter(Boolean).join(' · ')}`),ovpnAction('Убрать',()=>{ovpnRuntimeClients.splice(index,1);ovpnRuntimeMark();ovpnRuntimeRenderClients();}));list.append(row);}}
function ovpnRuntimeInstance(){const f=new FormData($('ovpn-runtime-form')),mode=f.get('mode'),auth=vpnMethod($('ovpn-runtime-form'));return{...(mode==='client'&&f.get('scenario')==='site'?{site_to_site:true}:{}),id:f.get('id')||ovpnID(),name:f.get('name').trim(),interface:f.get('interface').trim(),mode,auth:mode==='server'&&(auth.password||auth.totp||!auth.certificate)?auth:undefined,public_endpoint:mode==='server'?f.get('public_endpoint').trim():'',client_routes:mode==='server'?ovpnSplit(f.get('client_routes')):[],enabled:f.has('enabled'),certificate_id:f.get('certificate_id'),server_certificate_id:mode==='client'?f.get('server_certificate_id'):'',address:f.get('address').trim(),bind_address:mode==='server'?f.get('bind_address').trim():'',remote:mode==='client'?f.get('remote').trim():'',port:Number(f.get('port')),protocol:f.get('protocol'),routes:mode==='client'?ovpnSplit(f.get('routes')):[],clients:mode==='server'?structuredClone(ovpnRuntimeClients):[]};}
async function ovpnRuntimeSave(config){ovpnRuntimeSnapshot=await api('/openvpn/runtime/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(ovpnRuntimeSnapshot.revision))},body:JSON.stringify(config)});ovpnRuntimeRender();await ovpnRuntimePoll();}
let openVPNLogRequest = 0;
async function loadOpenVPNLog() {
  const request = ++openVPNLogRequest, account = currentAccount;
  const output = $('ovpn-runtime-logs'), id = $('ovpn-log-instance').value;
  output.hidden = false;
  output.textContent = id ? 'Загрузка…' : 'Нет экземпляров OpenVPN.';
  if (!id) return;
  try {
    const lines = await api('/openvpn/runtime/logs/' + encodeURIComponent(id));
    if (request === openVPNLogRequest && account === currentAccount) output.textContent = lines.join('\n') || 'Журнал пока пуст.';
  } catch (e) {
    if (request === openVPNLogRequest && account === currentAccount) output.textContent = e.message;
  }
}
$('ovpn-log-refresh').onclick = loadOpenVPNLog;
$('ovpn-log-instance').onchange = loadOpenVPNLog;
function ovpnRuntimeRender(){
 const select = $('ovpn-log-instance'), last = select.value;
 const instances = ovpnRuntimeSnapshot?.config.instances || [];
 if (instances.length !== select.options.length || instances.some((i,n) => select.options[n].value !== i.id || select.options[n].text !== i.name)) {
   select.replaceChildren(...instances.map(i => new Option(i.name,i.id)));
   if (instances.some(i => i.id === last)) select.value = last;
   if (location.hash === '#ovpnlog' && last !== select.value) void loadOpenVPNLog();
 }
 const sites = [];
 const rows = instances.map(i => {
   const runtime = ovpnRuntimeState?.agent.runtime?.find(x => x.id === i.id);
   const status = node('div',runtime?.blocked || (runtime?.ready ? 'Работает' :
     runtime?.running ? 'Подключение' : 'Остановлен'),runtime?.ready ? 'text-teal-800' : 'text-slate-600');
   if (runtime?.crl_number) status.append(node('small','CRL №' + runtime.crl_number));
   if (runtime?.state) {
     const info = node('details');
     info.append(node('summary','Подробнее'),node('pre',runtime.state,'whitespace-pre-wrap break-all text-xs'));
     status.append(info);
   }
   const edit = () => {
     const f = $('ovpn-runtime-form');
     f.reset();
     f.elements.mode.value = i.mode;
     f.elements.scenario.value = ovpnIsSite(i)?'site':'regular';
     setVPNMethod(f,i.auth);
     ovpnRuntimeMode();
     for (const [k,v] of Object.entries(i)) {
       const el = f.elements[k];
       if (!el) continue;
       if (el.type === 'checkbox') el.checked = v;
       else el.value = Array.isArray(v) ? v.join('\n') : v;
     }
     ovpnRuntimeClients = structuredClone(i.clients || []);
     ovpnRuntimeRenderClients();
     ovpnRuntimeMark();
     showEditor('ovpn-runtime-form');
   };
   const actions = editActions(i.name,edit,() => ovpnRun(async () => {
     const config = structuredClone(ovpnRuntimeSnapshot.config);
     config.instances = config.instances.filter(x => x.id !== i.id);
     await ovpnRuntimeSave(config);
     message('Экземпляр удалён из настроек. Для остановки примените конфигурацию.');
   }));
   actions.prepend(iconButton('log','Журнал · ' + i.name,() => {
     $('ovpn-log-instance').value = i.id;
     location.hash = 'ovpnlog';
   }));
   const name = node('span',i.name);
   if (!i.enabled) name.append(node('small','Выключен в настройках'));
   const site=ovpnIsSite(i),role=i.mode==='server'?'Сервер':'Клиент';
   if(site){
     const peers=i.mode==='server'?i.clients.filter(c=>c.networks?.length):[{address:i.remote,networks:i.routes}];
     for(const peer of peers)sites.push([i.name,role,i.address,peer.address,peer.networks.join(', '),i.enabled?status.textContent:'Выключен',iconButton('edit','Изменить · '+i.name,edit)]);
   }
   return [name,role+(site?' · Site-to-Site':''),i.interface,i.address,
     i.protocol.toUpperCase() + ' ' + (i.mode === 'server' ? i.bind_address : i.remote) + ':' + i.port,status,actions];
 });
 policyTable('ovpn-sites',['Имя','Роль','TUN','Удалённый шлюз','Удалённые сети','Состояние','Действия'],sites,
   'Связей между площадками пока нет. Создайте сервер или клиент выше.');
 policyTable('ovpn-runtime-instances',['Имя','Режим','Интерфейс','Сеть','Подключение','Состояние','Действия'],rows,
   'Экземпляров пока нет. Добавьте сервер или клиент.');
 ovpnRuntimeButtons();
 const sessions = [];
 for (const instance of ovpnRuntimeState?.agent.active?.instances || []) {
   if (instance.mode !== 'server') continue;
   const runtime = ovpnRuntimeState.agent.runtime?.find(item => item.id === instance.id);
   for (const client of runtime?.sessions || []) {
     if (!client || typeof client !== 'object') continue;
     const user = client.username || client.name;
     const control = Number.isInteger(client.client_id) && user && !runtime.sessions_error ?
       vpnDisconnectButton('openvpn',instance.id,client.client_id,user,ovpnRuntimePoll) : '—';
     sessions.push([user || '—',instance.name,client.address,client.remote,
       dataUnits.bytes(client.rx_bytes, client.tx_bytes),control]);
   }
 }
 policyTable('ovpn-runtime-sessions',['Пользователь','Сервер','Адрес VPN','Удалённый узел','Трафик ↓ / ↑','Действия'],sessions,
   'Нет активных клиентских подключений.');
}
async function ovpnRuntimePoll(){
 if(!isAdmin()||$('app').hidden||ovpnRuntimePolling)return;ovpnRuntimePolling=true;try{ovpnRuntimeState=await api('/openvpn/runtime/state');const s=ovpnRuntimeState.agent,p=s.pending,crl=ovpnRuntimeState.crl_sync || {};$('ovpn-runtime-status').textContent=s.enabled?`${revisionLabel(ovpnRuntimeSnapshot?.revision,s)}${s.runtime_error?' Ошибка: '+s.runtime_error:''}`:s.runtime_error||'Применение отключено. Нужен Linux-агент с -enable-openvpn.';$('ovpn-runtime-crl-status').textContent=crl.error?`Доставка CRL ожидает повтора: ${crl.error}`:crl.last_success&&!crl.last_success.startsWith('0001')?`CRL синхронизирован: ${new Date(crl.last_success).toLocaleString()}`:'CRL будет синхронизирован после подключения агента.';$('ovpn-runtime-pending').hidden=!p;$('ovpn-runtime-pending-label').textContent=p?`${p.kind==='openvpn'?'Изменение OpenVPN':'Ожидает другое изменение: '+p.kind} · ${p.status}${p.error?' · '+p.error:''}`:'';ovpnRuntimeCount();ovpnRuntimeRender();}catch(e){$('ovpn-runtime-status').textContent=e.message;}finally{ovpnRuntimePolling=false;ovpnRuntimeButtons();}
}
function ovpnRuntimeCount(){const p=ovpnRuntimeState?.agent.pending;if(p)$('ovpn-runtime-timer').textContent=`До автоматического отката: ${Math.max(0,Math.ceil((Date.parse(p.deadline)-Date.now())/1000))} сек.`;ovpnRuntimeButtons();}
async function refreshOpenVPNRuntime(){if(!ovpnRuntimeDirty)ovpnRuntimeSnapshot=await api('/openvpn/runtime/config');ovpnRuntimeCertificateOptions();ovpnRuntimeRender();await ovpnRuntimePoll();}
$('ovpn-runtime-form').addEventListener('input',ovpnRuntimeMark);$('ovpn-runtime-form').elements.mode.addEventListener('change',ovpnRuntimeMode);
$('ovpn-runtime-add-client').addEventListener('click', () => {
  const form = $('ovpn-runtime-form');
  const auth = vpnMethod(form);
  const username = form.elements.add_client_username.value.trim();
  const certificate_id = auth.certificate ? form.elements.add_client_certificate.value : '';
  const address = form.elements.add_client_address.value.trim();
  if (!address || auth.certificate && !certificate_id || (auth.password || auth.totp) && !username) {
    message('Укажите адрес VPN и данные, требуемые выбранным методом входа.');
    return;
  }
  const networks=ovpnSplit(form.elements.add_client_networks.value);
  if(networks.length&&!certificate_id)return message('Для связи площадок нужен клиентский сертификат шлюза.');
  if(form.elements.scenario.value==='site'&&!networks.length&&!ovpnRuntimeClients.some(c=>c.networks?.length))return message('Укажите подсети за удалённым шлюзом.');
  ovpnRuntimeClients.push({username,certificate_id,address,...(networks.length?{networks}:{})});
  for (const field of ['add_client_username', 'add_client_certificate', 'add_client_address','add_client_networks']) form.elements[field].value = '';
  ovpnRuntimeMark();
  ovpnRuntimeRenderClients();
});
$('ovpn-runtime-form').addEventListener('submit',e=>{e.preventDefault();const instance=ovpnRuntimeInstance();
if(instance.mode==='server'&&e.target.elements.add_client_networks.value.trim())return message('Сначала нажмите «Добавить допуск клиента», чтобы сохранить сети за шлюзом.');
if(e.target.elements.scenario.value==='site'&&!(instance.mode==='server'?instance.clients.some(c=>c.networks?.length):instance.routes.length))return message('Для Site-to-Site добавьте удалённые сети.');
ovpnRun(async()=>{const config=structuredClone(ovpnRuntimeSnapshot.config),index=config.instances.findIndex(x=>x.id===instance.id);if(index<0)config.instances.push(instance);else config.instances[index]=instance;await ovpnRuntimeSave(config);finishEditor($('ovpn-runtime-form'));ovpnRuntimeReset();message('Черновик OpenVPN сохранён. Проверьте план и примените с подтверждением.');});});
$('ovpn-runtime-reset').addEventListener('click',ovpnRuntimeReset);
$('ovpn-runtime-plan').addEventListener('click',()=>ovpnRun(async()=>{const p=await api('/openvpn/runtime/plan',{method:'POST',body:JSON.stringify(ovpnRuntimeSnapshot.config)});$('ovpn-runtime-preview').textContent=[...p.actions,...p.warnings].join('\n');$('ovpn-runtime-preview').hidden=false;}));
$('ovpn-runtime-apply').addEventListener('click',()=>{const timeout=Number($('ovpn-runtime-timeout').value);if(!Number.isInteger(timeout)||timeout<30||timeout>600){message('Срок подтверждения: 30–600 секунд.');return;}ovpnRun(async()=>{try{await api('/openvpn/runtime/apply',{method:'POST',body:JSON.stringify({id:crypto.randomUUID(),revision:ovpnRuntimeSnapshot.revision,timeout_seconds:timeout})});message('OpenVPN применён временно. Проверьте LAN и туннели, затем подтвердите.');}finally{await ovpnRuntimePoll();await pollChanges();}});});
for(const[id,action]of [['ovpn-runtime-confirm','confirm'],['ovpn-runtime-rollback','rollback']])$(id).addEventListener('click',()=>ovpnRun(async()=>{const p=ovpnRuntimeState?.agent.pending;if(p?.kind!=='openvpn')return;try{await api(`/openvpn/runtime/changes/${encodeURIComponent(p.id)}/${action}`,{method:'POST',body:'{}'});message(action==='confirm'?'OpenVPN подтверждён.':'Предыдущие настройки OpenVPN восстановлены. Отзывы сертификатов сохранены.');}finally{await ovpnRuntimePoll();await pollChanges();}}));
$('ovpn-crl-sync').addEventListener('click',()=>ovpnRun(async()=>{await api('/openvpn/runtime/crl-sync',{method:'POST',body:'{}'});await ovpnRuntimePoll();message('CRL доставлен управляемому OpenVPN.');}));
function resetOpenVPNRuntime(){ovpnRuntimeSnapshot=null;ovpnRuntimeState=null;ovpnRuntimeReset();++openVPNLogRequest;$('ovpn-log-instance').replaceChildren();$('ovpn-runtime-logs').replaceChildren();$('ovpn-runtime-logs').hidden=true;}
setInterval(()=>{if(!ovpnBusy)ovpnRuntimePoll();},5000);setInterval(ovpnRuntimeCount,1000);
ovpnRuntimeMode();
