'use strict';
let servicesSnapshot=null,servicesState=null,servicesDirty=false,servicesBusy=false,servicesEdit=0;
const serviceSplit=s=>String(s||'').split(/[\s,]+/).filter(Boolean);
function servicesMark(){servicesDirty=true;if(typeof renderFeedConsumers==="function")renderFeedConsumers();servicesEdit++;$('services-dirty').textContent='Есть несохранённые изменения сервисов';$('services-preview').hidden=true;servicesButtons();}
function servicesButtons(){
 $('services-save').disabled = servicesBusy || !servicesSnapshot || !servicesDirty;
  $('services-apply').disabled = servicesBusy || servicesDirty || !canApplyRevision(servicesSnapshot, servicesState);
 $('services-confirm').disabled=servicesBusy||servicesState?.pending?.kind!=='services'||servicesState?.pending?.status!=='pending';
 $('services-rollback').disabled=servicesBusy||servicesState?.pending?.kind!=='services';
}
function servicesCount(){const p=servicesState?.pending;if(!p)return;const left=Math.max(0,Math.ceil((Date.parse(p.deadline)-Date.now())/1000));$('services-countdown').textContent=`До автоматического отката: ${left} сек.`;if(!left)$('services-confirm').disabled=true;}
async function servicesPoll(){if(!isAdmin()||$('app').hidden)return;try{
 servicesState=await api('/services/state');const s=servicesState;
 $('services-state').textContent=s.enabled?revisionLabel(servicesSnapshot?.revision,s):'Сервисы на агенте отключены. Доступен черновик и локальная проверка.';
 $('services-runtime').textContent=s.enabled?`DNS: ${s.runtime.dns_running?'работает':'выключен'} · DHCP: ${s.runtime.dhcp_running} пулов${s.runtime.error?' · Ошибка: '+s.runtime.error:''}`:'Для запуска нужен Linux-агент с -enable-services.';
 $('services-pending').hidden=!s.pending;const own=s.pending?.kind==='services';$('services-confirm').hidden=!own;$('services-rollback').hidden=!own;
 if(s.pending)$('services-pending-text').textContent=`${own?'Изменение DNS/DHCP':s.pending.kind==='wireguard'?'Изменение VPN — откройте WireGuard':s.pending.kind==='network'?'Изменение сети — откройте интерфейсы':'Изменение firewall — откройте межсетевой экран'} · ${changeLabels[s.pending.status]||s.pending.status}${s.pending.error?' · '+s.pending.error:''}`;
 }catch(e){servicesState=null;$('services-state').textContent=e.message+'. Таймер отката продолжает работать в агенте.';}
 if(typeof renderFeedConsumers==="function")renderFeedConsumers();
 servicesButtons();servicesCount();updateSetupProgress();
}
function serviceCapture(){if(!servicesSnapshot)return;const c=servicesSnapshot.config,d=new FormData($('dns-form')),h=new FormData($('dhcp-form'));
 Object.assign(c.dns,{enabled:d.has('enabled'),interface:d.get('interface').trim(),address:d.get('address').trim(),port:Number(d.get('port')),mode:d.get('mode'),cache_size:Number(d.get('cache_size')),upstreams:serviceSplit(d.get('upstreams')),allowed_clients:serviceSplit(d.get('allowed_clients')),dnssec:d.has('dnssec')});
 Object.assign(c.dhcp,{enabled:h.has('enabled'),port:Number(h.get('port')),lease_seconds:Number(h.get('lease_seconds'))});
}
function servicesRender(){dnsBlocks.load(servicesSnapshot);if(typeof renderFeedConsumers==="function")renderFeedConsumers();if(!servicesSnapshot)return;const c=servicesSnapshot.config;
 for(const[id,o]of [['dns-form',c.dns],['dhcp-form',c.dhcp]]){const f=$(id);for(const[k,v]of Object.entries(o)){const input=f.elements[k];if(!input)continue;if(input.type==='checkbox')input.checked=!!v;else input.value=Array.isArray(v)?v.join('\n'):v;}}
 routingUI.dns();
 const zones = (c.dns.zones || []).map(zone => {
   const edit = () => {
     const f = $('dns-zone-form');
     f.elements.name.value = zone.name;
     f.elements.records.value = zone.records.join('\n');
     showEditor('dns-zone-form');
   };
   const remove = () => {
     c.dns.zones = c.dns.zones.filter(item => item !== zone);
     servicesMark();
     servicesRender();
   };
   return [zone.name,String(zone.records.length),editActions(zone.name,edit,remove)];
 });
 policyTable('dns-zones',['Домен','Записей','Действия'],zones,'Локальных зон пока нет.');
 const pools = (c.dhcp.pools || []).map(pool => {
   const edit = () => {
     const f = $('dhcp-pool-form');
     f.reset();
     for (const [k,v] of Object.entries(pool)) {
       if (!f.elements[k]) continue;
       f.elements[k].value = k === 'reservations' ?
         (v || []).map(r => [r.mac,r.ip,r.hostname].filter(Boolean).join(' ')).join('\n') :
         Array.isArray(v) ? v.join(', ') : v;
     }
     showEditor('dhcp-pool-form');
   };
   const remove = () => {
     c.dhcp.pools = c.dhcp.pools.filter(item => item !== pool);
     servicesMark();
     servicesRender();
   };
   return [pool.name,pool.interface,pool.network,pool.start + ' – ' + pool.end,
     pool.gateway || '—',String(pool.reservations?.length || 0),editActions(pool.name,edit,remove)];
 });
 policyTable('dhcp-pools',['Пул','Интерфейс','Подсеть','Диапазон','Шлюз','Резервации','Действия'],pools,'Пулы DHCP пока не добавлены.');
}
async function refreshServices(){if(!servicesDirty){servicesSnapshot=await api('/services/config');servicesRender();}await servicesPoll();}
for(const id of ['dns-form','dhcp-form']){$(id).addEventListener('input',()=>{serviceCapture();servicesMark();});$(id).addEventListener('submit',e=>{e.preventDefault();$('services-save').click();});}
$('dns-zone-form').addEventListener('submit',e=>{e.preventDefault();if(!servicesSnapshot)return;const f=new FormData(e.target),zone={name:f.get('name').trim().toLowerCase().replace(/\.?$/,'.'),records:f.get('records').split('\n').map(x=>x.trim()).filter(Boolean)},c=servicesSnapshot.config.dns;const i=c.zones.findIndex(x=>x.name.toLowerCase().replace(/\.?$/,'.')===zone.name);if(i<0)c.zones.push(zone);else c.zones[i]=zone;servicesMark();servicesRender();finishEditor(e.target);e.target.reset();});
$('dhcp-pool-form').addEventListener('submit',e=>{e.preventDefault();if(!servicesSnapshot)return;const f=new FormData(e.target),p={id:f.get('id')||crypto.randomUUID()};for(const k of ['name','interface','address','network','start','end','gateway','domain'])p[k]=f.get(k).trim();p.dns=serviceSplit(f.get('dns'));p.reservations=[];for(const line of f.get('reservations').split('\n').filter(x=>x.trim())){const parts=line.trim().split(/\s+/);if(parts.length<2||parts.length>3){message('Резервация: MAC IP имя, по одной строке.');return;}p.reservations.push({mac:parts[0],ip:parts[1],hostname:parts[2]||''});}const c=servicesSnapshot.config.dhcp,i=c.pools.findIndex(x=>x.id===p.id);if(i<0)c.pools.push(p);else c.pools[i]=p;servicesMark();servicesRender();finishEditor(e.target);e.target.reset();});
$('pool-reset').addEventListener('click',()=>$('dhcp-pool-form').reset());
$('services-save').addEventListener('click',async()=>{if(servicesBusy||!servicesSnapshot)return;serviceCapture();servicesBusy=true;servicesButtons();const controls=[...$('page-services').querySelectorAll('input,button,textarea,select')].map(el=>[el,el.disabled]);for(const[el]of controls)el.disabled=true;
 try{servicesSnapshot=await api('/services/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(servicesSnapshot.revision))},body:JSON.stringify(dnsBlocks.payload())});servicesDirty=false;$('services-dirty').textContent='Нет несохранённых изменений';servicesRender();message('Черновик сервисов сохранён. Для запуска проверьте и примените его.');}catch(e){message(e.message, true);}finally{for(const[el,disabled]of controls)if(el.isConnected)el.disabled=disabled;servicesBusy=false;servicesButtons();dnsBlocks.render();}});
$('services-plan').addEventListener('click',async()=>{if(!servicesSnapshot)return;serviceCapture();const version=servicesEdit;try{const p=await api('/services/plan',{method:'POST',body:JSON.stringify(dnsBlocks.payload())});if(version!==servicesEdit)return;$('services-preview').textContent=[...p.actions,...p.warnings].join('\n');$('services-preview').hidden=false;}catch(e){message(e.message, true);}});
$('services-apply').addEventListener('click',async()=>{if(servicesDirty||servicesBusy||!servicesSnapshot)return;const timeout=Number($('services-timeout').value);if(!Number.isInteger(timeout)||timeout<30||timeout>600){message('Срок подтверждения должен быть 30–600 секунд.');return;}servicesBusy=true;servicesButtons();try{await api('/services/apply',{method:'POST',body:JSON.stringify({id:crypto.randomUUID(),revision:servicesSnapshot.revision,timeout_seconds:timeout})});message('Сервисы применены временно. Проверьте DNS/DHCP с клиента и подтвердите.');}catch(e){message(e.message, true);}finally{servicesBusy=false;await servicesPoll();await pollChanges();await networkPoll();}});
for(const[id,action]of [['services-confirm','confirm'],['services-rollback','rollback']])$(id).addEventListener('click',async()=>{const p=servicesState?.pending;if(p?.kind!=='services'||servicesBusy)return;servicesBusy=true;servicesButtons();try{await api(`/services/changes/${encodeURIComponent(p.id)}/${action}`,{method:'POST',body:'{}'});message(action==='confirm'?'Настройки DNS/DHCP подтверждены.':'Предыдущие настройки DNS/DHCP восстановлены.');}catch(e){message(e.message, true);}finally{servicesBusy=false;await servicesPoll();await pollChanges();await networkPoll();}});
let observationRequest = 0;
$('services-observe').addEventListener('click',async () => {
  const request = ++observationRequest, account = currentAccount;
  const leases = location.hash === '#leases';
  const target = leases ? 'services-leases' : 'services-dns-logs';
  $(target).textContent = 'Загрузка…';
  try {
    const rows = await api(leases ? '/services/leases' : '/services/dns-logs');
    if (account !== currentAccount || request !== observationRequest) return;
    if (leases) {
      policyTable(target,['IP-адрес','MAC','Устройство','Состояние','Действует до'],
        (rows || []).map(l => [l.ip,l.mac,l.hostname || '—',l.state,new Date(l.expires_at).toLocaleString('ru-RU')]),'Активных аренд нет.');
    } else {
      policyTable(target,['Время','Клиент','Домен','Тип','Результат'],
        (rows || []).map(l => [l.time || '—',l.client,l.name,l.type,l.result]),'Запросов DNS пока нет.');
    }
  } catch (e) {
    if (account === currentAccount && request === observationRequest) $(target).textContent = e.message;
  }
});
function resetServices(){dnsBlocks.reset();servicesSnapshot=null;servicesState=null;servicesDirty=false;servicesBusy=false;$('services-dirty').textContent='Нет несохранённых изменений';}
setInterval(()=>{if(!servicesBusy)servicesPoll();},3000);setInterval(servicesCount,1000);
