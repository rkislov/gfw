'use strict';
function policyConfig(){if(!snapshot)return null;const c=snapshot.config;for(const k of ['zones','address_groups','service_groups','nat'])c[k]??=[];return c;}
function objectName(list,id){return id?(list.find(x=>x.id===id)?.name||id):'Любая';}
function policyRuleAddresses(r){const c=policyConfig();const src=r.source_group?objectName(c.address_groups,r.source_group):(r.source||'Любой');const dst=r.destination_group?objectName(c.address_groups,r.destination_group):(r.destination||'Любой');return `${r.source_zone?objectName(c.zones,r.source_zone)+': ':''}${r.source_invert?'НЕ ':''}${src} → ${r.destination_zone?objectName(c.zones,r.destination_zone)+': ':''}${r.destination_invert?'НЕ ':''}${dst}`;}
function policyRuleService(r){const c=policyConfig();return r.service?objectName(c.service_groups,r.service):`${r.protocol.toUpperCase()}${r.destination_port?':'+r.destination_port:''}`;}
function splitValues(s){return String(s||'').split(/[\s,]+/).filter(Boolean);}
function updateSelect(el,values,empty){const selected=el.value;el.replaceChildren();const option=node('option',empty);option.value='';el.append(option);for(const x of values){const o=node('option',x.name);o.value=x.id;el.append(o);}el.value=values.some(x=>x.id===selected)?selected:'';}
function policyUses(id){const c=policyConfig(),names=[];for(const r of c.rules){if([r.source_zone,r.destination_zone,r.source_group,r.destination_group,r.service].includes(id))names.push(r.name);}for(const n of c.nat){if([n.source_zone,n.destination_zone].includes(id))names.push('NAT: '+n.name);}return names;}
function editForm(id,object){const f=$(id);for(const[k,v]of Object.entries(object)){const input=f.elements[k];if(!input)continue;if(input.type==='checkbox')input.checked=v;else input.value=Array.isArray(v)?v.join(', '):v;}f.elements.name.focus();}
function openObject(kind,object) {
  const form = $(kind+'-form');
  form.reset();
  form.elements.id.value = '';
  const label = document.querySelector('[data-new="'+kind+'"]').textContent;
  $(kind+'-title').textContent = object ? label.replace('Добавить','Изменить') : label;
  if (kind === 'nat') {
    const incoming = location.hash === '#redirect';
    for (const option of form.elements.type.options) {
      option.disabled = option.hidden = (option.value === 'dnat') !== incoming;
    }
    form.elements.type.value = incoming ? 'dnat' : 'masquerade';
  }
  $(kind+'-editor').showModal();
  if (object) {
    editForm(kind+'-form',object);
    if (kind === 'nat') {
      form.elements.destination_port.value = object.destination_port || '';
      form.elements.translated_port.value = object.translated_port || '';
    }
  }
  if (kind === 'address') addressSources.open(object);
  if (kind === 'nat') syncNATForm();
  form.elements.name.focus();
}
for (const add of document.querySelectorAll('[data-new]')) add.onclick = () => openObject(add.dataset.new);

function policyRows(target,items,describe,form,collection) {
  const rows = items.map(o => {
    const edit = () => openObject(form.split('-')[0],o);
    const name = node('button',o.name,'text-link');
    name.onclick = edit;
    const actions = node('div','','row-actions');
    actions.append(iconButton('edit','Изменить · '+o.name,edit),iconButton('delete','Удалить · '+o.name,() => {
      const used = policyUses(o.id);
      if (used.length) return message('Объект используется в правилах «'+used.join('», «')+'».');
      if (!confirm('Удалить «'+o.name+'» из черновика?')) return;
      const c = policyConfig();
      c[collection] = c[collection].filter(x => x.id !== o.id);
      markDirty();
      renderRules();
    }));
    return [name,describe(o),actions];
  });
  policyTable(target,['Название','Состав','Управление'],rows,'Объекты пока не добавлены.',collection==='zones'?null:{collection,items});
}
function renderPolicyObjects(){
 const c=policyConfig();if(!c)return;
 for(const add of document.querySelectorAll('[data-new]'))add.disabled=false;
 $('stateful').checked=!!c.stateful;
 policyRows('zones-list',c.zones,z=>`${z.kind.toUpperCase()} · ${z.interfaces?.join(', ')||'интерфейсы не назначены'}`,'zone-form','zones');
 systemObjects.render(c);
 policyRows('address-list',systemObjects.custom(c.address_groups),g => addressSources.summary(g),'address-form','address_groups');
 policyRows('service-list',systemObjects.custom(c.service_groups),g=>`${g.protocol==='tcp_udp'?'TCP и UDP':g.protocol.toUpperCase()} · ${g.ports.join(', ')}`,'service-form','service_groups');
 for(const el of document.querySelectorAll('[data-policy-zone]'))updateSelect(el,c.zones,el.required?'Выберите зону':'Любая зона');
 for(const el of document.querySelectorAll('[data-policy-address]'))systemObjects.select(el,c.address_groups,'Прямой IP/CIDR или любой',true);
 for(const el of document.querySelectorAll('[data-policy-service]'))systemObjects.select(el,c.service_groups,'Задать протокол и порт вручную',false);
 renderNAT();syncRuleForm();
}
let ruleInspectionState;
function inspectionSummary(profile) {
 if (!profile) return '';
 if (profile.signatures==='off' && profile.files==='off') return 'Без IPS';
 const labels={off:'выкл.',policy:'по сигнатурам',alert:'оповещение',drop:'блокировка',block:'блокировка'};
 return 'Suricata · '+labels[profile.signatures]+' / IOC · '+labels[profile.files];
}

function syncInspection(f,transport) {
 const fields=f.elements, mode=fields.inspection_mode.value;
 const transit=fields.chain.value==='forward' && fields.action.value==='accept';
 $('rule-inspection').hidden=!transit;
 $('inspection-options').hidden=mode!=='custom';
 $('https-options').hidden=mode!=='https';
 const tcp=['any','tcp','tcp_udp'].includes(transport);
 fields.inspection_files.disabled=!tcp;
 if (!tcp) fields.inspection_files.value='off';
 const note=$('inspection-note');
 const state=ruleInspectionState?.runtime;
 let message='';
 if (mode==='off') message='Трафик правила не отправляется в очередь IPS. Пассивное наблюдение IDS на интерфейсе сохраняется.';
 if (mode==='https') {
  if (fields.family.value==='any') message='При сохранении это правило будет ограничено IPv4.';
  else if (state && !state.running) message='Включите Suricata и подтвердите изменения.';
  else if (state && fields.https_files.value!=='off' && !state.file_ioc_snapshot) message='Подтвердите снимок файловых IOC в разделе «Правила и IOC».';
 }
 if (mode==='custom') {
  if (!tcp) message='Файловая проверка доступна для TCP.';
  else if (!state) message='Для применения нужен активный IPS. Готовность проверит агент перед применением.';
  else if (!state.running || !ruleInspectionState.ips_hooked) message='Включите IPS в настройках Suricata и подтвердите изменения.';
  else if (fields.inspection_files.value!=='off' && !state.file_ioc_snapshot) message='Выберите и примените снимок файловых IOC в разделе «Правила и IOC».';
  else message='Правило направляет трафик в IPS даже за пределами выбранных интерфейсов.';
  if (state?.running && ruleInspectionState.ips_hooked) message+=' При отказе очереди трафик '+(ruleInspectionState.failure_policy==='open'?'пропускается.':'блокируется.');
 }
 if (mode!=='inherit' && !snapshot?.config?.stateful) message='Включите отслеживание соединений в настройках МСЭ.';
 note.textContent=message;
 note.hidden=!message;
 return transit && mode!=='inherit';
}

$('rule-form').addEventListener('input',()=>{ $('rule-error').textContent=''; });

function readRuleAddresses(rule,form) {
 for(const side of ['source','destination']) {
  const key=side+'_invert';
  rule[side]=rule[side].trim();
  if (rule[side] && !rule[side].includes('/')) rule[side]+=rule[side].includes(':')?'/128':'/32';
  if (!form.elements[key].checked) {delete rule[key]; continue;}
  if (!rule[side] && !rule[side+'_group']) throw new Error('Для «НЕ» в поле «'+(side==='source'?'Откуда':'Куда')+'» выберите группу или укажите IP/CIDR.');
  if (rule[side].endsWith('/0')) throw new Error('Инверсия сети /0 исключает все адреса.');
  rule[key]=true;
 }
}

function readInspection(rule) {
 const {inspection_mode:mode,inspection_signatures:signatures,inspection_files:files}=rule;
 const https={signatures:rule.https_signatures,files:rule.https_files,bypass:(rule.https_bypass||'').trim().toLowerCase().split(/\s+/).filter(Boolean)};
 delete rule.https_signatures;
 delete rule.https_files;
 delete rule.https_bypass;
 delete rule.inspection_mode;
 delete rule.inspection_signatures;
 delete rule.inspection_files;
 if (rule.chain!=='forward' || rule.action!=='accept' || mode==='inherit') return;
 if (!snapshot.config.stateful) throw new Error('Включите отслеживание соединений для настройки проверки по правилу.');
 if (mode==='https') {
  const kind=id=>snapshot.config.zones.find(z=>z.id===id)?.kind;
  if (!['lan','vpn','dmz'].includes(kind(rule.source_zone)) || kind(rule.destination_zone)!=='wan') throw new Error('Выберите источник LAN, VPN или DMZ и назначение WAN.');
  if (rule.protocol!=='tcp' || rule.destination_port!==443 || rule.family==='ipv6') throw new Error('Для HTTPS выберите IPv4 и сервис HTTPS · 443.');
  if (https.signatures==='off' && https.files==='off') throw new Error('Выберите действие для сигнатур или файловых IOC.');
  if (https.bypass.length>128 || https.bypass.some(h=>! /^(\*\.)?([a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(h))) throw new Error('Укажите до 128 исключений вида example.org или *.example.org.');
  rule.family='ipv4';
  rule.https=https;
  return;
 }
 if (mode==='custom' && signatures==='off' && (!files || files==='off')) throw new Error('Выберите проверку сигнатур или файлов. Для отключения выберите «Без проверки IPS».');
 rule.inspection=mode==='off'?{signatures:'off',files:'off'}:{signatures,files:files||'off'};
}

function syncRuleForm(){
 const f=$('rule-form');if(!f.elements.service)return;
 for(const [group,direct]of [['source_group','source'],['destination_group','destination']]){f.elements[direct].disabled=!!f.elements[group].value;if(f.elements[group].value)f.elements[direct].value='';}
 const service=!!f.elements.service.value;f.elements.protocol.disabled=service;f.elements.destination_port.disabled=service || !['tcp','udp'].includes(f.elements.protocol.value);
 if(f.elements.destination_port.disabled)f.elements.destination_port.value='';if(service){f.elements.protocol.value='any';f.elements.destination_port.value='';}
 $('gateway-choice').hidden=f.elements.chain.value!=='forward'||f.elements.action.value!=='accept';
 f.elements.gateway.disabled=$('gateway-choice').hidden;
 f.elements.destination_zone.disabled=f.elements.chain.value==='input'||(!f.elements.gateway.disabled&&!!f.elements.gateway.value);if(f.elements.destination_zone.disabled)f.elements.destination_zone.value='';
 f.elements.source_zone.disabled=f.elements.chain.value==='output';if(f.elements.source_zone.disabled)f.elements.source_zone.value='';
 const transport = service ? systemObjects.protocol(f.elements.service.value) : f.elements.protocol.value;
 const inspected=syncInspection(f,transport);
 layer7.sync(transport);
 const allowed = (f.elements.gateway.disabled||!f.elements.gateway.value) && !$('l7-on').checked && !inspected && f.elements.chain.value === 'forward' && f.elements.action.value === 'accept' && ['tcp','udp','tcp_udp'].includes(transport);
 const fast = f.elements.flow_policy.querySelector('option[value="fast"]');
 fast.disabled = !allowed;
 if (!allowed && f.elements.flow_policy.value === 'fast') f.elements.flow_policy.value = 'normal';
 const mode=f.elements.log_mode;
 const normal=f.elements.flow_policy.value==='normal';
 const stateful=policyConfig()?.stateful && f.elements.action.value==='accept';
 for(const item of mode.options) item.disabled=!!item.value && (!normal || (item.value!=='off' && !stateful));
 if (mode.selectedOptions[0]?.disabled) mode.value='';
 mode.disabled=!normal;
 const note=!normal?'Для выбора режима укажите обычную обработку трафика.':!stateful?'Для учёта соединений нужны разрешающее правило и отслеживание состояний.':
   mode.value==='session'?'Агент связывает завершение с правилом по идентификатору conntrack.':'';
 $('log-mode-note').textContent=[note,'Режим влияет только на журнал правила. Проверки Suricata, счётчики и общий журнал conntrack работают отдельно.'].filter(Boolean).join(' ');
 syncRuleVisual();
}
for(const name of ['gateway','service','source_group','destination_group','chain','protocol','action','flow_policy','log_mode','inspection_mode','family','https_files','inspection_signatures','inspection_files'])$('rule-form').elements[name].addEventListener('change',syncRuleForm);
for (const button of document.querySelectorAll('[data-rule-chain]')) {
  const kind = button.dataset.ruleChain;
  button.title = directions[kind];
  button.setAttribute('aria-label',button.title);
  button.replaceChildren(directionIcon(kind));
}
function syncRuleVisual(){
 const f=$('rule-form');
 for(const button of document.querySelectorAll('[data-rule-chain]')){const active=button.dataset.ruleChain===f.elements.chain.value;button.setAttribute('aria-pressed',String(active));button.className=active?'rounded-lg border border-teal-700 bg-teal-50 px-3 py-2 text-sm font-medium text-teal-900':'rounded-lg border border-slate-200 px-3 py-2 text-sm text-slate-600 hover:bg-slate-50';}
 const selected={accept:'min-w-36 rounded-lg border border-teal-500 bg-teal-50 px-4 py-2 text-sm font-semibold text-teal-900 ring-1 ring-teal-300',drop:'min-w-36 rounded-lg border border-red-500 bg-red-50 px-4 py-2 text-sm font-semibold text-red-900 ring-1 ring-red-300',reject:'min-w-36 rounded-lg border border-amber-500 bg-amber-50 px-4 py-2 text-sm font-semibold text-amber-900 ring-1 ring-amber-300'};
 for(const button of document.querySelectorAll('[data-rule-action]')){const active=button.dataset.ruleAction===f.elements.action.value;button.setAttribute('aria-pressed',String(active));button.className=active?selected[button.dataset.ruleAction]:'min-w-36 rounded-lg border border-slate-200 px-4 py-2 text-sm text-slate-600 hover:bg-slate-50';}
}
for(const button of document.querySelectorAll('[data-rule-chain]'))button.addEventListener('click',()=>{$('rule-form').elements.chain.value=button.dataset.ruleChain;$('rule-form').elements.chain.dispatchEvent(new Event('change',{bubbles:true}));});
for(const button of document.querySelectorAll('[data-rule-action]'))button.addEventListener('click',()=>{$('rule-form').elements.action.value=button.dataset.ruleAction;$('rule-form').elements.action.dispatchEvent(new Event('change',{bubbles:true}));});
for(const button of document.querySelectorAll('[data-service-preset]'))button.addEventListener('click',()=>{
 const f=$('rule-form').elements;f.service.value='';
 const presets={any:['any',''],https:['tcp','443'],http:['tcp','80'],dns:['udp','53'],ssh:['tcp','22']};
 [f.protocol.value,f.destination_port.value]=presets[button.dataset.servicePreset];
 f.protocol.dispatchEvent(new Event('change',{bubbles:true}));
});
$('stateful').addEventListener('change',()=>{const c=policyConfig();if(c){c.stateful=$('stateful').checked;markDirty();renderRuleTable();}});
$('zone-presets').addEventListener('click',()=>{const c=policyConfig();if(!c)return;for(const kind of ['lan','wan','dmz','vpn'])if(!c.zones.some(x=>x.kind===kind))c.zones.push({id:crypto.randomUUID(),name:kind.toUpperCase(),kind,interfaces:[]});markDirty();renderRules();});
function savePolicyObject(form,collection,build){$(form).addEventListener('submit',e=>{e.preventDefault();const c=policyConfig();if(!c)return;const f=new FormData(e.target),o=build(f);if(!o)return;o.id=f.get('id')||crypto.randomUUID();o.name=f.get('name').trim();const i=c[collection].findIndex(x=>x.id===o.id);if(i<0)c[collection].push(o);else c[collection][i]=o;e.target.closest('dialog').close();e.target.reset();if(form==='nat-form')syncNATForm();markDirty();renderRules();});}
savePolicyObject('zone-form','zones',f=>({kind:f.get('kind'),interfaces:splitValues(f.get('interfaces'))}));
savePolicyObject('address-form','address_groups',addressSources.build);
savePolicyObject('service-form','service_groups',f=>({protocol:f.get('protocol'),ports:splitValues(f.get('ports'))}));
savePolicyObject('nat-form','nat',f=>{
 const type=f.get('type'),dnat=type==='dnat';
 return{type,enabled:f.has('enabled'),source_zone:f.get('source_zone'),destination_zone:f.get('destination_zone'),source:f.get('source').trim(),destination:f.get('destination').trim(),protocol:f.get('protocol'),destination_port:Number(f.get('destination_port')||0),translated_address:['dnat','snat'].includes(type)?f.get('translated_address').trim():'',translated_port:dnat?Number(f.get('translated_port')||0):0,allow_forward:dnat&&f.has('allow_forward'),hairpin:dnat&&f.has('hairpin')};
});
const natNames={masquerade:'Выход через интерфейс',snat:'Фиксированный SNAT',no_snat:'Без исходящего NAT',dnat:'Проброс порта'};
function renderNAT() {
  const c = policyConfig();
  const incoming = location.hash === '#redirect';
  const entries = c.nat.filter(n => (n.type === 'dnat') === incoming);
  const rows = entries.map((n,i) => {
    const actions = node('div','','row-actions');
    const move = offset => {
      const from = c.nat.indexOf(n), to = c.nat.indexOf(entries[i+offset]);
      [c.nat[from],c.nat[to]] = [c.nat[to],c.nat[from]];
      markDirty();
      renderRules();
    };
    const edit = () => openObject('nat',n);
    const name = node('button',n.name,'text-link');
    name.onclick = edit;
    const action = (icon,title,fn,disabled) => iconButton(icon,title+' · '+n.name,fn,disabled);
    actions.append(
      action('on',n.enabled?'Выключить':'Включить',() => { n.enabled=!n.enabled; markDirty(); renderRules(); }),
      action('edit','Изменить',edit),
      action('up','Выше',() => move(-1),i===0),
      action('down','Ниже',() => move(1),i===entries.length-1),
      ...(n.type !== 'no_snat' && canView('traffic') ? [
        action('log','Срабатывания NAT',() => { location.hash='traffic'; filterTraffic({direction:'nat',rule:'@nat-'+n.id}); })
      ] : []),
      action('delete','Удалить',() => {
        if (!confirm('Удалить «'+n.name+'» из черновика?')) return;
        c.nat.splice(c.nat.indexOf(n),1);
        markDirty();
        renderRules();
      })
    );
    const service = (n.protocol==='any'?'Любой':n.protocol.toUpperCase())+(n.destination_port?' / '+n.destination_port:'');
    const translated = node('span',n.translated_address ? n.translated_address+(incoming?':'+n.translated_port:'') : natNames[n.type]);
    if (incoming) translated.append(node('small',(n.allow_forward?'Транзит разрешён':'Без разрешения транзита')+(n.hairpin?' · Hairpin':'')));
    const zones = node('span','','nat-path');
    zones.append(objectName(c.zones,n.source_zone),incoming ? directionIcon('redirect') : '→',objectName(c.zones,n.destination_zone));
    return [n.enabled?'Включено':'Выключено',name,zones,
      n.source||'Любой',n.destination||'Любой',service,translated,actions];
  });
  policyTable('nat-list',['Статус','Название','Зоны','Источник','Назначение','Протокол / порт','Преобразование','Управление'],rows,'Нет правил NAT этого типа.',{collection:'nat',items:entries});
}
function syncNATForm(){const f=$('nat-form'),dnat=f.elements.type.value==='dnat',snat=f.elements.type.value==='snat';for(const k of ['translated_port','allow_forward','hairpin']){f.elements[k].disabled=!dnat;f.elements[k].closest("label").hidden=!dnat;}f.elements.translated_address.disabled=!dnat&&!snat;f.elements.translated_address.closest('label').hidden=!dnat&&!snat;if(dnat&&f.elements.protocol.value==='any')f.elements.protocol.value='tcp';}
$('nat-form').elements.type.addEventListener('change',syncNATForm);
$('nat-reset').addEventListener('click',()=>{$('nat-editor').close();});
syncNATForm();

const probeForm=$('policy-diagnose'),probeService=$('probe-service');
let probeRevision=0;
function syncProbe(event){
 const f=probeForm.elements;
 if(event?.target===probeService && probeService.value){
   [f.protocol.value,f.destination_port.value]=probeService.value.split(':');
 }else if(event?.target===f.protocol || event?.target===f.destination_port){
   probeService.value='';
 }
 f.incoming.disabled=f.direction.value==='output';
 f.outgoing.disabled=f.direction.value==='input';
 f.incoming.required=!f.incoming.disabled;
 f.outgoing.required=!f.outgoing.disabled;
 const ports=['tcp','udp'].includes(f.protocol.value);
 for(const field of [f.source_port,f.destination_port]){
   field.disabled=!ports;field.required=ports;field.min='1';
 }
 probeRevision++;
 $('policy-diagnosis').replaceChildren();
}
probeForm.addEventListener('input',syncProbe);
syncProbe();
probeForm.addEventListener('submit', async event => {
 event.preventDefault();
 if (!snapshot) return;
 const revision=++probeRevision;
 const button = event.submitter || probeForm.querySelector("button");
 button.disabled = true;
 const output = $('policy-diagnosis');
 output.replaceChildren();
 try {
  const packet = Object.fromEntries(new FormData(event.currentTarget));
  packet.source_port = Number(packet.source_port||0);
  packet.destination_port = Number(packet.destination_port||0);
  const scenario={application:$('probe-app').value.trim(),category:$('probe-category').value.trim(),host:$('probe-host').value.trim(),access_group:$('probe-group').value.trim()};
  const result = await api('/policy/diagnose', {method:'POST',body:JSON.stringify({config:snapshot.config,packet,scenario})});
  if(revision!==probeRevision)return;
  const actions = {accept:'Разрешено',drop:'Заблокировано',reject:'Отклонено',unknown:'Нужны дополнительные данные'};
  const stages=node('ol','','packet-path');
  for(const step of result.path||[]){
    const item=node('li','');
    item.dataset.state=step.state;
    const caption={runtime:'По трафику',model:'Модель',unknown:'Уточнить',drop:'Блокировка',reject:'Отказ',accept:'Разрешено',pass:'Далее'};
    item.append(node('small',caption[step.state]||''),node('strong',step.name),node('span',step.detail));
    stages.append(item);
  }
  output.append(node('strong',actions[result.action]+' · '+result.reason),
    node('p',packet.source+' → '+packet.destination+' · '+packet.protocol.toUpperCase()),stages);
  const notes=result.notes || [];
  for (const note of notes) output.append(node('p',note,'text-slate-600'));
 } catch(error) { if(revision===probeRevision)output.append(node('p',error.message,'text-red-700')); }
 finally { button.disabled=false; }
});

function readRuleSchedule(form) {
 const f=form.elements;
 if(!f.schedule_enabled.checked)return null;
 const minute=value=>Number(value.slice(0,2))*60+Number(value.slice(3));
 const start=minute(f.schedule_start.value),end=minute(f.schedule_end.value);
 const duration=Number(f.schedule_duration.value);
 const expires=duration?new Date(Math.floor(Date.now()/1000)*1000+duration*60000).toISOString():(f.schedule_expires.value?new Date(f.schedule_expires.value+'Z').toISOString():null);
 return {reset_states:f.schedule_reset_states.checked,timezone:f.schedule_timezone.value.trim(),days:Array.from(f.schedule_days).filter(o=>o.checked).map(o=>Number(o.value)),
  start_minute:start,end_minute:end===0?1440:end,
  not_before:f.schedule_not_before.value?new Date(f.schedule_not_before.value+'Z').toISOString():null,
  expires};
}
function editRuleSchedule(schedule, form=$('rule-form')) {
 const f=form.elements;
 f.schedule_enabled.checked=!!schedule;
 f.schedule_duration.value='';
 f.schedule_reset_states.checked=!!schedule?.reset_states;
 f.schedule_timezone.value=schedule?.timezone||'Europe/Moscow';
 const clock=n=>String(Math.floor((n%1440)/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0');
 f.schedule_start.value=clock(schedule?.start_minute||0);
 f.schedule_end.value=clock(schedule?.end_minute||0);
 for(const day of f.schedule_days)day.checked=!schedule?.days?.length || schedule.days.includes(Number(day.value));
 f.schedule_not_before.value=schedule?.not_before?new Date(schedule.not_before).toISOString().slice(0,19):'';
 f.schedule_expires.value=schedule?.expires?new Date(schedule.expires).toISOString().slice(0,19):'';
}
function scheduleSummary(schedule) {
 const clock=n=>String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0');
 const days = schedule.days?.length === 7 ? '' : (schedule.days || []).map(day=>['Вс','Пн','Вт','Ср','Чт','Пт','Сб'][day]).join(', ');
 return (days || 'Ежедневно')+' · '+schedule.timezone+' · '+clock(schedule.start_minute)+'–'+clock(schedule.end_minute)+(schedule.expires?' · до '+new Date(schedule.expires).toLocaleString('ru-RU'):'');
}

function renderScheduleStates(state) {
 for(const label of document.querySelectorAll('[data-schedule-rule]')) {
  const rule=snapshot?.config.rules.find(r=>r.id===label.dataset.scheduleRule);
  if(!rule?.schedule)continue;
  let text=scheduleSummary(rule.schedule);
  const status=state.schedules?.find(s=>s.rule_id===rule.id);
  if(!dirty && !state.pending && state.confirmed_revision===snapshot.revision && status) {
   text+=' · '+(status.active?'Сейчас действует':'Сейчас не действует');
   if(Date.parse(status.next)>0)text+=' · Следующее переключение '+new Date(status.next).toLocaleString('ru-RU');
  }else{text+=' · Черновик';}
  label.textContent=text;
 }
}

function updateScheduleDuration(event) {
 const f=event.target.form.elements;
 const minutes=Number(event.target.value);
 if(minutes) {
  f.schedule_enabled.checked=true;
  f.schedule_expires.value=new Date(Math.floor(Date.now()/1000)*1000+minutes*60000).toISOString().slice(0,19);
 }
}

function readRuleLimits(form) {
 const f=form.elements;
 if(!f.limits_enabled.checked)return null;
 const rate=Number(f.limits_new.value),syn=Number(f.limits_syn.value);
 return {connections:Number(f.limits_connections.value),new_per_second:rate,burst:rate?Number(f.limits_burst.value):0,
 syn_per_second:syn,syn_burst:syn?Number(f.limits_syn_burst.value):0,exemptions:splitValues(f.limits_exemptions.value)};
}
function editRuleLimits(limits) {
 const f=$('rule-form').elements;
 f.limits_enabled.checked=!!limits;
 f.limits_connections.value=limits?.connections||0;
 f.limits_new.value=limits?.new_per_second||0;
 f.limits_burst.value=limits?.burst||20;
 f.limits_syn.value=limits?.syn_per_second||0;
 f.limits_syn_burst.value=limits?.syn_burst||20;
 f.limits_exemptions.value=(limits?.exemptions||[]).join('\n');
}
let limitsGeneration=0;
function resetLimits(){
 limitsGeneration++;
 $('limits-counters').replaceChildren();
 $('limits-status').textContent='Счётчики активной политики с момента её применения.';
}
$('limits-refresh').addEventListener('click',async event=>{
 const generation=limitsGeneration,button=event.currentTarget;
 button.disabled=true;
 try{
  const result=await api('/policy/limits');
  if(generation!==limitsGeneration)return;
  $('limits-counters').replaceChildren();
  $('limits-status').textContent='Ревизия '+result.revision+'. Счётчики с момента применения политики.';
  const labels={n:'Новые соединения',c:'Одновременные состояния',s:'TCP SYN'};
  for(const counter of result.counters){
   const row=node('div','','flex flex-wrap justify-between gap-3 border-t border-slate-100 py-2');
   const totals=node('span',counter.packets+' пакетов · ');
   totals.append(dataUnits.bytes(counter.bytes));
   row.append(node('span',counter.name+' · '+labels[counter.kind]),totals);
   const journal=node('button','Журнал','text-teal-800 underline');
   journal.addEventListener('click',()=>{location.hash='traffic';filterTraffic({rule:'lim-'+counter.kind+'-'+counter.rule_id});});
   row.append(journal);$('limits-counters').append(row);
  }
  if(!result.counters.length)$('limits-counters').append(node('p','В активной политике лимиты не настроены.'));
 }catch(error){if(generation===limitsGeneration)$('limits-status').textContent=error.message;}
 finally{button.disabled=false;}
});

$('review-policy').addEventListener('click',async event=>{
 if (!snapshot) return;
 const button=event.currentTarget,info=$('review-info');
 const config=structuredClone(snapshot.config);
 button.disabled=true;
 $('review-table').replaceChildren();
 info.textContent='Сравнение правил…';
 try{
  const result=await api('/policy/diagnose',{method:'POST',body:JSON.stringify({config,review:true})});
  const kinds={duplicate:'Дубликат',shadow:'Недостижимо',overlap:'Частичное пересечение',address:'Группа адресов без ссылок',service:'Группа сервисов без ссылок'};
  const names=new Map(config.rules.map((r,i)=>[r.id,'№ '+(i+1)+' · '+r.name+' · '+({accept:'разрешить',drop:'блокировать',reject:'отклонить'})[r.action]]));
  const groups=new Map([...config.address_groups,...config.service_groups].map(g=>[g.id,g.name]));
  const rows=result.findings.map(f=>[kinds[f.kind],f.earlier?names.get(f.id):groups.get(f.id),names.get(f.earlier)||'—']);
  info.textContent=(result.limited?'Достигнут лимит сравнения. Показана часть результатов. ':'')+'Найдено '+rows.length+'. Сравниваются включённые правила. Разные списки и пересечения расписаний требуют ручной проверки.';
  policyTable('review-table',['Результат','Правило или объект','Более раннее правило'],rows,'В проверенной части совпадений нет.');
 }catch(error){info.textContent=error.message;}
 finally{button.disabled=false;}
});

// A downloaded profile only fills in selectors. Its action is always chosen locally.
const layer7=(()=>{
  const on=$('l7-on'), rows=$('l7-groups'), options=$('l7-options'), message=$('l7-message');
  const load=$('l7-load'), profiles=$('l7-profiles');
  let generation=0, eligible=false;
  const list=text=>text.split(/[,\n]/).map(s=>s.trim()).filter(Boolean);
  function add(g={}){
    if(rows.childElementCount>=32){message.textContent='Допускается до 32 групп.';return;}
    const row=node('div','','grid gap-3 sm:grid-cols-2 rounded-lg border border-slate-200 p-3');
    function field(label,key,value,hint='',tag='input'){
      const box=node('label',label),el=node(tag,'');
      el.dataset.key=key;
      el.placeholder=hint;
      el.value=value;
      box.append(el);row.append(box);return el;
    }
    field('Название группы','name',g.name||'','Например, Видео');
    const action=field('Действие','action','','','select');
    for(const [key,name] of Object.entries({log:'Наблюдать',allow:'Пропустить',drop:'Блокировать',limit:'Ограничить скорость'}))action.add(new Option(name,key));
    action.value=g.action||'log';
    field('Приложения через запятую','apps',(g.apps||[]).join(', '),'YouTube, Telegram');
    field('Категории через запятую','categories',(g.categories||[]).join(', '),'Media, Chat');
    field('Домены и поддомены через запятую','hosts',(g.host_suffixes||[]).join(', '),'max.ru, example.org');
    const sd=field('Маршрутизация SD-WAN','sdwan','','','select');
    sd.add(new Option('Обычная',''));sd.add(new Option('Через группу правила для следующих соединений','learn'));
    sd.value=g.sd_wan?'learn':'';
    sd.parentElement.append(node('small','Первое соединение идёт обычным путём. Для отмеченных приложений GFW запоминает адрес клиента, адрес сервера, протокол и порт на 60 секунд. Общий IP и порт могут использовать разные приложения.','block text-xs text-slate-600'));
    const tag=field('Метка класса QoS · 1–65535','qos',g.qos||'','Как в классе управления полосой');
    tag.type='number';tag.min=1;tag.max=65535;
    const rate=field('Скорость, Мбит/с','rate',g.mbps||10);
    rate.type='number';rate.min=1;rate.max=100000;
    action.onchange=()=>{sd.parentElement.hidden=sd.disabled=action.value==='drop';rate.parentElement.hidden=rate.disabled=action.value!=='limit';tag.parentElement.hidden=tag.disabled=action.value==='drop';};
    action.onchange();
    const tools=node('div','','flex gap-2 items-end');
    for(const [label,fn] of [['Выше',()=>row.previousElementSibling?.before(row)],['Ниже',()=>row.nextElementSibling?.after(row)],['Удалить',()=>row.remove()]]){
      const b=node('button',label,'control');b.type='button';b.onclick=fn;tools.append(b);
    }
    row.append(tools);rows.append(row);
  }
  $('l7-add').onclick=()=>add();
  const native=$('l7-native'), detector=$('l7-detector');
  native.onclick=async()=>{
    const id=++generation;
    native.disabled=detector.hidden=load.disabled=true;
    message.textContent='Читаем каталог nDPI…';
    const items=await ndpiView.choices();
    if(id!==generation)return;
    native.disabled=load.disabled=false;
    detector.replaceChildren(new Option('Добавить в правило…',''));
    for(const [label,groups] of items.sections){
      if(!groups.length)continue;
      const opt=node('optgroup');opt.label=label;
      for(const g of groups){
        const option=new Option(g.caption||g.name,String(detector.options.length+opt.childElementCount));
        option.group=g;opt.append(option);
      }
      detector.append(opt);
    }
    detector.onchange=()=>{
      const g=detector.selectedOptions[0]?.group;
      if(g)add(g);
      detector.value='';
    };
    detector.hidden=detector.options.length===1;
    message.textContent=items.error||'Выберите приложение, категорию или группу. Проверьте действие перед сохранением.';
  };
  on.onchange=()=>syncRuleForm();
  load.onclick=async()=>{
    const id=++generation;
    native.disabled=load.disabled=profiles.hidden=true;
    message.textContent='Проверяем подписку Security Feed…';
    try{
      const data=await api('/policy/ndpi-profiles');
      if(id!==generation)return;
      profiles.replaceChildren(new Option('Добавить профиль…',''),...data.map((g,i)=>new Option(g.name,String(i))));
      profiles.onchange=()=>{if(profiles.value!=='')add(data[+profiles.value]);profiles.value='';};
      profiles.hidden=false;
      message.textContent='Профиль копируется в правило. Для доменов проверяются видимые TLS SNI и HTTP Host. Выберите действие.';
    }catch(e){if(id===generation)message.textContent=e.message;}
    finally{if(id===generation)native.disabled=load.disabled=false;}
  };
  return {
    add,
    edit(p){
      generation++;native.disabled=false;detector.hidden=true;detector.replaceChildren();load.disabled=false;profiles.hidden=true;profiles.onchange=null;profiles.replaceChildren();
      rows.replaceChildren();message.textContent='';on.checked=!!p;
      $('l7-unknown').value=p?.unknown||'log';
      $('l7-except').value=(p?.except||[]).join('\n');
      for(const group of p?.groups||[])add(group);
    },
    sync(transport){
      const f=$('rule-form').elements;
      eligible=f.chain.value==='forward'&&f.action.value==='accept'&&['tcp','udp','tcp_udp','any'].includes(transport)&&f.inspection_mode.value!=='https'&&!!policyConfig()?.stateful;
      $('layer7').hidden=!eligible&&!on.checked;
      options.hidden=!on.checked;
      for(const el of options.querySelectorAll('input[type=number]'))el.disabled=!on.checked||el.parentElement.hidden;
    },
    read(){
      if(!eligible)throw new Error('Для nDPI нужен разрешённый транзит TCP или UDP с отслеживанием состояний без перехвата HTTPS. Измените условия или отключите L7.');
      const groups=Array.from(rows.children,row=>{
        const get=k=>row.querySelector('[data-key="'+k+'"]').value.trim();
        const name=get('name'),apps=list(get('apps')),categories=list(get('categories')),action=get('action');
        if(!name||!apps.length&&!categories.length)throw new Error('Укажите название группы L7 и хотя бы одно приложение или категорию.');
        const hosts=list(get('hosts')).map(v=>v.toLowerCase().replace(/\.$/,''));
        if(hosts.length && (apps.length!==1 || categories.length || hosts.length>64 || new Set(hosts).size!==hosts.length || hosts.some(h=>h.length>253 || !h.includes('.') || /^[0-9.]+$/.test(h) || h.split('.').some(s=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))))) throw new Error('Для доменов нужны одна метка приложения, пустые категории и до 64 уникальных имён без масок.');
        const learn=action!=='drop'&&get('sdwan')==='learn';
        if(learn&&!$('rule-form').elements.gateway.value.startsWith('group:'))throw new Error('Для приложения выберите группу SD-WAN в условной маршрутизации правила.');
        return {name,apps,categories,action,...(learn?{sd_wan:true}:{}),...(action!=='drop'&&get('qos')?{qos:Number(get('qos'))}:{}),...(hosts.length?{host_suffixes:hosts}:{}),...(action==='limit'?{mbps:Number(get('rate'))}:{})};
      });
      return {groups,unknown:$('l7-unknown').value,except:splitValues($('l7-except').value)};
    }
  };
})();
syncRuleForm();
