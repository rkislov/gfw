'use strict';

function renderWANStatus(state) {
  const values = state?.multi_wan || [];
  $('sdwan-status').textContent = !state ? 'Нет связи с агентом' : state.sd_wan_installed ?
    'SD-WAN установлен. Задайте SLA при создании или изменении группы.' :
    'Для выбора по качеству канала установите SD-WAN в системных плагинах.';
  const labels = {checking:'Проверка', healthy:'Доступен', degraded:'Нестабилен', down:'Недоступен'};
  const number = value => value.toLocaleString('ru-RU',{maximumFractionDigits:1});
  for (const id of ['multiwan-status','overview-wan']) {
    const rows = values.map(w => {
      const title = node('strong',w.name || w.interface);
      title.append(node('small',w.interface+' · '+w.gateway));
      const badge = node('span',labels[w.state] || 'Нет данных','wan-badge '+w.state);
      const detail = node('div','');
      detail.append(badge);
      if (w.error) detail.append(node('small',w.error));
      if(w.sla_excluded?.length) detail.append(node('small','Вне SLA или ожидание замеров · '+w.sla_excluded.join(', ')));
      const roles = [...(w.active ? ['По умолчанию'] : []), ...(w.groups || [])];
      const role = roles.join(', ') || (w.state==='down'||state.wan_error ? '—' : 'Резерв');
      return [title,detail,role,w.latency_ms ? number(w.latency_ms)+' мс' : '—',
        w.samples ? number(w.mean_ms || 0)+' / '+number(w.jitter_ms || 0)+' мс' : '—',
        w.samples ? number(w.loss_percent)+'%' : '—',
        w.samples ? new Date(w.checked_at).toLocaleTimeString('ru-RU') : '—'];
    });
    const empty = !state ? 'Нет связи с агентом' : state.confirmed?.multi_wan?.enabled ? 'Ожидается проверка' : 'Multi-WAN выключен';
    if (!rows.length) $(id).replaceChildren(node('p',empty,'wan-hint'));
    else policyTable(id,['Шлюз','Состояние','Активные маршруты','Задержка','Средняя / джиттер','Потери TCP','Проверка'],rows,'');
    if (state?.wan_error) $(id).prepend(node('p',state.wan_error,'text-red-700 text-sm'));
  }
}

const wanFamily = w => w.gateway.includes(':') ? 6 : 4;
const wanRoute = (r,w) => ['0.0.0.0/0','::/0'].includes(r.destination) && r.interface===w.interface && r.gateway===w.gateway && r.metric===w.metric;
const wanGateway = $('multiwan-form'), wanGroup = $('wan-group-form'), wanRule = $('wan-rule-form');
const wanConfig = () => networkSnapshot?.config.multi_wan || {};
const wanFields = ['enabled','mode','interval','timeout','failures','recoveries'];
function readWAN() {
  const [enabled,mode,interval,timeout,failures,recoveries] = wanFields.map(k=>$('multiwan-'+k));
  const old = wanConfig();
  return {...old, enabled:enabled.checked, mode:mode.value, interval_seconds:+interval.value,
    timeout_millis:+timeout.value, failure_count:+failures.value, recovery_count:+recoveries.value,
    wans:[...(old.wans||[])], groups:[...(old.groups||[])], policies:[...(old.policies||[])]};
}
function saveWAN(m, form) {
  networkSnapshot.config.multi_wan=m;
  networkMarkDirty();
  if (form) finishEditor(form);
  networkRender();
}
for (const key of wanFields) $('multiwan-'+key).addEventListener('change',()=>{
  if (!networkSnapshot) return;
  networkSnapshot.config.multi_wan=readWAN();
  networkMarkDirty();
});

function sdwanFields() {
  const f=wanGroup.elements;
  $('sdwan-options').hidden=!f.strategy.value;
  for(const name of ['latency_ms','jitter_ms','loss_percent','margin_ms']){
    const input=f[name];
    input.disabled=!f.strategy.value || (name==='margin_ms' && f.strategy.value!=='latency');
    if(name!=='loss_percent') input.max=$('multiwan-timeout').value || '5000';
  }
}
wanGroup.elements.strategy.onchange=sdwanFields;
function sdwanPresets(){
  const list=$('sdwan-preset'), profiles=networkState?.sd_wan_profiles||[];
  $('sdwan-presets').hidden=!profiles.length;
  list.replaceChildren(new Option('Выберите для заполнения полей',''),...profiles.map(({name},i)=>new Option(name,String(i))));
  list.onchange=()=>{
    if(!list.value)return;
    const p=profiles[Number(list.value)].policy, f=wanGroup.elements;
    f.strategy.value=p.strategy;
    for(const k of ['latency_ms','jitter_ms','loss_percent','margin_ms']) f[k].value=p[k]||0;
    sdwanFields();
    list.value='';
  };
}
function wanMembers(group) {
  const members=(wanConfig().wans||[]).filter(w=>wanFamily(w)===+wanGroup.elements.family.value);
  const fields=members.map(w=>{
    const label=node('label',(w.name||w.interface)+' · '+w.gateway);
    const select=node('select','');
    select.dataset.interface=w.interface;
    select.add(new Option('Не входит','0'));
    for(let i=1;i<=8;i++) select.add(new Option('Уровень '+i,String(i)));
    select.value=String(group?.members.find(m=>m.interface===w.interface)?.tier || 0);
    label.append(select);
    return label;
  });
  $('wan-members').replaceChildren(...(fields.length?fields:[node('p','Добавьте шлюз этого семейства IP.','wan-hint')]));
}
wanGroup.elements.family.onchange=()=>wanMembers();
function wanPort() {
  const {protocol,port}=wanRule.elements;
  port.disabled=protocol.value==='any';
  if(port.disabled) port.value='';
}
wanRule.elements.protocol.onchange=wanPort;

function prepareWAN(form,index=-1) {
  form.reset();
  form.dataset.index=index;
  if (!networkSnapshot) return;
  const cfg=networkSnapshot.config, m=wanConfig();
  const links=cfg.interfaces.filter(l=>l.up&&l.name!==networkState?.lan_interface).map(l=>l.name);
  let item;
  if (form===wanGateway) {
    item=m.wans?.[index];
    const dyn=cfg.uplink?.mode==='pppoe'?'gfwppp0':cfg.uplink?.interface;
    if(dyn==='gfwppp0')links.push(dyn);
    form.elements.interface.onchange=()=>{
      const auto=dyn&&form.elements.interface.value===dyn, gw=form.elements.gateway;
      gw.readOnly=!!auto;
      if(auto){gw.value='auto';form.elements.metric.value=cfg.uplink.metric}
      else if(gw.value==='auto')gw.value='';
    };
    form.elements.interface.replaceChildren(new Option('Выберите интерфейс',''),...links.map(n=>new Option(n,n)));
    form.elements.metric.value=Math.min(65535,Math.max(0,...(m.wans||[]).map(w=>w.metric))+100);
  } else if (form===wanGroup) {
    item=m.groups?.[index];
  } else {
    item=m.policies?.[index];
    const names=[...new Set([...links,...interfaceNames,networkState?.lan_interface,item?.interface])].filter(n=>n&&n!=='lo');
    form.elements.interface.replaceChildren(new Option('Выберите интерфейс',''),...names.map(n=>new Option(n,n)));
    form.elements.group.replaceChildren(new Option('Выберите группу',''),...(m.groups||[]).map(g=>new Option(g.name+' · IPv'+g.family,g.name)));
  }
  for(const [k,v] of Object.entries(item||{})){
    if(form.elements[k]) form.elements[k].value=Array.isArray(v)?v.join('\n'):v;
  }
  if(form===wanGateway) form.elements.interface.onchange();
  if(form===wanGroup) {
    for(const [k,v] of Object.entries(item?.sd_wan||{})) if(form.elements[k]) form.elements[k].value=v;
    for(const opt of form.elements.strategy.options) opt.disabled=!!opt.value && !networkState?.sd_wan_installed;
    form.elements.strategy.disabled=!networkState?.sd_wan_installed && !item?.sd_wan;
    sdwanPresets();
    sdwanFields();
    wanMembers(item);
  }
  if(form===wanRule) wanPort();
  if(index>=0) showEditor(form.id);
}
for (const [form,id,label] of [[wanGateway,'multiwan-list','Шлюз'],[wanGroup,'wan-groups','Группа шлюзов'],[wanRule,'wan-rules','Правило маршрутизации']]) {
  registerEditor(form.id,id,label,()=>prepareWAN(form));
  form.onsubmit=e=>{
    e.preventDefault();
    if (!networkSnapshot) return;
    const m=readWAN(), i=Number(form.dataset.index);
    const f=Object.fromEntries(new FormData(form));
    const set=(a,v)=>a.splice(i<0?a.length:i, i<0?0:1, v);
    if(form===wanGateway) {
      const w={...f,name:f.name.trim(),gateway:f.gateway.trim(),targets:splitValues(f.targets),
        weight:+f.weight,metric:+f.metric,max_loss:+f.max_loss,max_latency_ms:+f.max_latency_ms};
      if(!w.targets.length||!w.gateway) return message('Задайте адрес шлюза и контрольный узел IP:порт.');
      if(m.wans.some((x,j)=>j!==i&&wanFamily(x)===wanFamily(w)&&(x.interface===w.interface||m.mode==='failover'&&x.metric===w.metric))) return message('Выберите другой интерфейс или метрику для этого семейства IP.');
      const old=m.wans[i];
      if(old&&(old.interface!==w.interface||wanFamily(old)!==wanFamily(w))&&wanInUse(m,old)) return message('Сначала исключите шлюз из групп.');
      const routes=networkSnapshot.config.routes;
      const r={interface:w.interface,gateway:w.gateway,metric:w.metric,destination:wanFamily(w)===4?'0.0.0.0/0':'::/0'};
      const pos=old?routes.findIndex(x=>wanRoute(x,old)):-1;
      if(pos>=0) routes.splice(pos,1);
      if(w.gateway!=="auto"&&!routes.some(x=>wanRoute(x,w))) routes.push(r);
      set(m.wans,w);
    } else if(form===wanGroup) {
      const name=f.name.trim();
      if(!name||m.groups.some((g,j)=>j!==i&&g.name===name)) return message('Укажите уникальное имя группы.');
      const members=[...$('wan-members').querySelectorAll('select')].filter(s=>+s.value).map(s=>({interface:s.dataset.interface,tier:+s.value}));
      if(!members.length) return message('Назначьте уровень хотя бы одному шлюзу.');
      const strategy=form.elements.strategy.value;
      if(strategy && !networkState?.sd_wan_installed) return message('Установите плагин SD-WAN или выберите режим по уровням и весам.');
      if(strategy && members.length<2) return message('Для SD-WAN выберите не менее двух шлюзов.');
      const sd_wan=strategy ? {strategy,latency_ms:+f.latency_ms,jitter_ms:+f.jitter_ms,loss_percent:+f.loss_percent,margin_ms:Number(f.margin_ms||0)} : undefined;
      const old=m.groups[i];
      if(old) m.policies=m.policies.map(r=>r.group===old.name?{...r,group:name}:r);
      set(m.groups,{name,family:+f.family,members,sd_wan});
    } else {
      set(m.policies,{...f,source:f.source.trim(),destination:f.destination.trim(),port:Number(f.port||0)});
    }
    saveWAN(m,form);
  };
}
function wanInUse(m,w) {
  return m.groups.some(g=>g.family===wanFamily(w)&&g.members.some(v=>v.interface===w.interface));
}
function renderWANConfig(m) {
  const actions=(list,i,title,form)=>editActions(title,()=>prepareWAN(form,i),()=>{
    const draft=readWAN();
    if(list==='wans'&&wanInUse(draft,draft.wans[i])) return message('Сначала исключите шлюз из групп.');
    if(list==='groups'&&draft.policies.some(r=>r.group===title)) return message('Группа используется в правилах маршрутизации.');
    draft[list].splice(i,1);
    saveWAN(draft);
  });
  policyTable('multiwan-list',['Название','Интерфейс','Шлюз','Метрика','Вес','Узлы TCP','Действия'],(m.wans||[]).map((w,i)=>
    [w.name||w.interface,w.interface,w.gateway,String(w.metric),String(w.weight),w.targets.join(', '),actions('wans',i,w.name||w.interface,wanGateway)]
  ),'Добавьте шлюз для каждого канала.');
  policyTable('wan-groups',['Название','Семейство','Уровни по приоритету','SD-WAN','Действия'],(m.groups||[]).map((g,i)=>
    [g.name,'IPv'+g.family,[...g.members].sort((a,b)=>a.tier-b.tier).map(v=>v.tier+' · '+v.interface).join('     '),
      g.sd_wan ? [g.sd_wan.strategy==='balance'?'Балансировка':'Минимальная задержка',g.sd_wan.latency_ms&&'RTT ≤ '+g.sd_wan.latency_ms+' мс',g.sd_wan.jitter_ms&&'Джиттер ≤ '+g.sd_wan.jitter_ms+' мс',g.sd_wan.loss_percent&&'Потери ≤ '+g.sd_wan.loss_percent+'%'].filter(Boolean).join(' · ') : 'Выкл.',actions('groups',i,g.name,wanGroup)]
  ),'Одинаковый уровень объединяет каналы для балансировки.');
  policyTable('wan-rules',['Порядок','Вход','Источник','Назначение','Протокол','Группа','Действия'],(m.policies||[]).map((r,i)=>{
    const order=node('div','','row-actions');
    for(const delta of [-1,1]){
      const b=node('button',delta<0?'↑':'↓','control');
      b.setAttribute('aria-label',(delta<0?'Выше':'Ниже')+' · '+(i+1));
      b.disabled=!m.policies[i+delta];
      b.onclick=()=>{const draft=readWAN();draft.policies.splice(i+delta,0,...draft.policies.splice(i,1));saveWAN(draft);};
      order.append(b);
    }
    return [order,r.interface,r.source||'Любой',r.destination||'Любое',r.protocol==='any'?'Любой':r.protocol.toUpperCase()+(r.port?' / '+r.port:''),r.group,actions('policies',i,'Правило '+(i+1),wanRule)];
  }),'Добавьте группу и выберите её для нужного трафика.');
}
