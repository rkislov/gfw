'use strict';
const routingUI = (() => {
  const panel=$('routing-panel'), tables=[], settings=document.querySelectorAll('#frr-settings input,#frr-bgp input,#frr-bgp textarea,#frr-isis input');
  const current = () => networkSnapshot?.config.frr || {};
  function draft() { return networkSnapshot.config.frr ||= {enabled:false,router_id:''}; }
  function value(input) {
    if(input.type==='checkbox')return input.checked;
    if(input.type==='number')return Number(input.value);
    if(input.tagName==='TEXTAREA')return serviceSplit(input.value);
    return input.value.trim();
  }
  function fill(input,v) {
    if(input.type==='checkbox')input.checked=!!v;
    else input.value=Array.isArray(v)?v.join('\n'):v||'';
  }
  for(const field of settings)field.oninput=()=>{
    if(!networkSnapshot)return;
    draft()[field.name]=value(field);
    networkMarkDirty();
  };
  const ops=['permit','deny'], num='number', tick='checkbox';
  const ifname=['interface','Интерфейс','text','wg0'], asn=['asn','Номер AS',num,'65001'];
  const action=[['name','Имя'],['seq','Порядок',num,'10'],['action','Действие',ops]];
  const protocols=['ospf','ospf6','rip','ripng','isis'];
  const passive=['passive','Пассивный',tick], bfd=['bfd','BFD',tick];
  function section(page,key,title,fields,help='',proto='') {
    const dns=page==='dnsForward', id='routing-'+(proto||key);
    const box=dns?$('dns-forwarding'):node('div','','module-panel');
    if(!dns){
      box.dataset.view=page;
      box.append(node('h2',title));
      if(help)box.append(node('p',help,'my-3 text-sm text-slate-600'));
      panel.append(box);
    }
    const list=node('div',''),form=node('form','','grid gap-4 sm:grid-cols-2');
    list.id=id;form.id=id+'-form';box.append(list,form);
    for(const [name,label,type='text',example] of fields){
      const wrapper=node('label',label);
      const input=node(Array.isArray(type)?'select':type==='lines'?'textarea':'input','');
      if(Array.isArray(type))for(const opt of type)input.add(new Option(opt,opt));
      else if(type!=='lines')input.type=type;
      if(type==='checkbox')wrapper.className='flex items-center gap-3';
      if(type==='number')input.min=0;
      input.name=name;if(example)input.placeholder=example;
      if(['in','out','group','map','prefix','interface'].includes(name)){
        const options=node('datalist','');options.id=id+'-'+name;
        input.setAttribute('list',options.id);wrapper.append(options);
      }
      wrapper.append(input);form.append(wrapper);
    }
    form.append(node('button','Внести в черновик','control primary'));
    let edit=null;
    registerEditor(form.id,id,title,()=>{edit=null;});
    const rows=()=> (dns?servicesSnapshot?.config.dns:current())?.[key]||[];
    const changed=()=>{if(dns)servicesMark();else networkMarkDirty();render();};
    function render(){
      const items=rows().filter(x=>!proto||x.protocol===proto);
      const data=items.map(x=>{
        const cells=fields.map(([name])=>{
          const v=x[name];
          return Array.isArray(v)?v.join(', '):typeof v==='boolean'?(v?'Да':'Нет'):String(v||'—');
        });
        const open=()=>{
          edit=x;
          for(const [name] of fields)fill(form.elements.namedItem(name),x[name]);
          showEditor(form.id);
        };
        const remove=()=>{const i=rows().indexOf(x);if(i>=0){rows().splice(i,1);changed();}};
        return [...cells,editActions(cells[0],open,remove)];
      });
      policyTable(id,[...fields.map(f=>f[1]),'Действия'],data,'Записей пока нет.');
    }
    form.closest('dialog').addEventListener('beforetoggle',()=>{
      for(const field of form.querySelectorAll('input[list]')){
        if(field.name==='interface'){field.list?.replaceChildren(...Array.from(interfaceNames,v=>new Option(v,v)));continue;}
        const k=field.name==='group'?'groups':field.name==='prefix'?'prefixes':'maps';
        field.list?.replaceChildren(...Array.from(new Set((current()[k]||[]).map(x=>x.name)),v=>new Option(v,v)));
      }
    });
    form.onsubmit=e=>{
      e.preventDefault();
      if(dns?!servicesSnapshot:!networkSnapshot)return;
      const obj=proto?{protocol:proto}:{};
      for(const [name] of fields)obj[name]=value(form.elements.namedItem(name));
      if(dns){
        obj.domain=obj.domain.toLowerCase().replace(/\.$/,'');
        obj.servers=obj.servers.map(v=>v.includes(':')?v:v+':53');
        if(!obj.domain||!obj.servers.length||rows().some(z=>z!==edit&&z.domain.toLowerCase().replace(/\.$/,'')===obj.domain)){
          form.closest('dialog').querySelector('.editor-note').textContent='Укажите уникальный домен и хотя бы один DNS-сервер.';return;
        }
      }
      const target=dns?servicesSnapshot.config.dns:draft();
      const items=target[key]||=[];
      if(edit){
        const i=items.indexOf(edit);
        if(i<0){message('Данные обновились. Откройте запись заново.');return;}
        items[i]=obj;
      }else items.push(obj);
      changed();finishEditor(form);
    };
    tables.push({dns,render});
  }
  section('dnsForward','forward_zones','Зона пересылки',[['domain','Домен','text','corp.example'],['servers','DNS-серверы по одному на строку','lines','10.2.0.53:53\n[2001:db8::53]:53']]);
  section('bgp','groups','Группы соседей',[['name','Имя'],asn]);
  section('bgp','peers','Соседи BGP',[['address','Адрес'],asn,['group','Группа'],['in','Импорт'],['out','Экспорт'],['max','Лимит префиксов',num],bfd],'Задайте AS или группу. Импорт и экспорт задаются именами Route Map. IP-адрес соседа определяет семейство маршрутов.');
  const ospf=[ifname,['area','Область','text','0.0.0.0'],['cost','Стоимость',num],passive,['p2p','Точка-точка',tick],bfd];
  section('ospf','links','Интерфейсы OSPFv2',[...ospf,['key','Имя ключа','text','HQ']],'Для аутентификации укажите имя файла из /etc/gfw/frr-keys. Сам ключ в панель не вводится.','ospf');
  section('ospf6','links','Интерфейсы OSPFv3',ospf,'Область записывается в формате 0.0.0.0.','ospf6');
  for(const p of ['rip','ripng','isis'])section(p==='isis'?'isis':'rip','links',{rip:'RIPv2',ripng:'RIPng',isis:'Интерфейсы IS-IS'}[p],[ifname,passive],'',p);
  section('bfd','bfd','Сессии BFD',[['address','Адрес соседа'],ifname,['interval','Интервал, мс',num,'300'],['multiplier','Множитель',num,'3']],'Задайте интервал от 10 до 60 000 мс и множитель от 2 до 255.');
  section('routeMaps','prefixes','Prefix Lists',[...action,['network','Префикс','text','10.0.0.0/8'],['le','Макс. длина',num]],'Для точного совпадения оставьте максимальную длину пустой.');
  section('routeMaps','maps','Route Maps',[...action,['prefix','Prefix List'],['community','Community','text','65001:10'],['preference','Local Preference',num]],'Пустой Prefix List охватывает все маршруты. Правила с одним именем выполняются по порядку номеров.');
  section('routeMaps','redistribute','Перераспределение',[['from','Источник',['connected','static','bgp',...protocols]],['into','Назначение',['bgp','bgp6','ospf','ospf6','rip','ripng']],['map','Route Map']],'Перераспределение требует явной политики. Для BGP IPv6 выберите bgp6.');
  const reports={summary:'Сводка маршрутов',ipv4:'Маршруты IPv4',ipv6:'Маршруты IPv6',bgp:'Соседи BGP','bgp-detail':'Параметры соседей BGP','ospf-detail':'Интерфейсы OSPFv2','ospf6-detail':'Интерфейсы OSPFv3','bfd-counters':'Счётчики BFD',received:'Принятые маршруты BGP',advertised:'Анонсированные маршруты BGP',ospf:'Соседи OSPFv2',ospf6:'Соседи OSPFv3',rip:'RIP',ripng:'RIPng',isis:'Соседи IS-IS',bfd:'Сессии BFD',policy:'Route Maps',log:'Журнал FRR'};
  for(const [k,v] of Object.entries(reports))$('frr-view').add(new Option(v,k));
  let seq=0,active='';
  async function refresh(){
    if(!isAdmin()||$('app').hidden)return;
    const token=++seq, diag=active==='routeDiag',neighbor=$('frr-neighbor');
    const view=diag?$('frr-view').value:'',byPeer=['received','advertised'].includes(view);
    $('frr-neighbor-label').hidden=!byPeer;
    const qs=new URLSearchParams({view,peer:byPeer?neighbor.value:''});
    try{
      const s=await api('/network/frr?'+qs);
      if(token!==seq||$('app').hidden)return;
      if(diag){
        neighbor.replaceChildren(...(s.neighbors||[]).map(ip=>new Option(ip,ip)));
        if([...(neighbor.options)].some(o=>o.value===qs.get('peer')))neighbor.value=qs.get('peer');
        if(byPeer&&neighbor.value&&neighbor.value!==qs.get('peer'))return refresh();
      }
      const text=!s.installed?'Плагин FRRouting не установлен':!s.enabled?'FRR выключен':s.error||(!s.running?'Служба остановлена':s.standby?'Резервный узел VRRP':('Работает · '+(s.daemons||[]).join(', ')));
      const bgp=s.enabled&&s.running&&!s.standby?'BGP · соседей '+s.up+' из '+s.peers+' · принято '+s.received+' · отправлено '+s.sent:'';
      $('frr-status').textContent=[text,bgp].filter(Boolean).join(' · ');
      $('overview-routing').replaceChildren(node('p',text),node('p',bgp,'mt-2'));
      if(diag)$('frr-output').textContent=s.output?.trim()||text;
    }catch(e){if(token===seq)for(const id of ['frr-status','overview-routing','frr-output'])$(id).textContent=e.message;}
  }
  for(const id of ['frr-view','frr-neighbor'])$(id).onchange=refresh;
  $('frr-refresh').onclick=refresh;
  setInterval(()=>{if(active==='overview'||active==='routeDiag')void refresh();},15000);
  return {
    page(name){active=name;if(panel.dataset.view.split(' ').includes(name)||name==='overview')void refresh();},
    network(){
      for(const field of settings)fill(field,current()[field.name]);
      for(const t of tables)if(!t.dns)t.render();
    },
    dns(){for(const t of tables)if(t.dns)t.render();},
    gateways(selected=''){
      const input=$('rule-form').elements.gateway;
      input.replaceChildren(new Option('По таблице маршрутизации',''));
      const m=networkState?.confirmed?.multi_wan;
      const seen=new Set();
      function add(v,label){if(!seen.has(v)){input.add(new Option(label,v));seen.add(v);}}
      if(m?.enabled){
        for(const w of m.wans||[])add('wan:'+w.interface,'Шлюз · '+w.interface+' · '+(w.name||w.gateway));
        for(const g of m.groups||[])add('group:'+g.name,'Группа · '+g.name+' · IPv'+g.family);
      }
      if(selected&&!seen.has(selected))add(selected,'Недоступен · '+selected);
      input.value=selected;
      $('gateway-hint').textContent=(m?.enabled?'':'Сначала включите и подтвердите Multi-WAN. ')+'Для транзита из LAN, VPN или DMZ укажите семейство IP. Выходная зона определяется маршрутом. Более точные маршруты к LAN и VPN сохраняются.';
    }
  };
})();
