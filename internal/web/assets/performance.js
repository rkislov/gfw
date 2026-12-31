'use strict';
const performanceView = (() => {
  const labels = {auto:'Автоматически','1g':'1 Гбит/с','10g':'10 Гбит/с','25g':'25 Гбит/с',firewall:'МСЭ и NAT',throughput:'Пропускная способность',latency:'Низкая задержка',ids:'IDS / IPS',xdp:'XDP',vpn:'VPN',vm:'Виртуальная машина',custom:'Вручную'};
  const preset=$('nic-preset'), device=$('nic-device'), steer=$('nic-steer');
  for(const [k,v] of Object.entries(labels)) preset.add(new Option(v,k));
  let selected, draft={}, timer, busy=false;
  const cpus=$('nic-cpus');
  async function allocation(){
    const status=$('nic-reserve');
    const format=ids=>ids?.length?'CPU '+ids.join(', '):'—';
    try{
      const data=await api('/sysctl/cpu');
      status.textContent=data.active?'Резерв активен':'Нет отдельного резерва';
      status.className=data.active?'text-teal-700':'text-amber-700';
      $('nic-panel-cpu').textContent=data.active?format(data.panel):'—';
      $('nic-workers').textContent=data.active||!data.panel?.length?format(data.workers):'—';
      $('nic-cpu-info').textContent=[data.warning,data.active?'Агент и запускаемые им службы получают рабочие CPU. Резерв действует независимо от настроек очередей. Системные службы и прерывания Linux могут использовать все ядра.':''].filter(Boolean).join(' ');
    }catch(e){
      status.textContent='Статус недоступен';status.className='text-amber-700';
      $('nic-panel-cpu').textContent=$('nic-workers').textContent='—';
      $('nic-cpu-info').textContent=e.message;
    }
  }
  function grid(box,headers,rows) {
    const table=node('table','','grid-table'), head=table.createTHead().insertRow(),body=table.createTBody();
    for(const title of headers) head.append(node('th',title));
    for(const values of rows){
      const tr=body.insertRow();
      for(const field of values) tr.insertCell().append(field instanceof Node?field:String(field??'—'));
    }
    box.replaceChildren(table);
    if(!rows.length) box.append(node('p','Записей пока нет.','p-4 text-sm text-slate-500'));
  }
  function draw(a){
    selected=a;
    $('nic-preview').hidden=!a;
    if(!a){$('nic-status').textContent='Нет доступных физических или виртуальных адаптеров.';return;}
    const trial=a.active;
    $('nic-title').textContent=a.name+' · '+labels[trial?.profile||a.profile];
    $('nic-status').textContent=[a.family,a.driver,a.mac,'RX / TX '+a.rx+' / '+a.tx,'NUMA '+(a.numa>=0&&a.numa?a.numa:'—'),'Расчёт для очередей · CPU '+(a.cpu||'—')].join(' · ');
    $('nic-notes').textContent=(a.notes||[]).join(' ');
    $('nic-apply').hidden=!!trial;
    $('nic-apply').disabled=!(a.changes||[]).some(v=>v.writable&&v.before!==v.after);
    $('nic-confirm').hidden=!trial?.deadline;
    $('nic-restore').hidden=!trial;
    if(trial?.deadline){
      const countdown=()=>{
        const left=Math.ceil(trial.deadline-Date.now()/1000);
        $('nic-confirm').textContent='Подтвердить доступ · '+Math.max(0,left)+' с';
        if(left<=0){clearInterval(timer);$('nic-confirm').disabled=true;$('nic-status').textContent='Время подтверждения истекло. Обновите состояние адаптера.';}
      };
      $('nic-confirm').disabled=false;
      timer=setInterval(countdown,1000);countdown();
    }
    const items=(a.changes||[]).map(v=>{
      const active=trial?.changes.find(x=>x.key===v.key);
      let target=trial?active?.after||v.before:v.after;
      if(!trial&&v.writable&&preset.value==='custom'&&['rx','tx','rx-usecs','gro'].includes(v.key)){
        const input=node('input');input.type='number';input.value=target;input.setAttribute('aria-label',v.key);
        input.oninput=()=>{draft[v.key]=Number(input.value);$('nic-apply').disabled=true;};
        target=input;
      }
      return [v.key,active?.before||v.before,trial?v.before:target,trial?(active?(active.after===v.before?'Применено':'Изменено извне'):'—'):!v.writable?'Только просмотр':v.before===v.after?'Без изменений':'Изменить'];
    });
    grid($('nic-table'),['Параметр',trial?'До применения':'Сейчас',trial?'Сейчас':'Расчёт','Действие'],items);
    const count=k=>Math.max(0,a.counters[k]-(trial?.before[k]||0)).toLocaleString('ru-RU');
    $('nic-stats').textContent=(trial?'После применения':'Счётчики интерфейса')+' · RX / TX '+count('rx_packets')+' / '+count('tx_packets')+' · Отброшено '+count('rx_dropped')+' / '+count('tx_dropped')+' · Ошибки '+count('rx_errors')+' / '+count('tx_errors');
  }
  async function load(action='plan',all=false){
    if(busy)return;
    busy=true;clearInterval(timer);
    if(all)void allocation();
    const name=device.value, form={name:all?'':name,profile:preset.value,steering:steer.checked,cpus:steer.checked?cpus.value.trim():'',custom:draft,token:selected?.active?.token||selected?.token||''};
    const controls=[device,preset,steer,cpus,...$('page-adapters').querySelectorAll('button')];
    controls.forEach(el=>el.disabled=true);
    try{
      const data=await api('/sysctl/adapters/'+action,{method:'POST',body:JSON.stringify(form)});
      if(all)device.replaceChildren(...data.map(x=>new Option(x.name,x.name,false,x.name===name)));
      controls.forEach(el=>el.disabled=false);
      draw(data.find(x=>x.name===device.value)||data[0]);
    }catch(e){
      controls.forEach(el=>el.disabled=false);
      $('nic-status').textContent=e.message;
      $('nic-apply').disabled=true;
    }finally{busy=false;}
  }
  device.onchange=preset.onchange=steer.onchange=e=>{
    if(e.target===device)cpus.value='';
    $('nic-cpu-field').hidden=$('nic-cpu-hint').hidden=!steer.checked;
    draft={};void load();
  };
  cpus.oninput=()=>{$('nic-apply').disabled=true;};
  $('nic-refresh').onclick=()=>{draft={};void load('plan',true);};
  for(const action of ['apply','confirm','restore','plan']) $('nic-'+action).onclick=()=>void load(action);
  let sessions=[];
  function renderTLS(){
    const term=$('tls-filter').value.trim().toLowerCase();
    const rows=sessions.filter(v=>Object.values(v).some(x=>x.toLowerCase().includes(term)));
    $('tls-count').textContent=rows.length+' из '+sessions.length+' · До 512 сеансов в памяти агента. Поля зависят от версии TLS и видимости рукопожатия.';
    grid($('tls-rows'),['Время','Клиент','Сервер','SNI','Версия','Отпечатки и сертификат'],rows.map(v=>{
      const d=node('details');d.append(node('summary','Подробнее'));
      for(const k of ['ja3','ja4','subject','issuer','fingerprint']) d.append(node('p',k.toUpperCase()+' · '+(v[k]||'—')));
      return [new Date(v.at).toLocaleString('ru-RU'),v.client,v.server,v.sni||'—',v.version||'—',d];
    }));
  }
  $('tls-filter').oninput=renderTLS;
  $('tls-refresh').onclick=async()=>{
    try{sessions=await api('/ids/tls');renderTLS();}
    catch(e){$('tls-count').textContent=e.message;}
  };
  let dpTimer,dpView,dpBusy=false,dpJSON='';
  $('dp-policy').value=JSON.stringify({'stateful': true, 'default_input': 'drop', 'default_forward': 'drop', 'zones': [{'id': 'lan', 'name': 'LAN', 'kind': 'lan', 'interfaces': ['fast0']}, {'id': 'wan', 'name': 'WAN', 'kind': 'wan', 'interfaces': ['fast1']}], 'rules': [{'id': 'ping', 'name': 'Probe', 'enabled': true, 'family': 'ipv4', 'chain': 'forward', 'protocol': 'icmp', 'source_zone': 'lan', 'destination_zone': 'wan', 'action': 'accept', 'log_mode': 'off'}]},null,2);
  $('dp-policy').defaultValue=$('dp-policy').value;
  const dpProfile=$('dp-mode').closest('details');
  const egressExample=(id,source,destination)=>JSON.stringify({rules:[{
    id,name:'ICMP '+id,enabled:true,family:'ipv4',chain:'forward',protocol:'icmp',
    source,destination,action:'accept',log_required:true
  }]},null,2);
  $('dp-lan').defaultValue=egressExample('lan','198.51.100.0/24','192.0.2.0/24');
  $('dp-wan').defaultValue=egressExample('wan','192.0.2.0/24','198.51.100.0/24');
  dpProfile.oninput=()=>{
    $('dp-auto-info').textContent='';
    $('dp-save').disabled=true;dpJSON='';
    $('dp-plan').textContent='';
    const af=$('dp-mode').value==='af-packet-inline';
    const inline=af||$('dp-mode').value==='dpdk-inline';
    $('dp-af-note').hidden=!af;
    $('dp-l7-help').hidden=!af;
    $('dp-vfio-note').hidden=af;
    $('dp-auto').textContent=af?'Подставить экономный профиль':'Подобрать CPU, очереди и RSS';
    for(const id of ['dp-af-rx','dp-af-idle','dp-require-ips']) $(id).closest('label').hidden=!af;
    for(const id of ['dp-queues','dp-tx-queues','dp-rotate','dp-rss','dp-descriptors']) $(id).closest('label').hidden=af;
    $('dp-inline').hidden=!inline;
    for(const id of ['dp-in','dp-out','dp-routes','dp-policy','dp-mirror']) $(id).closest('label').hidden=inline;
    $('dp-copy').closest('fieldset').hidden=inline;
    $('dp-adapters').hidden=$('dp-pci-box').hidden=af||(!inline&&$('dp-mode').value!=='dpdk');
  };
  const dpDevices=[$('dp-dev0'),$('dp-dev1')];
  function renderAdapters(adapters){
    grid($('dp-devices'),['PCI','Драйвер','NUMA','IOMMU','Доступность для DPDK'],adapters.map(d=>[
      d.PCI,d.Driver||'—',d.NUMA==='-1'?'—':d.NUMA||'—',d.IOMMU||'—',d.Reason||'Готов к пробе'
    ]));
    const ready=adapters.filter(d=>!d.Reason);
    for(const select of dpDevices){
      const selected=select.value;
      const options=ready.map(d=>new Option(d.PCI,d.PCI));
      const ids=JSON.stringify(ready.map(d=>d.PCI));
      if(select.dataset.ids===ids)continue;
      select.dataset.ids=ids;
      select.replaceChildren(new Option(ready.length?'Выберите порт':'Нет свободных портов',''),...options);
      if(ready.some(d=>d.PCI===selected))select.value=selected;
    }
    $('dp-assign').disabled=ready.length<2;
  }
  $('dp-assign').onclick=()=>{
    dpProfile.oninput();
    const [inside,outside]=dpDevices.map(el=>el.value);
    if(!inside||!outside||inside===outside){
      $('dp-plan').textContent='Выберите два разных порта VFIO.';
      return;
    }
    $('dp-pci').value=inside+' '+outside;
  };
  $('dp-auto').onclick=()=>{
    dpProfile.oninput();
    const note=$('dp-auto-info');
    if($('dp-mode').value==='af-packet-inline'){
      const plan=dpView?.PacketSuggestion, cpu=dpView?.CPU;
      if(!plan||!cpu?.active||!cpu.panel?.length||[plan.Main,...plan.Workers].some(id=>cpu.panel.includes(id))){
        note.textContent='Подбор недоступен. Проверьте резерв CPU для панели и наличие трёх свободных ядер на одном узле NUMA.';return;
      }
      $('dp-cpu').value=plan.Main;
      $('dp-workers').value=plan.Workers.join(' ');
      $('dp-af-rx').value=plan.RX;
      $('dp-af-idle').checked=true;
      $('dp-buffers').value=plan.Buffers;
      note.textContent='Черновик AF_PACKET · CPU '+cpu.panel.join(', ')+' в резерве для панели. Проверьте план перед сохранением.';
      return;
    }
    const ids=$('dp-pci').value.trim().split(/\s+/);
    const ports=ids.map(id=>dpView?.Adapters?.find(p=>p.PCI===id&&!p.Reason&&p.Driver==='vfio-pci'));
    if(ids.length!==2||ids[0]===ids[1]||!ports.every(Boolean)||ports[0].NUMA!==ports[1].NUMA){
      note.textContent='Выберите два выделенных порта на одном узле NUMA и подставьте пару PCI.';return;
    }
    const numa=ports[0].NUMA, plan=dpView?.Suggestions?.['node'+numa];
    if(!plan||!dpView.CPU.active){note.textContent='Автоподбор недоступен. Проверьте резерв CPU панели, топологию ядер и свободные HugePages.';return;}
    for(const [id,value] of Object.entries({cpu:plan.Main,workers:plan.Workers.join(' '),queues:plan.RX,'tx-queues':plan.TX,descriptors:plan.Descriptors,buffers:plan.Buffers,rss:plan.RSS}))$('dp-'+id).value=value;
    $('dp-rotate').checked=false;
    note.textContent='Черновик · NUMA '+numa+' · RX / TX '+plan.RX+' / '+plan.TX+' · HugePages '+plan.Pages+' × 2 МиБ. Проверьте поддержку очередей и RSS на обоих портах.';
  };
  const dpZones=[$('dp-zone-in'),$('dp-zone-out')];
  function transitZones(){
    const zones=(snapshot?.config?.zones || []).filter(z=>!['vpn','management'].includes(z.kind));
    dpZones.forEach((select,i)=>{
      const selected=select.value||['lan','wan'][i];
      select.replaceChildren(new Option('Выберите зону',''),...zones.map(z=>new Option(z.name,z.id)));
      if(zones.some(z=>z.id===selected))select.value=selected;
    });
  }
  $('dp-copy').onclick=()=>{
    dpProfile.oninput();
    const ids=dpZones.map(el=>el.value);
    const draft=snapshot?.config;
    if(!draft||ids[0]===ids[1]||!ids.every(id=>id&&draft.zones.some(z=>z.id===id&&!['vpn','management'].includes(z.kind)))){
      $('dp-plan').textContent='Выберите две разные транзитные зоны.';
      return;
    }
    const zones=draft.zones.map(z=>({...z,interfaces:ids.includes(z.id)?['fast'+ids.indexOf(z.id)]:[]}));
    $('dp-policy').value=JSON.stringify({...draft,zones},null,2);
    $('dp-plan').textContent='Скопировано правил — '+draft.rules.length+'. Проверьте адреса портов, маршруты и профиль.';
  };
  $('logout').addEventListener('click',()=>{
    dpProfile.oninput();
    $('dp-policy').value=$('dp-policy').defaultValue;
    $('dp-rotate').checked=false;
    $('dp-return').value=$('dp-rss').value='';
    $('dp-af-rx').selectedIndex=0;
    $('dp-af-idle').checked=false;
    $('dp-require-ips').checked=false;
    for(const id of ['dp-lan','dp-wan','dp-cpu','dp-workers','dp-queues','dp-tx-queues','dp-buffers']) $(id).value=$(id).defaultValue;
    $('dp-descriptors').selectedIndex=0;
    dpZones.forEach(el=>el.replaceChildren());
  });
  $('dp-check').onclick=async()=>{
    dpProfile.oninput();
    const text=k=>$('dp-'+k).value.trim();
    try{
      const common={engine:text('mode'),cpu:Number(text('cpu')),ha:$('dp-ha').checked};
      const af=common.engine==='af-packet-inline';
      const inline=af||common.engine==='dpdk-inline';
      if(inline&&!/^\d+(?:\s+\d+)*$/.test(text('workers')))throw new Error('Укажите номера рабочих CPU через пробел.');
      const payload=JSON.stringify(inline?{
        ...common,pci:af?[]:text('pci').split(/\s+/),
        policy:{stateful:true,packet_audit:true,default_input:'drop',default_forward:'drop',zones:JSON.parse($('dp-policy').defaultValue).zones.map(z=>({...z,interfaces:[]})),rules:[]},
        inline:{
          ...(af?{af_packet_rx:Number(text('af-rx')),af_packet_idle:$('dp-af-idle').checked||undefined,require_ips:$('dp-require-ips').checked||undefined}
            :{rotate_wan:$('dp-rotate').checked||undefined,rss:text('rss')||undefined,rx_queues:Number(text('queues')),tx_queues:Number(text('tx-queues')),descriptors:Number(text('descriptors'))}),
          return_only:text('return'),buffers_per_numa:Number(text('buffers')),workers:text('workers').split(/\s+/).map(Number),lan:JSON.parse(text('lan')),wan:JSON.parse(text('wan'))
        }
      }:{...common,inside:text('in'),outside:text('out'),
        pci:text('mode')==='dpdk'?text('pci').split(/\s+/):[],mirror:$('dp-mirror').checked,
        routes:text('routes').split('\n').filter(Boolean).map(row=>{
          const parts=row.trim().split(/\s+/);
          if(parts.length!==2)throw new Error('В каждой строке маршрута укажите сеть и шлюз.');
          return {prefix:parts[0],via:parts[1]};
        }),policy:JSON.parse(text('policy'))},null,2);
      dpJSON=payload;
      const plan=await api('/sysctl/dataplane/preview',{method:'POST',body:payload});
      if(dpJSON!==payload)return;
      const placement=plan.rx?.length?[
        'План DPDK · минимум '+plan.huge_pages_2m+' страниц по 2 МиБ на одном узле NUMA',
        'RSS · '+$('dp-rss').selectedOptions[0].textContent+' · подтвердите поддержку на обоих портах',
        ...plan.rx.map(r=>'Поток '+r.worker+' · CPU '+r.cpu+(r.wan_queues?' · LAN '+r.queues.join(', ')+' · WAN '+r.wan_queues.join(', '):' · RX на обоих портах '+r.queues.join(', '))), ''
      ]:[];
      $('dp-plan').textContent=[...placement,...(plan.l7_bindings?['VPP · правил с L7 — '+plan.l7_bindings]:[]),...(plan.require_ips?['При запуске и во время работы требуется готовность IPS.']:[]),plan.startup,...(plan.interfaces||[]),...plan.commands,
        ...(plan.Bindings||[]).flatMap(b=>af?['ACL '+b.Side.toUpperCase()+' · '+b.Count+' записей в модуле аудита GFW']:[b.Create,b.Attach]),...(plan.return_only?['gfw return-only '+plan.return_only]:[]),...(plan.Activate||[])].join('\n');
      $('dp-save').disabled=false;
    }catch(e){$('dp-plan').textContent=e.message;}
  };
  $('dp-save').onclick=()=>{
    if(!dpJSON)return;
    const a=node('a');a.href=URL.createObjectURL(new Blob([dpJSON],{type:'application/json'}));
    a.download='dataplane.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
  function transitCount(bytes,packets){
    const value=dataUnits.bytes(bytes);
    value.append(' · '+packets.toLocaleString('ru')+' пак.');
    return value;
  }
  function transitGraph(history,started){
    const box=$('dp-plot');box.replaceChildren();
    const samples=history.map(x=>x.transit).filter(v=>v?.Started===started&&v.Ports?.length===2);
    const points=[];
    for(let i=1;i<samples.length;i++){
      const a=samples[i-1],b=samples[i],ms=b.At-a.At;
      if(ms<=0||ms>6000||b.Ports.some((p,j)=>p.RX<a.Ports[j].RX))continue;
      points.push([b.At,...b.Ports.map((p,j)=>(p.RX-a.Ports[j].RX)*1000/ms)]);
    }
    if(!points.length){box.textContent='Ожидаем данные для расчёта скорости…';return;}
    const end=samples.at(-1).At,peak=Math.max(...points.flatMap(p=>p.slice(1)));
    const rate=v=>v.toLocaleString('ru',{maximumFractionDigits:1})+' пак/с';
    const legend=node('div','','flex gap-4 flex-wrap text-sm mt-4');
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('viewBox','0 0 640 90');svg.setAttribute('width','100%');
    svg.setAttribute('role','img');svg.setAttribute('aria-label','Входящие пакеты VPP за две минуты');
    const draw=(d,color,width)=>{
      const path=document.createElementNS(svg.namespaceURI,'path');
      path.setAttribute('d',d);path.setAttribute('stroke',color);path.setAttribute('stroke-width',width);
      path.setAttribute('vector-effect','non-scaling-stroke');path.setAttribute('fill','none');svg.append(path);
    };
    draw('M2 4H638 M2 45.5H638 M2 87H638','#cbd5e1',1);
    const latest=points.at(-1);
    for(const [index,color] of ['#087f75','#d97706'].entries()){
      const label=node('span');
      const marker=node('span','● ');marker.style.color=color;
      label.append(marker,'fast'+index+' ↓ '+(latest[0]===end?rate(latest[index+1]):'—'));
      legend.append(label);
      draw(points.map(([t,...v],j)=>(!j||t-points[j-1][0]>6000?'M':'L')+(638-(end-t)*636/120000)+' '+(87-v[index]*83/Math.max(1,peak))).join(' '),color,2);
    }
    legend.append(node('span','Пик за 2 мин · '+rate(peak)));
    const labels=node('div','','flex justify-between text-xs');
    labels.append(node('span','−2 мин'),node('span','−1 мин'),node('span','Сейчас'));
    box.append(legend,svg,labels);
  }
  let auditGeneration=0, auditLoading=false, latestAudit=null;
  const comparisons=[];
  function resetAuditSample(){
    latestAudit=null;
    $('dp-snapshot').disabled=true;
    $('dp-interval').textContent='';
    for(const id of ['dp-audit-queues','dp-audit-graphs'])$(id).replaceChildren();
  }
  $('dp-clear').onclick=()=>{
    comparisons.length=0;
    $('dp-comparison').replaceChildren();
    $('dp-clear').hidden=true;
  };
  $('dp-snapshot').onclick=()=>{
    if(!latestAudit)return;
    comparisons.unshift(latestAudit);
    comparisons.length=Math.min(6,comparisons.length);
    grid($('dp-comparison'),['Режим в конце замера','Время','Отсчёты','Прямые, пак/с','Ответные, пак/с','VPP, пак/с','ClickHouse, соб/с','Пик очереди','Отклонено / потери NFQUEUE'],comparisons);
    $('dp-clear').hidden=false;
  };
  function auditGraphs(agent){
    const points=agent.history||[];
    renderQueueCharts(points,$('dp-audit-graphs'),true);
    const queues=Object.entries(agent.worker_queues||{}).map(([id,q])=>[id,trafficNumber(q.rows),dataUnits.bytes(q.bytes)]);
    if(queues.length)grid($('dp-audit-queues'),['Очередь потока VPP','Записей на диске','Занято'],queues);
    if(!points.length)return;
    const sum=k=>points.reduce((s,p)=>s+(p[k]||0),0);
    const mean=k=>trafficNumber(Math.round(sum(k)/points.length));
    const time=new Date(points.at(-1).at_ms).toLocaleTimeString('ru-RU');
    const engine=dpView?.Live?.Engine|| (dpView&&!dpView.Trial?'Linux':'Не определён');
    latestAudit=[engine,time,points.length,mean('original'),mean('reply'),mean('egress'),mean('delivered'),
      trafficNumber(Math.max(...points.map(p=>p.depth||0))),trafficNumber(sum('rejected'))+' / '+trafficNumber(sum('drops'))];
    $('dp-interval').textContent='Средние за '+points.length+' отсч. до '+time+'. До шести замеров в этой вкладке.';
    $('dp-snapshot').disabled=false;
  }
  function showIntegrity(state){
    const target=$('dp-integrity'),note=$('dp-integrity-note');
    target.replaceChildren();
    const plots=$('dp-integrity-plots'),caption=$('dp-integrity-caption'),hooks=$('dp-integrity-hooks');
    plots.replaceChildren();
    hooks.textContent=caption.textContent='';
    note.textContent='Ожидание сверки ClickHouse';
    const s=state?.sample,a=state?.agent;
    if(!s||!a)return;
    if(!s.run||s.run!==a.run||!s.at_ms||Date.now()-s.at_ms>90000){note.textContent='Для текущего запуска нет свежей сверки.';return;}
    const fmt=v=>Number.isSafeInteger(v)?v.toLocaleString('ru-RU'):'—';
    const h=a.audit?.hooks;
    if(h){
      const diff=h.after-h.before;
      hooks.textContent='FORWARD до / после NFQUEUE · '+fmt(h.before)+' / '+fmt(h.after)+' · GSO · '+fmt(a.audit.gso)+
        (diff?' · Разница '+fmt(diff)+'. Сравните счётчики после остановки тестового потока. Возможны пакеты в обработке, сегментация или отказы.':'');
    }
    const points=state.integrity||[];
    if(points.some(p=>p.complete)){
      trafficPlots(points,plots,[
        ['Пакеты с решением МСЭ','пак.',[['original','Прямые','#087d76'],['reply','Ответные','#3565bf']]],
        ['Расхождения при сверке','шт.',[['missing','Пропуски','#b72d51'],['duplicates','Дубли','#9e5a10'],['conflicts','Конфликты ID VPP','#9952ac']]]
      ],1800000,45000,30);
      caption.textContent='Каждая точка — отдельная сверка. Диапазоны могут пересекаться. Разрывы означают отсутствие завершённых проверок.';
    }
    if(!s.check?.window||!s.path){note.textContent=s.state==='pending'?'Ожидание выгрузки очереди':'Нет завершённой сверки.';return;}
    const c=s.check,p=s.path,w=c.window;
    const status={paired:'Пакеты и решения совпали',linux_paired:'Решения Linux подтверждены',uncertain:'Есть неоднозначные совпадения',mismatch:'Сверка выявила расхождения',errors:'Зафиксированы ошибки сборщика',pending:'Ожидание выгрузки'};
    const row=(name,total,actual,pairs)=>[name,fmt(total),fmt(actual),fmt(pairs)];
    grid(target,['Направление','В локальном журнале','В ClickHouse','Точных пар с решением МСЭ'],[
      row('Прямое',w.original,c.original,p.original_pairs),
      row('Ответное',w.reply,c.reply,p.reply_pairs),
      row('Всего',w.last-w.first+1,c.rows,p.kernel_pairs)
    ]);
    note.textContent=(status[s.state]||'Нет результата')+' · Диапазон '+w.first+'–'+w.last+' · '+new Date(s.at_ms).toLocaleTimeString('ru')+
      ' · Пропуски / дубли '+fmt(c.missing)+' / '+fmt(c.duplicates)+' · Без правила '+fmt(p.missing_rule)+
      ' · Неоднозначно '+fmt(p.ambiguous)+' · Некорректные решения '+fmt(p.invalid_rules)+
      ' · ID ядра '+fmt(c.queue_ids)+' · '+(!c.queue_ids?'Нумерация недоступна':c.queue_offsets!==1?'Разрыв нумерации NFQUEUE':c.queue_ids!==c.rows?'Частичная нумерация':'Порядок номеров сохранён')+
      (p.vpp_marked?' · Точные ID VPP туда / обратно '+fmt(p.vpp_original)+' / '+fmt(p.vpp_reply)+' · Конфликты '+fmt(p.vpp_conflicts):' · Сверка ID VPP недоступна')+'. Сверка охватывает FORWARD. Пакеты до него и доставка до клиента не учитываются.';
  }
  async function auditStatus(){
    if(auditLoading||document.hidden||$('page-accelerators').hidden||!$('login').hidden||!isAdmin())return;
    const generation=auditGeneration;
    const summary=$('dp-audit'), table=$('dp-audit-workers');
    const active=()=>generation===auditGeneration&&$('login').hidden&&isAdmin();
    const number=n=>Number.isFinite(n)?n.toLocaleString('ru-RU'):'—';
    const card=(title,value,caption)=>{
      const box=node('div');
      box.append(node('small',title),node('strong',value),node('small',caption));
      summary.append(box);
    };
    auditLoading=true;
    try{
      const state=await api('/traffic/status');
      if(!active())return;
      summary.replaceChildren();
      table.replaceChildren();
      resetAuditSample();
      showIntegrity(state.agent_error?null:state);
      const a=state.agent?.audit;
      if(state.agent_error||!a){summary.textContent='Статус агента недоступен';return;}
      auditGraphs(state.agent);
      card('Обработчик FORWARD',a.ready?'Готов':'Не готов','Прямые / ответные с запуска · '+number(a.original)+' / '+number(a.reply));
      card('Очередь ClickHouse',number(state.agent.queued),'Запись / подтверждение в секунду · '+number(state.agent.write_rate)+' / '+number(state.agent.ack_rate));
      card('Отказы и потери',number(a.rejected)+' / '+number(a.kernel_drops),'Отказы записи / потери NFQUEUE с запуска');
      if(a.queue_seen!=null)card('Номера NFQUEUE',number(a.queue_seen),'Разрывы / сообщения с флагом GSO · '+number(a.queue_breaks)+' / '+number(a.gso));
      if(state.agent.disk_free_bytes!=null)card('Свободно на диске',dataUnits.bytes(state.agent.disk_free_bytes),'Резерв перед записью аудита · 64 МиБ');
      card('Выход VPP',number(a.vpp_egress),'Запреты ACL / ошибки аудита · '+number(a.vpp_denied)+' / '+number(a.vpp_errors));
      if(a.reloadable||a.reloads)card('Перезагрузки сборщика',number(a.reloads||0),a.reloadable?'С сохранением очередей ядра':'Смена процесса сейчас недоступна');
      if(a.ring_frames)card('Общая память VPP',number(a.ring_rows)+' событий',number(a.ring_frames)+' блоков подтверждено на диске');
      if(state.sample){
        const {state:status,run,check,path,at_ms}=state.sample;
        const verdict={linux_paired:'Решения Linux подтверждены, связь с L7 и VPP неоднозначна',paired:'Пакеты и правила совпали',errors:'Есть ошибки сбора',mismatch:'Есть расхождения',uncertain:'Есть неоднозначные связи',idle:'Нет наблюдений',pending:'Ожидание выгрузки',unavailable:'Сверка недоступна'};
        const stale=Date.now()-at_ms>90000||run&&run!==state.agent.run;
        const details=[new Date(at_ms).toLocaleTimeString('ru')];
        if(check)details.push('ID '+number(check.ids)+' · пропуски / повторы '+number(check.missing)+' / '+number(check.duplicates));
        if(path?.flow_conflicts)details.push('Разные соединения или зоны '+number(path.flow_conflicts));
        if(path?.stamp_mismatch)details.push('Расхождение номеров или времени ядра '+number(path.stamp_mismatch)+' · совпало по соединению '+number(path.flow_candidates));
        if(path?.shared_trace)details.push('Повторяющиеся отпечатки '+number(path.shared_trace));
        if(path)details.push('Точных пар '+number(path.kernel_pairs)+' (по номеру '+number(path.ticket_pairs||0)+')'+' из '+number(path.packets)+' · возможные связи с L7 '+number(path.l7)+' · VPP '+number(path.vpp));
        card('Автосверка диапазона',stale?'Данные устарели':verdict[status]||'Нет данных',details.join(' · '));
      }
      card('Ошибки NFQUEUE / переподключения',number(a.errors)+' / '+number(a.rebinds??0),'С запуска обработчика');
      if(state.receipt)card('Последняя сверка',number(state.receipt.rows)+' соб.',number(state.receipt.checks??1)+' проверок · '+number(state.receipt.duration_ms)+' мс');
      const workers=Object.entries(a.worker_details||{});
      const total=workers.reduce((sum,[,d])=>sum+d.lan+d.wan,0);
      const share=n=>total?(n/total).toLocaleString('ru-RU',{style:'percent',maximumFractionDigits:1}):'—';
      const rows=workers.map(([id,d])=>[id,number(d.lan),number(d.wan),share(d.lan+d.wan),number(d.denied)]);
      if(rows.length)grid(table,['Поток VPP','К LAN','К WAN','Доля событий с запуска','Из них отклонено'],rows);
    }catch(e){
      if(active()){showIntegrity(null);resetAuditSample();summary.textContent='Состояние аудита недоступно';table.replaceChildren();}
    }finally{auditLoading=false;}
  }
  async function dataplane(){
    if(dpBusy||$('page-accelerators').hidden||!$('login').hidden||!isAdmin())return;
    dpBusy=true;
    try{
      const a=await api('/sysctl/dataplane'),v=a.Live;
      if(!isAdmin()||!$('login').hidden)return;
      dpView=a;
      $('dp-state').textContent=v?v.Engine+' · '+(v.Confirmed?'подтверждено':'ожидает подтверждения')+(v.HA?' · HA':'')+(v.Mirror?' · зеркало':''):a.Note||(a.Trial?'Запускается':'Остановлен · '+a.Ready);
      $('dp-start').hidden=!a.Ready||!!a.Trial||!!v;
      $('dp-confirm').hidden=!a.Trial||!v||v.Confirmed;
      $('dp-stop').hidden=!a.Trial;
      const status=(key,label)=>label+' '+(a[key]?'✓':'—');
      $('dp-info').textContent=[status('VPP','VPP'),status('DPDK','testpmd'),status('DPDKPlugin','VPP DPDK'),status('XDPPlugin','VPP AF_XDP'),status('VFIO','VFIO'),
        'HugePages свободно '+a.HugeFree+' из '+a.HugeTotal+' по '+a.PageKB+' КиБ','CPU панели '+(a.CPU.panel?.join(', ')||'—'),'рабочие CPU '+(a.CPU.workers?.join(', ')||'—'),a.CPU.warning].filter(Boolean).join(' · ');
      grid($('dp-ports'),['Порт','Драйвер','PCI','NUMA','IOMMU','RX / TX','SR-IOV'],(a.Ports||[]).map(p=>[p.Name,p.Driver||'—',p.PCI||'—',p.NUMA==='-1'?'—':p.NUMA||'—',p.IOMMU||'—',p.RX+' / '+p.TX,p.MaxVFs?p.VFs+' / '+p.MaxVFs:'—']));
      renderAdapters(a.Adapters||[]);
      grid($('dp-numa'),['NUMA','CPU','Свободно 2 МиБ','Свободно 1 ГиБ'],(a.Nodes||[]).map(n=>[n.Name,n.CPUs,n.Free2M,n.Free1G]));
      if(v){
        grid($('dp-counters'),['Порт','Принято','Передано','Отброшено','Ошибки RX','Ошибки TX'],v.Ports.map(p=>[p.Name,transitCount(p.RXBytes,p.RX),transitCount(p.TXBytes,p.TX),p.Drops,p.RXErrors??'—',p.TXErrors??'—']));
        try{transitGraph((await api('/metrics/history')).samples,v.Started);}
        catch{$('dp-plot').textContent='История скоростей пока недоступна.';}
      }else{$('dp-plot').replaceChildren();$('dp-counters').replaceChildren();}
    }catch(e){$('dp-state').textContent=e.message;dpView=null;for(const k of ['start','confirm','stop'])$('dp-'+k).hidden=true;}
    finally{dpBusy=false;}
  }
  for(const action of ['start','confirm','stop'])$('dp-'+action).onclick=async()=>{
    if(!dpView||dpBusy)return;
    const id=action==='start'?dpView.Ready:dpView.Trial;
    if(!confirm({start:'Запустить профиль с диска шлюза на 90 секунд?',confirm:'Транзит и доступ к управлению проверены?',stop:'Остановить выделенный транзит VPP?'}[action]))return;
    dpBusy=true;
    try{await api('/sysctl/dataplane/'+action,{method:'POST',body:JSON.stringify({id})});$('dp-error').textContent='Команда отправлена. Проверьте состояние службы.';}
    catch(e){$('dp-error').textContent=e.message;}
    finally{dpBusy=false;void dataplane();}
  };
  async function hardware(run=false){
    $('hw-run').disabled=$('hw-refresh').disabled=true;
    $('hw-status').textContent=run?'Выполняется замер…':'';
    try{
      const a=await api('/sysctl/'+(run?'benchmark':'hardware'),run?{method:'POST',body:'{}'}:{});
      const t=a.ktls;
      grid($('hw-inventory'),['Узел','Состояние'],[
        ['Процессор',a.cpu+' · логических ЦП '+a.cores],
        ['Инструкции',[a.aes?'AES':'',a.vaes?'VAES':''].filter(Boolean).join(' · ')||'Не обнаружены'],
        ['kTLS · активные TX / RX',t.TlsCurrTxSw!=null?
          'В ядре '+t.TlsCurrTxSw+' / '+t.TlsCurrRxSw+' · на карте '+t.TlsCurrTxDevice+' / '+t.TlsCurrRxDevice:'Счётчики недоступны'],
        ['Intel QuickAssist',a.qat?.join(', ')||'Драйвер не обнаружен'],
        ['GPU',a.gpu.device||a.gpus?.join(', ')||'Драйвер не обнаружен']
      ]);
      if(run){
        const rate=v=>v.toLocaleString('ru-RU')+' поисков/с';
        $('hw-status').textContent=a.error||'Результаты проверены. Измерена скорость поиска по списку, без обработки TLS.';
        grid($('hw-rates'),['Тест','Скорость'],[
          ['Поиск IOC · CPU',rate(a.cpu_rate)],
          ['Поиск IOC · '+(a.gpu.device||'OpenCL'),a.gpu.rate?rate(a.gpu.rate):'Нет результата'],
          ['AES-128-GCM · CPU · 16 КиБ',dataUnits.size(a.aes_rate)+'/с']
        ]);
      }
    }catch(e){$('hw-status').textContent=e.message;}
    finally{$('hw-run').disabled=$('hw-refresh').disabled=false;}
  }
  $('hw-run').onclick=()=>void hardware(true);
  $('hw-refresh').onclick=()=>{void hardware();void dataplane();};
  const form=$('https-form'), f=form.elements;
  let policy={},pem='',loading=false;
  for(const field of [f.ioc,f.signatures]){
    field.add(new Option('Выключено','off'));
    field.add(new Option('Запись в журнал','alert'));
    field.add(new Option('Блокировка','block'));
  }
  function showPolicy(data,logsOnly){
    const labels={client_denied:'Клиент вне списка',no_sni:'Нет доступного SNI',dns_mismatch:'IP исключения не подтверждён',denied:'Домен вне списка',block:'Блокировка',alert:'Срабатывание',clean:'Проверено',proxy:'Без анализа',bypass:'Исключение',empty:'Нет тела',unavailable:'Сканер недоступен',limit:'Лимит или обрыв',unsupported:'Формат не поддержан',error:'Ошибка соединения'};
    grid($('https-log'),['Время','Правило','Клиент','Домен','HTTP','Обработка','Объём','Решение','Suricata','В очереди, мс','Проверка, мс','SID'],(data.events||[]).map(v=>{
      const checked=['clean','alert','block'].includes(v.result);
      return [
        new Date(v.time).toLocaleString('ru-RU'),v.rule||'CONNECT',v.client,v.host||'—',v.protocol||'—',v.engine||'—',dataUnits.bytes(v.bytes),labels[v.result]||v.result,
        checked?(v.verdict.reused?'Повторное использование':'Запуск'):'—',
        checked?v.verdict.wait_ms:'—',checked?(v.verdict.scan_ms||'<1'):'—',v.verdict.sids?.join(', ')||'—'
      ];
    }));
    $('https-state').textContent=data.running?'Работает':data.error?'Ошибка':'Выключен';
    $('https-state').classList.toggle('healthy',data.running);
    if(logsOnly)return;
    policy=data.policy;pem=data.certificate;
    $('https-ca').hidden=!!(policy.enabled||policy.transparent);
    $('https-ca').textContent=policy.ca?'Заменить CA':'Создать выделенный CA';
    $('https-cert').disabled=!pem;
    f.enabled.checked=policy.enabled;
    f.transparent.checked=!!policy.transparent;
    f.listen.value=policy.listen;
    f.engine.value=policy.engine||'cpu';
    for(const k of ['clients','inspect','bypass'])f[k].value=(policy[k]||[]).join('\n');
    for(const k of ['signatures','ioc'])f[k].value=policy[k]||'off';
    $('https-error').textContent=data.error||'';
  }
  async function https(method='GET',logsOnly=false){
    if(loading)return;
    loading=true;
    $('https-save').disabled=$('https-ca').disabled=true;
    try{
      const body={revision:policy.revision,ca:policy.ca};
      if(method==='PUT'){
        for(const k of ['listen','engine','ioc','signatures'])body[k]=f[k].value.trim();
        body.enabled=f.enabled.checked;
        body.transparent=f.transparent.checked;
        for(const k of ['clients','inspect','bypass'])body[k]=f[k].value.split(/\s+/).filter(Boolean);
      }
      const data=await api('/pki/https'+(method==='POST'?'/ca':''),method==='GET'?{}:{method,body:JSON.stringify(body)});
      if(method==='POST'){
        const edits=new FormData(form),enabled=f.enabled.checked,transparent=f.transparent.checked;
        showPolicy(data,false);
        for(const [k,v] of edits)if(k!=='enabled'&&k!=='transparent')f[k].value=v;
        f.enabled.checked=enabled;
        f.transparent.checked=transparent;
      }else showPolicy(data,logsOnly);
      if(method==='PUT')$('https-error').textContent='Политика сохранена';
    }catch(e){$('https-error').textContent=e.message;}
    finally{loading=false;$('https-save').disabled=$('https-ca').disabled=policy.revision==null;}
  }
  $('https-quic').onclick=()=>{filterTraffic({proto:17,dport:443});location.hash='traffic';};
  $('https-match').onclick=()=>{
    const host=$('https-domain').value.trim().toLowerCase().replace(/\.$/,'');
    const match=field=>field.value.trim().split(/\s+/).find(x=>x===host||(!f.enabled.checked&&(x==='*'||x.startsWith('*.')&&host.endsWith(x.slice(1)))));
    const skip=match(f.bypass),inspect=match(f.inspect);
    $('https-decision').textContent=!host||host.includes('*')?'Введите имя сайта без маски':
      skip?'Исключение по '+skip:inspect?'Проверка по '+inspect:'Вне списка проверки';
  };
  $('https-refresh').onclick=()=>void https('GET',true);
  $('https-ca').onclick=()=>{if(!policy.ca||confirm('Заменить CA? Потребуется обновить доверенный сертификат на всех клиентах.'))void https('POST');};
  $('https-cert').onclick=()=>{
    if(!pem)return;
    const link=node('a');
    link.href=URL.createObjectURL(new Blob([pem],{type:'application/x-pem-file'}));
    link.download='gfw-https-ca.crt';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  };
  form.onsubmit=e=>{e.preventDefault();void https('PUT');};
  function page(name){
    clearInterval(dpTimer);
    auditGeneration++;
    showIntegrity(null);
    $('dp-audit').replaceChildren();
    $('dp-audit-workers').replaceChildren();
    resetAuditSample();
    $('dp-clear').onclick();
    if(name==='accelerators'){
      transitZones();void hardware();
      const poll=()=>{void dataplane();void auditStatus();};
      poll();dpTimer=setInterval(poll,5000);
    }
    if(name==='tlsproxy')void https();
    if(name==='tlslog') $('tls-refresh').click();
    else {sessions=[];$('tls-rows').replaceChildren();}
    clearInterval(timer);
    if(name==='adapters'){cpus.value='';draft={};void load('plan',true);}
  }
  return {page,grid};
})();
