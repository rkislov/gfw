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
  $('hw-refresh').onclick=()=>void hardware();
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
    if(name==='accelerators')void hardware();
    if(name==='tlsproxy')void https();
    if(name==='tlslog') $('tls-refresh').click();
    else {sessions=[];$('tls-rows').replaceChildren();}
    clearInterval(timer);
    if(name==='adapters'){cpus.value='';draft={};void load('plan',true);}
  }
  return {page,grid};
})();
