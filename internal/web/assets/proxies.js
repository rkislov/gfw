'use strict';

const proxyView=(()=>{
  let engine='',seq=0,state,draft,dirty=false,busy=false,tab='general',timer;
  const dialog=$('proxy-modal'),fields=$('proxy-fields'),form=$('proxy-form');
  const ng=()=>engine==='nginx';
  const labels={
    general:'Настройки службы',pools:'Пулы серверов',servers:'Реальные серверы',frontends:'Точки входа',routes:'Правила и действия',
    checks:'Проверки доступности',acls:'Условия ACL',headers:'Заголовки защиты',limits:'Зоны ограничений',status:'Статистика',logs:'Журнал обращений',preview:'Просмотр конфигурации',
    cache_mib:'Кеш на диске, МиБ',cache:'Кеш HTTP 200, с',stick:'Привязка клиента, с',rewrite:'Заменить префикс на',health:'Состояние серверов',name:'Название',address:'IP-адрес',port:'Порт',weight:'Вес',backup:'Резервный',pool:'Пул',algorithm:'Балансировка',mode:'Режим',host:'Домен',certificate:'Сертификат',frontend:'Точка входа',path:'Путь',type:'Тип',value:'Значение',
    keepalive:'Keepalive',tls_name:'Имя сервера TLS',check:'Проверка',max_conn:'Макс. соединений',failures:'Неудачных попыток',fail_timeout:'Пауза, с',disabled:'На обслуживании',
    http2:'HTTP/2',limit:'Зона ограничений',acl:'ACL',action:'Действие',exact:'Точное совпадение',websocket:'WebSocket',invert:'Инверсия «НЕ»',interval:'Интервал, с',rise:'Успехов до включения',fall:'Ошибок до отключения',
    hsts:'HSTS, с',frame:'X-Frame-Options',nosniff:'Запретить определение MIME',referrer:'Referrer-Policy',rate:'Запросов/с на IP',burst:'Всплеск',connections:'Лимит соединений',
    workers:'Рабочие процессы',connect:'Подключение, с',client:'Тайм-аут клиента, с',server:'Тайм-аут сервера, с',body:'Размер запроса, МиБ',gzip:'Сжатие gzip',hide_version:'Скрыть версию NGINX',logging:'Журнал и счётчики обращений',retries:'Повторы подключения'
  };
  const labelsNG={pools:'Группы Upstream',servers:'Серверы Upstream',frontends:'HTTP-сайты',routes:'Расположение URL · Location',acls:'IP-списки доступа',pool:'Upstream',frontend:'Сайт'};
  const title=k=>(ng()&&labelsNG[k])||labels[k];
  const groups=()=>ng()?{
    'Основные':['general'],'HTTP(S)':['frontends','routes','headers'],'Потоки':['streams'],'Upstream':['servers','pools'],'Доступ':['acls','limits'],'Мониторинг':['status','logs'],'Конфигурация':['preview']
  }:{
    'Основные':['general'],'Виртуальные службы':['frontends','pools'],'Реальные серверы':['servers','checks'],'Правила и проверки':['acls','routes'],'Мониторинг':['status','health','logs'],'Конфигурация':['preview']
  };
  labels.streams='Серверы TCP / UDP';
  const collection=()=>tab==='streams'?'frontends':tab;
  const records=k=>draft[k==='streams'?'frontends':k].map((row,i)=>({row,i})).filter(({row})=>
    !ng()||!['frontends','streams'].includes(k)||(['tcp','udp'].includes(row.mode)===(k==='streams')));
  const lists=['pools','servers','frontends','routes','checks','acls','headers','limits'];
  const algorithms=()=>({roundrobin:'По очереди с весами',leastconn:'Меньше соединений',source:'По IP клиента',...ng()?{}:{first:'Первый доступный',random:'Случайный'}});
  const actions={proxy:'Выбрать пул',deny:'Запретить · 403',redirect:'На HTTPS · 301'};
  function columns(){
    return {
      pools:['name','algorithm',ng()?'keepalive':'check','tls_name'],
      servers:['name','address','port','pool','weight','backup','disabled'],
      frontends:['name','address','port','mode','host','pool','certificate'],streams:['name','address','port','mode','pool'],
      routes:ng()?['frontend','path','exact','action','pool','websocket']:['frontend','acl','invert','path','action','pool'],
      checks:['name','type','path','status','interval','rise','fall'],acls:['name','type','value'],
      headers:['name','frame','nosniff','referrer','hsts'],limits:['name','rate','burst','connections']
    }[tab];
  }
  const numbers={
    cache_mib:[0,1024,0],cache:[0,86400,0],stick:[0,86400,0],port:[1,65535,80],weight:[1,256,1],max_conn:[0,65535,0],failures:[1,100,2],fail_timeout:[1,3600,10],workers:[1,32,1],
    connections:[0,65535,0],keepalive:[0,4096,0],connect:[1,300,5],client:[1,86400,60],server:[1,86400,60],body:[1,4096,1],retries:[1,10,3],
    interval:[1,3600,3],rise:[1,100,2],fall:[1,100,2],status:[100,599,200],hsts:[0,63072000,0],rate:[1,10000,20],burst:[0,10000,0]
  };
  const flags=['disabled','backup','invert','websocket','exact','http2','nosniff','logging','gzip','hide_version'];
  const descriptions={
    health:'Текущие показатели серверов HAProxy из локального сокета статистики. Серверы на обслуживании исключены.',general:'Изменения попадут в общий черновик этой службы. После применения у вас будет 120 секунд на подтверждение.',
    pools:'Сначала создайте группу, затем назначьте ей основной сервер. Для защищённого соединения с сервером укажите имя TLS для проверки сертификата.',
    servers:'Назначьте сервер группе. Режим обслуживания исключает сервер из конфигурации до следующего включения.',
    frontends:'Используйте IP интерфейса шлюза. Порты 22 и 8443 зарезервированы. Правила межсетевого экрана задаются отдельно.',
    streams:'Для TCP и UDP нужен модуль NGINX Stream. В Ubuntu он входит в libnginx-mod-stream. Используйте отдельную группу для каждого протокола.',
    checks:'Для HTTP задайте путь и ожидаемый статус. Назначьте проверку пулу. По умолчанию HAProxy проверяет TCP каждые 3 секунды.',
    headers:'Назначьте профиль сайту. HSTS применяется только для HTTPS. Нулевое значение отключает HSTS.',
    limits:'Лимиты действуют на каждый IP клиента. Назначьте зону HTTP-сайту. При превышении лимита сервер вернёт 429.',
    logs:'Последние 80 обращений с момента запуска процесса. Содержимое запросов и URL не сохраняются.',
    status:'Счётчики относятся к запущенной службе. Включите журнал в основных настройках для сбора статистики.',
    preview:'Конфигурация из текущего черновика. Перед применением запустите проверку установленным пакетом.'
  };
  const hints={
    cache_mib:'0 — выключен. Для кеширования укажите срок в Location.',
    cache:'0 — выключен. Только общедоступные ответы с Cache-Control public. Заголовки сервера имеют приоритет.',
    stick:'0 — выключено. При включении HAProxy закрепляет IP за сервером на указанный срок.',rewrite:'Например, / заменит префикс /api/ перед отправкой на сервер. Пустое поле оставляет путь без изменений.',
    tls_name:'Оставьте пустым для обычного соединения. Для TLS используется системное хранилище доверенных сертификатов.',
    host:'Необязательное доменное имя без схемы и порта.',certificate:'Файл ИМЯ.pem в каталоге tls службы. Укажите только ИМЯ.',
    max_conn:'0 — без ограничения',hsts:'0 — выключено',value:'Для IP укажите CIDR по одному в строке. Один IPv4 записывается с /32.',
    path:'Начните с /. Без параметров запроса.',logging:'IP, метод или точка входа, код и байты. Журнал очищается при перезапуске.',
    keepalive:'Количество постоянных соединений на процесс. 0 — выключено.',disabled:'Сервер не получает новые подключения после применения.'
  };
  function button(text,fn,cls='control'){
    const b=node('button',text,cls);b.type='button';b.onclick=fn;b.disabled=busy;return b;
  }
  function message(text,error=false){
    $('proxy-message').textContent=text;
    $('proxy-message').classList.toggle('proxy-error',error);
  }
  function mark(){dirty=true;draw();message('Черновик в браузере. Проверьте конфигурацию перед применением.');}
  function choices(k){
    const ref={pool:'pools',frontend:'frontends',headers:'headers',limit:'limits',check:'checks',acl:'acls'}[k];
    if(ref){
      const names=draft[ref].filter(r=>ref!=='frontends'||['http','https'].includes(r.mode)).map(r=>[r.name,r.name]);
      if(!['pool','frontend'].includes(k))names.unshift(['',k==='acl'&&!ng()?'Префикс пути':k==='check'?'TCP · по умолчанию':'Не выбрано']);
      if(!names.length)names.push(['','Сначала заполните «'+title(ref)+'»']);
      return names;
    }
    const items={
      mode:tab==='streams'?{tcp:'TCP',udp:'UDP'}:{http:'HTTP',https:'HTTPS',...ng()?{}:{tcp:'TCP'}},
      algorithm:algorithms(),action:actions,
      type:tab==='checks'?{tcp:'TCP',http:'HTTP GET'}:ng()?{allow:'Разрешить только эти сети',deny:'Запретить эти сети'}:{src:'Сеть источника',host:'Имя сайта',path:'Префикс пути',method:'Метод HTTP'},
      frame:{'':'Выключено',DENY:'DENY',SAMEORIGIN:'SAMEORIGIN'},
      referrer:{'':'Выключено','no-referrer':'no-referrer','same-origin':'same-origin','strict-origin-when-cross-origin':'strict-origin-when-cross-origin'}
    }[k];
    return items?Object.entries(items):null;
  }
  function field(k,row){
    const general=tab==='general';
    const caption=k==='status'?'Ожидаемый код HTTP':k==='keepalive'&&general?'Keepalive, с':k==='connections'&&general&&ng()?'Соединений на процесс':title(k);
    const l=node('label',caption);
    const opts=choices(k);
    const input=node(opts?'select':k==='value'?'textarea':'input','','control w-full');
    input.name=k;
    input.required=!['rewrite','host','check','tls_name','headers','limit','acl','frame','referrer'].includes(k);
    if(opts){
      for(const [v,t] of opts)input.add(new Option(t,v));
      if(row[k]!==undefined&&opts.some(([v])=>v===row[k]))input.value=row[k];
    }else if(flags.includes(k)){
      input.type='checkbox';input.className='';input.required=false;input.checked=!!row[k];l.className='proxy-flag';
    }else if(numbers[k]){
      let [min,max,value]=numbers[k];
      if(general&&k==='connections'){min=1;value=ng()?512:4096;}
      if(general&&k==='keepalive'){min=1;max=3600;value=75;}
      if(tab==='servers'&&k==='port')value=8080;
      input.type='number';input.min=min;input.max=max;input.value=row[k]??value;
    }else{
      if(['name','certificate'].includes(k))input.pattern='[A-Za-z][A-Za-z0-9_\\-]{0,47}';
      input.placeholder=({name:'web-01',address:tab==='servers'?'IP сервера':'IP интерфейса шлюза',tls_name:'backend.example.org',host:'shop.example.org',certificate:'shop',path:'/api/'})[k]||'';
      input.value=row[k]??(tab==='checks'&&k==='path'?'/':'');
    }
    if(flags.includes(k))l.prepend(input);else l.append(input);
    const tip=k==='keepalive'&&general?'':hints[k];
    if(tip)l.append(node('small',tip));
    return input;
  }
  function values(inputs){
    return Object.fromEntries(Object.entries(inputs).filter(([,v])=>!v.disabled).map(([k,v])=>[k,v.type==='checkbox'?v.checked:v.type==='number'?v.valueAsNumber:v.value.trim()]));
  }
  function references(key,name){
    const links={pools:[['servers','pool'],['frontends','pool'],['routes','pool']],frontends:[['routes','frontend']],checks:[['pools','check']],headers:[['frontends','headers']],limits:[['frontends','limit']],acls:[['frontends','acl'],['routes','acl']]};
    return (links[key]||[]).flatMap(([list,k])=>draft[list].filter(v=>v[k]===name).map(v=>({v,k})));
  }
  function edit(index){
    const list=draft[collection()],row=list[index]||{};
    fields.replaceChildren();
    $('proxy-title').textContent=title(tab)+(index==null?' · добавление':' · изменение');
    const warn=$('proxy-warning');warn.textContent='';
    const inputs={};
    const keys=[...columns()];
    if(tab==='pools'&&!ng())keys.push('stick');
    if(tab==='routes'&&ng())keys.push('rewrite','cache');
    if(tab==='servers')keys.push('max_conn',...ng()?['failures','fail_timeout']:[]);
    if(tab==='frontends')keys.push('http2',...ng()?['headers','acl','limit']:[]);
    for(const k of keys){
      const v=inputs[k]=field(k,row);fields.append(v.parentElement);
    }
    const show=(k,yes)=>{if(inputs[k]){inputs[k].disabled=!yes;inputs[k].parentElement.hidden=!yes;}};
    function visibility(){
      if(inputs.mode){
        const mode=inputs.mode.value;
        show('host',mode!=='tcp');show('certificate',mode==='https');show('http2',mode==='https');
      }
      if(tab==='checks'){show('path',inputs.type.value==='http');show('status',inputs.type.value==='http');}
      if(tab==='routes'){
        const proxy=inputs.action.value==='proxy';
        show('pool',proxy);show('websocket',proxy);show('rewrite',proxy);show('cache',proxy&&!inputs.websocket?.checked);
        show('path',!inputs.acl?.value);show('invert',!!inputs.acl?.value);
      }
      if(tab==='acls'){
        const t=inputs.type.value;
        inputs.value.placeholder=({host:'store.example.org',path:'/api/',method:'GET'})[t]||'10.2.0.0/24';
        inputs.value.parentElement.querySelector('small').hidden=['host','method','path'].includes(t);
      }
    }
    fields.onchange=visibility;visibility();
    form.onsubmit=e=>{
      e.preventDefault();
      const item=values(inputs);
      if(item.name&&list.some((x,i)=>i!==index&&x.name===item.name)){
        warn.textContent='Такое название уже существует.';return;
      }
      if(item.cache&&!draft.settings.cache_mib){warn.textContent='Сначала задайте размер кеша в основных настройках.';return;}
      if(item.path&&!item.path.startsWith('/')){warn.textContent='Путь должен начинаться с /';return;}
      if(item.port&&tab!=='servers'&&[22,8443].includes(item.port)){warn.textContent='Порты 22 и 8443 зарезервированы для управления.';return;}
      if(index==null)list.push(item);
      else{
        if(item.name!==row.name)for(const {v,k} of references(collection(),row.name))v[k]=item.name;
        list[index]=item;
      }
      dialog.close();mark();
    };
    dialog.showModal();
  }
  function remove(i){
    const key=collection(),r=draft[key][i];
    if(references(key,r.name).length)return message('Сначала удалите ссылки на эту запись.',true);
    if(confirm('Удалить «'+(r.name||r.path||r.acl)+'» из черновика?')){draft[key].splice(i,1);mark();}
  }
  function validGeneral(){
    return tab!=='general'||[...$('proxy-table').querySelectorAll('input')].every(input=>input.reportValidity());
  }
  function goto(next){
    if(!validGeneral())return;
    tab=next;draw();

  }
  function navigation(){
    const menus=Object.entries(groups()),current=menus.find(([,keys])=>keys.includes(tab))[1];
    const nav=(name,key,active)=>{
      const b=button(name,()=>goto(key),'proxy-nav');
      b.dataset.tab=key;
      if(active)b.setAttribute('aria-current','page');
      return b;
    };
    $('proxy-groups').replaceChildren(...menus.map(([name,keys])=>nav(name,keys[0],keys===current)));
    $('proxy-tabs').hidden=current.length===1;
    $('proxy-tabs').replaceChildren(...current.map(key=>nav(title(key)+(lists.includes(key)?' · '+records(key).length:''),key,key===tab)));
  }
  function general(host){
    const sections=[
      ['Производительность',ng()?['workers','connections','body','cache_mib']:['connections','retries']],
      ['Тайм-ауты',ng()?['connect','client','server','keepalive']:['connect','client','server']],
      ['Параметры HTTP и журнала',ng()?['hide_version','gzip','logging']:['logging']]
    ];
    for(const [name,keys] of sections){
      const section=node('fieldset','','proxy-options');
      section.append(node('legend',name));
      for(const k of keys){
        const v=field(k,draft.settings);
        v.disabled=busy||!!state.deadline;
        v.oninput=()=>{
          dirty=true;
          $('proxy-status').textContent='Черновик · '+(state.running?'служба работает':'служба не запущена');
          $('proxy-reset').hidden=false;
          if(v.checkValidity())draft.settings[k]=v.type==='checkbox'?v.checked:v.valueAsNumber;
        };
        section.append(v.parentElement);
      }
      host.append(section);
    }
    const overview=node('div','','proxy-summary');
    for(const k of ['pools','servers','frontends','routes']){
      overview.append(button(title(k)+' · '+records(k).length,()=>goto(k),'ops-action'));
    }
    host.append(overview);
  }
  function activity(host){
    const stats=state.stats,rows=stats?.recent||[];
    if(tab==='health'){
      policyTable(host.id,['Пул','Сервер','Состояние','Проверка','Соединений','Всего'],(state.health||[]).map(r=>[r.pool,r.server,r.status,r.check,r.active,r.total]),state.running?'Нет данных из сокета HAProxy':'HAProxy не запущен');
    }else if(tab==='logs'){
      policyTable(host.id,['Время','Клиент',ng()?'Метод / протокол':'Точка входа','Код','Объём'],[...rows].reverse().map(v=>[
        new Date(v.at*1000).toLocaleString('ru'),v.client,v.service,String(v.status||'—'),dataUnits.bytes(v.bytes)
      ]),stats?'Обращений пока нет':'Для сбора событий включите журнал и запустите службу');
    }else{
      const data=[['Служба',state.running?'Работает':'Не запущена'],['Точки входа',state.config.frontends?.length||0],['Серверы в конфигурации',state.config.servers?.length||0],
        ['Обращения',stats?.requests],['Ответы 4xx и 5xx',stats?.failures],['Передано',stats?.bytes==null?null:dataUnits.bytes(stats.bytes)]];
      policyTable(host.id,['Показатель','Значение'],data.map(([name,v])=>[name,v==null?'Нет данных':v instanceof Node?v:v.toLocaleString('ru')]),'Нет данных');
    }
    host.append(button('Обновить показатели',async()=>{
      const id=seq,at=tab;
      try{
        const out=await api('/proxies/'+engine);
        if(seq!==id||tab!==at)return;
        if(out.revision!==state.revision)return message('Состояние изменилось. Обновите страницу.',true);
        state=out;draw();
      }catch(e){if(id===seq)message(e.message,true);}
    }));
  }
  async function preview(){
    const id=seq,host=$('proxy-table');
    host.textContent='Подготовка конфигурации…';
    try{
      const out=await api('/proxies/'+engine+'/preview',{method:'POST',body:JSON.stringify({revision:state.revision,config:draft})});
      if(seq!==id||tab!=='preview')return;
      const link=node('a','Скачать '+engine+'.conf','ops-action');
      link.download=engine+'.conf';
      link.onclick=()=>{
        const url=URL.createObjectURL(new Blob([out.text],{type:'text/plain'}));
        link.href=url;setTimeout(()=>URL.revokeObjectURL(url),2000);
      };
      link.href='#';
      host.replaceChildren(link,node('pre',out.text,'proxy-code'));
    }catch(e){if(seq===id&&tab==='preview')host.textContent=e.message;}
  }
  function draw(){
    const pending=!!state.deadline;
    const tools=$('proxy-controls');
    $('proxy-status').textContent=(state.running?'Работает':state.config.enabled?'Остановлена':'Выключена')+(dirty?' · Черновик':'');
    tools.replaceChildren();
    if(pending){
      tools.append(button('Подтвердить',()=>call('confirm'),'control primary'),button('Откатить',()=>call('rollback')));
    }else{
      const on=node('input','');on.type='checkbox';on.checked=draft.enabled;on.disabled=busy;on.id='proxy-on';
      on.onchange=()=>{if(!validGeneral()){on.checked=draft.enabled;return;}draft.enabled=on.checked;mark();};
      const l=node('label',' Включить службу','flex items-center gap-2');l.prepend(on);
      const reset=button('Сбросить',reload);reset.hidden=!dirty;reset.id='proxy-reset';
      tools.append(l,reset,button('Проверить',()=>call('check')),button('Применить',()=>call('apply'),'control primary'));
    }
    navigation();
    $('proxy-section').textContent=title(tab);
    $('proxy-hint').textContent=descriptions[tab]||({
      acls:ng()?'Выберите разрешённые или запрещённые сети в CIDR. Назначьте список HTTP-сайту.':'Используйте условия по IP, домену, пути или методу в правилах точки входа.',
      routes:ng()?'Приоритет у точного совпадения, затем у самого длинного префикса. Путь / по умолчанию ведёт в группу сайта.':'Отказы и перенаправления обрабатываются перед выбором пула. В каждой группе действует первое совпадение сверху вниз.'
    })[tab]||'';
    $('proxy-add').disabled=busy||pending;
    $('proxy-add').hidden=!lists.includes(collection());
    const host=$('proxy-table');host.replaceChildren();
    if(tab==='general')return general(host);
    if(['status','logs','health'].includes(tab))return activity(host);
    if(tab==='preview'){if(!busy)void preview();return;}
    const keys=columns();
    const text=(k,r)=>{
      if(flags.includes(k))return r[k]?'Да':'Нет';
      if(k==='action')return actions[r[k]||'proxy'];
      if(k==='algorithm')return algorithms()[r[k]];
      if(k==='mode')return r[k].toUpperCase();
      if(k==='type')return choices(k).find(([v])=>v===r[k])?.[1]||r[k];
      return String(r[k]||'—');
    };
    policyTable('proxy-table',[...keys.map(k=>k==='status'?'Код HTTP':title(k)),'Действия'],records(tab).map(({row:r,i})=>{
      const controls=node('div','','ops-tools');
      if(!pending){
        controls.append(button('Изменить',()=>edit(i),'ops-action'),button('Удалить',()=>remove(i),'ops-action'));
        if(tab==='routes'&&!ng()&&i>0)controls.append(button('Выше',()=>{draft.routes.splice(i-1,0,draft.routes.splice(i,1)[0]);mark();},'ops-action'));
      }
      return [...keys.map(k=>text(k,r)),controls];
    }),'Записей пока нет');
  }
  async function call(action){
    if(busy||!engine)return;
    if(action&&!validGeneral())return;
    if(dialog.open&&action)return;
    if(action==='apply'&&!confirm('Применить настройки и перезапустить экземпляр GFW? Подтвердите изменения в течение 120 секунд.'))return;
    const id=++seq;
    busy=true;
    if(state)draw();
    message('Загрузка…');
    try{
      const out=await api('/proxies/'+engine+(action?'/'+action:''),action?{method:'POST',body:JSON.stringify({revision:state.revision,config:draft})}:{});
      if(seq!==id)return;
      if(action!=='check'){
        state=out;draft=structuredClone(state.config);dirty=false;
        for(const key of lists)draft[key]??=[];
        draft.settings??={};
        clearTimeout(timer);
        if(out.deadline)timer=setTimeout(()=>call(''),Math.max(1500,out.deadline*1000-Date.now()+1200));
      }
      $('proxy-editor').hidden=false;
      message(out.message+(out.deadline?' до '+new Date(out.deadline*1000).toLocaleTimeString('ru'):''));
    }catch(e){
      if(seq!==id)return;
      message(e.message,true);
      if(!state){
        $('proxy-status').textContent='Нет связи с пакетом gfw-'+engine;
        const link=node('a','Перейти к установке плагинов','ops-action');
        link.href='#plugins';$('proxy-controls').replaceChildren(link);
      }
    }finally{
      if(seq===id){busy=false;if(state)draw();}
    }
  }
  function reload(){if(!dirty||confirm('Загрузить настройки службы и удалить несохранённый черновик?'))return call('');}
  function page(key){
    if(engine===key)return;
    if(dialog.open)dialog.close();
    ++seq;clearTimeout(timer);engine='';state=draft=null;busy=dirty=false;
    if(!['nginx','haproxy'].includes(key))return;
    engine=key;tab='general';
    $('proxy-status').textContent='Подключение…';
    $('proxy-controls').replaceChildren();$('proxy-editor').hidden=true;
    call('');
  }
  $('proxy-cancel').onclick=()=>dialog.close();
  $('proxy-add').onclick=()=>edit(null);
  return {page,reload};
})();
