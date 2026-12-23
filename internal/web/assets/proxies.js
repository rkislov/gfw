'use strict';

const proxyView=(()=>{
  let engine='',seq=0,state,draft,dirty=false,busy=false,tab='pools',timer;
  const dialog=$('proxy-modal'),fields=$('proxy-fields'),form=$('proxy-form');
  const label={name:'Название',address:'IP-адрес',port:'Порт',weight:'Вес',backup:'Резервный',pool:'Пул',algorithm:'Балансировка',mode:'Режим',host:'Домен',certificate:'Сертификат',frontend:'Точка входа',path:'Префикс пути'};
  const columns={pools:['name','algorithm'],servers:['name','pool','address','port','weight','backup'],frontends:['name','address','port','mode','host','certificate','pool'],routes:['frontend','path','pool']};
  const algorithms={roundrobin:'По очереди с учётом веса',leastconn:'Меньше соединений'};
  function sections(){
    return engine==='nginx'?{pools:'Группы серверов',servers:'Серверы',frontends:'HTTP-сайты',routes:'Маршруты URL'}:
       {pools:'Пулы серверов',servers:'Серверы',frontends:'Точки входа',routes:'Правила HTTP'};
  }
  function button(text,fn,cls='control'){
    const b=node('button',text,cls);b.type='button';b.onclick=fn;b.disabled=busy;return b;
  }
  function message(text,error=false){
    $('proxy-message').textContent=text;
    $('proxy-message').classList.toggle('proxy-error',error);
  }
  function mark(){dirty=true;draw();message('Черновик в браузере. Проверьте конфигурацию перед применением.');}
  function edit(index){
    const row=draft[tab][index]||{};
    fields.replaceChildren();
    $('proxy-title').textContent=sections()[tab]+(index==null?' · добавление':' · изменение');
    $('proxy-warning').textContent='';
    const inputs={};
    for(const k of columns[tab]){
      const l=node('label',label[k]);
      const choices={pool:draft.pools.map(p=>p.name),frontend:draft.frontends.filter(f=>f.mode!=='tcp').map(f=>f.name),
        mode:engine==='nginx'?['http','https']:['http','https','tcp'],algorithm:Object.keys(algorithms)}[k];
      const input=node(choices?'select':'input','','control w-full');
      inputs[k]=input;input.name=k;input.required=k!=='host'&&k!=='backup';
      if(choices){
        if(!choices.length)input.add(new Option(k==='pool'?'Сначала добавьте пул':'Сначала добавьте HTTP-сайт',''));
        for(const v of choices)input.add(new Option(k==='algorithm'?algorithms[v]:k==='mode'?v.toUpperCase():v,v));
        if(row[k])input.value=row[k];
      }else if(k==='backup'){
        input.type='checkbox';input.className='ml-3';input.checked=!!row[k];
      }else{
        if(k==='port'||k==='weight'){input.type='number';input.min=1;input.max=k==='weight'?256:65535;}
        if(k==='name'||k==='certificate')input.pattern='[A-Za-z][A-Za-z0-9_\\-]{0,47}';
        input.placeholder=({address:tab==='frontends'?'IP интерфейса шлюза':'IP сервера в сети',name:'web-01',path:'/api/',host:'Необязательно',certificate:'Имя PEM без расширения'})[k]||'';
        input.value=row[k]??({port:tab==='servers'?8080:80,weight:1})[k]??'';
      }
      l.append(input);fields.append(l);
    }
    if(inputs.mode){
      const mode=inputs.mode;
      mode.onchange=()=>{
        for(const [key,hide] of [['host',mode.value==='tcp'],['certificate',mode.value!=='https']]){
          inputs[key].disabled=hide;inputs[key].parentElement.hidden=hide;
        }
      };
      mode.onchange();
    }
    form.onsubmit=e=>{
      e.preventDefault();
      const item={};
      for(const [key,input] of Object.entries(inputs)){
        item[key]=input.disabled?'':input.type==='checkbox'?input.checked:input.type==='number'?input.valueAsNumber:input.value.trim();
      }
      if(item.name&&draft[tab].some((x,i)=>i!==index&&x.name===item.name)){
        $('proxy-warning').textContent='Такое название уже существует.';return;
      }
      if(index==null)draft[tab].push(item);
      else{
        if(tab==='pools')for(const v of [...draft.frontends,...draft.servers,...draft.routes])if(v.pool===row.name)v.pool=item.name;
        if(tab==='frontends')for(const v of draft.routes)if(v.frontend===row.name)v.frontend=item.name;
        draft[tab][index]=item;
      }
      dialog.close();mark();
    };
    dialog.showModal();
  }
  function remove(i){
    const r=draft[tab][i];
    if(tab==='pools'&&[...draft.servers,...draft.routes,...draft.frontends].some(x=>x.pool===r.name)||
       tab==='frontends'&&draft.routes.some(x=>x.frontend===r.name))return message('Сначала удалите ссылки на эту запись.',true);
    if(confirm('Удалить «'+(r.name||r.path)+'» из черновика?')){draft[tab].splice(i,1);mark();}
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
      on.onchange=()=>{draft.enabled=on.checked;mark();};
      const l=node('label',' Включить службу','flex items-center gap-2');l.prepend(on);
      tools.append(l,button('Проверить',()=>call('check')),button('Применить',()=>call('apply'),'control primary'));
      if(dirty)tools.append(button('Сбросить',reload));
    }
    $('proxy-tabs').replaceChildren(...Object.entries(sections()).map(([k,title])=>
      button(title+' · '+draft[k].length,()=>{tab=k;draw();},tab===k?'control primary':'control')));
    $('proxy-section').textContent=sections()[tab];
    $('proxy-hint').textContent={
      pools:'Создайте пул и добавьте в него хотя бы один основной сервер.',
      servers:engine==='nginx'?'Пассивная проверка по ошибкам запросов. Вес от 1 до 256.':'Проверка TCP каждые 3 секунды. Резерв используется при отказе основных серверов.',
      frontends:'Один сайт на IP и порт. Для HTTPS нужен файл /var/lib/gfw-'+engine+'/tls/ИМЯ.pem. Правила доступа задаются отдельно.',
      routes:'Путь по умолчанию / обслуживает пул точки входа. '+(engine==='nginx'?'Выбирается самый длинный префикс.':'Первое совпадение сверху вниз.')
    }[tab];
    $('proxy-add').disabled=busy||pending;
    const keys=columns[tab];
    policyTable('proxy-table',[...keys.map(k=>label[k]),'Действия'],draft[tab].map((r,i)=>{
      const actions=node('div','','ops-tools');
      if(!pending){
        actions.append(button('Изменить',()=>edit(i),'ops-action'),button('Удалить',()=>remove(i),'ops-action'));
        if(tab==='routes'&&engine==='haproxy'&&i>0)actions.append(button('Выше',()=>{draft.routes.splice(i-1,0,draft.routes.splice(i,1)[0]);mark();},'ops-action'));
      }
      return [...keys.map(k=>k==='backup'?(r[k]?'Да':'Нет'):k==='algorithm'?algorithms[r[k]]:k==='mode'?r[k].toUpperCase():String(r[k]||'—')),actions];
    }),'Записей пока нет');
  }
  async function call(action){
    if(busy||!engine)return;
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
        for(const key of Object.keys(columns))draft[key]??=[];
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
    ++seq;clearTimeout(timer);engine='';state=draft=null;busy=dirty=false;
    if(!['nginx','haproxy'].includes(key))return;
    engine=key;tab='pools';
    $('proxy-status').textContent='Подключение…';
    $('proxy-controls').replaceChildren();$('proxy-editor').hidden=true;
    call('');
  }
  $('proxy-cancel').onclick=()=>dialog.close();
  $('proxy-add').onclick=()=>edit(null);
  return {page,reload};
})();
