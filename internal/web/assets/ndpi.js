'use strict';

const ndpiView=(()=>{
  // The same editor opens from both the firewall and nDPI pages.
  $('app').append($('rule-editor'));
  const target=$('ndpi-target'),source=$('ndpi-source');
  const actions={log:'Наблюдать',allow:'Пропустить',drop:'Блокировать',limit:'Ограничить'};
  const action=g=>actions[g.action]+(g.qos?' · QoS '+g.qos:'')+(g.mbps?' · '+g.mbps+' Мбит/с':'');
  let generation=0, native=null, profiles=[], engineMessage='', feedMessage='';
  const categories=data=>Array.from(new Set(data?.apps.map(a=>a.category).filter(Boolean))).sort();
  const local=()=> (snapshot?.config.rules||[]).flatMap(r=>(r.l7?.groups||[]).map(g=>({...g,caption:r.name+' · '+g.name})));
  const apps=data=>(data?.apps||[]).map(a=>({name:a.name,apps:[a.name],category:a.category}));
  const groups=data=>categories(data).map(name=>({name,categories:[name]}));
  function button(label,fn){
    const b=node('button',label,'control');b.type='button';b.onclick=fn;return b;
  }
  async function choices(){
    let data=native,error='';
    try{data??=await api('/policy/ndpi');}catch(e){error=e.message;}
    return {error,sections:[['Свои группы',local()],['Категории',groups(data)],['Приложения',apps(data)]]};
  }
  function status(){
    if($('page-ndpi').hidden)return;
    const s=firewallState?.l7;
    const host=$('ndpi-state');
    const label=!firewallState?.enabled?'Агент недоступен':s?.running?'Работает':firewallState.l7_required?'Проверка остановлена':'Проверка выключена';
    host.replaceChildren(node('strong',label));
    if(s)for(const [k,text] of Object.entries({workers:'Обработчики',packets:'Пакеты',classified:'Распознано',hits:'Из кеша',denied:'Блокировки',limited:'Ограничения',unknown:'Неизвестные',errors:'Ошибки'})){
      if(s[k]!=null)host.append(node('span',text+' · '+s[k].toLocaleString('ru-RU')));
    }
  }
  function edit(group){
    if(!snapshot?.config.stateful)return message('Включите отслеживание состояний для проверки L7.');
    const rule=snapshot.config.rules.find(r=>r.id===target.value);
    if(target.value&&!rule)return message('Обновите список правил.');
    if(group&&rule?.l7?.groups?.length>=32)return message('В правиле уже 32 группы.');
    // Open new transit rules disabled so importing a detector cannot grant access.
    openRule(rule||{name:group?'L7 · '+group.name:'',enabled:false,chain:'forward',action:'accept',protocol:'tcp',family:'ipv4'});
    $('l7-on').checked=true;
    if(group)layer7.add(group);
    syncRuleForm();
    $('layer7').scrollIntoView({block:'center'});
  }
  function catalog(){
    const kind=source.value, builtin=kind==='native'||kind==='categories';
    const rows=kind==='native'?apps(native):kind==='categories'?groups(native):kind==='feed'?profiles:local();
    const hint=builtin?engineMessage:kind==='feed'?feedMessage:'';
    $('ndpi-count').textContent=hint||'Всего · '+rows.length;
    const headers=builtin?['Название',kind==='native'?'Категория':'Приложений','Действие']:['Название','Приложения и категории','Домены','Действие'];
    policyTable('ndpi-catalog',headers,rows.map(g=>{
      const use=button('В правило',()=>edit(g));
      if(builtin)return [g.name,g.category|| (g.categories?String(native.apps.filter(a=>a.category===g.name).length):'—'),use];
      return [g.caption||g.name,[...(g.apps||[]),...(g.categories||[])].join(', '),(g.host_suffixes||[]).join(', ')||'—',use];
    }),hint?'Нет данных':'Группы пока не добавлены');
  }
  function rules(){
    if($('page-ndpi').hidden||!snapshot)return;
    const id=target.value,rows=[];
    target.replaceChildren(new Option('Новое правило · выключено',''));
    for(const r of snapshot.config.rules){
      const proto=r.service?systemObjects.protocol(r.service):r.protocol;
      if(r.chain==='forward'&&r.action==='accept'&&!r.https&&!r.fast_path&&['tcp','udp','tcp_udp','any'].includes(proto)){
        target.add(new Option(r.name,r.id));
      }
      if(!r.l7)continue;
      const many=r.l7.groups?.length>3;
      const desc=node(many?'details':'div');
      if(many)desc.append(node('summary','Группы · '+r.l7.groups.length,'cursor-pointer'));
      for(const g of r.l7.groups||[])desc.append(node('p',g.name+' · '+action(g)));
      if(!desc.childElementCount)desc.textContent='Наблюдение за всеми приложениями';
      const tools=node('div','','ops-tools');
      tools.append(button('Изменить',()=>openRule(r)),button('Отключить L7',()=>{
        if(!confirm('Убрать проверку и группы L7 из черновика правила «'+r.name+'»? Разрешение транзита останется.'))return;
        delete r.l7;markDirty();renderRules();
      }));
      rows.push([r.name,r.enabled?'Включено':'Выключено',desc,actions[r.l7.unknown],tools]);
    }
    target.value=id;if(target.selectedIndex<0)target.selectedIndex=0;
    policyTable('ndpi-rules',['Правило','В политике','Группы и действия','Не распознано','Управление'],rows,'Выберите правило транзита или создайте новое.');
    if(source.value==='local')catalog();
  }
  function page(key){
    const seq=++generation;
    native=null;profiles=[];
    if(key!=='ndpi')return;
    engineMessage=feedMessage='Загрузка…';
    $('ndpi-engine').textContent='Движок nDPI';
    status();rules();catalog();
    api('/policy/ndpi').then(d=>{
      if(seq!==generation)return;
      native=d;engineMessage='';
      $('ndpi-engine').textContent='nDPI '+d.version+' · Приложения '+d.apps.length+' · Категории '+categories(d).length;
    }).catch(e=>{if(seq===generation)engineMessage=e.message;}).finally(()=>{
      if(seq===generation&&['native','categories'].includes(source.value))catalog();
    });
    api('/policy/ndpi-profiles').then(data=>{
      if(seq===generation){profiles=data;feedMessage='';}
    }).catch(e=>{if(seq===generation)feedMessage=e.message;}).finally(()=>{
      if(seq===generation&&source.value==='feed')catalog();
    });
  }
  source.onchange=()=>{tableViews.delete('ndpi-catalog');catalog();};
  $('ndpi-new').onclick=()=>edit();
  return {page,status,rules,choices};
})();
