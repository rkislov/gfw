'use strict';

const systemObjects=(()=>{
  let lists=[],services=[],addresses=[],ready=false,busy=false;
  const prefix='gfw-sys-',base='https://feed.kislovs.ru/feeds/v1/networks/';
  const custom=items=>items.filter(g=>!g.id.startsWith(prefix));
  async function load(){
    if(ready)return;
    const data=await api('/policy/defaults');
    lists=data.lists;
    services=data.services;
    addresses=lists.flatMap(l=>['ipv4','ipv6'].map(family=>({
      id:prefix+l.id+'-'+family, name:l.name+' · IP'+family.slice(2), family, url:base+l.id+'.txt'
    })));
    ready=true;
  }
  function select(el,items,empty,address){
    const value=el.value;
    updateSelect(el,custom(items),empty);
    const group=node('optgroup');group.label='Системные группы';
    for(const g of address?addresses:services)group.append(new Option('🔒 '+g.name,g.id));
    el.append(group);
    el.value=value;
  }
  function protocol(id){
    return (services.find(o=>o.id===id)||policyConfig()?.service_groups.find(o=>o.id===id))?.protocol;
  }
  function locked(name){
    const el=node('span','','inline-flex items-center gap-2 font-semibold');
    el.title='Системная группа · Только чтение';
    el.append(uiIcon('lock'),name);
    return el;
  }
  function copyService(g){
    openObject('service');
    editForm('service-form',{...g,id:'',name:g.name+' · копия'});
  }
  function copyAddress(l){
    openObject('address');
    $('source-kind').value='public';
    $('source-public').value=l.id;
    $('source-kind').dispatchEvent(new Event('change'));
    $('address-form').elements.name.value=l.name+' · копия';
  }
  function render(c){
    $('address-list').hidden=!custom(c.address_groups).length;
    $('service-list').hidden=!custom(c.service_groups).length;
    const usage=g=>policyUses(g.id).length;
    const copy=(g,fn)=>iconButton('copy','Создать копию · '+g.name,()=>fn(g));
    policyTable('system-services',['Сервис','Протокол','Порты','Правил','Действия'],
      services.map(g=>[locked(g.name),g.protocol==='tcp_udp'?'TCP / UDP':g.protocol.toUpperCase(),g.ports.join(', '),String(usage(g)),copy(g,copyService)]),'Нет системных групп');
    const status=(l,family)=>{
      const g=c.address_groups.find(g=>g.id===prefix+l.id+'-'+family);
      if(!g)return 'По запросу';
      const text=node('span',g.sources[0].count.toLocaleString('ru-RU')+' записей','text-teal-700');
      text.title=addressSources.summary(g);
      return text;
    };
    policyTable('system-addresses',['Список','Состав','IPv4','IPv6','Действия'],
      lists.map(l=>[locked(l.name),l.note,status(l,'ipv4'),status(l,'ipv6'),copy(l,copyAddress)]),'Нет системных списков');
  }

  // Resolve only selected lists. Cancelling the modal or failing the second
  // download must not leave the first group in the draft.
  async function resolve(rule){
    if(busy)return false;
    const c=policyConfig(),editor=$('rule-editor'),form=$('rule-form');
    const needed=addresses.filter(g=>[rule.source_group,rule.destination_group].includes(g.id));
    if(new Set(needed.map(g=>g.family)).size>1||needed.some(g=>rule.family!=='any'&&rule.family!==g.family))throw new Error('Семейство системной группы не совпадает с семейством правила.');
    const added=[],service=services.find(g=>g.id===rule.service&&!c.service_groups.some(v=>v.id===g.id));
    const abort=new AbortController();
    const cancel=()=>abort.abort();
    const button=form.querySelector('[type=submit]');
    editor.addEventListener('close',cancel);
    form.addEventListener('input',cancel);
    const version=editVersion;
    busy=button.disabled=true;
    try{
      for(const g of needed){
        if(c.address_groups.some(item=>item.id===g.id))continue;
        $('rule-error').textContent='Загрузка списка '+g.name+'…';
        const result=await api('/policy/address-source?kind=https&family='+g.family,{
          method:'POST',headers:{'Content-Type':'text/plain'},body:g.url,signal:abort.signal
        });
        if(result.warning)throw new Error(result.warning);
        added.push({id:g.id,name:g.name,family:g.family,networks:[],sources:[{...result.source,interval_minutes:360}]});
      }
      if(!editor.open||snapshot?.config!==c||version!==editVersion||abort.signal.aborted)return false;
      const next={...c,address_groups:c.address_groups.concat(added),service_groups:service?[...c.service_groups,service]:c.service_groups};
      if(added.length && new Blob([JSON.stringify(next)]).size>2*1024*1024-2048)throw new Error('Снимки превышают лимит политики 2 МиБ.');
      Object.assign(c,next);
      return true;
    }catch(e){
      if(abort.signal.aborted)return false;
      throw e;
    }finally{
      editor.removeEventListener('close',cancel);
      form.removeEventListener('input',cancel);
      busy=button.disabled=false;
      $('rule-error').textContent='';
    }
  }
  function prune(c){
    for(const k of ['address_groups','service_groups']){
      if(c[k])c[k]=c[k].filter(g=>!g.id.startsWith(prefix)||policyUses(g.id).length);
    }
  }
  return {load,render,select,protocol,custom,resolve,prune};
})();
