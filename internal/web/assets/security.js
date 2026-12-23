'use strict';

const securityView=(()=>{
  let seq=0,events=[],errors=[],checked='',source='';
  const action=(text,fn)=>{
    const b=node('button',text,'ops-action');b.type='button';b.onclick=fn;return b;
  };
  function select(ip){
    source=ip;
    $('sec-search').value=ip;
    $('sec-kind').value='';
    draw();
  }
  function draw(){
    const term=$('sec-search').value.toLowerCase().trim(),kind=$('sec-kind').value;
    const rows=events.filter(e=>(!kind||e.kind===kind)&&(!$('sec-linked').checked||e.related.size)&&
      (source?e.src===source:[e.src,e.dst,e.text,e.rule].some(x=>String(x||'').toLowerCase().includes(term))));
    const counts=new Map();
    for(const e of rows)if(e.src)counts.set(e.src,(counts.get(e.src)||0)+1);
    const top=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,5);
    $('sec-top').replaceChildren(...top.map(([ip,count])=>{
      const b=action('',()=>select(ip)),bar=node('progress','');
      b.classList.add('ops-rank');bar.max=top[0][1];bar.value=count;
      b.append(node('span',ip),bar,node('span',count));return b;
    }));
    if(!top.length)$('sec-top').textContent='Нет событий с адресом источника';
    $('sec-status').textContent=checked+' · Показано '+rows.length+' из '+events.length+' · До 100 последних записей каждого журнала.'+
      (errors.length?' Недоступны '+errors.join(', ')+'.':'');
    policyTable('sec-list',['Время','Журнал','Источник','Назначение','Событие','Связи','Подробнее'],rows.map(e=>{
      const links=node('div','', 'flex flex-wrap gap-2');
      if(isAdmin()||currentAccount.pages?.includes('traffic')){
        if(e.src)links.append(action('Соединения',()=>{filterTraffic({ip:e.src,kind:'flow'});location.hash='traffic';}));
        if(e.rule)links.append(action('Правило',()=>{filterTraffic({rule:e.rule});location.hash='traffic';}));
      }
      if(isAdmin())links.append(action('Журнал',()=>{location.hash=e.page;}));
      const origin=node('span','');
      origin.append(trafficSourceFlag(e),e.src?action(e.src,()=>select(e.src)):'—');
      return [new Date(e.time).toLocaleString('ru'),e.kind,origin,e.dst||'—',e.text,
        e.related.size?action([...e.related].join(', '),()=>select(e.src)):'—',links];
    }),'Подходящих событий нет');
  }
  async function page(key){
    const id=++seq,account=currentAccount;
    events=[];errors=[];
    if(key!=='security')return;
    for(const k of ['sec-list','sec-top','sec-xdp'])$(k).replaceChildren();
    $('sec-status').textContent='Получаем события…';
    const hours=Number($('sec-hours').value);
    const sources=['Suricata','DNS','NFLOG','XDP'];
    const results=await Promise.allSettled(['/ids/alerts','/services/dns-logs','/traffic/events?kind=rule&match=any&filter=action:eq:drop&filter=action:eq:reject&hours='+hours,'/xdp/state'].map(path=>api(path)));
    if(id!==seq||account!==currentAccount||$('app').hidden)return;
    const [ids,dns,nf,xdp]=results.map((r,i)=>{
      if(r.status==='fulfilled')return r.value||[];
      errors.push(sources[i]);return [];
    });
    const cutoff=Date.now()-hours*3600000;
    for(const a of ids.slice(0,100))events.push({time:Date.parse(a.at),kind:a.sid>=3980001&&a.sid<=3980003?'Файловый IOC':'Suricata',
      src:a.src,dst:a.dst,text:(a.action==='blocked'?'Блокировка · ':'')+a.message+' · SID '+a.sid,page:'alerts'});
    for(const a of dns.slice(0,100))if(a.result==='BLOCKED')events.push({time:Date.parse(a.time),kind:'DNS',src:a.client,dst:a.name,text:'Заблокирован запрос '+a.type,page:'queries'});
    for(const a of nf.slice(0,100))if(['drop','reject'].includes(a.action))events.push({time:Number(a.at_ms),kind:'NFLOG',src:a.src,dst:a.dst,
      text:(a.action==='drop'?'Отброшено':'Отклонено')+' · '+(a.rule||'По умолчанию'),rule:a.rule,page:'traffic'});
    events=events.filter(e=>e.time>=cutoff&&e.time<=Date.now()).sort((a,b)=>b.time-a.time);
    for(const e of events)e.related=new Set(events.filter(o=>e.src&&o.src===e.src&&o.kind!==e.kind&&Math.abs(o.time-e.time)<=300000).map(o=>o.kind));
    if(xdp.error)errors.push('статистика XDP');
    policyTable('sec-xdp',['Интерфейс','Вручную','Security Feed'],(xdp.runtime||[]).map(p=>[p.name,p.manual_drops,p.feed_drops]),errors.includes('XDP')?'Нет данных':'Нет активного профиля');
    checked=new Date().toLocaleTimeString('ru');draw();
  }
  $('sec-hours').onchange=()=>page('security');
  $('sec-search').oninput=()=>{source='';draw();};
  $('sec-kind').onchange=$('sec-linked').onchange=draw;
  $('sec-clear').onclick=()=>{$('sec-linked').checked=false;select('');};
  return {page};
})();
