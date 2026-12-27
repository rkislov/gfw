'use strict';

const trafficReports=(()=>{
  let request=0,csv='';
  const form=$('report-form'),fields=form.elements,status=$('report-status'),save=$('report-export');
  let series=0,world,volumeID=0;
  const number=v=>BigInt(v).toLocaleString('ru');
  const svg=(tag,attrs)=>{
    const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
    for(const [k,v] of Object.entries(attrs))el.setAttribute(k,v);
    return el;
  };
  async function trend(label){
    const id=++series,target=$('report-trend'),query=new URLSearchParams(new FormData(form));
    query.set('trend','1');query.set('label',label);
    target.textContent='Строим график…';
    try{
      const data=await api('/traffic/report?'+query);
      if(id!==series)return;
      const metric=fields.sort.value,minutes=+fields.minutes.value,step=({15:1,60:5,1440:60,10080:360})[minutes];
      const values=new Map(data.data.map(r=>[+r.label,r[metric]]));
      const display=metric==='volume'?dataUnits.size:number;
      const max=Math.max(1,...values.values());
      const end=Math.floor((data.until_ms||Date.now())/(step*60000))*step*60000;
      const chart=node('div','','trend-bars');
      for(let i=minutes/step;i>=0;i--){
        const time=end-i*step*60000,v=values.get(time)||'0';
        const bar=node('meter','');bar.min=0;bar.max=max;bar.value=Number(v);
        bar.title=new Date(time).toLocaleString('ru')+' · '+display(v)+(metric==='volume'?' ('+dataUnits.exact(v)+')':'');
        bar.setAttribute('aria-label',bar.title);chart.append(bar);
      }
      target.replaceChildren(node('strong',(label||'—')+' · '+(metric==='volume'?'Объём':'События')+' · шаг '+step+' мин'),chart,
        node('small','−'+minutes+' мин · максимум '+display(Math.max(0,...values.values()))+' · справа текущий интервал'));
    }catch(e){if(id===series)target.textContent=e.message;}
  }
  async function map(rows,id,metric){
    const target=$('report-map');
    try{
      world??=await (await fetch('/assets/world.json')).json();
      if(id!==request)return;
      const chart=svg('svg',{viewBox:'0 0 360 180',role:'group','aria-label':'Страны из таблицы отчёта'});
      const max=Math.max(1,...rows.map(r=>Number(r[metric]))),names=new Intl.DisplayNames(['ru'],{type:'region'});
      const hint=node('p','Показаны страны из таблицы. Выберите страну для графика. Карта Natural Earth.','text-sm');
      for(const [code,d] of Object.entries(world)){
        const row=rows.find(r=>r.label===code);
        const path=svg('path',{d,'fill-rule':'evenodd',stroke:'white','stroke-width':0.18,fill:row?'hsl(175 75% '+(80-55*Math.sqrt(Number(row[metric])/max))+'%)':'#dfe7ef'});
        if(row){
          const text=names.of(code)+' · '+(metric==='volume'?dataUnits.size(row.volume):number(row.events)+' событий');
          const title=svg('title',{});title.textContent=text;path.append(title);
          path.setAttribute('tabindex','0');path.setAttribute('role','button');path.setAttribute('aria-label',text);
          path.onfocus=path.onmouseenter=()=>hint.textContent=text;
          path.onclick=()=>{hint.textContent=text;void trend(code);};
          path.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();path.onclick();}};
        }
        chart.append(path);
      }
      target.replaceChildren(chart,hint);
    }catch{if(id===request)target.textContent='Карта недоступна. Выберите страну в таблице.';}
  }
  async function vpn(id){
    const note=$('volume-note');
    note.textContent='Загрузка…';
    try{
      const data=await api('/traffic/vpn-volume');
      if(id!==volumeID)return;
      const users=new Map();
      for(const r of data.rows){
        const key=r.kind+' · '+r.user;
        const row=users.get(key)||{key,rx:0n,tx:0n};
        row.rx+=BigInt(r.rx);row.tx+=BigInt(r.tx);users.set(key,row);
      }
      note.textContent=data.missing.length?'Нет данных от '+data.missing.join(', '):'';
      const rows=[...users.values()].sort((a,b)=>Number(b.rx+b.tx-a.rx-a.tx));
      policyTable('volume-users',['VPN · пользователь или пир','Принято','Передано','Объём'],rows.map(r=>{
        const bar=node('progress','');bar.max=Number(rows[0].rx+rows[0].tx)||1;bar.value=Number(r.rx+r.tx);
        bar.title=dataUnits.size(r.rx+r.tx)+' ('+dataUnits.exact(r.rx+r.tx)+')';
        return [r.key,dataUnits.bytes(r.rx),dataUnits.bytes(r.tx),bar];
      }),'Счётчиков нет');
    }catch(e){if(id===volumeID)note.textContent=e.message;}
  }
  function reset(){
    series++;$('report-trend').replaceChildren();$('report-map').replaceChildren();
    request++; csv=''; save.disabled=true;
    $('report-data').replaceChildren();status.textContent='';
    const l7=fields.mode.value==='l7', blocks=fields.mode.value==='blocks'||l7;
    for(const opt of fields.field.querySelectorAll('[data-l7]'))opt.disabled=!l7;
    fields.field.querySelector('[value=app]').disabled=l7;
    fields.sort.querySelector('[value=volume]').disabled=l7;
    if(l7)fields.sort.value='events';
    if(fields.field.selectedOptions[0].disabled)fields.field.value=l7?'application':'src';
    for(const key of ['rule','in','out']){
      fields.field.querySelector('option[value="'+key+'"]').disabled=!blocks;
      if(!blocks&&fields.field.value===key)fields.field.value='src';
    }
    const note=fields.field.value==='app'?' Приложения определены предположительно по порту и протоколу.':
      fields.field.value.endsWith('_country')?' «—» означает частный адрес или неизвестную страну.':'';
    $('report-context').textContent=(l7?'Одно событие на решение nDPI. Короткие неопознанные потоки могут завершиться до решения.':blocks?'Учитываются только зарегистрированные пакеты drop и reject.':'Байты в обе стороны за всё время соединений, завершённых в выбранном периоде.')+note;
  }
  async function load(){
    reset();
    const id=request;
    status.textContent='Запрос к ClickHouse…';
    try{
      const data=await api('/traffic/report?'+new URLSearchParams(new FormData(form)));
      if(request!==id)return;
      const t=data.totals,metric=fields.sort.value;
      const heading=fields.field.selectedOptions[0].textContent;
      const l7=fields.mode.value==='l7';
      const count=l7?'Решения L7':fields.mode.value==='blocks'?'Блокировки':'Соединения';
      const headers=l7?[heading,count]:[heading,count,'Байты','Без полных данных, событий'];
      if(l7) status.textContent=count+' · '+number(t.events);
      else status.replaceChildren(count+' · '+number(t.events)+'   /   Всего · ',dataUnits.bytes(t.volume),t.missing!=='0'?'   /   Неполные счётчики · '+number(t.missing):'');
      const rows=data.data.map(r=>{
        const fraction=Number(t[metric])?Number(r[metric])/Number(t[metric]):0;
        const share=node('div','','flex items-center gap-2');
        const bar=node('progress','');
        bar.max=1;bar.value=fraction;bar.setAttribute('aria-label','Доля');
        share.append(bar,node('span',(100*fraction).toFixed(1)+' %'));
        const link=node('button',r.label||'—','ops-action');link.type='button';link.onclick=()=>trend(r.label);
        return l7?[link,number(r.events),share]:[link,number(r.events),dataUnits.bytes(r.volume),number(r.missing),share];
      });
      policyTable('report-data',l7?[...headers,'Доля решений']:[heading,count,'Объём',headers[3],metric==='volume'?'Доля трафика':'Доля событий'],rows,'За выбранный период событий нет.');
      if(rows.length)void trend(data.data[0].label);
      if(fields.field.value.endsWith('_country'))void map(data.data,id,metric);
      const quote=x=>'"'+String(x).replace(/^[\s]*[=+@-]/,"'$&").replaceAll('"','""')+'"';
      csv=[headers,...data.data.map(r=>l7?[r.label,r.events]:[r.label,r.events,r.volume,r.missing])].map(row=>row.map(quote).join(';')).join('\r\n');
      save.disabled=!rows.length;
    }catch(error){if(request===id)status.textContent=error.message;}
  }
  save.onclick=()=>{
    if(!csv)return;
    const link=node('a','');
    link.href=URL.createObjectURL(new Blob(['\uFEFF',csv],{type:'text/csv;charset=utf-8'}));
    link.download='gfw-'+fields.mode.value+'-'+fields.field.value+'-'+fields.minutes.value+'min.csv';
    link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  };
  form.onchange=e=>{reset();if(e.target===fields.mode&&fields.mode.value==='l7')fields.field.value='application';};
  form.onsubmit=e=>{e.preventDefault();void load();};
  const geo=$('geo-form'),interval=geo.elements.interval_hours,install=$('geo-install'),apply=$('geo-save');
  let timer,sequence=0,previous=0;
  function busy(value){
    install.disabled=interval.disabled=value;
    apply.disabled=value||+interval.value===previous;
  }
  interval.onchange=()=>{apply.disabled=+interval.value===previous;};
  async function refreshGeo(method='GET'){
    const id=++sequence;
    clearTimeout(timer);
    busy(true);
    $('geo-error').textContent='';
    try{
      const payload=method==='PUT'?{interval_hours:+interval.value}:{};
      const {state:g,running,ready,next}=await api('/traffic/geoip',{method,body:method==='GET'?undefined:JSON.stringify(payload)});
      if(id!==sequence)return;
      previous=g.interval_hours;
      interval.value=String(previous);
      const current=g.slot?g.edition+' · '+g.prefixes.toLocaleString('ru')+' префиксов':'База DB-IP не установлена';
      $('geo-state').textContent=!ready?'Для установки подключите ClickHouse':running?'Обновление… · '+current:current;
      const date=t=>t&&!t.startsWith('0001')?new Date(t).toLocaleString('ru'):'';
      $('geo-dates').textContent=[['Установлена',g.updated],['Проверена',g.checked],['Следующая проверка',next]]
        .filter(([,t])=>date(t)).map(([label,t])=>label+' '+date(t)).join('  ·  ');
      $('geo-error').textContent=g.error+(g.error&&g.slot?' Сохранена предыдущая версия.':'');
      install.textContent=g.slot?'Обновить сейчас':'Установить базу';
      busy(running||!ready);
      if(running)timer=setTimeout(()=>void refreshGeo(),2500);
      else if(!ready)timer=setTimeout(()=>void refreshGeo(),15000);
      else if(g.slot&&!g.error&&fields.field.value.endsWith('_country')&&$('report-data').childElementCount===0)void load();
    }catch(error){
      if(id!==sequence)return;
      $('geo-error').textContent=error.message;
      busy(false);
      if(method==='GET')timer=setTimeout(()=>void refreshGeo(),10000);
    }
  }
  geo.onsubmit=e=>{e.preventDefault();void refreshGeo('PUT');};
  install.onclick=()=>void refreshGeo('POST');
  return {page(name){
    reset();sequence++;clearTimeout(timer);
    volumeID++;$('volume-users').replaceChildren();
    $('geo-form').hidden=!canView('geoUpdate');
    if(name==='analytics'){void vpn(volumeID);void load();void refreshGeo();}
  }};
})();
