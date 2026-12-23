'use strict';

const trafficReports=(()=>{
  let request=0,csv='';
  const form=$('report-form'),fields=form.elements,status=$('report-status'),save=$('report-export');
  function reset(){
    request++; csv=''; save.disabled=true;
    $('report-data').replaceChildren();status.textContent='';
    const blocks=fields.mode.value==='blocks';
    form.querySelector('option[value="rule"]').disabled=!blocks;
    if(!blocks && fields.field.value==='rule')fields.field.value='src';
    const note=fields.field.value==='app'?' Приложения определены предположительно по порту и протоколу.':
      fields.field.value.endsWith('_country')?' «—» означает частный адрес или неизвестную страну.':'';
    $('report-context').textContent=(blocks?'Учитываются только зарегистрированные пакеты drop и reject.':'Байты в обе стороны за всё время соединений, завершённых в выбранном периоде.')+note;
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
      const count=fields.mode.value==='blocks'?'Блокировки':'Соединения';
      const headers=[heading,count,'Байты','Без полных данных, событий'];
      const bytes=n=>BigInt(n).toLocaleString('ru');
      status.textContent=count+' · '+bytes(t.events)+'   /   Всего байтов · '+bytes(t.volume)+(t.missing!=='0'?'   /   Неполные счётчики · '+bytes(t.missing):'');
      const rows=data.data.map(r=>{
        const fraction=Number(t[metric])?Number(r[metric])/Number(t[metric]):0;
        const share=node('div','','flex items-center gap-2');
        const bar=node('progress','');
        bar.max=1;bar.value=fraction;bar.setAttribute('aria-label','Доля');
        share.append(bar,node('span',(100*fraction).toFixed(1)+' %'));
        return [r.label||'—',bytes(r.events),bytes(r.volume),bytes(r.missing),share];
      });
      policyTable('report-data',[...headers,metric==='volume'?'Доля байтов':'Доля событий'],rows,'За выбранный период событий нет.');
      const quote=x=>'"'+String(x).replace(/^[\s]*[=+@-]/,"'$&").replaceAll('"','""')+'"';
      csv=[headers,...data.data.map(r=>[r.label,r.events,r.volume,r.missing])].map(row=>row.map(quote).join(';')).join('\r\n');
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
  form.onchange=reset;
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
    if(name==='analytics'){void load();void refreshGeo();}
  }};
})();
