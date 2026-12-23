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
      fields.field.value.endsWith('_country')?' Нужен локальный словарь gfw_geoip.':'';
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
  return {page(name){reset();if(name==='analytics')void load();}};
})();
