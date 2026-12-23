'use strict';

const quarantineView=(()=>{
  const form=$('ban-settings'), fields=form.elements, manual=$('ban-manual');
  let serial=0;
  function edit(){
    const q=snapshot?.config.quarantine;
    fields.enabled.checked=!!q;
    fields.minutes.value=q?.minutes||15;
    fields.auto.checked=!!q?.auto;
    fields.severity.value=q?.severity||1;
    fields.exceptions.value=(q?.exceptions||[]).join('\n');
    $('ban-note').textContent='';
  }
  form.onsubmit=event=>{
    event.preventDefault();
    if(!snapshot||!isAdmin())return;
    if(fields.enabled.checked){
      snapshot.config.quarantine={
        minutes:fields.minutes.valueAsNumber,auto:fields.auto.checked,
        severity:Number(fields.severity.value),
        exceptions:fields.exceptions.value.split(/\s+/).filter(Boolean)
      };
    }else delete snapshot.config.quarantine;
    markDirty();
    $('ban-note').textContent='Сохраните, примените и подтвердите политику.';
  };
  const time=value=>new Date(value).toLocaleString('ru-RU');
  const source=b=>b.sid?'Suricata · SID '+b.sid:'Вручную';
  const actions={blocked:'Заблокирован',removed:'Снят вручную',excluded:'Исключён политикой',expired:'Срок истёк'};
  async function load(command){
    const id=++serial;
    const submit=manual.querySelector('[type=submit]');
    submit.disabled=true;
    $('ban-error').textContent='';
    try{
      const data=await api('/policy/quarantine',command?{method:'POST',body:JSON.stringify(command)}:{});
      if(id!==serial||!isAdmin())return;
      if(command)manual.reset();
      submit.disabled=!data.enabled;
      $('ban-error').textContent=data.error||(!data.enabled?'Карантин не подтверждён или выполняется изменение политики.':'');
      const rows=(data.active||[]).map(b=>{
        const remove=node('button','Снять','control');
        remove.type='button';remove.disabled=!data.enabled;
        remove.onclick=()=>{if(confirm('Снять блокировку '+b.ip+'?'))void load({ip:b.ip,remove:true});};
        return [b.ip,source(b),time(b.until),remove];
      });
      policyTable('ban-active',['Адрес','Источник','До','Действия'],rows,'Активных блокировок нет');
      const events=(data.events||[]).slice().reverse().map(b=>[time(b.at),b.ip,source(b),actions[b.action]||b.action]);
      policyTable('ban-events',['Время','Адрес','Источник','Действие'],events,'Действий пока нет');
    }catch(e){if(id===serial)$('ban-error').textContent=e.message;}
  }
  manual.onsubmit=event=>{
    event.preventDefault();
    const ip=manual.elements.ip.value.trim();
    if(confirm('Заблокировать транзит с '+ip+' по действующей политике?'))void load({ip});
  };
  $('ban-load').onclick=()=>void load();
  return {edit,load};
})();
