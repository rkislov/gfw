'use strict';
const backups = (() => {
  const dialog = $('backup-dialog'), action = $('backup-action'), schedule = $('backup-schedule');
  const kinds = {update:'Перед обновлением',manual:'Вручную',schedule:'По расписанию',change:'После изменений',import:'Из файла'};
  let view, offset = 0, events = 20, timer, loading, busy = false, editing = false;
  const when = value => new Date(value).toLocaleString('ru-RU');
  const name = e => when(e.created) + ' · ' + e.id.slice(0,8);
  const post = (key,body) => api('/backups/'+key,{method:'POST',body:JSON.stringify(body)});
  function notice(text, error=false) {
    $('backup-status').textContent = text;
    $('backup-status').className = 'mb-3 text-sm ' + (error?'text-red-700':'text-teal-700');
  }
  function button(text,run) {
    const b=node('button',text,'control');
    b.type='button'; b.onclick=run;
    return b;
  }
  function rows() {
    const body=$('backup-rows'), list=view.entries||[];
    body.replaceChildren();
    if (offset >= list.length) offset=0;
    for (const e of list.slice(offset,offset+15)) {
      const row=body.insertRow(), rev=node('details','');
      row.insertCell().append(node('b',when(e.created)),node('span',e.id.slice(0,8),'block text-xs text-slate-500 font-mono'));
      row.insertCell().textContent=kinds[e.kind];
      row.insertCell().textContent=(e.bytes/1048576).toLocaleString('ru-RU',{maximumFractionDigits:2})+' МиБ';
      if (e.revisions) {
        rev.append(node('summary','Показать','text-teal-700 cursor-pointer'));
        for (const [label,v] of Object.entries(e.revisions)) rev.append(node('p',label+' · '+v));
        row.insertCell().append(rev);
      } else row.insertCell().textContent='—';
      const tools=node('div','','flex gap-2');
      tools.append(button('Скачать',()=>download(e)),button('Проверить',()=>edit('verify',e)),button('Восстановить',()=>edit('restore',e)),button('Удалить',()=>edit('delete',e)));
      row.insertCell().append(tools);
    }
    if (!list.length) {
      const c=body.insertRow().insertCell();
      c.colSpan=5; c.className='empty'; c.textContent='Копий пока нет. Создайте первую копию или загрузите архив.';
    }
    $('backup-count').textContent=list.length?(offset+1)+'–'+Math.min(offset+15,list.length)+' из '+list.length:'';
    $('backup-prev').disabled=!offset; $('backup-next').disabled=offset+15>=list.length;
  }
  function difference() {
    const find=key=>view.entries?.find(e=>e.id===$(key).value)?.revisions;
    const a=find('backup-from'), b=find('backup-to'), box=$('backup-diff');
    box.replaceChildren();
    if (!a||!b||$('backup-from').value===$('backup-to').value) {box.textContent='Для сравнения нужны две разные копии с ревизиями.';return;}
    for (const key of new Set([...Object.keys(a),...Object.keys(b)])) {
      if (a[key]!==b[key]) box.append(node('div',key+'  ·  '+(a[key]??'—')+' → '+(b[key]??'—'),'py-1 text-teal-700'));
    }
    if (!box.childElementCount) box.textContent='Номера ревизий совпадают.';
  }
  function history() {
    const list=view.history||[], body=$('backup-events');
    body.replaceChildren();
    for (const e of list.slice(0,events)) {
      const row=body.insertRow();
      for (const text of [when(e.time),e.actor,e.action]) row.insertCell().textContent=text;
      const item=view.entries?.find(i=>i.id===e.id);
      if (item) row.insertCell().append(button('Вернуть '+item.id.slice(0,8),()=>edit('restore',item)));
      else row.insertCell().textContent=e.id?.slice(0,8)||'—';
    }
    $('backup-more').hidden=list.length<=events;
  }
  function draw(data) {
    view=data;
    notice(data.last_error||'',!!data.last_error);
    clearInterval(timer);
    const p=data.pending;
    $('backup-pending').hidden=!p;
    $('backup-pending-error').textContent='';
    if (p) {
      const tick=()=>{
        const seconds=Math.max(0,Math.ceil((Date.parse(p.deadline)-Date.now())/1000));
        $('backup-confirm').disabled=p.phase!=='pending'||!seconds;
        $('backup-rollback').disabled=p.phase!=='pending';
        $('backup-timer').textContent=p.phase==='pending'&&seconds?'До отката '+seconds+' с':'Идёт перезапуск служб';
        if (p.phase==='pending'&&!seconds) {clearInterval(timer); reconnect();}
      };
      timer=setInterval(tick,1000);tick();
    }
    $('backup-public').value=data.public_key;
    const f=schedule.elements, s=data.schedule;
    if (!editing) {
      f.minutes.value=s.minutes;f.keep.value=s.keep;f.changes.checked=s.changes;
      f.password.value=f.repeat.value='';
    }
    $('backup-due').textContent=s.minutes?'Следующая копия · '+when(s.next):'Расписание отключено';
    rows();history();
    for (const id of ['backup-from','backup-to']) {
      const sel=$(id);sel.replaceChildren();
      for (const e of data.entries||[]) if(e.revisions) sel.add(new Option(name(e),e.id));
      if (id==='backup-from'&&sel.length>1) sel.selectedIndex=1;
    }
    difference();
  }
  async function refresh() {
    if (!isAdmin()||busy||loading) return;
    const user=currentAccount; loading=true;
    try {
      const data=await api('/backups/state');
      if (user===currentAccount) draw(data);
    } catch (e) {notice(e.message,true);}
    finally {loading=false;}
  }
  function reset() {
    clearInterval(timer);editing=false;offset=0;events=20;view=null;
    dialog.close();action.reset();schedule.reset();$('backup-pending').hidden=true;
    for(const id of ['backup-rows','backup-events','backup-diff','backup-from','backup-to']) $(id).replaceChildren();
    $('backup-public').value='';notice('');
  }
  async function transfer(key,body) {
    const r=await fetch('/api/v1/backups/'+key,{method:'POST',headers:{'X-GFW-CSRF':csrf},body});
    if(!r.ok) throw new Error((await r.json()).error);
    return r;
  }
  async function download(e) {
    try {
      const r=await transfer('download',JSON.stringify({id:e.id}));
      const a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download='gfw-'+e.id+'.gfw';a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href),10000);
    } catch(err){notice(err.message,true);}
  }
  function edit(mode,e) {
    action.reset();$('backup-error').textContent='';
    action.dataset.mode=mode;action.dataset.id=e?.id||'';
    const f=action.elements;
    for (const [field,visible] of Object.entries({password:mode!=='delete',repeat:mode==='create',seconds:mode==='restore',archive:mode==='import'})) {
      f[field].disabled=!visible;f[field].required=visible;f[field].parentElement.hidden=!visible;
    }
    const label={verify:'Проверить копию',create:'Создать копию',import:'Проверить и импортировать',restore:'Восстановить',delete:'Удалить копию'}[mode];
    $('backup-title').textContent=label;$('backup-submit').textContent=label;
    $('backup-explain').textContent={
      verify:'Проверим подпись, расшифровку и совместимость копии '+(e?name(e):'')+'. Системные службы продолжат работу.',
      create:'Введите новый пароль для шифрования. Сбросить его после создания архива нельзя.',
      import:'Проверим подпись, пароль и совместимость. Импорт добавляет копию в список. Для применения отдельно нажмите «Восстановить».',
      delete:'Удалить копию '+(e?name(e):'')+' с этого шлюза?',
      restore:'Выбрана копия '+(e?name(e):'')+'. Службы перезапустятся. Снова войдите с учётными данными из копии и подтвердите доступ. Проверьте, что пароли и права пользователей в копии актуальны.'
    }[mode];
    dialog.showModal();
  }
  async function reconnect() {
    notice('Службы перезапускаются. После входа проверьте доступ и состояние восстановления.');
    for (let i=0;i<60;i++) {
      await new Promise(resolve=>setTimeout(resolve,2000));
      try {
        const r=await fetch('/api/v1/auth/me',{cache:'no-store'});
        if(r.status===401||i>4&&r.ok){location.reload();return;}
      } catch {}
    }
    notice('Панель пока недоступна. Дождитесь автоматического отката и обновите страницу.',true);
  }
  dialog.onclose=()=>action.reset();
  action.onsubmit=async ev=>{
    ev.preventDefault();if(busy)return;
    const f=action.elements, {id,mode}=action.dataset, password=f.password.value;
    if (mode==='create'&&password!==f.repeat.value){$('backup-error').textContent='Пароли не совпадают';return;}
    busy=true;$('backup-submit').disabled=true;
    try {
      let data;
      if(mode==='import'){
        const file=f.archive.files[0];if(file.size>256*1048576)throw new Error('Размер файла превышает 256 МиБ');
        const form=new FormData();form.append('password',password);form.append('archive',file);
        data=await (await transfer('import',form)).json();
      }else data=await post(mode,{id,password,seconds:Number(f.seconds.value)});
      dialog.close();offset=0;draw(data);
      if(mode==='restore')void reconnect();
      else notice({verify:'Подпись, расшифровка и совместимость проверены. Конфигурация сохранена без изменений.',create:'Копия создана',delete:'Копия удалена',import:'Копия проверена и добавлена в список'}[mode]);
    } catch(e){$('backup-error').textContent=e.message;}
    finally {busy=false;$('backup-submit').disabled=false;}
  };
  schedule.oninput=()=>{editing=true;};
  schedule.onsubmit=async ev=>{
    ev.preventDefault();if(busy)return;
    const f=schedule.elements, minutes=Number(f.minutes.value),password=f.password.value;
    if (minutes>0&&minutes<15){notice('Минимальный интервал — 15 минут',true);return;}
    if(password!==f.repeat.value){notice('Пароли не совпадают',true);return;}
    busy=true;
    try {
      const data=await post('schedule',{password,schedule:{minutes,keep:Number(f.keep.value),changes:f.changes.checked}});
      editing=false;draw(data);notice('Расписание сохранено');
    }catch(e){notice(e.message,true);}finally{busy=false;}
  };
  for (const key of ['confirm','rollback']) $('backup-'+key).onclick=async()=>{
    if(!view?.pending||busy)return;
    busy=true;
    try{
      draw(await post(key,{id:view.pending.id}));
      if(key==='rollback')void reconnect();else message('Доступ подтверждён. Настройки восстановлены.');
    }catch(e){$('backup-pending-error').textContent=e.message;}finally{busy=false;}
  };
  $('backup-prev').onclick=()=>{offset-=15;rows();};
  $('backup-next').onclick=()=>{offset+=15;rows();};
  $('backup-more').onclick=()=>{events+=20;history();};
  $('backup-from').onchange=$('backup-to').onchange=difference;
  $('backup-create').onclick=()=>edit('create');
  $('backup-import').onclick=()=>edit('import');
  return {refresh,reset,start(){reset();if(isAdmin())void refresh();}};
})();
