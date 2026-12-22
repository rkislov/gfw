'use strict';
const updates = (() => {
  const channel=$('update-channel'), form=$('update-form'), status=$('update-status');
  const post=(path,data)=>api('/updates/'+path,{method:'POST',body:JSON.stringify(data)});
  const when=dt=>new Date(dt).toLocaleString('ru-RU');
  let view, busy=false, timer, poll, generation=0, selected=false, retries=0;
  function notice(msg,error=false) {
    status.textContent=msg;
    status.className=error?'text-red-700':'text-teal-700';
  }
  function controls() {
    const locked=busy||!!view?.pending;
    channel.disabled=locked||!view;
    $('update-check').disabled=locked||!view;
    $('update-install').disabled=locked||!view?.candidate||channel.value!==view.channel;
    $('update-confirm').disabled=$('update-rollback').disabled=busy||view?.pending?.phase!=='pending';
  }
  function render(data) {
    view=data;
    const {pending:p,current:c,candidate:r,history}=data;
    if (!selected) channel.value=data.channel;
    $('update-current').textContent='GFW '+c.version;
    $('update-platform').textContent=({'altp10':'ALT Linux p10','altp11':'ALT Linux p11','ubuntu26.04':'Ubuntu 26.04'}[c.target]||c.target)+' · '+c.arch;
    const checked=Date.parse(data.checked)>0;
    notice(data.error || (p?'Обновление выполняется':selected?'Проверьте выбранный канал.':checked?
      (r?'Подпись списка SHA-256 проверена':'Новых версий в выбранном канале нет')+' · '+when(data.checked):'Проверка ещё не выполнялась.'),!!data.error);
    $('update-release').hidden=!!p||!r||selected;
    if (r) {
      $('update-version').textContent='Доступна GFW '+r.version;
      $('update-package').textContent=r.name+' · SHA-256 '+r.sha256;
      $('update-notes').textContent=r.notes||'См. описание выпуска на GitHub.';
      $('update-url').href=r.url;
    }
    const body=$('update-history');
    body.replaceChildren();
    $('update-empty').hidden=!!history?.length;
    $('update-log').hidden=!history?.length;
    for (const e of history||[]) {
      const row=body.insertRow();
      for (const v of [when(e.at),e.version,e.actor,e.message]) row.insertCell().textContent=v;
    }
    clearInterval(timer);
    $('update-pending').hidden=!p;
    $('update-warning').textContent='';
    if (!p) return;
    const pending=p.phase==='pending';
    $('update-progress').textContent=({download:'Загрузка и проверка пакетов',rollback:'Возврат предыдущей версии',pending:'Проверьте доступ после обновления'}[p.phase]||'Установка')+' · '+p.next.version;
    $('update-hint').textContent=pending?'Проверьте SSH, доступ к панели и работу служб. Без подтверждения вернутся прежняя версия и настройки.':'Дождитесь перезапуска служб и снова войдите в панель. Не выключайте шлюз.';
    if (p.phase==='download') {
      $('update-hint').textContent='При обрыве связи загрузка продолжится автоматически. Службы пока работают.';
      const d=data.progress;
      if (d) {
        const part=d.name===p.next.name?'Новая версия':'Пакет для отката';
        const mb=n=>(n/1048576).toLocaleString('ru-RU',{maximumFractionDigits:1});
        const amount=mb(d.bytes)+(d.total>0?' из '+mb(d.total):'')+' МиБ';
        $('update-progress').textContent=part+' · '+amount+(d.retry?' · повтор № '+d.retry:'');
      }
    }
    $('update-actions').hidden=!pending;
    $('update-timer').textContent='';
    if (pending) {
      const tick=()=>{
        const left=Math.max(0,Math.ceil((Date.parse(p.deadline)-Date.now())/1000));
        $('update-timer').textContent=left?'До отката '+left+' с':'Срок подтверждения истёк';
      };
      timer=setInterval(tick,1000);tick();
    }
  }
  async function run(action,params) {
    if (busy||!isAdmin()) return;
    const epoch=generation;
    busy=true;controls();
    if (action==='check') {
      $('update-release').hidden=true;form.reset();
      notice('Проверяем выпуски и подписи на GitHub…');
    }
    try {
      const result=action?await post(action,params):await api('/updates/state');
      if(epoch!==generation)return;
      if(action)selected=false;
      render(result);retries=0;
      if(action==='confirm')message('Доступ подтверждён. Установлена GFW '+result.current.version);
    } catch (e) {
      if(epoch!==generation)return;
      if (view?.pending) $('update-warning').textContent=action?e.message:'Связь с панелью прервана. Повторяем подключение…';
      notice(e.message,true);
    } finally {
      if(epoch===generation){
        busy=false;controls();clearTimeout(poll);
        if(view?.pending||(!view&&retries++<4))poll=setTimeout(()=>run(),3000);
      }
    }
  }
  function reset(){
    generation++;retries=0;clearInterval(timer);clearTimeout(poll);
    view=null;busy=false;selected=false;form.reset();
    $('update-release').hidden=$('update-pending').hidden=true;
    $('update-history').replaceChildren();notice('');controls();
  }
  channel.onchange=()=>{selected=true;form.reset();$('update-release').hidden=true;notice('Проверьте выбранный канал.');};
  $('update-check').onclick=()=>run('check',{channel:channel.value});
  form.onsubmit=e=>{
    e.preventDefault();
    const f=form.elements,c=view?.candidate;
    if(!c||busy||selected)return;
    if(f.password.value!==f.repeat.value){notice('Пароли не совпадают',true);f.repeat.focus();return;}
    if(!confirm('Установить GFW '+c.version+'? Службы будут перезапущены.'))return;
    void run('install',{channel:channel.value,version:c.version,sha256:c.sha256,seconds:Number(f.seconds.value),password:f.password.value});
    form.reset();
  };
  for (const action of ['confirm','rollback']) $('update-'+action).onclick=()=>{
    if(view?.pending && (action==='confirm'||confirm('Вернуть предыдущую версию GFW и настройки?')))void run(action,{id:view.pending.id});
  };
  return {start(){reset();if(isAdmin())void run();},refresh:()=>run(),leave:()=>form.reset(),reset};
})();
