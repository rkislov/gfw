'use strict';

const accessView=(()=>{
  let users=[],roles=[],seq=0,revision=0;
  const dialog=$('role-dialog'),form=$('role-form');
  const rights={readiness:'Готовность системы',security:'Центр безопасности и исходные журналы',traffic:'Журнал трафика',analytics:'Аналитика и счётчики VPN',geoUpdate:'Установка и обновление GeoIP',journal:'Журнал действий'};
  const btn=(text,fn)=>{
    const b=node('button',text,'ops-action');b.type='button';b.onclick=fn;return b;
  };
  function choice(key,value,label,selected){
    const l=node('label','','flex gap-2 items-center'),box=node('input','');
    box.type='checkbox';box.name=key;box.value=value;box.checked=selected.includes(value);
    l.append(box,node('span',label));return l;
  }
  function edit(r={name:'',members:[],rights:[],revision:0}){
    revision=r.revision;
    form.elements.namedItem('role').value=r.name;form.elements.namedItem('role').readOnly=!!revision;
    $('role-error').textContent='';
    $('role-rights').replaceChildren(node('legend','Доступ к разделам'),...Object.entries(rights).map(([k,v])=>choice('rights',k,v,r.rights)));
    const candidates=users.filter(u=>u.role==='user'&&!roles.some(x=>x.name!==r.name&&x.members.includes(u.name)));
    $('role-members').replaceChildren(node('legend','Пользователи без другой роли'),...candidates.map(u=>choice('members',u.name,u.name,r.members)));
    if(!candidates.length)$('role-members').append('Нет свободных учётных записей');
    dialog.showModal();
  }
  async function send(path,method,payload){
    try{
      await api('/access/'+path,{method,body:JSON.stringify(payload)});
      dialog.close();void page('access');
    }catch(e){$(dialog.open?'role-error':'access-error').textContent=e.message;}
  }
  $('role-new').onclick=()=>edit();
  form.onsubmit=e=>{
    e.preventDefault();
    const f=new FormData(form);
    void send('roles','PUT',{name:f.get('role').trim(),revision,rights:f.getAll('rights'),members:f.getAll('members')});
  };
  const date=t=>new Date(t).toLocaleString('ru');
  async function page(key){
    const id=++seq;
    if(!['access','journal'].includes(key))return;
    if(key==='journal'){
      $('op-journal').textContent='Загрузка…';
      try{
        const events=await api('/audit');
        if(id===seq)policyTable('op-journal',['Когда','Пользователь','Операция','Ревизия'],(events||[]).map(e=>[date(e.at),e.actor,e.action,e.revision||'—']),'Событий нет');
      }catch(e){if(id===seq)$('op-journal').textContent=e.message;}
      return;
    }
    $('role-new').disabled=true;
    $('access-error').textContent='';
    for(const k of ['role-list','session-list','effective-list'])$(k).replaceChildren();
    try{
      const data=await Promise.all([api('/users'),api('/access/roles'),api('/access/sessions')]);
      if(id!==seq)return;
      [users,roles]=data;
      $('role-new').disabled=false;
      policyTable('role-list',['Роль','Разделы','Пользователи','Действия'],roles.map(r=>{
        const actions=node('div','','ops-tools');
        actions.append(btn('Изменить',()=>edit(r)),btn('Удалить',()=>confirm('Удалить роль «'+r.name+'» и отозвать её права?')&&send('roles','DELETE',r)));
        return [r.name,r.rights.map(k=>rights[k]).join(', '),r.members.join(', ')||'—',actions];
      }),'Ролей пока нет. Администратор сохраняет полный доступ.');
      const membership=new Map();
      for(const role of roles)for(const user of role.members)membership.set(user,role);
      policyTable('effective-list',['Пользователь','Роль','Права в панели','Личные профили','Второй фактор'],users.map(u=>{
        const role=membership.get(u.name),admin=u.role==='admin';
        const assigned=admin?'Администратор':role?.name||'Без роли';
        const allowed=admin?'Полный доступ':role?.rights.map(k=>rights[k]||k).join(', ')||'Личный кабинет';
        return [u.name,assigned,u.disabled?'Учётная запись отключена':allowed,
          u.disabled?'—':(u.grants||[]).join(', ')||'—',u.totp?'TOTP':'Не настроен'];
      }),'Учётных записей нет');
      policyTable('session-list',['Пользователь','Вход','Последняя активность','Действие'],data[2].sort((a,b)=>b.seen.localeCompare(a.seen)).map(s=>[
        s.user,date(s.started),date(s.seen),s.current?'Этот сеанс':btn('Завершить',()=>confirm('Завершить сеанс '+s.user+' от '+date(s.started)+'?')&&send('sessions/revoke','POST',{ref:s.ref}))
      ]),'Нет сеансов');
    }catch(e){if(id===seq)$('access-error').textContent=e.message;}
  }
  return {page};
})();
