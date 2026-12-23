'use strict';

function editQueue(q,cl) {
  const form=$('qos-class-form');
  form.reset();
  for(const [name,value] of Object.entries({...cl,interface:q.name,min_rate_mbit:cl.min_rate_bps/1e6,max_rate_mbit:cl.max_rate_bps/1e6})) {
    if(form.elements.namedItem(name)) form.elements.namedItem(name).value=value;
  }
  form.dataset.classId=cl.id;
  form.dataset.device=q.name;
  form.querySelector('button').textContent='Изменить класс';
  form.elements.namedItem('name').focus();
}

$('qos-class-form').addEventListener('reset',e=>{
  delete e.target.dataset.classId;
  delete e.target.dataset.device;
  e.target.querySelector('button').textContent='Добавить класс QoS';
});
$('qos-class-form').addEventListener('submit',e=>{
  e.preventDefault();
  if(!networkSnapshot)return;
  const form=e.target,f=new FormData(form),id=form.dataset.classId;
  const iface=networkSnapshot.config.qos?.interfaces.find(x=>x.name===f.get('interface'));
  if(!iface) return message('Сначала добавьте интерфейс QoS.');
  const index=iface.classes.findIndex(c=>c.id===id);
  if(id && (index<0 || iface.name!==form.dataset.device)) return message('Для изменения выберите исходный интерфейс и класс.');
  const cl={id:id||crypto.randomUUID().replaceAll('-',''),name:f.get('name').trim(),
    source:f.get('source').trim(),destination:f.get('destination').trim(),protocol:f.get('protocol'),
    destination_port:Number(f.get('destination_port')||0),priority:Number(f.get('priority')),
    min_rate_bps:Math.round(Number(f.get('min_rate_mbit'))*1e6),max_rate_bps:Math.round(Number(f.get('max_rate_mbit'))*1e6)};
  const reserved=iface.classes.reduce((sum,c)=>sum+(c.id===id?0:c.min_rate_bps),0);
  if(cl.min_rate_bps>cl.max_rate_bps || cl.max_rate_bps>iface.rate_bps || reserved+cl.min_rate_bps>iface.rate_bps)
    return message('Проверьте минимум, максимум и сумму гарантий. Свободно '+((iface.rate_bps-reserved)/1e6).toLocaleString('ru')+' Мбит/с.');
  if(id)iface.classes[index]=cl;else iface.classes.push(cl);
  form.reset();networkMarkDirty();networkRender();
});

const queueMonitor=(()=>{
  let samples=new Map(),timer,epoch=0;
  function graph(points,limit) {
    const canvas=document.createElement('canvas');
    canvas.width=160;canvas.height=34;
    canvas.setAttribute('aria-label','Загрузка за последние 30 замеров');
    const ctx=canvas.getContext('2d');
    ctx.fillStyle='#e2e8f0';ctx.fillRect(0,33,160,1);
    ctx.fillStyle='#087e77';
    points.forEach((v,i)=>{
      const h=Math.min(32,Math.round(v*32/limit));
      ctx.fillRect(155-5*(points.length-i-1),33-h,4,h);
    });
    return canvas;
  }
  async function poll(token) {
    clearTimeout(timer);
    if(token!==epoch || !isAdmin() || $('app').hidden)return;
    const info=$('queue-info');
    try{
      const data=await api('/network/queues');
      if(token!==epoch)return;
      const next=new Map(),rows=[];
      for(const q of data.queues){
        const key=[data.revision,q.interface,q.handle].join('/');
        const prev=samples.get(key),bytes=BigInt(q.bytes),at=data.sampled_ms;
        const rate=prev && at>prev.at && bytes>=prev.bytes ? Number(bytes-prev.bytes)*8000/(at-prev.at) : null;
        const points=rate===null?[]:[...prev.points,rate].slice(-30);
        next.set(key,{bytes,at,points});
        rows.push([q.interface,q.name,graph(points,q.limit_bps),rate===null?'…':(rate/1e6).toFixed(3),
          String(q.limit_bps/1e6),q.packets,String(q.backlog),q.drops]);
      }
      samples=next;
      info.textContent='Подтверждённая сеть №'+data.revision+' · замер каждые 3 с · скорость появится после второго замера. Весь канал включает все классы.';
      policyTable('queue-table',['Выход','Класс','Нагрузка','Мбит/с','Предел','Пакеты','В очереди, Б','Потери'],rows,'Нет активных очередей. Настройте и подтвердите QoS.');
    }catch(error){
      if(token!==epoch)return;
      samples.clear();$('queue-table').replaceChildren();info.textContent=error.message;
    }
    if(token===epoch)timer=setTimeout(()=>poll(token),3000);
  }
  $('queue-refresh').onclick=()=>poll(++epoch);
  return {page(name){
    clearTimeout(timer);samples.clear();epoch++;
    $('queue-table').replaceChildren();
    if(name==='qos')void poll(epoch);
  }};
})();
