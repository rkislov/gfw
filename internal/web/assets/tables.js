'use strict';

const tableViews=new Map();

function changeSelection(batch,chosen,action) {
  const {collection,items}=batch;
  const config=policyConfig();
  const selected=items.filter((_,i)=>chosen.has(i));
  if(!selected.length || !config || selected.some(item=>!config[collection].includes(item)))return;
  if(action==='remove' && collection!=='nat'){
    const used=selected.find(item=>policyUses(item.id).length>0);
    if(used)return message('Группа «'+used.name+'» используется. Выбранные группы сохранены.');
  }
  const verb={remove:'Удалить',enable:'Включить',disable:'Выключить'}[action];
  if(!confirm(verb+' в черновике выбранные записи ('+selected.length+')?\n'+selected.map(item=>item.name).join('\n')))return;
  if(action==='remove')config[collection]=config[collection].filter(item=>!selected.includes(item));
  else if(collection==='nat')for(const entry of selected)entry.enabled=action==='enable';
  markDirty();renderRules();
}

// Rows keep their original controls and event handlers. Filtering never
// changes the position of a rule inside its underlying policy.
function policyTable(target,headers,rows,empty,batch=null){
  const host=$(target);
  const key=target==='nat-list' && location.hash==='#redirect'?'redirect-list':target;
  const view=tableViews.get(key)||{query:'',index:0,size:25};
  tableViews.set(key,view);
  const tools=node('div','','list-tools');
  const search=node('input','');
  search.type='search';search.placeholder='Поиск по таблице';search.value=view.query;
  search.setAttribute('aria-label',search.placeholder);
  const size=node('select','');
  size.setAttribute('aria-label','Строк на странице');
  for(const n of [10,25,50,100])size.add(new Option(n+' строк',String(n)));
  size.value=String(view.size);
  const back=node('button','Назад','control'),forward=node('button','Далее','control');
  const range=node('span','','list-range');
  range.setAttribute('role','status');
  const paging=node('div','','list-pages');
  paging.append(range,size,back,forward);
  const table=node('table','','grid-table'),head=table.createTHead().insertRow(),body=table.createTBody();
  const selectable=batch && rows.length>0;
  const chosen=new Set(),actions=[];
  const all=node('input','');
  all.type='checkbox';all.setAttribute('aria-label','Выбрать строки на этой странице');
  if(selectable){
    const th=node('th','');th.append(all);head.append(th);
    const add=(key,text)=>{
      const b=node('button',text,'control'+(key==='remove'?' danger':''));
      b.type='button';b.onclick=()=>changeSelection(batch,chosen,key);
      actions.push(b);
    };
    if(batch.collection==='nat'){add('enable','Включить');add('disable','Выключить');}
    add('remove','Удалить');
  }
  for(const title of headers)head.append(node('th',title));
  const selection=node('span','','list-range');
  tools.append(search,...actions,selection,paging);
  for(const btn of [back,forward])btn.type='button';
  const compact=rows.length<=10 && !view.query && !selectable;
  const values=rows.map((row,i)=>({row,i}));
  function sync(){
    all.checked=chosen.size>0 && chosen.size===body.rows.length;
    all.indeterminate=chosen.size>0&&!all.checked;
    selection.textContent=chosen.size?'Выбрано '+chosen.size:'';
    for(const action of actions)action.disabled=!chosen.size;
  }
  function draw(){
    chosen.clear();body.replaceChildren();
    const q=view.query.trim().toLocaleLowerCase('ru');
    const filtered=q?values.filter(({row})=>row.some(v=>String(v?.textContent??v).toLocaleLowerCase('ru').includes(q))):values;
    view.index=Math.min(view.index,Math.max(0,Math.ceil(filtered.length/view.size)-1));
    const offset=view.index*view.size;
    const visible=filtered.slice(offset,offset+view.size);
    for(const {row,i} of visible){
      const tr=body.insertRow();
      if(selectable){
        const check=node('input','');check.type='checkbox';
        check.setAttribute('aria-label','Выбрать · '+batch.items[i].name);
        check.onchange=()=>{
          if(check.checked)chosen.add(i);else chosen.delete(i);
          tr.classList.toggle('selected',check.checked);sync();
        };
        tr.insertCell().append(check);
      }
      for(const value of row)tr.insertCell().append(value);
    }
    if(!visible.length){
      const cell=body.insertRow().insertCell();
      cell.colSpan=head.cells.length;cell.className='empty';
      cell.textContent=q?'Совпадений нет. Измените запрос.':empty;
    }
    all.disabled=!visible.length;sync();
    range.textContent=filtered.length?(offset+1)+'–'+(offset+visible.length)+' из '+filtered.length:'0 из '+rows.length;
    back.disabled=!offset;forward.disabled=offset+visible.length>=filtered.length;
    paging.hidden=rows.length<=10&&!q;
  }
  all.onchange=()=>{
    const checked=all.checked;
    for(const tr of body.rows){const box=tr.cells[0].querySelector('input');if(box){box.checked=checked;box.onchange();}}
  };
  search.oninput=()=>{view.query=search.value;view.index=0;draw();};
  size.onchange=()=>{view.size=Number(size.value);view.index=0;draw();};
  back.onclick=()=>{view.index--;draw();};
  forward.onclick=()=>{view.index++;draw();};
  const focused=host.querySelector('.list-tools input[type=search]')===document.activeElement;
  const pos=focused?document.activeElement.selectionStart:0;
  if(compact)host.replaceChildren(table);else host.replaceChildren(tools,table);
  draw();
  if(focused&&!compact){search.focus({preventScroll:true});search.setSelectionRange(pos,pos);}
}

const compactButton=$('compact-mode');
function setCompactRows(enabled){
  $('app').classList.toggle('compact-rows',enabled);
  compactButton.setAttribute('aria-pressed',String(enabled));
}
try{setCompactRows(localStorage.getItem('gfw.compact')==='1');}catch{}
compactButton.onclick=()=>{
  const enabled=!$('app').classList.contains('compact-rows');
  setCompactRows(enabled);
  try{localStorage.setItem('gfw.compact',enabled?'1':'0');}catch{}
};
