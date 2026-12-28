'use strict';

const tableViews=new Map();

// Use header names so adding a selection checkbox or reordering columns
// doesn't transfer a preference to a different field.
function tableColumns(key,table,host,locked=[]) {
  const headers=Array.from(table.tHead.rows[0].cells,cell=>cell.textContent.trim());
  const options=headers.filter((name,i)=>name && !locked.includes(i) && headers.indexOf(name)===i && !/^(Управление|Действия|Действие|Подробнее)$/.test(name));
  if(!options.length)return ()=>{};
  const storage='gfw.columns.'+JSON.stringify([currentAccount?.user,key]);
  let hidden=new Set();
  try{
    const saved=JSON.parse(localStorage.getItem(storage));
    if(Array.isArray(saved))hidden=new Set(options.filter(name=>saved.includes(name)));
  }catch{}
  const button=node('button','Столбцы','control column-picker');
  button.type='button';
  button.setAttribute('aria-haspopup','dialog');
  host.append(button);
  function apply(){
    button.textContent=hidden.size?'Столбцы · скрыто '+hidden.size:'Столбцы';
    for(const row of table.rows){
      let index=0;
      for(const cell of row.cells){
        // Keep full-width empty states, separators and the system rule lock aligned.
        if(cell.colSpan>1 && !cell.dataset.span)cell.dataset.span=String(cell.colSpan);
        const span=Number(cell.dataset.span)||1;
        const visible=span===1?Number(!hidden.has(headers[index])):headers.slice(index,index+span).filter(h=>!hidden.has(h)).length;
        if(span>1)cell.colSpan=Math.max(1,visible);
        cell.hidden=!visible;
        index+=span;
      }
    }
  }
  button.onclick=()=>{
    const dialog=node('dialog','','column-dialog');
    const title=node('h2','Столбцы таблицы','dialog-heading');
    dialog.setAttribute('aria-label',title.textContent);
    const list=node('div','','column-options');
    const boxes=options.map(name=>{
      const label=node('label',''),box=node('input','');
      box.type='checkbox';box.checked=!hidden.has(name);
      label.append(box,name);list.append(label);
      return box;
    });
    const footer=node('div','','editor-footer tools');
    const reset=node('button','Показать все','control'),cancel=node('button','Отмена','control'),save=node('button','Готово','control primary');
    reset.onclick=()=>boxes.forEach(box=>box.checked=true);
    cancel.onclick=()=>dialog.close();
    save.onclick=()=>{
      hidden=new Set(options.filter((_,i)=>!boxes[i].checked));
      try{localStorage.setItem(storage,JSON.stringify([...hidden]));}catch{}
      apply();dialog.close();
    };
    dialog.onclose=()=>dialog.remove();
    footer.append(reset,cancel,save);
    dialog.append(title,list,footer);
    $('app').append(dialog);
    dialog.showModal();
  };
  return apply;
}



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
  back.type=forward.type='button';
  paging.append(range,size,back,forward);
  const resetSearch=node('button','Сбросить поиск','control');
  resetSearch.type='button';
  resetSearch.onclick=()=>{search.value='';search.oninput();search.focus();};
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
  const choose=node('button','','control select-filtered'),clear=node('button','Снять выбор','control clear-selection');
  choose.type=clear.type='button';
  tools.append(search,resetSearch,...actions,selection,choose,clear,paging);
  for(const btn of [back,forward])btn.type='button';
  if(headers.length>=3){
    table.classList.add('responsive-records');
    if(selectable)table.classList.add('with-selection');
  }
  const compact=rows.length<=10 && !view.query && !selectable;
  const columns=node('div','','list-columns');
  const applyColumns=rows.length && headers.length>=3 ? tableColumns(key,table,columns,selectable?[0,1]:[0]) : ()=>{};
  if(!compact)tools.append(columns);
  let visible=[],filtered=[];
  const values=rows.map((row,i)=>({row,i}));
  function sync(){
    const count=visible.filter(({i})=>chosen.has(i)).length;
    all.checked=count>0 && count===visible.length;
    all.indeterminate=count>0&&!all.checked;
    choose.hidden=!chosen.size || filtered.length<=visible.length || chosen.size===filtered.length;
    choose.textContent='Выбрать все найденные ('+filtered.length+')';
    clear.hidden=!chosen.size;
    selection.textContent=chosen.size?'Выбрано '+chosen.size:'';
    for(const action of actions)action.disabled=!chosen.size;
  }
  function draw(){
    body.replaceChildren();
    const q=view.query.trim().toLocaleLowerCase('ru');
    resetSearch.hidden=!view.query;
    filtered=q?values.filter(({row})=>row.some(v=>String(v?.textContent??v).toLocaleLowerCase('ru').includes(q))):values;
    view.index=Math.min(view.index,Math.max(0,Math.ceil(filtered.length/view.size)-1));
    const offset=view.index*view.size;
    visible=filtered.slice(offset,offset+view.size);
    for(const {row,i} of visible){
      const tr=body.insertRow();
      if(selectable){
        const check=node('input','');check.type='checkbox';
        check.setAttribute('aria-label','Выбрать · '+batch.items[i].name);
        check.checked=chosen.has(i);
        tr.classList.toggle('selected',check.checked);
        check.onchange=()=>{
          if(check.checked)chosen.add(i);else chosen.delete(i);
          tr.classList.toggle('selected',check.checked);sync();
        };
        const cell=tr.insertCell();cell.dataset.label='Выбрать';cell.append(check);
      }
      row.forEach((value,index)=>{
        const cell=tr.insertCell();cell.dataset.label=headers[index]||'';cell.append(value);
      });
    }
    if(!visible.length){
      const cell=body.insertRow().insertCell();
      cell.colSpan=head.cells.length;cell.className='empty';
      cell.textContent=q?'Совпадений нет. Измените запрос.':empty;
    }
    all.disabled=!visible.length;sync();applyColumns();
    range.textContent=filtered.length?(offset+1)+'–'+(offset+visible.length)+' из '+filtered.length:'0 из '+rows.length;
    back.disabled=!offset;forward.disabled=offset+visible.length>=filtered.length;
    paging.hidden=rows.length<=10&&!q;
  }
  choose.onclick=()=>{for(const {i} of filtered)chosen.add(i);draw();};
  clear.onclick=()=>{chosen.clear();draw();};
  all.onchange=()=>{
    const checked=all.checked;
    for(const tr of body.rows){const box=tr.cells[0].querySelector('input');if(box){box.checked=checked;box.onchange();}}
  };
  search.oninput=()=>{view.query=search.value;view.index=0;chosen.clear();draw();};
  size.onchange=()=>{view.size=Number(size.value);view.index=0;chosen.clear();draw();};
  back.onclick=()=>{view.index--;draw();};
  forward.onclick=()=>{view.index++;draw();};
  const focused=host.querySelector('.list-tools input[type=search]')===document.activeElement;
  const pos=focused?document.activeElement.selectionStart:0;
  if(compact)host.replaceChildren(columns,table);else host.replaceChildren(tools,table);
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
