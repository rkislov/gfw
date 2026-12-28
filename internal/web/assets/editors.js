'use strict';

// Keep the original forms and their validation inside the owning module.
function registerEditor(id, target, title, reset, standalone = false) {
  const form = $(id);
  const wrapper = standalone ? form.parentElement : form;
  const dialog = node('dialog','','module-dialog');
  const heading = node('div','','dialog-heading');
  const name = node('h2',title);
  name.id = id + '-title';
  dialog.setAttribute('aria-labelledby',name.id);
  heading.append(name,iconButton('close','Закрыть',() => dialog.close()));
  const note = node('p','','editor-note');
  note.setAttribute('role','status');
  wrapper.before(dialog);
  dialog.append(heading,note,wrapper);
  if (standalone) wrapper.querySelector('h2')?.remove();
  if (id === 'ipsec-form') form.querySelector('h2')?.remove();
  const toolbar = node('div','','module-title');
  const add = node('button','Добавить','control primary');
  add.type = 'button';
  add.prepend(uiIcon('add'));
  add.setAttribute('aria-label','Добавить · ' + title);
  const list = $(target);
  const caption = list.parentElement.querySelector(':scope > h2, :scope > h3');
  if (caption && !['ovpn-runtime-instances','ipsec-tunnels'].includes(target)) {
    caption.before(toolbar);
    toolbar.append(caption);
  } else {
    list.before(toolbar);
    toolbar.append(node('h2',title));
  }
  if (id === 'wg-peer-form' || id === 'wg-tunnel-form') {
    const actions = node('div','','flex flex-wrap items-center gap-2');
    add.classList.remove('primary');
    add.textContent = id === 'wg-peer-form' ? 'Пир вручную' : 'Создать туннель';
    add.id = id + '-manual';
    const quick = node('a','Подключить устройство','control primary');
    quick.href = '#wgdevice';
    quick.prepend(uiIcon('add'));
    actions.append(add,quick);
    toolbar.append(actions);
  } else toolbar.append(add);
  const siteHelp={
    'ipsec-form':'Укажите адреса обоих шлюзов и подсети площадок. На втором шлюзе поменяйте локальные и удалённые сети местами.',
    'ovpn-runtime-form':'Серверу укажите сеть за каждым шлюзом в допуске клиента. На клиенте задайте маршруты к LAN сервера вручную. Нужны сертификаты обоих шлюзов.',
    'wg-peer-form':'Укажите туннельный адрес пира и сети за ним в AllowedIPs. Локальные сети укажите в маршрутах удалённого профиля. Проверьте установку маршрутов на обоих шлюзах.'
  }[id];
  if(siteHelp){
    const site=node('button','Site-to-Site','control');
    site.id=id+'-site';site.type='button';
    site.onclick=()=>{
      add.click();
      if(!dialog.open)return;
      form.dataset.site='1';
      name.textContent=title+' · Site-to-Site';
      if(id==='ovpn-runtime-form'){
        form.elements.scenario.value='site';
        ovpnRuntimeMode();
        return;
      }
      const help=node('p',siteHelp+' Разрешите транзит через МСЭ и настройте обратный маршрут. NAT не добавляется.','text-sm text-slate-600 p-4');
      help.dataset.siteHelp='1';
      note.after(help);
      if(id==='wg-peer-form'){
        form.elements.allowed_ips.placeholder='10.50.0.2/32, 192.168.20.0/24';
        form.elements.client_routes.placeholder='192.168.10.0/24';
      }
      if(id==='ipsec-form'){form.elements.access_mode.value='site';ipsecMode();}
    };
    add.before(site);
  }
  list.classList.add('table-wrap');
  const clear = () => {
    if(form.dataset.site){
      delete form.dataset.site;
      dialog.querySelector('[data-site-help]')?.remove();
      if(id==='wg-peer-form'){
        form.elements.allowed_ips.placeholder='10.50.0.2/32';
        form.elements.client_routes.placeholder='10.50.0.0/24';
      }
      name.textContent=title+' · добавление';
    }
    form.reset();
    // reset() alone retains programmatically assigned hidden IDs and key references.
    for (const input of form.querySelectorAll('input[type=hidden]')) {
      if (['id','key_ref','psk_ref'].includes(input.name)) input.value = '';
    }
    if (reset) reset();
  };
  add.onclick = () => {
    if (id === 'qos-class-form' && !networkSnapshot?.config.qos?.interfaces.length) {
      message('Сначала добавьте канал QoS.');
      return;
    }
    if (id === 'wg-peer-form' && !wgSnapshot?.config.tunnels.length) {
      message('Сначала добавьте туннель WireGuard.');
      return;
    }
    clear();
    const defaults = {
      'ipsec-form':['ipsec',ipsecDraft?.config.tunnels],
      'ovpn-runtime-form':['ovpn',ovpnRuntimeSnapshot?.config.instances],
      'wg-tunnel-form':['wg',wgSnapshot?.config.tunnels]
    }[id];
    if (defaults) {
      const [prefix,items] = defaults;
      const used = new Set([...interfaceNames,...(items || []).map(t => t.interface || t.name)]);
      let n = 0;
      while (used.has(prefix+n)) n++;
      form.elements[prefix === 'wg' ? 'name' : 'interface'].value = prefix+n;
    }
    showEditor(id,false);
  };
  dialog.addEventListener('close',() => { if (!dialog.open) clear(); });
  for (const button of form.querySelectorAll('button[id$="-reset"]')) {
    button.addEventListener('click',clear);
  }
  dialog.dataset.title = title;
}
function showEditor(id, editing = true) {
  const dialog = $(id).closest('dialog');
  dialog.querySelector('h2').textContent = dialog.dataset.title + (editing ? ' · изменение' : ' · добавление');
  dialog.querySelector('.editor-note').textContent = '';
  dialog.showModal();
  dialog.scrollTop = 0;
  $(id).querySelector('input:not([type=hidden]),select')?.focus({preventScroll:true});
}
function finishEditor(form) {
  form.closest('dialog')?.close();
  if (location.hash === '#wgdevice' && form.id.startsWith('wg-')) location.hash = form.id === 'wg-peer-form' ? 'peers' : 'wireguard';
}
function editActions(label, edit, remove) {
  const controls = node('div','','row-actions');
  if (edit) controls.append(iconButton('edit','Изменить · ' + label,edit));
  controls.append(iconButton('delete','Удалить · ' + label,() => {
    if (confirm('Удалить «' + label + '» из настроек?')) remove();
  }));
  return controls;
}
registerEditor('network-link-form','network-links','Интерфейс');
registerEditor('network-route-form','network-routes','Маршрут');
registerEditor('dns-zone-form','dns-zones','Локальная зона');
registerEditor('dhcp-pool-form','dhcp-pools','Пул DHCP');
registerEditor('wg-tunnel-form','wg-tunnels','Туннель WireGuard',null,true);
registerEditor('wg-peer-form','wg-peers','Пир WireGuard',() => { $('wg-psk-label').textContent = 'PSK не выбран'; },true);
registerEditor('ovpn-runtime-form','ovpn-runtime-instances','Экземпляр OpenVPN',ovpnRuntimeReset,true);
registerEditor('ovpn-form','ovpn-profiles','Профиль OpenVPN',() => { $('ovpn-preview').hidden = true; },true);
registerEditor('ipsec-form','ipsec-tunnels','Туннель IPsec',ipsecMode);

registerEditor('qos-interface-form','qos-interface-list','Канал QoS',()=>{
  $('qos-interface-form').elements.namedItem('name').readOnly=false;
});
registerEditor('qos-class-form','qos-class-list','Класс QoS');
