'use strict';
// Starts a fresh local controller without a Linux agent or an external database.
// Queue samples, traffic, IDS alerts and report rows use fixtures. Policy validation uses Go.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {once}=require('node:events');
const {setTimeout:pause}=require('node:timers/promises');

async function run(){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gfw-ui-'));
 const port=Number(process.env.GFW_TEST_PORT||19837);
 assert(Number.isInteger(port)&&port>1024&&port<65536);
 const address='127.0.0.1:'+port;
 const controller=spawn(process.env.GFW_TEST_BIN||'bin/gfwd',['-listen',address,'-data-dir',dir],{stdio:['ignore','ignore','inherit']});
 let browser;
 try {
 await once(controller,'spawn');
 for(let i=0;i<80;i++){
  assert.equal(controller.exitCode,null);
  try{const res=await fetch('http://'+address+'/');await res.text();if(res.ok)break;}catch{}
  await pause(100);
 }
 assert.equal(controller.exitCode,null);
 browser=await chromium.launch({executablePath:process.env.CHROME_BIN,headless:true});
const p=await browser.newPage({viewport:{width:1540,height:1000}});
p.setDefaultTimeout(8000);
const errors=[];
p.on('pageerror',err=>{errors.push(err.message);console.log(err.stack)});
p.on('dialog',d=>d.accept());
const click=s=>p.click(s),fill=(s,v)=>p.fill(s,v);
await p.goto('http://'+address+'/#firewall');
await fill('#personal-login [name=username]','admin');
await fill('#personal-login [name=password]','admin');
await click('#personal-login button');
await p.waitForFunction(()=>snapshot!==null);
if(await p.isVisible("#dismiss-default-password"))await click("#dismiss-default-password");
const go=async key=>{
 await p.evaluate(key=>location.hash=key,key);
 await p.waitForFunction(k=>document.querySelector('#page-title').textContent===titles[k][0],key);
};
const shot=async n=>{
 if(process.env.GFW_TEST_SHOTS)await p.screenshot({path:path.join(process.env.GFW_TEST_SHOTS,n+'.png')});
};
await go('frr');
await p.waitForFunction(()=>!!networkSnapshot);
await fill('#frr-settings [name=router_id]','10.0.0.1');
await p.check('#frr-settings [name=enabled]');
await go('bgp');
await fill('#frr-bgp [name=asn]','65001');
await click('[aria-label="Добавить · Соседи BGP"]');
await fill('#routing-peers-form [name=address]','198.51.100.1');
await fill('#routing-peers-form [name=asn]','65002');
await click('#routing-peers-form button');
await p.waitForSelector('#routing-peers td');
assert.equal(await p.evaluate(()=>networkSnapshot.config.frr.peers[0].asn),65002);
await p.evaluate(()=>api('/network/plan',{method:'POST',body:JSON.stringify(networkSnapshot.config)}));
await shot('routing-bgp');
for(const k of ['ospf','ospf6','rip','isis','bfd','routeMaps','routeDiag'])await go(k);
await p.evaluate(async()=>{networkDirty=false;await refreshNetwork()});
await go('wanGroups');
await p.waitForFunction(()=>!!networkSnapshot && !!networkState);
const templates=JSON.parse(fs.readFileSync(path.join(__dirname,'../../deploy/integrations/sd-wan.json'),'utf8'));
await p.route('**/api/v1/network/state',async route=>{
 const response=await route.fetch();
 await route.fulfill({response,json:{...await response.json(),sd_wan_installed:true,sd_wan_profiles:templates}});
});
await p.evaluate(async()=>{
  await networkPoll();
  networkSnapshot.config.multi_wan={...readWAN(),groups:[],policies:[],wans:['wan0','wan1'].map((name,i)=>({
    name,interface:name,gateway:i?'198.51.100.1':'192.0.2.1',metric:100+i,weight:1,targets:['203.0.113.1:443']
  }))};
  networkMarkDirty();
  networkRender();
});
await click('[aria-label="Добавить · Группа шлюзов"]');
await fill('#wan-group-form [name=name]','voice');
for(const id of ['wan0','wan1'])await p.selectOption('#wan-members [data-interface='+id+']','1');
await p.selectOption('#sdwan-preset','0');
await shot('sdwan');
await click('#wan-group-form button');
assert.deepEqual(await p.evaluate(()=>networkSnapshot.config.multi_wan.groups[0].sd_wan),templates[0].policy);
await click('#wan-groups tbody button');
assert.equal(await p.inputValue('#wan-group-form [name=jitter_ms]'),'20');
await p.selectOption('#sdwan-preset','2');
assert(await p.isDisabled('#wan-group-form [name=margin_ms]'));
await click('#wan-group-form button');
assert.match(await p.innerText('#wan-groups'),/Балансировка.*20%/);
await p.unroute('**/api/v1/network/state');
await p.evaluate(async()=>{networkDirty=false;await refreshNetwork()});
console.log('SD-WAN templates and group editor OK');
await go('dnsForward');
await p.waitForFunction(()=>!!servicesSnapshot);
await click('[aria-label="Добавить · Зона пересылки"]');
await fill('#routing-forward_zones-form [name=domain]','HQ.Example.');
await fill('#routing-forward_zones-form [name=servers]','10.1.1.1');
await click('#routing-forward_zones-form button');
assert.deepEqual(await p.evaluate(()=>dnsBlocks.payload().dns.forward_zones),[{domain:'hq.example',servers:['10.1.1.1:53']}]);
await p.evaluate(()=>api('/services/plan',{method:'POST',body:JSON.stringify(dnsBlocks.payload())}));
await shot('dns-forwarding');
await p.evaluate(async()=>{servicesDirty=false;await refreshServices()});
await go('firewall');
assert.deepEqual(await p.evaluate(()=>{
 const old=networkState;
 networkState={confirmed:{multi_wan:{enabled:true,wans:[{interface:'eth0',name:'ISP'}],groups:[{name:'backup',family:4}]}}};
 openRule();
 const form=$('rule-form'), fields=form.elements;
 fields.chain.value='forward';fields.action.value='accept';syncRuleForm();
 fields.gateway.value='group:backup';
 fields.gateway.dispatchEvent(new Event('change'));
 const ret=[new FormData(form).get('gateway'),fields.destination_zone.disabled,...Array.from(fields.gateway.options,o=>o.value)];
 $('rule-editor').close();
 networkState=old;routingUI.gateways();return ret;
}),['group:backup',true,'','wan:eth0','group:backup']);
const units=await p.evaluate(()=>({
 sizes:[null,undefined,'',0,1023,1024,2**20-1,2**20,2**30,2**40,2**50,2**60].map(dataUnits.size),
 exact:dataUnits.bytes('18446744073709551615').title.replace(/\s/g,''),
 rates:[0,1000,1e6,1e9,1e12].map(dataUnits.rate)
}));
assert.deepEqual(units.sizes.map(v=>v.replace(/\s/g,' ')),['—','—','—','0 Б','1023 Б','1 КиБ','1 МиБ','1 МиБ','1 ГиБ','1 ТиБ','1 ПиБ','1 ЭиБ']);
assert.equal(units.exact,'18446744073709551615Б');
assert.deepEqual(units.rates.map(v=>v.replace(/\s/g,' ')),['0 бит/с','1 кбит/с','1 Мбит/с','1 Гбит/с','1 Тбит/с']);
await p.route('**/api/v1/wireguard/config',r=>r.fulfill({json:{revision:1,config:{tunnels:[
 {name:'wg0',id:'wg0',enabled:true,addresses:['10.50.0.1/24'],listen_port:51820,peers:[{id:'p1',name:'Ноутбук',enabled:true,public_key:'peer',allowed_ips:['10.50.0.2/32']}]}
]}}}));
await p.route('**/api/v1/wireguard/state',r=>r.fulfill({json:{enabled:true,confirmed_revision:1,runtime:[
 {name:'wg0',peers:[{public_key:'peer',endpoint:'192.0.2.10:34596',gateway_keepalive:0,rx_bytes:671308424,tx_bytes:717468740}]}
]}}));
await go('peers');
await p.evaluate(()=>refreshWireGuard());
const pair=p.locator('#wg-peers tbody td:nth-child(8) span');
await pair.waitFor();
assert.equal((await pair.textContent()).replace(/\s/g,' '),'640,21 МиБ / 684,23 МиБ');
assert.equal((await pair.getAttribute('title')).replace(/\s/g,''),'671308424Б/717468740Б');
await shot('wireguard-volume');
await go('ovpnsite');
await p.waitForSelector('#ovpn-site-client');
assert.ok(!await p.isVisible('#ovpn-runtime-instances'));
for(const role of ['server','client']){
 await click('#ovpn-site-'+role);
 await p.waitForSelector('#ovpn-runtime-form');
 assert.equal(await p.inputValue('#ovpn-runtime-form [name=mode]'),role);
 assert.equal(await p.inputValue('#ovpn-runtime-form [name=scenario]'),'site');
 assert.ok(await p.isVisible('#ovpn-site-guide'));
 assert.ok(await p.isVisible('#ovpn-runtime-form [name='+(role==='client'?'routes':'add_client_networks')+']'));
 if(role==='client')assert.ok(await p.evaluate(()=>ovpnRuntimeInstance().site_to_site));
 await p.keyboard.press('Escape');
 await p.waitForSelector('#ovpn-runtime-form',{state:'hidden'});
}
await shot('openvpn-sites');
for(const [page,id] of [['peers','wg-peer-form'],['openvpn','ovpn-runtime-form'],['ipsec','ipsec-form']]){
 await go(page);
 await click('#'+id+'-site');
 assert.match(await p.innerText('#'+id+'-title'),/Site-to-Site/);
 if(page==='openvpn'){
   assert.ok(await p.isVisible('#ovpn-runtime-form [name=add_client_networks]'));
   await p.selectOption('#ovpn-runtime-form [name=mode]','client');
   assert.ok(await p.isVisible('#ovpn-runtime-form [name=routes]'));
 }
 await shot('site-'+page);
 await p.keyboard.press('Escape');
}
await p.unroute('**/api/v1/wireguard/config');
await p.unroute('**/api/v1/wireguard/state');
await p.evaluate(()=>refreshWireGuard());
await go('firewall');
await p.evaluate(()=>{
 const c=snapshot.config;
 const base={chain:'forward',enabled:true,id:'web',name:'Сайт компании',family:'ipv4',protocol:'tcp',destination_port:443,source:'',destination:'',action:'accept'};
 c.rules=[base,{...base,id:'copy',name:'Копия HTTPS'}];
 c.service_groups=Array.from({length:34},(_,i)=>({id:'s'+i,name:'Сервис '+(i+1),protocol:'tcp',ports:[String(i+3000)]}));
 renderRules();
});
await click('#rule-columns .column-picker');
await p.locator('.column-dialog').getByLabel('Описание',{exact:true}).uncheck();
await shot('rule-columns');
await click('.column-dialog .primary');
assert.equal(await p.locator('#rules tr:first-child td:nth-child(9)').isVisible(),false);
await p.evaluate(()=>renderRules());
assert.equal(await p.locator('#rules tr:first-child td:nth-child(9)').isVisible(),false);
assert.ok(await p.locator('#rules-after tr:first-child td:last-child').isVisible());
await click('#rule-columns .column-picker');
await click('.column-dialog .editor-footer button:first-child');
await click('.column-dialog .primary');
assert.ok(await p.locator('#rules tr:first-child td:nth-child(9)').isVisible());
const previewIPS = r=>r.fulfill({json:{enabled:true,ips_hooked:true,failure_policy:'closed',runtime:{
 running:true,interfaces:['eth0'],mode:'ips',file_ioc_snapshot:'a'.repeat(64)
}}});
await p.route('**/api/v1/ids/state',previewIPS);
await p.evaluate(()=>openRule(snapshot.config.rules[0]));
for(const side of ['source','destination'])await p.check('#rule-form [name='+side+'_invert]');
await click('#rule-form [type=submit]');
assert.match(await p.innerText('#rule-error'),/Откуда/);
await fill('#rule-form [name=source]','192.0.2.10');
await click('#rule-form [type=submit]');
assert.match(await p.innerText('#rule-error'),/Куда/);
await fill('#rule-form [name=destination]','198.51.100.0/24');
await fill('#rule-form [name=destination_port]','80');
const profiles=JSON.parse(fs.readFileSync(path.join(__dirname,'../../internal/feed/testdata/ndpi-profiles.json'),'utf8')).profiles;
await p.route('**/api/v1/policy/ndpi-profiles',r=>r.fulfill({json:profiles}));
await p.route('**/api/v1/policy/ndpi',r=>r.fulfill({json:{version:'4.2.0',apps:[{name:'HTTP',category:'Web'},{name:'Telegram',category:'Chat'}]}}));
await p.check('#l7-on');
await click('#l7-load');
await p.selectOption('#l7-profiles','0');
await p.selectOption('#l7-groups [data-key=action]','limit');
await fill('#l7-groups [data-key=rate]','8');
await fill('#l7-except','192.0.2.0/24');
assert.deepEqual(await p.evaluate(()=>layer7.read()),{unknown:'log',except:['192.0.2.0/24'],groups:[{name:'Медиа',apps:['YouTube'],categories:['Media'],action:'limit',mbps:8}]});
await p.evaluate(()=>document.querySelector('#layer7').scrollIntoView({block:'center'}));
await shot('rule-ndpi');
await p.selectOption('#l7-groups [data-key=sdwan]','learn');
await p.evaluate(()=>{const sel=document.querySelector('#rule-form').elements.gateway;sel.add(new Option('App group','group:test',true,true));});
assert.equal(await p.evaluate(()=>layer7.read().groups[0].sd_wan),true);
await p.evaluate(()=>{const sel=document.querySelector('#rule-form').elements.gateway;sel.remove(sel.selectedIndex);sel.selectedIndex=0;});
await p.selectOption('#l7-groups [data-key=sdwan]','');
for(let i=1;i<profiles.length;i++)await p.selectOption('#l7-profiles',String(i));
const savedGroups=await p.evaluate(()=>layer7.read().groups);
assert.equal(savedGroups.length,13);
for(const [i,profile] of profiles.entries()){
  const {name,apps,categories,host_suffixes}=profile;
  assert.deepEqual(savedGroups[i],{name,apps,categories,...(host_suffixes?{host_suffixes}:{}),...(i?{action:'log'}:{action:'limit',mbps:8})});
}

await p.selectOption('#rule-form [name=inspection_mode]','custom');
await p.selectOption('#rule-form [name=inspection_signatures]','alert');
await p.selectOption('#rule-form [name=inspection_files]','drop');
await p.waitForFunction(()=>document.querySelector('#inspection-note').textContent.includes('отказе очереди'));
await p.evaluate(()=>document.querySelector('#rule-form [name=source_invert]').scrollIntoView({block:'center'}));
assert.equal(await p.innerText('#rule-error'),'');
await shot('rule-inversion');
await p.evaluate(()=>document.querySelector('#rule-inspection').scrollIntoView({block:'center'}));
await p.selectOption('#rule-form [name=log_mode]','session');
await shot('rule-inspection');
assert(await p.locator('#rule-form option[value=fast]').isDisabled());
await click('#rule-form [type=submit]');
assert.deepEqual(await p.evaluate(()=>snapshot.config.rules[0].inspection),{signatures:'alert',files:'drop'});
assert.equal(await p.evaluate(()=>snapshot.config.rules[0].log_mode),'session');
assert.match(await p.innerText('#rules'),/IOC · блокировка/);
assert.equal(await p.evaluate(()=>snapshot.config.rules[0].source),'192.0.2.10/32');
assert.match(await p.innerText('#rules'),/НЕ/);
await go('ndpi');
await p.waitForSelector('#ndpi-catalog tbody button');
assert.match(await p.innerText('#ndpi-engine'),/4.2.0/);
assert.match(await p.textContent('#ndpi-rules'),/Медиа/);
await shot('ndpi');
await p.selectOption('#ndpi-source','categories');
await click('#ndpi-catalog tbody button');
assert.equal(await p.isChecked('#rule-enabled'),false);
assert.deepEqual(await p.evaluate(()=>layer7.read().groups[0].categories),['Chat']);
await click('#rule-reset');
await p.selectOption('#ndpi-source','feed');
await p.waitForFunction(()=>document.querySelectorAll('#ndpi-catalog tbody button').length===13);
await p.selectOption('#ndpi-target','copy');
await click('#ndpi-catalog tbody button');
assert.equal(await p.inputValue('#rule-form [name=id]'),'copy');
await click('#l7-native');
await p.selectOption('#l7-detector',{label:'HTTP'});
assert.deepEqual(await p.evaluate(()=>layer7.read().groups[1].apps),['HTTP']);
await click('#rule-reset');
await p.selectOption('#ndpi-source','local');
assert.equal(await p.locator('#ndpi-catalog tbody button').count(),13);
await go('firewall');
await p.evaluate(()=>openRule(snapshot.config.rules[0],true));
assert.equal(await p.inputValue('#rule-form [name=log_mode]'),'session');
assert.equal(await p.inputValue('#rule-form [name=inspection_files]'),'drop');
assert.equal(await p.inputValue('#l7-groups [data-key=rate]'),'8');
assert.deepEqual(await p.evaluate(()=>layer7.read().groups),savedGroups);
for(const side of ['source','destination'])assert(await p.isChecked('#rule-form [name='+side+'_invert]'));
await click('#rule-form [data-rule-action=drop]');
assert(!await p.isVisible('#rule-inspection'));
await click('#rule-reset');
await p.evaluate(()=>openRule(snapshot.config.rules[0]));
for(const side of ['source','destination']){
 await p.uncheck('#rule-form [name='+side+'_invert]');
 await fill('#rule-form [name='+side+']','');
}
await p.uncheck('#l7-on');
await fill('#rule-form [name=destination_port]','443');
await p.selectOption('#rule-form [name=inspection_mode]','https');
await p.selectOption('#rule-form [name=source_zone]','lan');
await p.selectOption('#rule-form [name=destination_zone]','wan');
await p.selectOption('#rule-form [name=https_files]','block');
await fill('#rule-form [name=https_bypass]','*.example.org\nLogin.example.net');
await p.evaluate(()=>document.querySelector('#rule-inspection').scrollIntoView({block:'center'}));
await shot('rule-https');
await click('#rule-form [type=submit]');
assert.deepEqual(await p.evaluate(()=>snapshot.config.rules[0].https),{signatures:'alert',files:'block',bypass:['*.example.org','login.example.net']});
assert.equal(await p.evaluate(()=>snapshot.config.rules[0].inspection),undefined);
await p.evaluate(()=>openRule(snapshot.config.rules[0]));
assert.equal(await p.inputValue('#rule-form [name=inspection_mode]'),'https');
assert.equal(await p.inputValue('#rule-form [name=https_files]'),'block');
assert.equal(await p.inputValue('#rule-form [name=https_bypass]'),'*.example.org\nlogin.example.net');
await p.selectOption('#rule-form [name=source_zone]','');
await p.selectOption('#rule-form [name=destination_zone]','');
await p.selectOption('#rule-form [name=inspection_mode]','inherit');
await p.selectOption('#rule-form [name=log_mode]','');
await click('#rule-form [type=submit]');
assert.equal(await p.evaluate(()=>snapshot.config.rules[0].inspection),undefined);
assert.equal(await p.evaluate(()=>snapshot.config.rules[0].https),undefined);
await p.unroute('**/api/v1/ids/state',previewIPS);
await p.route('**/api/v1/policy/quarantine',r=>r.fulfill({json:{enabled:true,active:[{ip:'203.0.113.1',sid:101,until:new Date().toISOString()}]}}));
await go('quarantine');
await p.waitForSelector('#ban-active tbody button');
assert.match(await p.innerText('#ban-active'),/SID 101/);
await click('#ban-settings [name=enabled]');
await click('#ban-settings [name=auto]');
await fill('#ban-settings [name=exceptions]','192.0.2.0/24');
await click('#ban-settings button');
assert.deepEqual(await p.evaluate(()=>snapshot.config.quarantine),{minutes:15,auto:true,severity:1,exceptions:['192.0.2.0/24']});
await shot('quarantine');
await p.evaluate(()=>delete snapshot.config.quarantine);
await p.route("**/api/v1/policy/public-networks",r=>r.fulfill({json:[{id:"test",name:"Проверка каталога"}]}));
await go('addresses');
assert.equal(await p.locator('#system-addresses tbody .glyph').count(),26);
assert.equal(await p.locator('#system-addresses [aria-label^="Удалить"]').count(),0);
await shot('system-addresses');
await click('#system-addresses [aria-label="Создать копию · Telegram"]');
assert.equal(await p.inputValue('#source-public'),'telegram');
await p.keyboard.press('Escape');
await click('[data-new=address]');
await p.selectOption('#source-kind','public');
await p.waitForSelector('#source-public option[value=test]',{state:'attached'});
assert.match(await p.innerText('#source-public'),/Список блокировок РКН/);
await p.selectOption('#source-public','telegram');
await p.route('**/api/v1/policy/address-source?*',r=>{
  assert.equal(r.request().postData(),'https://feed.kislovs.ru/feeds/v1/networks/telegram.txt');
  return r.fulfill({json:{source:{kind:'https',name:r.request().postData(),count:1,data:'IMAAAgE='},sample:['192.0.2.1/32'],other:0,duplicates:0}});
});
await click('#source-read');await click('#source-attach');
assert.equal(await p.inputValue('#address-form [name=name]'),'Telegram');
await shot('public-networks');
await p.selectOption('#source-kind','geoip');
await fill('#source-country','RU');
assert.ok(!await p.isVisible('#source-url'));
await p.keyboard.press('Escape');
await go('ports');
assert.equal(await p.locator('#system-services tbody tr').count(),25);
assert.match(await p.innerText('#system-services'),/BGP/);
await click('#system-services .list-pages button:last-child');
assert.equal(await p.locator('#system-services tbody tr').count(),1);
await click('#system-services .list-pages button:first-of-type');
assert.match(await p.innerText('#system-services'),/DHCPv6/);
await shot('system-services');
await click('#system-services [aria-label="Создать копию · DNS"]');
assert.equal(await p.inputValue('#service-form [name=ports]'),'53');
await p.keyboard.press('Escape');
assert.equal(await p.locator('#service-list tbody tr').count(),25);
await click('#service-list .list-pages button:last-child');
assert.equal(await p.locator('#service-list tbody tr').count(),9);
await click('#service-list thead input');
await click('#service-list .select-filtered');
assert.match(await p.innerText('#service-list .list-tools'),/Выбрано 34/);
await click('#service-list .list-pages button:first-of-type');
assert.equal(await p.locator('#service-list tbody input:checked').count(),25);
await shot('bulk-groups');
await click('#service-list .column-picker');
await p.locator('.column-dialog input').first().uncheck();
await click('.column-dialog .primary');
await click('#service-list .list-pages button:last-child');
assert.equal(await p.locator('#service-list thead th:visible').count(),3);
await fill('#service-list [type=search]','Сервис 32');
assert.equal(await p.locator('#service-list tbody tr').count(),1);
assert.equal(await p.locator('#service-list tbody input:checked').count(),0);
await click('#service-list thead input');
await click('#service-list .danger');
assert.equal(await p.evaluate(()=>snapshot.config.service_groups.length),33);
await go('firewall');
await p.evaluate(()=>openRule(snapshot.config.rules.find(r=>r.id==='copy')));
await p.selectOption('#rule-form [name=destination_group]','gfw-sys-telegram-ipv4');
await p.selectOption('#rule-form [name=service]','gfw-sys-dns');
await click('#rule-form [type=submit]');
await p.waitForFunction(()=>!document.querySelector('#rule-editor').open);
assert.equal(await p.evaluate(()=>snapshot.config.address_groups.find(g=>g.id==='gfw-sys-telegram-ipv4').sources[0].interval_minutes),360);
assert.equal(await p.evaluate(()=>snapshot.config.service_groups.find(g=>g.id==='gfw-sys-dns').protocol),'tcp_udp');
await p.evaluate(()=>{
 const r=snapshot.config.rules.find(r=>r.id==='copy');
 delete r.destination_group;delete r.service;r.protocol='tcp';r.destination_port=443;
 markDirty();renderRules();
});
assert.ok(await p.evaluate(()=>!snapshot.config.address_groups.some(g=>g.id.startsWith('gfw-sys-'))));
await go('diagnose');
await p.selectOption('#probe-service','udp:53');
assert.equal(await p.inputValue('#policy-diagnose [name=destination_port]'),'53');
assert.equal(await p.inputValue('#policy-diagnose [name=protocol]'),'udp');
await p.selectOption('#policy-diagnose [name=protocol]','vrrp');
assert(await p.isDisabled('#policy-diagnose [name=destination_port]'));
await p.selectOption('#probe-service','tcp:443');
await click('#review-policy');
await p.waitForSelector('#review-table table');
await fill('#review-table [type=search]','Дубликат');
assert.match(await p.innerText('#review-table tbody'),/Дубликат/);
await p.locator('#review-table').getByRole('button',{name:'Сбросить поиск'}).click();
assert.equal(await p.inputValue('#review-table [type=search]'),'');
for (const [k,v] of Object.entries({source:'192.0.2.1',destination:'198.51.100.1',incoming:'lan0',outgoing:'wan0'}))await fill('#policy-diagnose [name='+k+']',v);
await click('#policy-diagnose button');
await p.waitForSelector('#policy-diagnosis li');
assert.match(await p.innerText('#policy-diagnosis'),/Разрешено/);assert.match(await p.innerText('.packet-path'),/XDP[\s\S]*Маршрут[\s\S]*Межсетевой экран/);await shot('diagnose');
await p.evaluate(()=>{
 const c=snapshot.config;
 c.nat=Array.from({length:3},(_,i)=>({id:'n'+i,enabled:true,name:'Интернет '+i,type:'masquerade',protocol:'any',source_zone:'lan',destination_zone:'wan'}));
 renderRules();
});
await go('nat');await click('#nat-list thead input');await p.locator('#nat-list .list-tools').getByRole('button',{name:'Выключить',exact:true}).click();
assert.ok(await p.evaluate(()=>snapshot.config.nat.every(x=>!x.enabled)));
await p.route('**/api/v1/traffic/report?*',r=>r.fulfill({json:{data:[{label:'HTTPS',events:'8',volume:'32000',missing:'0'},{label:'DNS',events:'3',volume:'1200',missing:'0'}],totals:{events:'11',volume:'33200',missing:'0'}}}));
await go('analytics');await p.selectOption('#report-form [name=mode]','l7');
await click('#report-form button');await p.waitForFunction(()=>document.querySelector('#report-data').textContent.includes('Решения L7'));
assert.equal(await p.inputValue('#report-form [name=sort]'),'events');
await p.selectOption('#report-form [name=mode]','flows');await p.selectOption('#report-form [name=sort]','volume');
await p.selectOption('#report-form [name=field]','app');await click('#report-form button');await p.waitForSelector('#report-data table');await shot('analytics');
const dl=p.waitForEvent('download');await click('#report-export');assert.match((await dl).suggestedFilename(),/flows-app/);
await p.route('**/api/v1/traffic/events?*',r=>r.fulfill({json:[{at_ms:Date.now(),kind:'rule',src:'192.0.2.2',src_country:'DE',action:'drop',proto:6,dport:22,dst:'10.0.0.1',direction:'input'}]}));
await p.route('**/api/v1/ids/alerts',r=>r.fulfill({json:[{at:new Date().toISOString(),src:'192.0.2.2',sid:3980001,message:'Sample'}]}));
await p.route('**/api/v1/security/events',r=>r.fulfill({json:{
 series:Array.from({length:30},(_,i)=>({at:new Date(Date.now()-(29-i)*20000).toISOString(),available:i>1,sampled:i!==4,checked:i*i%11,blocked:i%4===2?2:0,ioc:i===18?1:0,dropped:i===22?157:i%6})),
 https:[{time:new Date().toISOString(),client:'192.0.2.2',host:'test.example.org',result:'block',verdict:{ioc:true}}],
 xdp:[{at:new Date().toISOString(),port:'eth0',duration_ms:2000,manual:0,feed:7}]
}}));
await p.route('**/api/v1/traffic/events?kind=l7&hours=*',r=>r.fulfill({json:[{at_ms:Date.now(),kind:'l7',application:'YouTube',action:'drop',src:'192.0.2.2'}]}));
await go('security');await p.waitForSelector('#sec-list tbody button');
assert.equal(await p.locator('#sec-timeline button').count(),24);
await p.locator('#sec-timeline button').last().focus();
await p.keyboard.press('Home');
assert.equal(await p.locator('#sec-timeline button').first().getAttribute('tabindex'),'0');
await p.keyboard.press('ArrowRight');
assert.equal(await p.innerText('#sec-slice'),await p.locator('#sec-timeline button').nth(1).getAttribute('aria-label'));
await p.selectOption('#sec-kind','nDPI');
assert.match(await p.innerText('#sec-list'),/YouTube/);
await p.selectOption('#sec-risk','3');
assert.doesNotMatch(await p.innerText('#sec-list'),/YouTube/);
await click('#sec-clear');
await p.selectOption('#sec-kind','XDP');
assert.match(await p.innerText('#sec-list'),/Security Feed 7/);
await p.selectOption('#sec-kind','HTTPS');
await click('#sec-list tbody button');
assert.match(await p.innerText('#sec-source'),/192\.0\.2\.2/);
await click('#sec-clear');
await p.check('#sec-linked');await p.waitForFunction(()=>document.querySelectorAll('#sec-list tbody tr').length===4);await shot('security');
await p.evaluate(()=>api('/users',{method:'PUT',body:JSON.stringify({name:'observer',source:'local',role:'user',password:'isolated test observer'})}));
await go('access');await click('#role-new');await fill('#role-form [name=role]','Reports');
await p.check('#role-rights [value=analytics]');await p.check('#role-members [value=observer]');await click('#role-form button:not([type=button])');await p.waitForSelector('#role-list tbody button');const delegated=p.locator('#effective-list tbody tr').filter({hasText:'observer'});
assert.match(await delegated.innerText(),/Reports[\s\S]*Аналитика и счётчики VPN/);
assert.doesNotMatch(await delegated.innerText(),/Полный доступ|обновление GeoIP/);
await shot('access');
await go('journal');await p.waitForSelector('#op-journal table');
await go('readiness');await p.waitForSelector('#ready-checks table');await shot('readiness');
assert.equal(await p.locator('#ready-summary strong').count(),3);
await p.check('#ready-issues');
assert.equal(await p.locator('#ready-checks .text-teal-700').count(),0);
await p.uncheck('#ready-issues');
// The local panel has no privileged updater. Exercise both click paths
// against the same contract without installing software on the test host.
const nativePlugins=new Set();
let upgraded=false;
await p.route('**/api/v1/updates/plugins**',async route=>{
 const req=route.request();
 if(req.method()==='POST'){
  const {id}=req.postDataJSON();
  assert.ok(['nginx','prometheus','qemu-guest-agent','open-vm-tools','nut'].includes(id));
  if(req.url().endsWith('/upgrade')){
   assert.ok(id==='nginx'&&nativePlugins.has(id));
   upgraded=true;
   return route.fulfill({status:202,json:{running:true}});
  }
  assert.ok(req.url().endsWith(nativePlugins.has(id)?'/remove':'/install'));
  if(nativePlugins.has(id))nativePlugins.delete(id);else nativePlugins.add(id);
  return route.fulfill({status:202,json:{running:true}});
 }
 return route.fulfill({json:{task:{message:''},release:'0.22.7-dev.45',entries:['nginx','haproxy','prometheus','qemu-guest-agent','open-vm-tools','nut'].map(id=>({
  id,release:'0.22.7-dev.45',upgradeable:id==='nginx'&&nativePlugins.has(id)&&!upgraded,engine:id==='haproxy'?'3.2':'',installed:nativePlugins.has(id)?(id==='nginx'&&!upgraded?'0.22.7~dev.40':'0.22.7~dev.45'):''
 }))}});
});
await go('plugins');
for(const title of ['Nginx','Prometheus Exporter','QEMU Guest Agent','open-vm-tools','Network UPS Tools']){
 await p.locator('#plugin-list tr').filter({hasText:title}).getByText('Установить',{exact:true}).click();
 await p.locator('#plugin-installed tr').filter({hasText:title}).getByText('Системный').waitFor();
}
assert.equal(await p.locator('#plugin-list .system-plugin').count(),6);
await p.selectOption('#plugin-type','Системный');
assert.equal(await p.locator('#plugin-list tbody tr').count(),6);
await p.selectOption('#plugin-type','');
assert.match(await p.innerText('#plugin-installed'),/127.0.0.1:9797/);
await p.locator('#plugin-installed').getByText('Обновить до 0.22.7-dev.45').click();
await p.locator('#plugin-installed').getByText('Обновить до 0.22.7-dev.45').waitFor({state:'hidden'});
assert.ok(upgraded);
await shot('service-plugins');
assert.equal(await p.getAttribute('link[rel=icon]','href'),'/assets/mark.svg');
let upsCfg={address:'127.0.0.1',name:'ups'};
await p.route('**/api/v1/plugins/nut**',route=>{
 const req=route.request();
 if(req.url().endsWith('/status'))return route.fulfill({json:{'ups.status':upsCfg.name==='ups'?'OL':'OB LB','battery.charge':'15','battery.runtime':'380','device.model':'NUT test UPS'}});
 if(req.method()==='PUT')upsCfg=req.postDataJSON();
 return route.fulfill({json:upsCfg});
});
await p.locator('#plugin-installed tr').filter({hasText:'Network UPS Tools'}).getByText('Настроить').click();
await p.locator('#nut-state').filter({hasText:'Питание от сети'}).waitFor();
await p.fill('#nut-form [name=name]','rack');
assert.equal(await p.isDisabled('#nut-refresh'),true);
await click('#nut-form .primary');
await p.locator('#nut-state').filter({hasText:'Низкий заряд'}).waitFor();
assert.deepEqual(upsCfg,{address:'127.0.0.1',name:'rack'});
assert.match(await p.innerText('#nut-data'),/6 мин 20 с/);
await shot('ups');await click('#nut-close');
for(const title of ['Nginx','Prometheus Exporter','QEMU Guest Agent','open-vm-tools','Network UPS Tools']){
 await p.locator('#plugin-installed tr').filter({hasText:title}).getByText('Удалить').click();
 await p.locator('#plugin-list tr').filter({hasText:title}).getByText('Установить',{exact:true}).waitFor();
}
assert.equal(nativePlugins.size,0);
await click('#plugin-list tbody tr:first-child button');
if(process.env.GFW_PLUGIN_MIRROR)assert.match(await p.innerText('#plugin-source'),/Подпись проверена/);
await p.waitForSelector('#plugin-installed tbody button');
assert.ok(await p.evaluate(()=>document.querySelector('#plugin-list td:last-child').clientWidth>=135));
await shot('plugins');
await click('#plugin-installed tbody button');await p.waitForSelector('#traffic-rows .source-flag');
assert.match(await p.getAttribute('#traffic-rows .source-flag','title'),/DE/);
assert.match(await p.innerText('#traffic-chips'),/22/);await shot('flags');
await p.uncheck('#traffic-live');
const flow={at_ms:Date.now(),kind:'update',proto:6,packets:512,bytes:1073741824,reply_packets:1,reply_bytes:0,nat:true,src:'10.50.0.2',sport:50314,dst:'192.0.2.10',dport:443,
 reply_src:'192.0.2.10',reply_sport:443,reply_dst:'10.50.0.2',reply_dport:50314};
const natRows=[
 {...flow,flow_id:'a104f9b110d58900',reply_dst:'198.51.100.4'},
 {...flow,flow_id:'b124c68432871412',kind:'new',reply_src:'10.2.0.11',reply_sport:8443},
 {...flow,flow_id:'c43023e12a66587c',kind:'destroy',reply_dport:56000,reply_src:'10.2.0.11'},
 {...flow,flow_id:'ddefa78658cc83cb',reply_src:'',reply_dst:''},
 {...flow,kind:'rule',direction:'nat',action:'masquerade',rule:'@nat-wan',rule_name:'Выход в интернет',reply_dst:'198.51.100.4',reply_dport:61230},
 {...flow,kind:'rule',direction:'nat',action:'dnat',rule:'@nat-web',rule_name:'Публикация HTTPS',reply_src:'10.2.0.11',reply_sport:8443},
 {...flow,kind:'rule',direction:'nat',action:'snat',rule:'@nat-office',rule_name:'Офис',reply_dst:'198.51.100.10'},
 {...flow,kind:'rule',direction:'nat',action:'dnat',rule:'@nat-web',rule_name:'Публикация HTTPS',nat:false,reply_src:'',reply_dst:''},
];
natRows.push({...flow,kind:'packet',trace:'a'.repeat(32),direction:'original',action:'observed'});
const natRoute=r=>{
 const params=new URL(r.request().url()).searchParams;
 return r.fulfill({json:params.has('filter')?[natRows[1]]:natRows});
};
await p.route('**/api/v1/traffic/events?*',natRoute);
await click('#traffic-clear');
await fill('#traffic-search [name=q]','NAT');
await p.waitForResponse(r=>r.url().includes('/traffic/events?') && new URL(r.url()).searchParams.get('q')==='NAT');
await p.waitForSelector('#traffic-rows .traffic-nat');
const rows=p.locator('#traffic-rows tr');
assert.match(await rows.nth(0).innerText(),/SNAT 10.50.0.2:50314 → 198.51.100.4:50314/);
assert.match(await rows.nth(1).innerText(),/DNAT 192.0.2.10:443 → 10.2.0.11:8443/);
assert.equal(await rows.nth(2).locator('.traffic-nat').count(),2);
assert.equal(await rows.nth(3).locator('.traffic-nat').innerText(),'NAT');
assert.match(await rows.nth(4).innerText(),/Masquerade.*198.51.100.4:61230.*Выход в интернет/s);
assert.match(await rows.nth(5).innerText(),/DNAT.*10.2.0.11:8443.*Публикация HTTPS/s);
assert.match(await rows.nth(6).innerText(),/SNAT.*198.51.100.10.*Офис/s);
assert.match(await rows.nth(7).innerText(),/Нет результата/);
await shot('traffic-nat');
await rows.nth(4).locator('.icon-btn').click();
assert.match(await p.innerText('#traffic-fields'),/198.51.100.4:61230 → 192.0.2.10:443/);
assert.match(await p.innerText('#traffic-fields'),/Выход в интернет/);
assert.match(await p.innerText('#traffic-fields'),/512 \/ 1\sГиБ/);
assert.match(await p.innerText('#traffic-fields'),/1 \/ 0\sБ/);
await click('#traffic-detail [data-close]');
await rows.nth(2).locator('.icon-btn').click();
assert.match(await p.innerText('#traffic-fields'),/10.50.0.2:56000 → 10.2.0.11:443/);
await click('#traffic-detail [data-close]');
const alert={protocol:'TCP',at:new Date(flow.at_ms).toISOString(),src:flow.dst,dst:flow.src,src_port:flow.dport,dst_port:flow.sport,action:'drop',sid:3910001};
const relatedIDS=r=>r.fulfill({json:[alert,{...alert,sid:3910002,src_port:444},{...alert,sid:3910003,at:new Date(flow.at_ms+4000).toISOString()}]});
await p.route('**/api/v1/ids/alerts?at_ms=*',relatedIDS);
await rows.nth(8).locator('.icon-btn').click();
await p.getByRole('button',{name:'Сопоставить с Suricata'}).click();
await p.locator('#traffic-fields').filter({hasText:'SID 3910001'}).waitFor();
assert.doesNotMatch(await p.innerText('#traffic-fields'),/SID 391000[23]/);
await click('#traffic-detail [data-close]');
await p.unroute('**/api/v1/ids/alerts?at_ms=*',relatedIDS);
const filtered=p.waitForRequest(r=>new URL(r.url()).searchParams.get('filter')==='nat:eq:dnat');
await rows.nth(1).locator('.dnat').click();
await filtered;
await p.waitForFunction(()=>document.querySelectorAll('#traffic-rows tr').length===1);
assert.match(await p.innerText('#traffic-chips'),/DNAT/);
const named=p.waitForRequest(r=>new URL(r.url()).searchParams.getAll('q_rule').includes('@nat-n1'));
await fill('#traffic-search [name=q]','Интернет 1');
await named;
await go('nat');
const onlyNAT=p.waitForRequest(r=>{
 const query=new URL(r.url()).searchParams;
 return query.get('rule')==='@nat-n1' && query.getAll('filter').includes('direction:eq:nat');
});
await click('#nat-list [title="Срабатывания NAT · Интернет 1"]');
await onlyNAT;
assert.match(await p.innerText('#traffic-chips'),/Срабатывания NAT/);
await p.unroute('**/api/v1/traffic/events?*',natRoute);
const cursorQueries=[];
const cursorRoute=r=>{
  const q=new URL(r.request().url()).searchParams;
  cursorQueries.push([q.get('pagination'),q.get('page'),q.get('cursor')]);
  const second=q.get('page')==='2';
  return r.fulfill({json:{events:[{...flow,src:second?'192.0.2.21':'192.0.2.20'}],
    ...(second?{}:{start_cursor:'first-bound',next_cursor:'after-100'})}});
};
await p.route('**/api/v1/traffic/events?*',cursorRoute);
await click('#traffic-clear');
await p.locator('#traffic-rows').filter({hasText:'192.0.2.20'}).waitFor();
await click('#traffic-next');
await p.locator('#traffic-rows').filter({hasText:'192.0.2.21'}).waitFor();
assert.equal(await p.isDisabled('#traffic-next'),true);
await click('#traffic-prev');
await p.locator('#traffic-rows').filter({hasText:'192.0.2.20'}).waitFor();
assert.deepEqual(cursorQueries.slice(-3),[['cursor','1',null],['cursor','2','after-100'],['cursor','1','first-bound']]);
await p.evaluate(async()=>{
  const row=document.querySelector('#traffic-rows tr');
  await searchTraffic(1,true);
  if(document.querySelector('#traffic-rows tr')!==row)throw new Error('redrew an unchanged page');
});
assert.deepEqual(cursorQueries.at(-1),['cursor','1',null]);
await p.unroute('**/api/v1/traffic/events?*',cursorRoute);
await click('#traffic-clear');
await p.check('#traffic-live');
await p.selectOption('#traffic-interval','15');
await click('#traffic-clear');
assert.equal(await p.inputValue('#traffic-interval'),'15');
const history=Array.from({length:120},(_,i)=>({at_ms:Date.now()-(119-i)*1000,original:51000+i,reply:50000-i,egress:99000,drops:0,rejected:0,input:Math.round(125000*(.9+.1*Math.cos(i/7))),delivered:i<116?110000:0,depth:Math.round(i*500000/119),age_ms:Math.round(i*4000/119),losses:0}));
const audit={original:22,reply:20,workers:{1:28,2:14},ready:true,committed:42,kernel_drops:0,rejected:0,errors:0};
const receipt={at_ms:Date.now(),original:8,reply:7,rows:42,rules:15,l7:2,vpp:10,replay:true,resent:3,duration_ms:17};
const agentQueue={audit,outage_rows:100,outage_bytes:10000,history,capacity:2000000,queued:500000,disk_mib:2048,disk_used_bytes:342224896,disk_allocated_bytes:342224896,write_rate:125000,ack_rate:0,fill_seconds:12,fill_limit:'events',conntrack:true,nflog:true,evicted:0,lost:0};
let storageReads=0;
await p.route('**/api/v1/traffic/storage',r=>{
  storageReads++;
  return r.fulfill({json:{total_rows:8000000,total_bytes:1073741824,disk:{free_space:5368709120,total_space:8589934592,keep_free_space:0}}});
});
await p.route('**/api/v1/traffic/status',r=>r.fulfill({json:{agent:agentQueue,receipt,ready:true,last_write:new Date().toISOString(),last_batch_rows:4096,last_delivery_ms:28,next_poll_ms:40}}));
let savedQueue;
await p.route('**/api/v1/traffic/queue',r=>{
 savedQueue=r.request().postDataJSON();
 Object.assign(agentQueue,{capacity:savedQueue.limit,disk_mib:savedQueue.disk_mib,fill_seconds:null,ack_rate:125000,queue_mode:savedQueue.queue_mode});
 return r.fulfill({json:{ok:true}});
});
await go('logsettings');await click('#traffic-refresh');
await p.route('**/api/v1/traffic/audit-check?path=1',r=>r.fulfill({json:{path:{packets:42,rules:39,ambiguous:2,no_trace:0,wrong_direction:0,missing_rule:1,vpp:22,l7:4},queued:0,audit:{rejected:0,kernel_drops:0,errors:0},result:{matched:true,missing:0,duplicates:0,rows:42,ids:42,original:22,reply:20,window:{first:1,last:42,original:22,reply:20}}}}));
await p.locator('#audit-receipt').filter({hasText:'дослано 3'}).waitFor();
await p.locator('#delivery-volume').filter({hasText:'Журнал'}).waitFor();
assert.match(await p.innerText('#log-delivery-state'),/подключён/);
assert.match(await p.innerText('#delivery-batch'),/28 мс/);
const priorReads=storageReads;
await p.evaluate(()=>refreshTraffic(true));
assert.equal(storageReads,priorReads);
assert.match(await p.innerText('#audit-summary'),/8 \/ 7/);
assert.match(await p.innerText('#audit-workers'),/№ 2 — 14/);
await p.selectOption('#audit-outage','15');
await p.locator('#queue-allocated').filter({hasText:'300 событий'}).waitFor();
await p.check('#audit-auto');
await p.locator('#traffic-check-result').filter({hasText:'Ответные 20 из 20'}).waitFor();
assert.match(await p.innerText('#audit-path'),/неоднозначно 2/);
await p.uncheck('#audit-auto');
await p.unroute('**/api/v1/traffic/audit-check?path=1');
await p.route('**/api/v1/traffic/audit-check?before=0',r=>r.fulfill({json:{segments:[{id:7,run:'abc0123456789',window:{min_ms:Date.now(),first:25,last:29}}]}}));
await p.route('**/api/v1/traffic/audit-check?path=1&segment=7',r=>r.fulfill({json:{queued:0,audit:{rejected:0,kernel_drops:0,errors:0},result:{matched:false,missing:1,duplicates:1,rows:5,ids:4,original:2,reply:3,window:{first:25,last:29,original:3,reply:2}}}}));
await click('#page-logsettings details:has(#audit-latest) summary');
await click('#audit-latest');
await click('#audit-verify');
await p.locator('#traffic-check-result').filter({hasText:'Отсутствует 1, повторов 1'}).waitFor();
await click('#page-logsettings details:has(#audit-latest) summary');
assert.equal(await p.locator('#audit-history li').count(),2);
assert.match(await p.locator('#audit-history li').first().textContent(),/пропуски 1 · повторы 1/);
await p.getByText('≈ 12 с',{exact:true}).waitFor();
await click('#page-logsettings details:has(#queue-form) summary');
assert.equal(await p.inputValue('#queue-form [name=limit]'),'2000000');
assert.equal(await p.inputValue('#queue-form [name=disk_mib]'),'2048');
assert.equal(await p.locator('#queue-history svg').count(),6);
await shot('traffic-queue');
await p.fill('#queue-form [name=limit]','10000000');
await p.fill('#queue-form [name=disk_mib]','8192');
await click('#queue-form [type=submit]');
await p.getByText('Очередь не растёт',{exact:true}).waitFor();
assert.deepEqual(savedQueue,{limit:10000000,disk_mib:8192});
assert.equal(await p.isVisible('#queue-form [name=queue_mode]'),false);
Object.assign(agentQueue,{queue_mode:'balanced',drain_seconds:25,flight_rows:147,ack_rate:145000});
await click('#traffic-refresh');
await p.waitForSelector('#queue-form [name=queue_mode]');
assert.match(await p.innerText('#queue-buffer'),/147/);
assert.match(await p.innerText('#queue-forecast'),/разгрузки/);
await p.fill('#queue-form [name=limit]','10000');
assert.ok(await p.isDisabled('#queue-form [type=submit]'));
await click('#queue-cancel');
assert.equal(await p.inputValue('#queue-form [name=limit]'),'10000000');
await p.fill('#queue-form [name=disk_mib]','64');
assert.ok(await p.isDisabled('#queue-form [type=submit]'));
await click('#queue-cancel');
await p.selectOption('#queue-form [name=queue_mode]','economy');
await p.evaluate(()=>refreshTraffic());
assert.equal(await p.inputValue('#queue-form [name=queue_mode]'),'economy');
await click('#queue-form [type=submit]');
await p.locator('#queue-profile').filter({hasText:'Экономный'}).waitFor();
assert.deepEqual(savedQueue,{limit:10000000,disk_mib:8192,queue_mode:'economy'});
await p.selectOption('#queue-form [name=queue_mode]','latency');
agentQueue.capacity=9000000;
await p.evaluate(()=>refreshTraffic());
assert.ok(await p.isDisabled('#queue-form [type=submit]'));
await click('#queue-cancel');
assert.equal(await p.inputValue('#queue-form [name=limit]'),'9000000');
await p.unroute('**/api/v1/traffic/storage');
await p.unroute('**/api/v1/traffic/status');
await p.unroute('**/api/v1/traffic/queue');
await go('plugins');await click('#plugin-list tbody tr:nth-child(2) button');
await p.waitForSelector('#plugin-installed tbody tr:nth-child(2) button');
await p.route('**/api/v1/traffic/report?*',r=>{
 const q=new URL(r.request().url()).searchParams;
 const label=q.has('trend')?String(Math.floor(Date.now()/3600000)*3600000):'DE';
 return r.fulfill({json:{data:[{label,events:'11',volume:'33200',missing:'0'}],totals:{events:'11',volume:'33200',missing:'0'}}});
});
await click('#plugin-installed tbody tr:nth-child(2) button');
await p.waitForSelector('#report-map path[role=button]');await p.focus('#report-map path[role=button]');await p.keyboard.press('Enter');
await p.waitForSelector('#report-trend meter');assert.match(await p.innerText('#report-data'),/32,42\sКиБ/);await shot('countries');
const csvDownload=p.waitForEvent('download');
await click('#report-export');
const rawReport=fs.readFileSync(await (await csvDownload).path(),'utf8');
assert.ok(rawReport.includes('"33200"')&&rawReport.includes('"Байты"')&&!rawReport.includes('КиБ'));
let n=0;
await p.route('**/api/v1/network/queues',r=>r.fulfill({json:{revision:1,sampled_ms:++n*3000,queues:[{interface:'eth0',name:'Весь канал',handle:'1:1',limit_bps:10000000,bytes:String(n*1000000),packets:'1724',backlog:0,drops:'0'}]}}));
await go('qos');await p.waitForSelector('#queue-table table');await click('#queue-refresh');await p.waitForFunction(()=>document.querySelector('#queue-table').innerText.includes('2,67\u00a0Мбит/с'));
await click('[aria-label="Добавить · Канал QoS"]');await fill('#qos-interface-form [name=name]','eth0');await fill('#qos-interface-form [name=rate_mbit]','10');await click('#qos-interface-form button');
await click('[aria-label="Добавить · Класс QoS"]');for (const [k,v] of Object.entries({name:'Видео',min_rate_mbit:'1',max_rate_mbit:'4'}))await fill('#qos-class-form [name='+k+']',v);
await click('#qos-class-form button');await p.waitForSelector('#qos-class-list tbody button');await click('#qos-class-list tbody button');await fill('#qos-class-form [name=max_rate_mbit]','6');await click('#qos-class-form button');
assert.equal(await p.evaluate(()=>networkSnapshot.config.qos.interfaces[0].classes[0].max_rate_bps),6000000);
await click('#qos-class-list tbody button');
await fill('#qos-class-form [name=l7_tag]','42');
await click('#qos-class-form button');
assert.equal(await p.evaluate(()=>networkSnapshot.config.qos.interfaces[0].classes[0].l7_tag),42);
await shot('qos');
await click('#compact-mode');
assert.equal(await p.getAttribute('#compact-mode','aria-pressed'),'true');
await go('setup');
await p.waitForFunction(()=>!document.querySelector('#setup-status').innerText.includes('Считываем'));
await click('#wizard-1 .wizard-controls button');
await click('#wizard-2 .wizard-controls .primary');
await p.waitForSelector('#wizard-summary dd');
assert.equal(await p.locator('#wizard-summary dd').count(),5);
assert.equal(await p.locator('#wizard-checks li').count(),4);
await fill('#nav-search','группа портала');
await p.waitForSelector('#suggest-firewall');
await p.keyboard.press('Escape');
await shot('wizard');
await go('pki');
await p.selectOption('#acme-provider',{label:'Другой сервер'});
assert.equal(await p.isEditable('#pki-acme-form [name=directory_url]'),true);
await p.selectOption('#acme-provider',{label:'Let’s Encrypt · рабочий'});
assert.equal(await p.inputValue('#pki-acme-form [name=directory_url]'),'https://acme-v02.api.letsencrypt.org/directory');
await go('vrrp');
await p.waitForSelector('#advanced-vrrp');
await p.route('**/api/v1/ha/pair',r=>r.fulfill({json:{local:{master:true,revision:7},peer:{master:false,revision:9},status:'Транзит и NAT совпадают'}}));
await click('#ha-check');await p.waitForSelector('#ha-nodes tbody tr');
assert.match(await p.innerText('#ha-nodes'),/Резервный/);
await shot('ha');
await p.route('**/api/v1/proxies/*',r=>r.fulfill({json:{revision:'test',running:true,deadline:0,message:'Настройки подтверждены',config:{enabled:true,
  pools:[{name:'shop',algorithm:'roundrobin'}],
  servers:[{name:'web1',address:'10.0.0.2',port:8080,weight:1,backup:false,pool:'shop'}],
  frontends:[{name:'public',address:'192.0.2.1',port:80,mode:'http',host:'store.example.org',pool:'shop'}],routes:[]}}}));
for(const engine of ['nginx','haproxy']){
 await go(engine);
 await p.waitForSelector('#proxy-editor:not([hidden])');
 await p.waitForSelector('#proxy-table [name=connections]');
 await fill('#proxy-table [name=connections]','8192');
 await click('#proxy-groups [data-tab=servers]');
 await click('#proxy-add');
 await fill('#proxy-fields [name=name]','web2');
 await fill('#proxy-fields [name=address]','10.0.0.3');
 await click('#proxy-form [type=submit]');
 await p.waitForSelector('#proxy-table tbody tr:nth-child(2)');
 await shot(engine);
 await click('#proxy-groups [data-tab=frontends]');
 await click('#proxy-add');
 await p.selectOption('#proxy-fields [name=mode]','https');
 assert(await p.isVisible('#proxy-fields [name=certificate]'));
 await click('#proxy-cancel');
 await click('#proxy-groups [data-tab=general]');
 assert.equal(await p.inputValue('#proxy-table [name=connections]'),'8192');
 await shot(engine+'-general');
 await click('#proxy-groups [data-tab=acls]');
 await click('#proxy-add');
 await fill('#proxy-fields [name=name]','internal');
 await fill('#proxy-fields [name=value]','10.2.0.0/24');
 await click('#proxy-form [type=submit]');
 await p.waitForSelector('#proxy-table tbody tr');
 if(engine==='nginx'){
   await click('#proxy-groups [data-tab=frontends]');
   await click('#proxy-tabs [data-tab=routes]');
 }else{
   await click('#proxy-tabs [data-tab=routes]');
 }
 await click('#proxy-add');
 if(engine==='nginx'){
   await fill('#proxy-fields [name=path]','/private/');
   await p.selectOption('#proxy-fields [name=action]','deny');
   assert(await p.isHidden('#proxy-fields [name=pool]'));
 }else{
   await p.selectOption('#proxy-fields [name=acl]','internal');
   await p.check('#proxy-fields [name=invert]');
   assert(await p.isHidden('#proxy-fields [name=path]'));
   await p.selectOption('#proxy-fields [name=action]','deny');
 }
 await shot(engine+'-rule');
 await click('#proxy-form [type=submit]');
 await p.waitForSelector('#proxy-table tbody tr');
 await click('#proxy-groups [data-tab=preview]');
 await p.waitForSelector('#proxy-table pre');
 assert.match(await p.innerText('#proxy-table pre'),/8192/);
 assert.match(await p.innerText('#proxy-table pre'),engine==='nginx'?/return 403/:/deny unless rule_internal/);
 await shot(engine+'-preview');
}
// A blocked CNAME points at the offending target. Both tabs edit one draft.
await p.route('**/api/v1/services/dns-blocks',r=>r.fulfill({json:{queries:25,blocked:1,items:[
 {name:'web.example.',target:'cdn.blocked.example.',type:'AAAA',client:'192.0.2.2',time:new Date().toISOString()}
]}}));
await go('dnsblocks');
await p.waitForSelector('#dns-block-table .ops-action');
assert(!await p.isVisible('#dns-exceptions'));
await click('#dns-block-table .ops-action');
assert.equal(await p.inputValue('#dns-exceptions'),'cdn.blocked.example');
await fill('#dns-exceptions','cdn.blocked.example\n*.safe.example');
await go('dns');
assert.equal(await p.inputValue('#dns-exceptions'),'cdn.blocked.example\n*.safe.example');
await click('#services-save');
await p.waitForFunction(()=>servicesSnapshot?.dns_feed?.exceptions?.includes('*.safe.example'));
await go('feed');
assert.equal(await p.inputValue('#feed-dns-exceptions'),'*.safe.example\ncdn.blocked.example');
if(await p.isVisible('#message button'))await click('#message button');
const ntpQueries=[];
const ntpEvents=async route=>{
 const params=new URL(route.request().url()).searchParams;
 ntpQueries.push(params);
 const rows=Array.from({length:params.get('page')==='2'?1:params.getAll('filter').length===3?3:101},(_,i)=>({
  at_ms:Date.now()-i*68000,kind:'rule',src:'192.0.2.12',dst:'192.0.2.1',sport:38120+i,dport:123,
  proto:17,direction:'input',action:i===2?'drop':'accept',rule:i===2?'@default':'ntp-lan',revision:42
 }));
 return route.fulfill({json:rows});
};
await p.route('**/api/v1/traffic/events?*',ntpEvents);
await p.route('**/api/v1/network/ntp/clients',r=>r.fulfill({json:{clients:[
 {address:'192.0.2.12',requests:28,dropped:0,last:Math.floor(Date.now()/1000)-13},
 {address:'2001:db8::10',requests:154,dropped:2,last:Math.floor(Date.now()/1000)-40}
]}}));
await go('ntplog');
await p.waitForSelector('#ntp-rows tr:nth-child(100)');
assert.deepEqual(ntpQueries[0].getAll('filter'),['direction:eq:input','dport:eq:123']);
assert.equal(ntpQueries[0].get('proto'),'17');
assert.equal(ntpQueries[0].get('kind'),'rule');
await click('#ntp-next');
await p.waitForFunction(()=>document.querySelector('#ntp-page').textContent==='Страница 2');
assert.equal(await p.locator('#ntp-rows tr').count(),1);
await click('#ntp-rows button');
await p.waitForFunction(()=>document.querySelectorAll('#ntp-rows tr').length===3);
assert.equal(ntpQueries.at(-1).get('page'),'1');
assert(ntpQueries.at(-1).getAll('filter').includes('src:eq:192.0.2.12'));
assert.match(await p.innerText('#ntp-rows'),/Блокировка по умолчанию/);
await click('#ntp-clients summary');
await p.waitForSelector('#ntp-client-list tbody tr');
assert.match(await p.innerText('#ntp-client-list'),/2001:db8::10/);
await shot('ntp-journal');
await p.unroute('**/api/v1/traffic/events?*',ntpEvents);
const samplesXDP=Array.from({length:62},(_,i)=>({
 uptime_ms:1000+2000*i,cpu:{total:String(i*100),idle:String(80*i)},memory_total:1e9,memory_available:5e8,
 interfaces:[],xdp:i===60?{busy:true,error:'Агент занят'}:{mode:'native',interfaces:['eth0'],
 ports:[{name:'eth0',program:12,ifindex:2,passed:String(i*30),manual_drops:'0',feed_drops:String(i)}]}
}));
await p.route('**/api/v1/metrics/history*',r=>r.fulfill({json:{reset:true,samples:samplesXDP}}));
await go('bandwidth');
await p.waitForFunction(()=>document.querySelector('#overview-xdp-note').textContent.includes('Пунктир'));
assert.match(await p.innerText('#overview-xdp-passed'),/15 пак/);
await shot('xdp-gap');
samplesXDP.at(-1).xdp.ports[0].program++;
await p.waitForFunction(()=>document.querySelector('#overview-xdp-note').textContent.includes('Собираем'));
assert.equal(await p.innerText('#overview-xdp-passed'),'—');
samplesXDP.at(-1).xdp={busy:true,error:'Агент занят'};
await p.waitForFunction(()=>document.querySelector('#overview-xdp-status').textContent==='Ждём замер');
await p.unroute('**/api/v1/metrics/history*');
const iocTime=Math.floor(Date.now()/1000);
await p.route('**/api/v1/ids/state',r=>r.fulfill({json:{enabled:true,ips_hooked:true,runtime:{
 running:true,mode:'ips',interfaces:['eth0'],file_ioc_snapshot:'a'.repeat(64),
 inspections:[{profile:{signatures:'alert',files:'drop'},queue:43110,running:true,files:{hashed:95,alerts:1}}],
 file_activity:{hashes:72000,hashed:297,incomplete:4,alerts:1,started:iocTime-7213,last_file:iocTime-12,last_alert:iocTime-840}
}}}));
await p.route('**/api/v1/ids/alerts?ioc=1',r=>r.fulfill({json:[{at:new Date((iocTime-840)*1000).toISOString(),
 src:'192.0.2.2',src_port:80,dst:'192.0.2.1',dst_port:39000,protocol:'TCP',severity:3,sid:3980003,
 message:'Security Feed: файловый IOC sha256, снимок '+ 'a'.repeat(64)}]}));
await p.route('**/api/v1/xdp/state',r=>r.fulfill({json:{confirmed:{feed:{sha256:'b'.repeat(64)}},runtime:[{feed_drops:303}]}}));
await p.route('**/api/v1/services/state',r=>r.fulfill({json:{runtime:{dns_running:true,dns_filter:{count:182234,sha256:'c'.repeat(64)},queries:189,blocked:16}}}));
await p.route('**/api/v1/feed',r=>r.fulfill({json:{has_key:true,success_at:new Date().toISOString(),interval_hours:12,entries:[{name:'iocs.json',sha256:'a'.repeat(64),count:541508},{name:'ips.txt',sha256:'b'.repeat(64),count:192659},{name:'domains.txt',sha256:'c'.repeat(64),count:180774}]}}));
await p.route('**/api/v1/traffic/status',r=>r.fulfill({json:{agent:{...agentQueue,audit:{ready:true,original:50000,reply:32100,rejected:0,kernel_drops:0,vpp_egress:82000}},ready:true,receipt:{at_ms:Date.now(),original:997,reply:555}}}));
await go('overview');
await p.waitForSelector('#overview-file-activity .ioc-counts');
await p.waitForSelector('#overview-packet-chart svg');
assert.equal(await p.locator('#overview-packet-chart svg').count(),2);
assert.match(await p.innerText('#overview-delivery'),/прямых 997 · ответных 555/);
await p.unroute('**/api/v1/traffic/status');
assert.match(await p.innerText('#overview-file-activity'),/297/);
assert.match(await p.innerText('[data-widget=feed]'),/Снимок актуален/);
assert.ok(!await p.locator('[data-widget=ioc] #overview-ioc-details').count());
assert.equal(await p.locator('#overview-security svg').count(),4);
assert.equal(await p.locator('#overview-security strong').nth(2).innerText(),'1');
await p.locator('#overview-security svg').last().press('ArrowLeft');
assert.equal(await p.locator('#overview-security svg').last().getAttribute('aria-valuenow'),'28');
await p.locator('#overview-security svg').last().blur();
if(process.env.GFW_TEST_SHOTS)for(const id of ['security','feed','delivery'])await p.locator('[data-widget='+id+']').screenshot({path:path.join(process.env.GFW_TEST_SHOTS,id+'-widget.png')});
await p.evaluate(()=>document.querySelector('#overview-layout').parentElement.open=true);
await click('#layout-security');
assert.equal(await p.locator('[data-widget="vpn"]').isVisible(),false);
await click('#layout-network');
assert.equal(await p.locator('[data-widget="vpn"]').isVisible(),true);
await click('#layout-default');
await p.selectOption('#overview-period','15');
assert.equal(await p.locator('#overview-period').inputValue(),'15');
const feedToggle=p.locator('#overview-layout label').filter({hasText:'Снимок Security Feed'}).locator('input');
const iocToggle=p.locator('#overview-layout label').filter({hasText:'Проверка трафика по IOC'}).locator('input');
await feedToggle.uncheck();
assert.ok(!await p.isVisible('[data-widget=feed]')&&await p.isVisible('[data-widget=ioc]'));
await feedToggle.check();
await iocToggle.uncheck();
assert.ok(await p.isVisible('[data-widget=feed]')&&!await p.isVisible('[data-widget=ioc]'));
await iocToggle.check();
await p.evaluate(()=>document.querySelector('#overview-layout').parentElement.open=false);
await p.unroute('**/api/v1/feed');
assert.match(await p.innerText('#overview-ioc-work'),/303 пакетов/);
assert.match(await p.innerText('#overview-ioc-work'),/16 блокировок из 189/);
if(process.env.GFW_TEST_SHOTS)await p.locator('[data-widget=ioc]').screenshot({path:path.join(process.env.GFW_TEST_SHOTS,'ioc-widget.png')});
await click('#overview-file-activity a');
await p.waitForSelector('#ids-file-activity .ioc-counts');
await p.waitForSelector('#ids-alerts li');
assert.match(await p.innerText('#ids-alerts'),/3980003/);
await shot('ioc-journal');
await p.unroute('**/api/v1/services/state');
await p.unroute('**/api/v1/xdp/state');
await p.route('**/api/v1/sysctl/cpu',r=>r.fulfill({json:{active:true,panel:[4],workers:[0,1,2,3]}}));
await p.route('**/api/v1/sysctl/adapters/plan',r=>r.fulfill({json:[{
 name:'eth0',driver:'virtio_net',family:'VM',mac:'02:00:00:00:01:01',profile:'vm',numa:'0',cpu:'0 1 2 3',rx:4,tx:4,
 changes:[{key:'gro',before:'0',after:'1',writable:true},{key:'rx-hashing',before:'1',after:'1',writable:false}],
 counters:{rx_packets:531205,tx_packets:85312,rx_dropped:0,tx_dropped:0,rx_errors:0,tx_errors:0}}]}));
await go('adapters');
await p.waitForSelector('#nic-table tbody tr');
assert.equal(await p.isEnabled('#nic-apply'),true);
await p.waitForSelector('#nic-reserve:text("Резерв активен")');
assert.equal(await p.textContent('#nic-panel-cpu'),'CPU 4');
await shot('adapters');
await p.check('#nic-steer');
await p.fill('#nic-cpus','1,3');
assert.equal(await p.isEnabled('#nic-apply'),false);
const manualPlan=p.waitForRequest(r=>r.url().endsWith('/sysctl/adapters/plan')&&r.postDataJSON().cpus==='1,3');
await click('#nic-plan');
assert.equal((await manualPlan).postDataJSON().steering,true);
await p.route('**/api/v1/metrics/history',r=>r.fulfill({json:{samples:Array.from({length:61},(_,i)=>({transit:{Started:10,At:1000+i*2000,Ports:[{RX:i*200+Math.round(Math.sin(i)*65)},{RX:i*50+Math.round(Math.sin(i*.65)*32)}]}}))}}));
await p.route('**/api/v1/sysctl/dataplane',r=>r.fulfill({json:{
 VPP:true,DPDK:true,VFIO:true,XDPPlugin:true,DPDKPlugin:true,CPU:{active:true,panel:[3],workers:[0,1,2]},
 PacketSuggestion:{Main:0,Workers:[1,2],RX:8192,Buffers:32768},
 Adapters:[{PCI:'0000:01:00.0',Reason:'Занят Linux · eth0'},{PCI:'0000:02:00.0',Driver:'vfio-pci'},{PCI:'0000:03:00.0',Driver:'vfio-pci'}],
 HugeFree:100,HugeTotal:128,PageKB:2048,Nodes:[{Name:'node0',CPUs:'0-3',Free2M:100,Free1G:0}],
 Ports:[{Name:'eth0',Driver:'virtio_net',PCI:'0000:01:00.0',NUMA:'0',IOMMU:'1',RX:4,TX:4,MaxVFs:0}],
 Trial:'test',Live:{Engine:'af-xdp',Confirmed:false,Started:10,Ports:[{Name:'gfw0',RX:122,TX:32,RXBytes:59372,TXBytes:14578,Drops:1},{Name:"gfw1",RX:32,TX:121,RXBytes:14578,TXBytes:59372,Drops:0}]}
}}));
const dpStatus=r=>r.fulfill({json:{sample:{at_ms:Date.now(),state:'uncertain'},agent:{...agentQueue,history:[{at_ms:Date.now(),input:110,delivered:108,original:60,reply:50,depth:2}],worker_queues:{1:{rows:2,bytes:4096}},audit:{...audit,worker_details:{1:{lan:28,wan:0,denied:1},2:{lan:0,wan:14,denied:2}},ring_rows:42,ring_frames:7,vpp_egress:39,vpp_denied:3,vpp_errors:0}}}});
await p.route('**/api/v1/traffic/status',dpStatus);
await go('accelerators');await click('#hw-run');
await p.locator('#dp-audit-workers tbody tr').nth(1).waitFor();
assert.deepEqual(await p.locator('#dp-audit-workers tbody tr').nth(1).locator('td').allTextContents(),['2','0','14','33,3\u00a0%','2']);
assert.match(await p.innerText('#dp-audit'),/Есть неоднозначные связи/);
assert.match(await p.innerText('#dp-audit'),/Общая память VPP/);
assert.match(await p.innerText('#dp-audit'),/22 \/ 20/);
assert.equal(await p.locator('#dp-audit-graphs svg').count(),2);
await click('#dp-snapshot');
assert.match(await p.innerText('#dp-comparison'),/108/);
assert.match(await p.innerText('#dp-audit-queues'),/2/);
await click('#dp-clear');
assert.equal(await p.locator('#dp-comparison tbody tr').count(),0);
await p.unroute('**/api/v1/traffic/status',dpStatus);
await p.waitForSelector('#hw-rates tbody tr');
await p.waitForSelector('#dp-counters tbody tr');
await p.waitForSelector('#dp-plot svg');
assert(await p.isVisible('#dp-confirm'));
assert.match(await p.innerText('#dp-counters'),/КиБ/);
assert.doesNotMatch(await p.innerText('#dp-counters'),/\[object/);
assert.equal(await p.locator('#dp-plot path[d*="NaN"]').count(),0);
await p.locator('#page-accelerators').evaluate(el=>window.scrollBy(0,el.getBoundingClientRect().top-135));
await shot('accelerators');
await p.unroute('**/api/v1/metrics/history');
await click('#dp-mode >> xpath=ancestor::details/summary');
await click('#dp-check');
await p.waitForSelector('#dp-save:enabled');
assert.match(await p.innerText('#dp-plan'),/permit\+reflect/);
await fill('#dp-in','198.51.100.10/24');
assert(await p.isDisabled('#dp-save'));
await click('#dp-check');
await p.waitForFunction(()=>document.getElementById('dp-plan').textContent.includes('пересекаются'));
await p.selectOption('#dp-mode','dpdk');
assert.equal(await p.locator('#dp-dev0 option[value="0000:01:00.0"]').count(),0);
await p.selectOption('#dp-dev0','0000:02:00.0');
await p.selectOption('#dp-dev1','0000:02:00.0');
await click('#dp-assign');
assert.match(await p.innerText('#dp-plan'),/разных порта/);
await p.selectOption('#dp-dev1','0000:03:00.0');
await click('#dp-assign');
assert.equal(await p.inputValue('#dp-pci'),'0000:02:00.0 0000:03:00.0');
await p.selectOption('#dp-mode','dpdk-inline');
await p.selectOption('#dp-return','lan');
assert(await p.isHidden('#dp-in'));
await fill('#dp-cpu','1');
await click('#dp-check');
await p.waitForFunction(()=>document.getElementById('dp-plan').textContent!=='');
assert.match(await p.innerText('#dp-plan'),/gfw audit gfw1 gfw0/);
assert.match(await p.innerText('#dp-plan'),/gfw return-only lan/);
assert.match(await p.innerText('#dp-plan'),/set acl-plugin interface host-fast1 input acl 1/);
assert(await p.isEnabled('#dp-save'));
await fill('#dp-workers','2 2');
await click('#dp-check');
await p.waitForFunction(()=>document.getElementById('dp-plan').textContent.includes('CPU'));
assert(await p.isDisabled('#dp-save'));
assert(await p.isHidden('#dp-af-rx'));
assert(await p.isHidden('#dp-af-idle'));
assert(await p.isHidden('#dp-require-ips'));
assert(await p.isHidden('#dp-l7-help'));
await p.selectOption('#dp-mode','af-packet-inline');
assert(await p.isHidden('#dp-queues'));
assert(await p.isVisible('#dp-af-rx'));
assert(await p.isVisible('#dp-af-idle'));
assert.equal(await p.isChecked('#dp-af-idle'),false);
await p.selectOption('#dp-af-rx','65536');
await click('#dp-auto');
assert.equal(await p.inputValue('#dp-cpu'),'0');
assert.equal(await p.inputValue('#dp-workers'),'1 2');
assert.equal(await p.inputValue('#dp-buffers'),'32768');
assert.equal(await p.inputValue('#dp-af-rx'),'8192');
assert(await p.isChecked('#dp-af-idle'));
assert.match(await p.innerText('#dp-auto-info'),/CPU 3 в резерве для панели/);
assert(await p.isDisabled('#dp-save'));
await p.selectOption('#dp-af-rx','16384');
assert(await p.isVisible('#dp-l7-help'));
assert(!(await p.isChecked('#dp-require-ips')));
await p.check('#dp-require-ips');
const egressDraft=JSON.parse(await p.inputValue('#dp-wan'));
egressDraft.rules[0].protocol='udp';
egressDraft.rules[0].l7={unknown:'log',groups:[{name:'DNS',apps:['DNS'],action:'log'}]};
await p.fill('#dp-wan',JSON.stringify(egressDraft));
const packetPreview=p.waitForRequest(r=>r.url().endsWith('/sysctl/dataplane/preview'));
await click('#dp-check');
const packetDraft=(await packetPreview).postDataJSON();
assert.equal(packetDraft.inline.af_packet_rx,16384);
assert.equal(packetDraft.inline.require_ips,true);
assert.deepEqual(packetDraft.inline.wan.rules[0].l7,egressDraft.rules[0].l7);
assert.equal(packetDraft.inline.af_packet_idle,true);
assert.equal(packetDraft.inline.rx_queues,undefined);
assert.deepEqual(packetDraft.pci,[]);
await p.waitForSelector('#dp-save:enabled');
assert.match(await p.innerText('#dp-plan'),/lanp .*rx-per-block 16384/);
assert.match(await p.innerText('#dp-plan'),/wanf .*rx-per-block 8192/);
assert.match(await p.innerText('#dp-plan'),/правил с L7 — 1/);
assert.match(await p.innerText('#dp-plan'),/требуется готовность IPS/);
const idlePlan=(await p.innerText('#dp-plan')).split('\n');
const idleAt=idlePlan.indexOf('gfw packet-idle on');
assert(idleAt>=4);
assert.deepEqual(idlePlan.slice(idleAt-4,idleAt).sort(),
  ['lanf','lanp','wanf','wanp'].map(name=>'set interface rx-mode host-'+name+' polling'));
await p.uncheck('#dp-af-idle');
assert(await p.isDisabled('#dp-save'));
const activePreview=p.waitForRequest(r=>r.url().endsWith('/sysctl/dataplane/preview'));
await click('#dp-check');
assert.equal((await activePreview).postDataJSON().inline.af_packet_idle,undefined);
await p.waitForSelector('#dp-save:enabled');
assert.doesNotMatch(await p.innerText('#dp-plan'),/gfw packet-idle on|set interface rx-mode host-\w+ polling/);
await p.selectOption('#dp-mode','dpdk');
await p.selectOption('#dp-zone-in','lan');
await p.selectOption('#dp-zone-out','lan');
await click('#dp-copy');
assert.match(await p.innerText('#dp-plan'),/разные/);
await p.selectOption('#dp-zone-out','wan');
await click('#dp-copy');
const copiedFW=JSON.parse(await p.inputValue('#dp-policy'));
assert.deepEqual(copiedFW.zones.find(z=>z.id==='lan').interfaces,['fast0']);
assert.deepEqual(copiedFW.zones.find(z=>z.id==='wan').interfaces,['fast1']);
assert(await p.isDisabled('#dp-save'));
await click('#dp-mode >> xpath=ancestor::details/summary');
await p.route('**/api/v1/ids/tls',r=>r.fulfill({json:[{
 at:'2026-12-24T18:24:15Z',client:'10.2.0.10',server:'192.0.2.15',sni:'download.example.org',version:'TLS 1.3',ja3:'',ja4:'',subject:'',issuer:'',fingerprint:''}]}));
await go('tlslog');
await p.waitForSelector('#tls-rows tbody tr');
await fill('#tls-filter','no-match');
assert.equal(await p.locator('#tls-rows tbody tr').count(),0);
await fill('#tls-filter','example.org');
await shot('tlslog');
await go('tlsproxy');await click('#https-ca');
await p.waitForFunction(()=>!document.querySelector('#https-cert').disabled);
await fill('#https-form [name=listen]','127.0.0.1:39119');
await fill('#https-form [name=clients]','127.0.0.1/32');
await fill('#https-form [name=inspect]','download.example.org');
await fill('#https-form [name=bypass]','login.example.org');
await click('#https-save');
await p.waitForFunction(()=>document.querySelector('#https-error').textContent.includes('сохранена'));
await shot('tlsproxy');
await p.setViewportSize({width:390,height:844});
for (const key of ['overview','adapters','accelerators','tlsproxy','tlslog','firewall','ndpi','quarantine','nginx','haproxy','vrrp','setup','pki','security','access','journal','readiness','plugins','traffic','qos','analytics','diagnose','ports','nat','peers','zones','pools','dns','dnsblocks','ntplog','ioclog']){
 await go(key);
 await p.waitForTimeout(140);
 const width=await p.evaluate(()=>document.documentElement.scrollWidth);console.log(key,width);
 assert.equal(width,390,key);
 if(key==='readiness'){
   await p.waitForSelector('#ready-checks tbody td[data-label]');
   assert(await p.locator('#ready-checks tbody tr').first().evaluate(row=>Array.from(row.cells).every(c=>c.offsetWidth>=row.offsetWidth-1)));
   await shot('readiness-mobile');
 }
 if(key==='access'){
   const cell=p.locator('#role-list tbody td[data-label="Роль"]').first();
   await cell.waitFor();
   assert.equal(await cell.evaluate(c=>getComputedStyle(c,'::before').content),'"Роль"');
   assert(await cell.evaluate(c=>c.closest('table').offsetWidth<=390));
   await shot('access-mobile');
 }
}
await go('flow');
await p.evaluate(()=>{
 const base={chain:'forward',enabled:true,id:'web',name:'HTTPS',family:'ipv4',protocol:'tcp',destination_port:443,source:'',destination:'',action:'accept'};
 snapshot.config={stateful:true,zones:[{id:'lan',name:'LAN',kind:'lan',interfaces:['lab0']},{id:'wan',name:'WAN',kind:'wan',interfaces:['lab1']}],
  rules:[base,{...base,id:'audit',log_required:true},{...base,id:'inspected',inspection:{signatures:'alert'}}],address_groups:[],service_groups:[],nat:[]};
 renderRules();
});
await click('#flow-form summary');
assert.equal(await p.locator('#flow-rules input:disabled').count(),2);
await p.check('#flow-form [name=enabled]');
await p.check('#flow-interfaces [value=lab0]');
await p.check('#flow-rules [value=web]');
await click('#flow-form button');
assert.match(await p.innerText('#flow-draft'),/от 2 до 16/);
await p.check('#flow-interfaces [value=lab1]');
await click('#flow-form button');
assert.deepEqual(await p.evaluate(()=>snapshot.config.rules.map(r=>!!r.fast_path)),[true,false,false]);
assert.deepEqual(await p.evaluate(()=>snapshot.config.flowtable.interfaces),['lab0','lab1']);
await p.uncheck('#flow-rules [value=web]');
await click('#flow-form button');
assert.equal(await p.evaluate(()=>snapshot.config.rules[0].fast_path),false);
const op=await browser.newPage();
op.setDefaultTimeout(7500);
op.on('pageerror',err=>errors.push(err.message));
await op.goto('http://'+address+'/#analytics');
await op.fill('#personal-login [name=username]','observer');
await op.fill('#personal-login [name=password]','isolated test observer');
await op.click('#personal-login button');await op.waitForSelector('#report-form');
assert.equal(await op.isVisible('#geo-form'),false);
assert.equal(await op.locator('#navigation a[data-page=plugins]').count(),0);
for (const route of ['pki/https','ids/tls','sysctl/hardware','sysctl/cpu','sysctl/dataplane'])assert.equal(await op.evaluate(async route=>(await fetch('/api/v1/'+route)).status,route),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/policy/quarantine')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/plugins')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/services/dns-blocks')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/updates/plugins')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/proxies/nginx')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/network/ntp/clients')).status),403);
await op.close();
assert.deepEqual(errors,[]);
console.log('PASS lists, NAT, diagnostics, reports, CSV, queue UI, security, flags, roles, readiness, plugins');
 }finally{
  await browser?.close();
  if(controller.exitCode===null && controller.pid){
   const closed=once(controller,'close');
   controller.kill();
   await closed;
  }
  fs.rmSync(dir,{recursive:true,force:true});
 }
}
run().catch(error=>{console.error(error);process.exitCode=1;});
