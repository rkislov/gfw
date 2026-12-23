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
p.on('pageerror',err=>{errors.push(err.message);console.log(err.message)});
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
await p.evaluate(()=>{
 const c=snapshot.config;
 const base={chain:'forward',enabled:true,id:'web',name:'Сайт компании',family:'ipv4',protocol:'tcp',destination_port:443,source:'',destination:'',action:'accept'};
 c.rules=[base,{...base,id:'copy',name:'Копия HTTPS'}];
 c.service_groups=Array.from({length:34},(_,i)=>({id:'s'+i,name:'Сервис '+(i+1),protocol:'tcp',ports:[String(i+3000)]}));
 renderRules();
});
await go('ports');
assert.equal(await p.locator('#service-list tbody tr').count(),25);
await click('#service-list .list-pages button:last-child');
assert.equal(await p.locator('#service-list tbody tr').count(),9);
await click('#service-list thead input');
await fill('#service-list [type=search]','Сервис 32');
assert.equal(await p.locator('#service-list tbody tr').count(),1);
assert.equal(await p.locator('#service-list tbody input:checked').count(),0);
await click('#service-list thead input');
await click('#service-list .danger');
assert.equal(await p.evaluate(()=>snapshot.config.service_groups.length),33);
await go('diagnose');
await click('#review-policy');
await p.waitForSelector('#review-table table');
await fill('#review-table [type=search]','Дубликат');
assert.match(await p.innerText('#review-table tbody'),/Дубликат/);
for (const [k,v] of Object.entries({source:'192.0.2.1',destination:'198.51.100.1',incoming:'lan0',outgoing:'wan0'}))await fill('#policy-diagnose [name='+k+']',v);
await click('#policy-diagnose button');
await p.waitForSelector('#policy-diagnosis li');
assert.match(await p.innerText('#policy-diagnosis'),/Разрешено/);await shot('diagnose');
await p.evaluate(()=>{
 const c=snapshot.config;
 c.nat=Array.from({length:3},(_,i)=>({id:'n'+i,enabled:true,name:'Интернет '+i,type:'masquerade',protocol:'any',source_zone:'lan',destination_zone:'wan'}));
 renderRules();
});
await go('nat');await click('#nat-list thead input');await click('#nat-list .list-tools button:nth-of-type(2)');
assert.ok(await p.evaluate(()=>snapshot.config.nat.every(x=>!x.enabled)));
await p.route('**/api/v1/traffic/report?*',r=>r.fulfill({json:{data:[{label:'HTTPS',events:'8',volume:'32000',missing:'0'},{label:'DNS',events:'3',volume:'1200',missing:'0'}],totals:{events:'11',volume:'33200',missing:'0'}}}));
await go('analytics');await p.selectOption('#report-form [name=field]','app');await click('#report-form button');await p.waitForSelector('#report-data table');await shot('analytics');
const dl=p.waitForEvent('download');await click('#report-export');assert.match((await dl).suggestedFilename(),/flows-app/);
await p.route('**/api/v1/traffic/events?*',r=>r.fulfill({json:[{at_ms:Date.now(),kind:'rule',src:'192.0.2.2',src_country:'DE',action:'drop',proto:6,dport:22,dst:'10.0.0.1',direction:'input'}]}));
await p.route('**/api/v1/ids/alerts',r=>r.fulfill({json:[{at:new Date().toISOString(),src:'192.0.2.2',sid:3980001,message:'Sample'}]}));
await go('security');await p.waitForSelector('#sec-list tbody button');
await p.check('#sec-linked');await p.waitForFunction(()=>document.querySelectorAll('#sec-list tbody tr').length===2);await shot('security');
await p.evaluate(()=>api('/users',{method:'PUT',body:JSON.stringify({name:'observer',source:'local',role:'user',password:'isolated test observer'})}));
await go('access');await click('#role-new');await fill('#role-form [name=role]','Reports');
await p.check('#role-rights [value=analytics]');await p.check('#role-members [value=observer]');await click('#role-form button:not([type=button])');await p.waitForSelector('#role-list tbody button');await shot('access');
await go('journal');await p.waitForSelector('#op-journal table');
await go('readiness');await p.waitForSelector('#ready-checks table');await shot('readiness');
// The local panel has no privileged updater. Exercise both click paths
// against the same contract without installing software on the test host.
const nativePlugins=new Set();
await p.route('**/api/v1/updates/plugins**',async route=>{
 const req=route.request();
 if(req.method()==='POST'){
  const {id}=req.postDataJSON();
  assert.ok(['nginx','prometheus'].includes(id));
  assert.ok(req.url().endsWith(nativePlugins.has(id)?'/remove':'/install'));
  if(nativePlugins.has(id))nativePlugins.delete(id);else nativePlugins.add(id);
  return route.fulfill({status:202,json:{running:true}});
 }
 return route.fulfill({json:{task:{message:''},release:'0.22.7-dev.40',entries:['nginx','haproxy','prometheus'].map(id=>({
  id,release:id==='prometheus'?'0.22.7-dev.41':'0.22.7-dev.40',engine:id==='haproxy'?'3.2':'',installed:nativePlugins.has(id)?(id==='prometheus'?'0.22.7~dev.41':'0.22.7~dev.40'):''
 }))}});
});
await go('plugins');
for(const title of ['Nginx','Prometheus Exporter']){
 await p.locator('#plugin-list tr').filter({hasText:title}).getByText('Установить',{exact:true}).click();
 await p.locator('#plugin-installed tr').filter({hasText:title}).getByText('Системный').waitFor();
}
assert.equal(await p.locator('#plugin-list .system-plugin').count(),3);
assert.match(await p.innerText('#plugin-installed'),/127.0.0.1:9797/);
await shot('service-plugins');
for(const title of ['Nginx','Prometheus Exporter']){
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
await go('plugins');await click('#plugin-list tbody tr:nth-child(2) button');
await p.waitForSelector('#plugin-installed tbody tr:nth-child(2) button');
await p.route('**/api/v1/traffic/report?*',r=>{
 const q=new URL(r.request().url()).searchParams;
 const label=q.has('trend')?String(Math.floor(Date.now()/3600000)*3600000):'DE';
 return r.fulfill({json:{data:[{label,events:'11',volume:'33200',missing:'0'}],totals:{events:'11',volume:'33200',missing:'0'}}});
});
await click('#plugin-installed tbody tr:nth-child(2) button');
await p.waitForSelector('#report-map path[role=button]');await p.focus('#report-map path[role=button]');await p.keyboard.press('Enter');
await p.waitForSelector('#report-trend meter');await shot('countries');
let n=0;
await p.route('**/api/v1/network/queues',r=>r.fulfill({json:{revision:1,sampled_ms:++n*3000,queues:[{interface:'eth0',name:'Весь канал',handle:'1:1',limit_bps:10000000,bytes:String(n*1000000),packets:'1724',backlog:0,drops:'0'}]}}));
await go('qos');await p.waitForSelector('#queue-table table');await click('#queue-refresh');await p.waitForFunction(()=>document.querySelector('#queue-table').innerText.includes('2.667'));
await click('[aria-label="Добавить · Канал QoS"]');await fill('#qos-interface-form [name=name]','eth0');await fill('#qos-interface-form [name=rate_mbit]','10');await click('#qos-interface-form button');
await click('[aria-label="Добавить · Класс QoS"]');for (const [k,v] of Object.entries({name:'Видео',min_rate_mbit:'1',max_rate_mbit:'4'}))await fill('#qos-class-form [name='+k+']',v);
await click('#qos-class-form button');await p.waitForSelector('#qos-class-list button');await click('#qos-class-list button');await fill('#qos-class-form [name=max_rate_mbit]','6');await click('#qos-class-form button');
assert.equal(await p.evaluate(()=>networkSnapshot.config.qos.interfaces[0].classes[0].max_rate_bps),6000000);
await shot('qos');
await click('#compact-mode');
assert.equal(await p.getAttribute('#compact-mode','aria-pressed'),'true');
await go('setup');
await p.waitForFunction(()=>!document.querySelector('#setup-status').innerText.includes('Считываем'));
await click('#wizard-1 .wizard-controls button');
await click('#wizard-2 .wizard-controls .primary');
await p.waitForSelector('#wizard-summary dd');
assert.equal(await p.locator('#wizard-summary dd').count(),5);
await shot('wizard');
await go('pki');
await p.selectOption('#acme-provider',{label:'Другой сервер'});
assert.equal(await p.isEditable('#pki-acme-form [name=directory_url]'),true);
await p.selectOption('#acme-provider',{label:'Let’s Encrypt · рабочий'});
assert.equal(await p.inputValue('#pki-acme-form [name=directory_url]'),'https://acme-v02.api.letsencrypt.org/directory');
await go('vrrp');
await p.waitForSelector('#advanced-vrrp');
await shot('ha');
await p.route('**/api/v1/proxies/*',r=>r.fulfill({json:{revision:'test',running:true,deadline:0,message:'Настройки подтверждены',config:{enabled:true,
  pools:[{name:'shop',algorithm:'roundrobin'}],
  servers:[{name:'web1',address:'10.0.0.2',port:8080,weight:1,backup:false,pool:'shop'}],
  frontends:[{name:'public',address:'192.0.2.1',port:80,mode:'http',host:'store.example.org',pool:'shop'}],routes:[]}}}));
for(const engine of ['nginx','haproxy']){
 await go(engine);
 await p.waitForSelector('#proxy-editor:not([hidden])');
 await click('#proxy-tabs button:nth-child(2)');
 await click('#proxy-add');
 await fill('#proxy-fields [name=name]','web2');
 await fill('#proxy-fields [name=address]','10.0.0.3');
 await click('#proxy-form [type=submit]');
 await p.waitForSelector('#proxy-table tbody tr:nth-child(2)');
 await shot(engine);
 await click('#proxy-tabs button:nth-child(3)');
 await click('#proxy-add');
 await p.selectOption('#proxy-fields [name=mode]','https');
 assert(await p.isVisible('#proxy-fields [name=certificate]'));
 await click('#proxy-cancel');
}
await p.setViewportSize({width:390,height:844});
for (const key of ['nginx','haproxy','vrrp','setup','pki','security','access','journal','readiness','plugins','traffic','qos','analytics','diagnose','ports','nat','peers','zones','pools']){
 await go(key);
 await p.waitForTimeout(140);
 const width=await p.evaluate(()=>document.documentElement.scrollWidth);console.log(key,width);
 assert.equal(width,390,key);
}
const op=await browser.newPage();
op.setDefaultTimeout(7500);
op.on('pageerror',err=>errors.push(err.message));
await op.goto('http://'+address+'/#analytics');
await op.fill('#personal-login [name=username]','observer');
await op.fill('#personal-login [name=password]','isolated test observer');
await op.click('#personal-login button');await op.waitForSelector('#report-form');
assert.equal(await op.isVisible('#geo-form'),false);
assert.equal(await op.locator('#navigation a[data-page=plugins]').count(),0);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/plugins')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/updates/plugins')).status),403);
assert.equal(await op.evaluate(async()=>(await fetch('/api/v1/proxies/nginx')).status),403);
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
