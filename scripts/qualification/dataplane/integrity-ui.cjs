// Exercise the shipped functions with a small DOM, without a running gateway.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const read = file => fs.readFileSync('internal/web/assets/' + file, 'utf8');
const js = read('performance.js'), traffic = read('traffic.js'), html = read('index.html');
const dom = new Map();
function node(tag, textContent = '') {
  return {
    tag, textContent, style: {}, children: [],
    append(...elements) { this.children.push(...elements); },
    setAttribute(k,v) { this[k] = v; },
    replaceChildren() { this.children = []; this.rows = []; }
  };
}
function $(id) {
  assert(html.includes('id="' + id + '"'), id);
  if (!dom.has(id)) dom.set(id, node(id));
  return dom.get(id);
}
const dpView = {
  Adapters: ['a','b'].map(PCI => ({PCI, NUMA:'0', Driver:'vfio-pci'})),
  CPU: {active:true},
  Suggestions: {node0:{Main:2, Workers:[3,4], RX:4, TX:2, Pages:256, Buffers:32768, Descriptors:1024, RSS:'ip-tcp-udp'}}
};
const context = vm.createContext({
  $, node, dpView, dpProfile:{oninput(){}}, trafficNumber:String,
  document:{createElementNS:(_,tag)=>node(tag)},
  grid:(t,h,rows)=>{t.rows=rows;}
});
vm.runInContext(
  js.slice(js.indexOf("$('dp-auto').onclick"),js.indexOf('const dpZones')) +
  js.slice(js.indexOf('function showIntegrity'),js.indexOf('async function auditStatus')) +
  traffic.slice(traffic.indexOf('function trafficPlots'),traffic.indexOf('async function renderDelivery')),
  context);
$('dp-pci').value='a b';
$('dp-auto').onclick();
assert.equal($('dp-workers').value,'3 4');
assert.equal($('dp-queues').value,4);
assert.equal($('dp-tx-queues').value,2);
assert.equal($('dp-rss').value,'ip-tcp-udp');
dpView.Adapters[1].NUMA='1';
$('dp-auto').onclick();
assert.match($('dp-auto-info').textContent,/одном узле/);
const now=Date.now();
const state={
  agent:{run:'x',audit:{hooks:{before:10,after:11},gso:1}},
  sample:{run:'x',at_ms:now,state:'paired',
    check:{window:{first:1,last:10,original:7,reply:3},original:7,reply:3,rows:10,queue_ids:10,queue_offsets:1},
    path:{original_pairs:7,reply_pairs:3,kernel_pairs:10,vpp_marked:10,vpp_original:7,vpp_reply:3,vpp_conflicts:0}},
  integrity:[0,1,2].map(i=>({at_ms:now-(2-i)*30000,complete:i!==1,original:7,reply:3}))
};
context.showIntegrity(state);
assert.equal($('dp-integrity').rows[2].join(','),'Всего,10,10,10');
assert.match($('dp-integrity-hooks').textContent,/Разница 1/);
assert.match($('dp-integrity-note').textContent,/ID VPP туда/);
const plots=$('dp-integrity-plots').children;
assert.equal(plots.length,2);
const svg=plots[0].children.find(el=>el.tag==='svg');
assert.equal(svg.children.filter(el=>el.tag==='path' && /^M[^L]+M/.test(el.d)).length,2);
state.sample.check.queue_offsets=2;
context.showIntegrity(state);
assert.match($('dp-integrity-note').textContent,/Разрыв/);
state.sample.at_ms-=91000;
context.showIntegrity(state);
assert.equal($('dp-integrity').rows.length,0);
assert.equal($('dp-integrity-plots').children.length,0);
console.log('PASS integrity gaps, freshness, direction totals and DPDK queues');
