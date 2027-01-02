const board = document.querySelector('.board');
const choices = board.querySelector('.switch');
const client = ['computer','Клиент LAN','10.0.0.8'];
const resolver = ['world','DNS-сервер','192.0.2.53'];
const modes = {
  query: [client, resolver, 'UDP · 53', 'Пересылка', 'Правило DNS · разрешить',
    'Запрос разрешён', document.querySelector('#explain').textContent],
  reply: [resolver, client, 'Ответ DNS', 'Пересылка', 'Соединение найдено',
    'Ответ разрешён', 'GFW сопоставляет адреса и порты с запросом клиента и проверяет правила обратного направления. Ответ уходит в LAN. В журнале он получает собственный номер события.'],
  deny: [client, ['stop','Отброшено','Выхода в WAN нет'], 'UDP · 53', 'Запрет', 'Правило DNS · запретить',
    'Запрос заблокирован', 'Клиент выбрал сторонний DNS-сервер 192.0.2.99. Правило разрешает только 192.0.2.53. GFW отбрасывает пакет, а журнал фиксирует адрес назначения, правило и причину отказа.']
};
function endpoint(selector,[symbol,title,address]) {
  const box=board.querySelector(selector);
  box.querySelector('use').setAttribute('href','#'+symbol);
  box.querySelector('b').textContent=title;
  box.querySelector('span').textContent=address;
}
for(const button of choices.children) button.addEventListener('click',()=>{
  const mode=button.dataset.mode;
  const [from,to,wire,result,rule,title,text]=modes[mode];
  board.dataset.mode=mode;
  for(const item of choices.children) item.setAttribute('aria-pressed',String(item===button));
  endpoint('.source',from);
  endpoint('.target',to);
  board.querySelector('.left small').textContent=wire;
  board.querySelector('.right small').textContent=result;
  board.querySelector('.decision span').textContent=rule;
  board.querySelector('#outcome').textContent=title;
  board.querySelector('#explain').textContent=text;
});
choices.hidden=false;
