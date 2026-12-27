'use strict';

// Scale only the display. Keep the original value for tooltips and exports.
const dataUnits = (() => {
  const sizes = ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ', 'ПиБ', 'ЭиБ'];
  const speeds = ['бит/с', 'кбит/с', 'Мбит/с', 'Гбит/с', 'Тбит/с', 'Пбит/с', 'Эбит/с'];
  const rounded = new Intl.NumberFormat('ru-RU', {maximumFractionDigits: 2, useGrouping: false});
  const valid = value => (typeof value === 'number' || typeof value === 'bigint' ||
    (typeof value === 'string' && /^\d+$/.test(value))) && Number.isFinite(Number(value)) && value >= 0;

  function format(value, units, base) {
    if (!valid(value)) return '—';
    let n = Number(value), i = 0;
    // Promote again if rounding would display e.g. 1024 KiB.
    while (i < units.length - 1 && n >= base - 0.005) {
      n /= base;
      i++;
    }
    return (n > 0 && n < 0.005 ? '<0,01' : rounded.format(n)) + '\u00a0' + units[i];
  }

  const size = value => format(value, sizes, 1024);
  const rate = value => format(value, speeds, 1000);
  function exact(value) {
    if (!valid(value)) return '—';
    if (typeof value === 'number' && !Number.isSafeInteger(value)) return '≈ ' + rounded.format(value) + ' Б';
    return BigInt(value).toLocaleString('ru-RU') + ' Б';
  }
  function bytes(...values) {
    const span = document.createElement('span');
    span.textContent = values.map(size).join(' / ');
    span.title = values.map(exact).join(' / ');
    span.className = 'whitespace-nowrap';
    return span;
  }
  return {size, rate, exact, bytes};
})();
