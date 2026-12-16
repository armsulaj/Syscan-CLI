(function attachCsvParser(root, factory) {
  const parseCsvEvents = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = parseCsvEvents;
  else root.parseSiemCsvEvents = parseCsvEvents;
})(globalThis, function createCsvParser() {
  return function parseCsvEvents(csv) {
    const rows = []; let row = []; let field = ''; let quoted = false;
    const text = String(csv || '').replace(/^\uFEFF/, '');
    for (let i = 0; i < text.length; i++) {
      const char = text[i];
      if (quoted) {
        if (char === '"' && text[i + 1] === '"') { field += '"'; i++; }
        else if (char === '"') quoted = false;
        else field += char;
      } else if (char === '"' && field.length === 0) quoted = true;
      else if (char === ',') { row.push(field); field = ''; }
      else if (char === '\n' || char === '\r') {
        if (char === '\r' && text[i + 1] === '\n') i++;
        row.push(field); field = '';
        if (row.some((cell) => cell.trim())) rows.push(row);
        row = [];
      } else field += char;
    }
    row.push(field); if (row.some((cell) => cell.trim())) rows.push(row);
    if (rows.length < 2) return [];
    const headers = rows.shift().map((header, index) => (header.trim() || `column_${index + 1}`).replace(/[\u0000-\u001f]/g, '').slice(0, 120));
    return rows.slice(0, 5000).map((cells) => Object.fromEntries(headers.map((header, index) => [header, cells[index] ?? ''])));
  };
});
