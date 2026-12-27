const shelf = document.querySelector('#shelf');
const total = shelf.querySelector('output');
function updateEstimate() {
  const selected = [...shelf.querySelectorAll(':checked')];
  const bytes = selected.reduce((sum, book) => sum + Number(book.value), 0);
  const size = bytes >= 1e9 ? (bytes / 1e9).toFixed(2) + ' GB' : (bytes / 1e6).toFixed(2) + ' MB';
  const count = selected.length;
  total.textContent = count + (count === 1 ? ' library' : ' libraries') +
    ' · ' + size + ' (' + bytes.toLocaleString('en-US') + ' bytes)';
}

shelf.addEventListener('change', updateEstimate);
shelf.addEventListener('reset', () => requestAnimationFrame(updateEstimate));
updateEstimate();

const menu = document.querySelector('.menu');
function setMenu(open) {
  menu.setAttribute('aria-expanded', String(open));
  menu.textContent = open ? '× Close' : '☰ Menu';
}
menu.onclick = () => setMenu(menu.getAttribute('aria-expanded') !== 'true');
document.querySelector('nav').onclick = () => setMenu(false);
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    setMenu(false);
    menu.focus();
  }
});
