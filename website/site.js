const themeButton = document.querySelector('#theme-toggle');
function labelTheme() {
  themeButton.textContent = 'Theme: ' + theme[0].toUpperCase() + theme.slice(1);
}
labelTheme();
themeButton.hidden = false;
themeButton.addEventListener('click', () => {
  theme = themes[(themes.indexOf(theme) + 1) % themes.length];
  try {
    localStorage.setItem(themeKey, theme);
  } catch { /* The selected theme still applies until the page closes. */ }
  resolveTheme();
  labelTheme();
});

const countBadge = document.querySelector('#selected-count');
const shelf = document.querySelector('#shelf');
const total = shelf.querySelector('output');
function updateEstimate() {
  const selected = [...shelf.querySelectorAll(':checked')];
  const bytes = selected.reduce((sum, book) => sum + Number(book.value), 0);
  const size = bytes >= 1e9 ? (bytes / 1e9).toFixed(2) + ' GB' : (bytes / 1e6).toFixed(2) + ' MB';
  const count = selected.length;
  countBadge.hidden = false;
  countBadge.textContent = count + ' selected';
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
  if (e.key === 'Escape' && archive.open) {
    e.preventDefault();
    archive.close();
    return;
  }
  if (e.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    setMenu(false);
    menu.focus();
  }
});

const archive = document.querySelector('#archive');
const search = archive.querySelector('input');
const filter = archive.querySelector('select');
const reports = document.querySelector('#reports');
const controls = document.querySelector('.controls');
const [previous, toggle, next] = controls.querySelectorAll('button');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
let paused = reduced.matches;
let stories = [];
let returnTo;

function renderArchive() {
  const query = search.value.toLowerCase().trim();
  const matches = stories.filter(row =>
    (!filter.value || row.group === filter.value) &&
    [row.title, row.group, row.source, row.day, row.url].join(' ').toLowerCase().includes(query));
  document.querySelector('#count').textContent = matches.length + ' of ' + stories.length + ' reports';
  reports.replaceChildren(...matches.map(row => {
    const li = document.createElement('li');
    const link = document.createElement('a');
    link.href = row.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = row.title + ' ↗';
    const meta = document.createElement('small');
    meta.textContent = [row.group, row.source, row.day].join('  ·  ');
    li.append(link, meta);
    return li;
  }));
  if (!archive.open || archive.contains(document.activeElement)) archive.scrollTop = 0;
}
search.oninput = filter.onchange = renderArchive;
document.querySelectorAll('a[href="#archive"]').forEach(link => {
  link.onclick = event => {
    event.preventDefault();
    returnTo = link.closest('nav') && menu.offsetWidth ? menu : link;
    hideHint();
    archive.showModal();
    search.focus();
    syncRotation();
  };
});
archive.querySelector('button').onclick = () => archive.close();
archive.onclose = () => {
  returnTo?.focus({preventScroll:true});
  syncRotation();
};

const rings = [...document.querySelectorAll('.story')].map((link, i) => {
  const direction = i === 1 ? -1 : 1;
  const duration = 15400 + i * 900;
  const motion = link.querySelector('.turn').animate(
    [-173,-12,12,173].map((angle,j) => ({
      transform: 'rotate(' + (direction * angle) + 'deg)',
      offset: [0,.235,.765,1][j], easing: ['ease-out','linear','ease-in','linear'][j]
    })), {duration});
  motion.pause();
  motion.currentTime = duration * (0.32 + i * 0.13);
  const ring = {link, motion, duration, items:[], index:0, topic:['Cyber','Outages','Emergencies'][i]};
  motion.onfinish = () => {
    show(ring,1);
    motion.currentTime = 0;
    syncRotation();
  };
  link.addEventListener('pointerenter', e => {
    if (e.pointerType === 'mouse') hintFor(ring);
  });
  link.addEventListener('pointerleave', e => {
    if (e.pointerType === 'mouse') hideHint();
  });
  link.addEventListener('focus', () => { if (link.matches(':focus-visible')) hintFor(ring); });
  link.addEventListener('blur', () => { if (!touchHint) hideHint(); });
  link.addEventListener('click', event => {
    if (event.pointerType === 'touch' || (event.detail && matchMedia('(hover:none)').matches)) {
      event.preventDefault();
      hintFor(ring, true);
    }
  });
  return ring;
});

const hint = document.querySelector('#hint');
let touchHint = false;
function hintFor(ring, touch=false) {
  const row = ring.items[ring.index];
  if (!row) return;
  touchHint = touch;
  hint.querySelector('b').textContent = 'News feed · ' + row.source + ' · ' + row.day;
  hint.querySelector('strong').textContent = row.title;
  hint.querySelector('a').href = row.url;
  hint.querySelector('a').textContent = touch ? 'Read the article ↗' : 'Click the headline to read ↗';
  hint.classList.toggle('touch',touch);
  hint.hidden = false;
  syncRotation();
}
function hideHint() {
  hint.hidden = true;
  touchHint = false;
  syncRotation();
}
hint.querySelector('button').onclick = hideHint;
document.addEventListener('keydown', e => { if (e.key === 'Escape') hideHint(); });
document.addEventListener('pointerdown', e => {
  if (!hint.hidden && !e.target.closest('.story,#hint')) hideHint();
});

function show(ring, step) {
  const {link, items, topic} = ring;
  if (!items.length) {
    link.removeAttribute('href');
    link.querySelector('textPath').textContent = '';
    return;
  }
  ring.index = (ring.index + step + items.length) % items.length;
  const row = items[ring.index];
  link.setAttribute('href', row.url);
  link.setAttribute('aria-label', [topic,row.title,row.source,row.day,'opens in new tab'].join(', '));
  const path = link.querySelector('textPath');
  const max = [638,503,382][rings.indexOf(ring)];
  path.textContent = '✦ ' + row.title + ' ↗';
  if (path.getComputedTextLength() > max * 1.06) path.textContent = '✦ ' + row.short + ' ↗';
  const text = link.querySelector('text');
  text.removeAttribute('textLength');
  if (path.getComputedTextLength() > max) {
    text.setAttribute('lengthAdjust','spacingAndGlyphs');
    text.setAttribute('textLength',max);
  }
}
function syncRotation() {
  const stopped = paused || document.hidden || archive.open || !hint.hidden;
  for (const {motion,duration,items} of rings) {
    if (stopped || items.length < 2) {
      motion.pause();
      if (paused || items.length < 2) motion.currentTime = duration/2;
    } else if (motion.playState !== 'running') motion.play();
  }
  toggle.textContent = paused ? '▶' : 'Ⅱ';
  toggle.setAttribute('aria-label', paused ? 'Play rotation' : 'Pause rotation');
}
function skip(step) {
  paused = true;
  rings.forEach(r=>show(r,step));
  syncRotation();
}
toggle.onclick = () => { paused = !paused; syncRotation(); };
previous.onclick = () => skip(-1);
next.onclick = () => skip(1);
document.addEventListener('visibilitychange', syncRotation);
reduced.addEventListener('change', () => { paused = reduced.matches; syncRotation(); });
window.addEventListener('resize', () => rings.forEach(r=>show(r,0)));

async function loadWatch(url) {
  const freshness = document.querySelector('#freshness');
  try {
    const response = await fetch(url, {signal: AbortSignal.timeout(15000)});
    if (!response.ok) throw Error();
    const data = await response.json();
    if (stories.length && (archive.open || !hint.hidden)) {
      setTimeout(refreshWatch, 30000);
      return;
    }
    const checked = Date.parse(data.checked);
    if (!Number.isFinite(checked) || checked < lastCheck) return;
    lastCheck = checked;
    stories = data.stories.filter(row => /^https:\/\//.test(row.url));
    const now = Date.now();
    const stamp = new Date(data.checked);
    freshness.textContent = 'Last check · ' + stamp.toLocaleString() +
      (now - stamp > 3600000 ? ' · Updates delayed' : '') +
      (data.unavailable.length ? ' · Unavailable: ' + data.unavailable.join(', ') : '');
    const cutoff = new Date(now - 14*86400000).toISOString().slice(0,10);
    for (const ring of rings) {
      const topic = stories.filter(row=>row.group===ring.topic);
      const recent = topic.filter(row=>row.day>=cutoff);
      const fresh = recent.length ? recent : topic;
      const labels = new Set();
      // Reserve space for deeper reporting alongside the latest automated entries.
      const current = ring.link.getAttribute('href');
      const unique = fresh.filter(row=>!labels.has(row.short) && labels.add(row.short));
      const featured = unique.filter(row=>row.curated).slice(0,5);
      const latest = unique.filter(row=>!featured.includes(row));
      ring.items = [...new Set([unique[0],...featured,...latest].filter(Boolean))].slice(0,10);
      ring.index = Math.max(0,ring.items.findIndex(row=>row.url===current));
      show(ring,0);
    }
    controls.hidden = false;
    renderArchive();
    syncRotation();
  } catch {
    freshness.textContent = 'Updates unavailable. ' + (stories.length ? 'Showing the saved archive.' : 'Please try again later.');
  }
}
const interval = 30 * 60 * 1000;
let lastCheck = 0;
let lastRequest = 0;
function refreshWatch() {
  if (document.hidden) return;
  lastRequest = Date.now();
  loadWatch('/api/watch');
}
loadWatch('watch.json');
refreshWatch();
setInterval(refreshWatch, interval);
document.addEventListener('visibilitychange', () => {
  if (Date.now() - lastRequest >= interval) refreshWatch();
});
