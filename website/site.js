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
  applyWatch();
  syncRotation();
};

const rings = [...document.querySelectorAll('.story')].map((link, i) => {
  const direction = i === 1 ? -1 : 1;
  // Different travel times and starting positions keep the arcs out of step.
  const [duration, phase, sweep, entry] = [
    [24300, .64, 10, .18],
    [18600, .46, 13, .23],
    [13700, .31, 17, .26],
  ][i];
  const motion = link.querySelector('.turn').animate(
    [-173,-sweep,sweep,173].map((angle,j) => ({
      transform: 'rotate(' + (direction * angle) + 'deg)',
      offset: [0,entry,1-entry,1][j], easing: ['ease-out','linear','ease-in','linear'][j]
    })), {duration});
  motion.pause();
  motion.currentTime = duration * phase;
  const ring = {link, motion, duration, items:[], index:0, topic:['Cyber','Outages','Emergencies'][i]};
  motion.onfinish = () => {
    if (ring.latestNext) ring.index = -1;
    ring.latestNext = false;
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
let reading;
function hintFor(ring, touch=false) {
  const row = ring.items[ring.index];
  if (!row) return;
  reading = ring;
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
  reading = undefined;
  hint.hidden = true;
  touchHint = false;
  applyWatch();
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
    link.removeAttribute('aria-label');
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
  const stopped = paused || document.hidden || archive.open;
  for (const ring of rings) {
    const {motion,duration,items} = ring;
    if (stopped || reading === ring || items.length < 2) {
      motion.pause();
      if (paused || items.length === 1) motion.currentTime = duration/2;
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

const interval = 5 * 60 * 1000;
const freshness = document.querySelector('#freshness');
let lastCheck = 0;
let unavailable = [];
let pending = false;
let liveFailed = false;

function applyWatch() {
  if (!pending || reading || archive.open) return;
  pending = false;
  const cutoff = new Date(Date.now() - 14*86400000).toISOString().slice(0,10);
  for (const ring of rings) {
    const labels = new Set();
    const current = ring.link.getAttribute('href');
    const unique = stories.filter(row => row.group === ring.topic && row.day >= cutoff &&
      !labels.has(row.short) && labels.add(row.short));
    // Keep the latest story first, with room for deeper reporting.
    const featured = unique.filter(row=>row.curated).slice(0,5);
    const changed = ring.items[0]?.url !== unique[0]?.url;
    ring.items = [...new Set([...unique.slice(0,1), ...featured, ...unique])].slice(0,10);
    ring.index = Math.max(0,ring.items.findIndex(row=>row.url===current));
    ring.latestNext = ring.index !== 0 && (changed || ring.latestNext);
    show(ring,0);
  }
  controls.hidden = false;
  renderArchive();
  syncRotation();
}

async function loadWatch(url) {
  const live = url === '/api/watch';
  try {
    const response = await fetch(url, {signal: AbortSignal.timeout(15000)});
    if (!response.ok) throw Error();
    const data = await response.json();
    const checked = Date.parse(data.checked);
    if (!Number.isFinite(checked) || !Array.isArray(data.unavailable)) throw Error();
    if (checked >= lastCheck) {
      // Keep previously seen links searchable when a later feed omits them.
      const byURL = new Map(stories.map(row => [row.url, row]));
      for (const row of data.stories) {
        if (/^https:\/\//.test(row.url)) byURL.set(row.url, row);
      }
      stories = [...byURL.values()].sort((a,b) =>
        b.day.localeCompare(a.day) || (b.published || '').localeCompare(a.published || ''));
      lastCheck = checked;
      unavailable = data.unavailable;
    }
    if (live) liveFailed = checked < lastCheck || Boolean(data.fallback);
  } catch {
    if (live) liveFailed = true;
  }
  if (!lastCheck) {
    freshness.textContent = 'Updates unavailable. Please try again later.';
    return;
  }
  freshness.textContent = 'Last check · ' + new Date(lastCheck).toLocaleString() +
    (liveFailed || Date.now() - lastCheck > 3600000 ? ' · Updates delayed' : '') +
    (unavailable.length ? ' · Unavailable: ' + unavailable.join(', ') : '');
  pending = true;
  applyWatch();
}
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
