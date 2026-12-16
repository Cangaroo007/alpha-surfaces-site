/* Showroom opening hours: live "open now" status, weekly hours, holiday
 * closures and Google structured data, all driven by /data/showrooms.json.
 *
 * Mount points (any page):
 *   <span data-showroom-status="sunshine-coast"></span>  live chip (footer)
 *   <span data-showroom-hours="sunshine-coast"></span>   compact weekly hours
 *   <div  data-showroom-card="sunshine-coast"></div>     full interactive card (/visit)
 *
 * Every time is computed in Queensland time (UTC+10, no daylight saving), so a
 * visitor in Sydney or overseas still sees the showroom's real status.
 * Updates itself every minute. Safe to load more than once.
 */
(function () {
  'use strict';
  if (window.AlphaShowrooms) { window.AlphaShowrooms.refresh(); return; }

  var DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
  var WEEK = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
  var DAY_SHORT = { mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat', sun: 'Sun' };
  var DAY_LONG = { mon: 'Monday', tue: 'Tuesday', wed: 'Wednesday', thu: 'Thursday', fri: 'Friday', sat: 'Saturday', sun: 'Sunday' };
  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  var QLD_OFFSET_MS = 10 * 3600 * 1000;
  var SOON_MINUTES = 60;
  var data = null;
  var selectedDay = {};

  function esc(v) {
    return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  /* "Now" in Queensland, as a Date whose UTC fields read as QLD wall-clock. */
  function qldNow() { return new Date(Date.now() + QLD_OFFSET_MS); }
  function addDays(d, n) { return new Date(d.getTime() + n * 86400000); }
  function ymd(d) {
    return d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0') + '-' + String(d.getUTCDate()).padStart(2, '0');
  }
  function dayKey(d) { return DAYS[d.getUTCDay()]; }
  function mins(hhmm) { var p = hhmm.split(':'); return (+p[0]) * 60 + (+p[1]); }
  function nowMins(d) { return d.getUTCHours() * 60 + d.getUTCMinutes(); }

  function fmtTime(hhmm) {
    var m = mins(hhmm), h = Math.floor(m / 60), mm = m % 60;
    var suffix = h >= 12 ? 'pm' : 'am';
    var h12 = h % 12 === 0 ? 12 : h % 12;
    return h12 + (mm ? ':' + String(mm).padStart(2, '0') : '') + suffix;
  }
  function fmtRange(r) { return fmtTime(r[0]) + '–' + fmtTime(r[1]); }
  function fmtDate(d) { return DAY_SHORT[dayKey(d)] + ' ' + d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()]; }
  function fmtDuration(m) {
    if (m < 60) return m + ' min';
    var h = Math.floor(m / 60), r = m % 60;
    return h + ' hr' + (r ? ' ' + r + ' min' : '');
  }

  function closureFor(room, d) {
    var key = ymd(d);
    var list = room.closures || [];
    for (var i = 0; i < list.length; i++) {
      if (key >= list[i].from && key <= list[i].to) return list[i];
    }
    return null;
  }
  function isAppt(room, d) { return (room.byAppointment || []).indexOf(dayKey(d)) >= 0; }

  /* What a given calendar day looks like for a showroom. */
  function specialFor(room, d) {
    var key = ymd(d), list = room.special || [];
    for (var i = 0; i < list.length; i++) if (list[i].date === key) return list[i];
    return null;
  }

  function dayInfo(room, d) {
    var sp = specialFor(room, d);
    if (sp) {
      if (sp.hours) return { kind: 'open', hours: sp.hours, label: fmtRange(sp.hours), note: sp.label || '' };
      return { kind: 'holiday', label: sp.label || 'Closed', closure: sp };
    }
    var closure = closureFor(room, d);
    if (closure) return { kind: 'holiday', label: closure.label || 'Closed', closure: closure };
    var hrs = room.hours[dayKey(d)];
    if (hrs) return { kind: 'open', hours: hrs, label: fmtRange(hrs) };
    if (isAppt(room, d)) return { kind: 'appointment', label: 'By appointment' };
    return { kind: 'closed', label: 'Closed' };
  }

  /* Next time the doors open, strictly after `now` (searching up to 60 days). */
  function nextOpening(room, now) {
    for (var i = 0; i <= 60; i++) {
      var d = addDays(now, i);
      var info = dayInfo(room, d);
      if (info.kind !== 'open') continue;
      if (i === 0 && nowMins(now) >= mins(info.hours[0])) continue;
      return { date: d, offset: i, hours: info.hours };
    }
    return null;
  }

  function whenText(next) {
    if (!next) return '';
    var t = fmtTime(next.hours[0]);
    if (next.offset === 0) return 'today at ' + t;
    if (next.offset === 1) return 'tomorrow at ' + t;
    if (next.offset < 7) return DAY_LONG[dayKey(next.date)] + ' at ' + t;
    return fmtDate(next.date) + ' at ' + t;
  }

  /* The live status. state: open | soon | closed | holiday | appointment */
  function status(room, now) {
    now = now || qldNow();
    var today = dayInfo(room, now);
    var n = nowMins(now);
    var next;
    if (today.kind === 'open' && n >= mins(today.hours[0]) && n < mins(today.hours[1])) {
      var left = mins(today.hours[1]) - n;
      if (left <= SOON_MINUTES) {
        return { state: 'soon', title: 'Closing soon', detail: 'Closes in ' + fmtDuration(left) + ' (' + fmtTime(today.hours[1]) + ')', short: 'Closes ' + fmtTime(today.hours[1]) };
      }
      return { state: 'open', title: 'Open now', detail: 'Until ' + fmtTime(today.hours[1]) + ' today', short: 'Open until ' + fmtTime(today.hours[1]) };
    }
    next = nextOpening(room, now);
    if (today.kind === 'holiday') {
      return { state: 'holiday', title: today.label, detail: next ? 'Back ' + whenText(next) : '', short: next ? 'Reopens ' + fmtDate(next.date) : today.label };
    }
    if (today.kind === 'appointment') {
      return { state: 'appointment', title: 'By appointment today', detail: next ? 'Open to walk-ins ' + whenText(next) : '', short: 'By appointment today' };
    }
    return { state: 'closed', title: 'Closed now', detail: next ? 'Opens ' + whenText(next) : '', short: next ? 'Opens ' + whenText(next) : 'Closed' };
  }

  /* "Mon–Thu 8am–4pm · Fri 8am–3pm · Sat–Sun closed" */
  function weekSummary(room, sep) {
    var groups = [];
    WEEK.forEach(function (k) {
      var h = room.hours[k];
      var label = h ? fmtRange(h) : ((room.byAppointment || []).indexOf(k) >= 0 ? 'by appointment' : 'closed');
      var last = groups[groups.length - 1];
      if (last && last.label === label) last.days.push(k);
      else groups.push({ label: label, days: [k] });
    });
    return groups.map(function (g) {
      var span = g.days.length === 1 ? DAY_SHORT[g.days[0]]
        : DAY_SHORT[g.days[0]] + '–' + DAY_SHORT[g.days[g.days.length - 1]];
      return span + ' ' + g.label;
    }).join(sep || ' · ');
  }

  function upcomingClosure(room, now) {
    var key = ymd(now);
    var list = (room.closures || []).filter(function (c) { return c.to >= key; });
    list.sort(function (a, b) { return a.from < b.from ? -1 : 1; });
    return list[0] || null;
  }
  function parseYmd(s) { var p = s.split('-'); return new Date(Date.UTC(+p[0], +p[1] - 1, +p[2])); }

  /* ── Renderers ─────────────────────────────────────────────── */

  function chipHtml(st) {
    return '<span class="sh-chip sh-' + st.state + '"><span class="sh-dot" aria-hidden="true"></span>' + esc(st.short) + '</span>';
  }

  function timelineHtml(room, now) {
    var info = dayInfo(room, now);
    var START = 6 * 60, END = 19 * 60, span = END - START;
    var pct = function (m) { return Math.max(0, Math.min(100, ((m - START) / span) * 100)); };
    var n = nowMins(now);
    var block = '';
    if (info.kind === 'open') {
      var a = pct(mins(info.hours[0])), b = pct(mins(info.hours[1]));
      block = '<span class="sh-tl-open" style="left:' + a + '%;width:' + (b - a) + '%"></span>';
    }
    var marker = (n >= START && n <= END)
      ? '<span class="sh-tl-now" style="left:' + pct(n) + '%"><em>Now ' + esc(fmtTime(String(Math.floor(n / 60)).padStart(2, '0') + ':' + String(n % 60).padStart(2, '0'))) + '</em></span>'
      : '';
    return '<div class="sh-tl" aria-hidden="true"><div class="sh-tl-track">' + block + marker + '</div>' +
      '<div class="sh-tl-scale"><span>6am</span><span>9am</span><span>12pm</span><span>3pm</span><span>6pm</span></div></div>';
  }

  function weekTableHtml(room, now) {
    var todayKey = dayKey(now);
    // Show the coming 7 days from Monday of this week, so holiday rows are real dates.
    var offset = (now.getUTCDay() + 6) % 7;
    var monday = addDays(now, -offset);
    return '<ul class="sh-week">' + WEEK.map(function (k, i) {
      var d = addDays(monday, i);
      var info = dayInfo(room, d);
      var isToday = k === todayKey;
      return '<li class="' + (isToday ? 'is-today ' : '') + 'sh-k-' + info.kind + '"><span>' + DAY_LONG[k] +
        (isToday ? ' <b>Today</b>' : '') + '</span><span>' + esc(info.label) + (info.note ? '<small class="sh-note">' + esc(info.note) + '</small>' : '') + '</span></li>';
    }).join('') + '</ul>';
  }

  function plannerHtml(room, now) {
    var sel = selectedDay[room.id] || 0;
    var chips = '';
    for (var i = 0; i < 14; i++) {
      var d = addDays(now, i);
      var info = dayInfo(room, d);
      chips += '<button type="button" class="sh-pday sh-k-' + info.kind + (i === sel ? ' is-sel' : '') + '" data-room="' + esc(room.id) + '" data-offset="' + i + '" aria-pressed="' + (i === sel) + '">' +
        '<span class="sh-pday-dow">' + (i === 0 ? 'Today' : i === 1 ? 'Tmrw' : DAY_SHORT[dayKey(d)]) + '</span>' +
        '<span class="sh-pday-num">' + d.getUTCDate() + '</span>' +
        '<span class="sh-pday-dot" aria-hidden="true"></span></button>';
    }
    var sd = addDays(now, sel);
    var si = dayInfo(room, sd);
    var answer;
    if (si.kind === 'open') answer = 'Open ' + fmtRange(si.hours) + (si.note ? ' (' + si.note.charAt(0).toLowerCase() + si.note.slice(1) + ')' : '') + '. Come by any time in those hours.';
    else if (si.kind === 'appointment') answer = 'Open by appointment. Give us a call first and we’ll be there.';
    else {
      var nx = nextOpening(room, new Date(Date.UTC(sd.getUTCFullYear(), sd.getUTCMonth(), sd.getUTCDate(), 23, 59)));
      answer = (si.kind === 'holiday' ? si.label + '.' : 'Closed that day.') + (nx ? ' Next open ' + fmtDate(nx.date) + ', ' + fmtRange(nx.hours) + '.' : '');
    }
    return '<div class="sh-plan"><p class="sh-label">Plan your visit</p>' +
      '<div class="sh-pdays" role="group" aria-label="Pick a day">' + chips + '</div>' +
      '<p class="sh-answer sh-k-' + si.kind + '"><strong>' + esc(DAY_LONG[dayKey(sd)] + ' ' + sd.getUTCDate() + ' ' + MONTHS[sd.getUTCMonth()]) + ':</strong> ' + esc(answer) + '</p></div>';
  }

  function cardHtml(room, now) {
    var st = status(room, now);
    var closure = upcomingClosure(room, now);
    var notice = '';
    if (closure && st.state !== 'holiday') {
      var from = parseYmd(closure.from), to = parseYmd(closure.to);
      var back = nextOpening(room, new Date(Date.UTC(to.getUTCFullYear(), to.getUTCMonth(), to.getUTCDate(), 23, 59)));
      notice = '<p class="sh-notice">' + esc(closure.label) + ' from ' + esc(fmtDate(from)) +
        (back ? ', back ' + esc(fmtDate(back.date)) : ' to ' + esc(fmtDate(to))) + '.</p>';
    }
    var addr = room.street + ', ' + room.locality + ' ' + room.region + ' ' + room.postcode;
    var actions = '<div class="sh-actions">' +
      '<a class="sh-btn sh-btn-primary" href="' + esc(room.maps) + '" target="_blank" rel="noopener" data-track="directions">Get directions</a>' +
      (room.phone ? '<a class="sh-btn" href="tel:' + esc(room.phone.replace(/\s/g, '')) + '" data-track="call">Call ' + esc(room.phone) + '</a>'
        : '<a class="sh-btn" href="tel:1300257420" data-track="call">Call 1300 257 420</a>') +
      '</div>';
    return '<div class="sh-card-head">' +
        '<p class="sh-eyebrow">' + esc(room.short) + (room.venue ? ' · ' + esc(room.venue) : '') + '</p>' +
        '<h2 class="sh-name">' + esc(room.name) + '</h2>' +
        '<p class="sh-addr">' + esc(addr) + '</p>' +
      '</div>' +
      '<div class="sh-live sh-' + st.state + '" aria-live="polite">' +
        '<span class="sh-dot" aria-hidden="true"></span>' +
        '<div><p class="sh-live-title">' + esc(st.title) + '</p><p class="sh-live-detail">' + esc(st.detail) + '</p></div>' +
      '</div>' +
      timelineHtml(room, now) +
      notice +
      '<p class="sh-label">Opening hours</p>' + weekTableHtml(room, now) +
      plannerHtml(room, now) +
      (room.blurb ? '<p class="sh-blurb">' + esc(room.blurb) + '</p>' : '') +
      actions;
  }

  function structuredData() {
    if (!data || document.getElementById('alpha-showrooms-ld')) return;
    var dayMap = { mon: 'Monday', tue: 'Tuesday', wed: 'Wednesday', thu: 'Thursday', fri: 'Friday', sat: 'Saturday', sun: 'Sunday' };
    var graph = data.showrooms.map(function (r) {
      var specs = [];
      WEEK.forEach(function (k) {
        if (r.hours[k]) specs.push({ '@type': 'OpeningHoursSpecification', dayOfWeek: dayMap[k], opens: r.hours[k][0], closes: r.hours[k][1] });
      });
      (r.special || []).forEach(function (s) {
        specs.push(s.hours
          ? { '@type': 'OpeningHoursSpecification', validFrom: s.date, validThrough: s.date, opens: s.hours[0], closes: s.hours[1] }
          : { '@type': 'OpeningHoursSpecification', validFrom: s.date, validThrough: s.date, opens: '00:00', closes: '00:00' });
      });
      (r.closures || []).forEach(function (c) {
        specs.push({ '@type': 'OpeningHoursSpecification', validFrom: c.from, validThrough: c.to, opens: '00:00', closes: '00:00' });
      });
      var o = {
        '@type': 'HomeGoodsStore',
        '@id': 'https://alphasurfaces.com.au/visit#' + r.id,
        name: 'Alpha Surfaces ' + r.name,
        url: 'https://alphasurfaces.com.au/visit',
        address: { '@type': 'PostalAddress', streetAddress: r.street, addressLocality: r.locality, addressRegion: r.region, postalCode: r.postcode, addressCountry: 'AU' },
        openingHoursSpecification: specs,
        parentOrganization: { '@type': 'Organization', name: 'Alpha Surfaces', url: 'https://alphasurfaces.com.au/' }
      };
      if (r.phone) o.telephone = '+61' + r.phone.replace(/\s/g, '').replace(/^0/, '');
      return o;
    });
    var s = document.createElement('script');
    s.type = 'application/ld+json';
    s.id = 'alpha-showrooms-ld';
    s.textContent = JSON.stringify({ '@context': 'https://schema.org', '@graph': graph });
    document.head.appendChild(s);
  }

  function byId(id) {
    for (var i = 0; i < data.showrooms.length; i++) if (data.showrooms[i].id === id) return data.showrooms[i];
    return null;
  }

  function render() {
    if (!data) return;
    var now = qldNow();
    document.querySelectorAll('[data-showroom-status]').forEach(function (el) {
      var r = byId(el.getAttribute('data-showroom-status'));
      if (r) el.innerHTML = chipHtml(status(r, now));
    });
    document.querySelectorAll('[data-showroom-hours]').forEach(function (el) {
      var r = byId(el.getAttribute('data-showroom-hours'));
      if (r) el.textContent = weekSummary(r, el.getAttribute('data-sep') || ' · ');
    });
    document.querySelectorAll('[data-showroom-card]').forEach(function (el) {
      var r = byId(el.getAttribute('data-showroom-card'));
      if (r) el.innerHTML = cardHtml(r, now);
    });
  }

  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('.sh-pday');
    if (b) {
      selectedDay[b.getAttribute('data-room')] = +b.getAttribute('data-offset');
      render();
      return;
    }
    var t = e.target.closest && e.target.closest('[data-track]');
    if (t && typeof window.gtag === 'function') {
      var card = t.closest('[data-showroom-card]');
      try { window.gtag('event', 'showroom_' + t.getAttribute('data-track'), { showroom: card ? card.getAttribute('data-showroom-card') : '' }); } catch (err) {}
    }
  });

  function injectStyles() {
    if (document.getElementById('sh-styles')) return;
    var css =
      '.sh-chip{display:inline-flex;align-items:center;gap:6px;font-family:Degular,sans-serif;font-size:12px;font-weight:500;line-height:1;padding:5px 9px;border-radius:999px;background:rgba(86,77,34,.08);color:#3b3517;white-space:nowrap;margin-top:4px}' +
      '.sh-dot{width:8px;height:8px;border-radius:50%;background:#9a9a9a;flex-shrink:0;position:relative}' +
      '.sh-open .sh-dot{background:#3f8f4f}.sh-open .sh-dot::after{content:"";position:absolute;inset:-4px;border-radius:50%;border:2px solid #3f8f4f;opacity:0;animation:shpulse 2s ease-out infinite}' +
      '.sh-soon .sh-dot{background:#d08a1a}.sh-holiday .sh-dot{background:#b5523b}.sh-appointment .sh-dot{background:#564d22}' +
      '.sh-chip.sh-open{background:rgba(63,143,79,.10);color:#24572f}.sh-chip.sh-soon{background:rgba(208,138,26,.12);color:#7a4f0c}.sh-chip.sh-holiday{background:rgba(181,82,59,.10);color:#7c3524}' +
      '@keyframes shpulse{0%{transform:scale(.6);opacity:.7}100%{transform:scale(1.6);opacity:0}}' +
      '@media (prefers-reduced-motion:reduce){.sh-open .sh-dot::after{animation:none}}' +
      '.footer-col .sh-hours-line{font-size:12px;opacity:.75}';
    var s = document.createElement('style');
    s.id = 'sh-styles';
    s.textContent = css;
    document.head.appendChild(s);
  }

  function load() {
    injectStyles();
    fetch('/data/showrooms.json', { cache: 'no-cache' })
      .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
      .then(function (d) { data = d; render(); structuredData(); })
      .catch(function () { /* leave the static text in place */ });
  }

  window.AlphaShowrooms = { refresh: render, status: function (id) { return data && byId(id) ? status(byId(id)) : null; }, weekSummary: function (id) { return data && byId(id) ? weekSummary(byId(id)) : ''; } };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', load);
  else load();
  setInterval(render, 60000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) render(); });
})();
