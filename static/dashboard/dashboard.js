
(() => {
  'use strict';
  const $ = (s, r=document) => r.querySelector(s);
  const $$ = (s, r=document) => Array.from(r.querySelectorAll(s));
  const state = {
    page: 'overview',
    overview: null,
    analytics: null,
    sources: null,
    history: {page:1, pageSize:15, total:0, items:[]},
    events: {page:1, pageSize:25, total:0, items:[]},
    notifications: loadJSON('niyama.notifications', []),
    unread: 0,
    seenEventIds: new Set(loadJSON('niyama.seenEventIds', [])),
    lastEventId: localStorage.getItem('niyama.lastEventId') || '',
    alertsThisSession: 0,
    stream: {connected:false, lastEventAt:null},
    settings: loadJSON('niyama.settings', {popups:true,sound:false,showBenign:false,autoRefresh:true,defaultWindow:'24h'}),
    health: null,
    sse: null,
    refreshTimer: null,
  };

  function loadJSON(key, fallback) { try { const v = JSON.parse(localStorage.getItem(key)); return v ?? fallback; } catch { return fallback; } }
  function saveJSON(key, value) { localStorage.setItem(key, JSON.stringify(value)); }
  function saveSettings(){ saveJSON('niyama.settings', state.settings); }
  function saveNotifs(){ saveJSON('niyama.notifications', state.notifications.slice(0,100)); saveJSON('niyama.seenEventIds', Array.from(state.seenEventIds).slice(-500)); localStorage.setItem('niyama.lastEventId', state.lastEventId || ''); }

  function escapeHtml(v){ return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
  function fmtTime(ts){ if(!ts) return '?'; const d=new Date(ts); if(isNaN(d)) return String(ts); return d.toLocaleString([], {year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}); }
  function shortTime(ts){ if(!ts) return '?'; const d=new Date(ts); if(isNaN(d)) return '?'; return d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'}); }
  function pct(v){ return `${Math.round((Number(v)||0)*100)}%`; }
  function isMalicious(t){ return (t||'').toUpperCase() !== 'BENIGN'; }
  function severityOf(ev){ if(!isMalicious(ev.attack_type)) return 'ok'; return (Number(ev.confidence)||0) >= 0.9 ? 'critical' : 'warn'; }
  function badgeClass(type){ const t=(type||'').toUpperCase(); if(t==='BENIGN') return 'green'; if(t==='SQL_INJECTION') return 'red'; if(t==='XSS') return 'orange'; return 'blue'; }

  function setText(id, v){ const el=document.getElementById(id); if(el) el.textContent=v; }
  function showToastEl(html, kind='danger', timeout=7000){
    const wrap = $('#toastWrap');
    const el = document.createElement('div');
    el.className = `toast ${kind==='warn'?'warn':''}`;
    el.innerHTML = html;
    wrap.appendChild(el);
    el.querySelector('[data-toast-close]')?.addEventListener('click', ()=>dismiss(el));
    if(timeout>0) setTimeout(()=>dismiss(el), timeout);
    function dismiss(node){ if(!node || node.classList.contains('hide')) return; node.classList.add('hide'); setTimeout(()=>node.remove(), 220); }
  }

  function api(path){ return fetch(path, {headers:{'Accept':'application/json'}}).then(async r=>{ const data=await r.json().catch(()=>({})); if(!r.ok) throw Object.assign(new Error(data.error||'Request failed'), {status:r.status,data}); return data; }); }

  // Navigation
  function goPage(page){
    state.page = page;
    $$('.nav-item[data-page]').forEach(b=>b.classList.toggle('active', b.dataset.page===page));
    $$('.page').forEach(p=>p.classList.toggle('active', p.id===`page-${page}`));
    const titles = {overview:'Overview',live:'Live Monitoring',events:'Attack Events',analytics:'Attack Analytics',sources:'Attack Sources',history:'Classification History',health:'System Health',settings:'Settings'};
    setText('pageTitle', titles[page] || 'Overview');
    $('#sidebar').classList.remove('mobile-open');
    if(page==='events') loadEvents();
    if(page==='analytics') loadAnalytics();
    if(page==='sources') loadSources();
    if(page==='history') loadHistory();
    if(page==='health') loadHealth();
    if(page==='overview') loadOverview();
  }

  function initNav(){
    $$('.nav-item[data-page]').forEach(btn=>btn.addEventListener('click', ()=>goPage(btn.dataset.page)));
    $$('[data-goto]').forEach(btn=>btn.addEventListener('click', ()=>goPage(btn.dataset.goto)));
    $('#sidebarToggle').addEventListener('click', ()=>$('#app').classList.toggle('sidebar-collapsed'));
    $('#mobileMenu').addEventListener('click', ()=>$('#sidebar').classList.toggle('mobile-open'));
  }

  // Clock / status
  function tickClock(){ const d=new Date(); setText('clock', d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'})); setText('clockDate', d.toLocaleDateString([], {weekday:'short', month:'short', day:'2-digit', year:'numeric'})); }
  function setPill(id, ok, text){ const el=$(id); if(!el) return; el.classList.toggle('ok', !!ok); el.classList.toggle('bad', ok===false); el.classList.toggle('warn', ok==null); el.querySelector('.pill-value').textContent = text; }

  // Charts (canvas, no deps)
  function clearCanvas(canvas){ const ctx=canvas.getContext('2d'); const dpr=window.devicePixelRatio||1; const r=canvas.getBoundingClientRect(); const w=Math.max(280,r.width); const h=Math.max(220,r.height); canvas.width=Math.floor(w*dpr); canvas.height=Math.floor(h*dpr); ctx.setTransform(dpr,0,0,dpr,0,0); ctx.clearRect(0,0,w,h); return {ctx,w,h}; }
  function drawEmpty(canvas, msg='No data for selected period'){
    const {ctx,w,h}=clearCanvas(canvas); ctx.fillStyle='#7f91aa'; ctx.font='13px IBM Plex Sans, sans-serif'; ctx.textAlign='center'; ctx.fillText(msg, w/2, h/2);
  }
  function drawLineChart(canvas, labels, series, opts={}){
    if(!labels.length){ drawEmpty(canvas); return; }
    const {ctx,w,h}=clearCanvas(canvas); const pad={l:42,r:16,t:16,b:34}; const iw=w-pad.l-pad.r, ih=h-pad.t-pad.b;
    const maxY=Math.max(1, ...series.flatMap(s=>s.data), 4);
    ctx.strokeStyle='rgba(130,150,180,.12)'; ctx.lineWidth=1;
    for(let i=0;i<=4;i++){ const y=pad.t+ih - (ih*i/4); ctx.beginPath(); ctx.moveTo(pad.l,y); ctx.lineTo(w-pad.r,y); ctx.stroke(); ctx.fillStyle='#7f91aa'; ctx.font='11px IBM Plex Sans'; ctx.textAlign='right'; ctx.fillText(String(Math.round(maxY*i/4)), pad.l-8, y+4); }
    const xFor=i=> pad.l + (iw * (labels.length===1?0:i/(labels.length-1)));
    const yFor=v=> pad.t + ih - (ih * (v/maxY));
    labels.forEach((lab,i)=>{ const every=Math.ceil(labels.length/8); if(i%every!==0 && i!==labels.length-1) return; ctx.fillStyle='#7f91aa'; ctx.font='11px IBM Plex Sans'; ctx.textAlign='center'; ctx.fillText(lab, xFor(i), h-8); });
    series.forEach(s=>{
      ctx.beginPath(); s.data.forEach((v,i)=>{ const x=xFor(i), y=yFor(v); i?ctx.lineTo(x,y):ctx.moveTo(x,y); });
      ctx.strokeStyle=s.color; ctx.lineWidth=2.2; ctx.stroke();
      ctx.lineTo(xFor(labels.length-1), pad.t+ih); ctx.lineTo(xFor(0), pad.t+ih); ctx.closePath();
      const g=ctx.createLinearGradient(0,pad.t,0,pad.t+ih); g.addColorStop(0,s.color+'55'); g.addColorStop(1,s.color+'00'); ctx.fillStyle=g; ctx.fill();
    });
  }
  function drawBarChart(canvas, labels, values, colors){
    if(!labels.length){ drawEmpty(canvas); return; }
    const {ctx,w,h}=clearCanvas(canvas); const pad={l:42,r:16,t:16,b:50}; const iw=w-pad.l-pad.r, ih=h-pad.t-pad.b;
    const maxY=Math.max(1, ...values, 4);
    ctx.strokeStyle='rgba(130,150,180,.12)';
    for(let i=0;i<=4;i++){ const y=pad.t+ih - (ih*i/4); ctx.beginPath(); ctx.moveTo(pad.l,y); ctx.lineTo(w-pad.r,y); ctx.stroke(); ctx.fillStyle='#7f91aa'; ctx.font='11px IBM Plex Sans'; ctx.textAlign='right'; ctx.fillText(String(Math.round(maxY*i/4)), pad.l-8, y+4); }
    const gap = Math.max(8, iw*0.06/labels.length);
    const bw = Math.min(64, (iw - gap*(labels.length+1))/Math.max(1,labels.length));
    const totalW = labels.length*bw + (labels.length+1)*gap;
    let x = pad.l + Math.max(0,(iw-totalW)/2) + gap;
    labels.forEach((lab,i)=>{
      const v=values[i]||0; const bh=(v/maxY)*ih; const y=pad.t+ih-bh;
      ctx.fillStyle=colors[i%colors.length]; roundRect(ctx,x,y,bw,bh,5); ctx.fill();
      ctx.fillStyle='#8fa1ba'; ctx.font='11px IBM Plex Sans'; ctx.textAlign='center';
      const label = lab.length>12?lab.slice(0,11)+'?':lab; ctx.save(); ctx.translate(x+bw/2, h-10); ctx.rotate(labels.length>5?-0.45:0); ctx.fillText(label,0,0); ctx.restore();
      ctx.fillStyle='#d6e2f4'; ctx.fillText(String(v), x+bw/2, y-6);
      x += bw + gap;
    });
  }
  function drawHBarChart(canvas, labels, values, colors){
    if(!labels.length){ drawEmpty(canvas); return; }
    const {ctx,w,h}=clearCanvas(canvas); const pad={l:130,r:36,t:14,b:20}; const iw=w-pad.l-pad.r, ih=h-pad.t-pad.b;
    const maxV=Math.max(1,...values); const rowH=Math.min(34, ih/Math.max(labels.length,1)); const barH=Math.min(14, rowH*0.5);
    labels.forEach((lab,i)=>{ const y=pad.t + i*rowH + rowH/2; const v=values[i]||0; const bw=(v/maxV)*iw;
      ctx.fillStyle='#93a4be'; ctx.font='12px IBM Plex Sans'; ctx.textAlign='right'; ctx.textBaseline='middle';
      const label=lab.length>18?lab.slice(0,17)+'?':lab; ctx.fillText(label, pad.l-10, y);
      ctx.fillStyle='rgba(130,150,180,.10)'; roundRect(ctx,pad.l,y-barH/2,iw,barH,6); ctx.fill();
      ctx.fillStyle=colors[i%colors.length]; roundRect(ctx,pad.l,y-barH/2,Math.max(2,bw),barH,6); ctx.fill();
      ctx.fillStyle='#dce7f8'; ctx.textAlign='left'; ctx.fillText(String(v), pad.l+bw+8, y);
    });
  }
  function roundRect(ctx,x,y,w,h,r){ const rr=Math.min(r,w/2,h/2); ctx.beginPath(); ctx.moveTo(x+rr,y); ctx.arcTo(x+w,y,x+w,y+h,rr); ctx.arcTo(x+w,y+h,x,y+h,rr); ctx.arcTo(x,y+h,x,y,rr); ctx.arcTo(x,y,x+w,y,rr); ctx.closePath(); }

  const palette = {BENIGN:'#4ee59d', SQL_INJECTION:'#ff6b7a', XSS:'#ffb068', UNKNOWN:'#8a9bb5'};
  const seqColors = ['#ff6b7a','#4fd1ff','#ffb068','#9b8cff','#4ee59d','#7dd3fc','#f59ab2','#ffd166'];
  function colorFor(name, i){ return palette[(name||'').toUpperCase()] || seqColors[i % seqColors.length]; }

  function renderDonut(counts){
    const entries = Object.entries(counts||{}).filter(([,v])=>v>0).sort((a,b)=>b[1]-a[1]);
    const total = entries.reduce((s,[,v])=>s+v,0);
    setText('donutTotal', total);
    const donut = $('#attackDonut');
    if(!total){ donut.style.background='conic-gradient(#24324a 0 100%)'; $('#attackLegend').innerHTML='<div class="muted">No detections yet.</div>'; return; }
    let acc=0; const stops=entries.map(([k,v],i)=>{ const start=acc/total*100; acc+=v; const end=acc/total*100; return `${colorFor(k,i)} ${start}% ${end}%`; }).join(',');
    donut.style.background = `conic-gradient(${stops})`;
    $('#attackLegend').innerHTML = entries.map(([k,v],i)=>`<div class="legend-item"><span class="dot" style="background:${colorFor(k,i)}"></span><span class="name">${escapeHtml(k)}</span><span class="pct">${Math.round(v/total*100)}%</span><span class="val">${v}</span></div>`).join('');
  }

  // Data loading
  async function loadOverview(){
    try {
      const window = $('#overviewWindow').value || state.settings.defaultWindow || '24h';
      const data = await api(`/api/dashboard?window=${encodeURIComponent(window)}&limit=400`);
      state.overview = data;
      const sum = data.summary || {};
      const total = sum.total||0, mal=sum.malicious||0, benign=sum.benign||0;
      setText('kpiTotal', total);
      setText('kpiAttacks', mal);
      setText('kpiBenign', benign);
      setText('kpiSQLi', (data.attack_counts||{}).SQL_INJECTION || 0);
      setText('kpiXSS', (data.attack_counts||{}).XSS || 0);
      setText('kpiRate', total? pct(mal/total):'0%');
      setText('kpiAttackRate', total? pct(mal/total):'0%');
      setText('kpiCritical', sum.critical || 0);
      setText('kpiConfidence', pct(sum.average_confidence||0));
      setText('sidebarModel', `Model: ${data.model?.holdout_accuracy ? Math.round(data.model.holdout_accuracy*100)+'% acc' : 'loaded'}`);
      renderDonut(data.attack_counts||{});
      drawLineChart($('#timelineChart'), (data.hourly||[]).map(h=>h.hour), [
        {label:'Benign', color:'#4ee59d', data:(data.hourly||[]).map(h=>h.benign||0)},
        {label:'Malicious', color:'#ff6b7a', data:(data.hourly||[]).map(h=>h.malicious||0)},
      ]);
      const sub = Object.entries(data.subtype_counts||{}).sort((a,b)=>b[1]-a[1]).slice(0,8);
      drawHBarChart($('#subtypeChart'), sub.map(x=>x[0]), sub.map(x=>x[1]), sub.map((x,i)=>colorFor(x[0],i)));
      renderFeed($('#overviewFeed'), (data.records||[]).slice(0,8), true);
      syncLiveStats();
    } catch(e) {
      console.warn('overview load failed', e);
      $('#overviewFeed').innerHTML = `<div class="empty-state">Could not load dashboard data. ${escapeHtml(e.message||'')}</div>`;
    }
  }

  function renderFeed(container, records, compact=false){
    if(!records.length){ container.innerHTML = '<div class="empty-state">No detection events found for this view.</div>'; return; }
    container.innerHTML = records.map(ev=>{
      const sev=severityOf(ev); const mal=isMalicious(ev.attack_type);
      return `<div class="feed-item">
        <span class="feed-sev ${sev==='critical'?'critical':sev==='warn'?'warn':'ok'}"></span>
        <div class="feed-main">
          <div class="feed-top">
            <span class="badge ${badgeClass(ev.attack_type)}">${escapeHtml(ev.attack_type)}</span>
            <span class="badge ${mal?'purple':'green'}">${escapeHtml(ev.sub_attack_type||'?')}</span>
            <span class="feed-time">${escapeHtml(fmtTime(ev.timestamp))}</span>
          </div>
          <div class="feed-meta"><strong>${escapeHtml(ev.field_name||'unknown field')}</strong> ? ${escapeHtml(ev.source||'unknown')} ? confidence ${pct(ev.confidence)}</div>
          ${compact?`<div class="feed-payload" title="${escapeHtml(ev.payload||'')}">${escapeHtml(ev.payload||'')}</div>`:''}
        </div>
      </div>`;
    }).join('');
  }

  async function loadEvents(page=state.events.page){
    try{
      const p = new URLSearchParams();
      const q=$('#evSearch').value.trim(); if(q) p.set('q', q);
      const t=$('#evType').value; if(t) p.set('attack_type', t);
      const st=$('#evSubtype').value; if(st) p.set('sub_attack_type', st);
      const w=$('#evWindow').value;
      if(w==='custom'){
        const sv=$('#evStart').value; const ev=$('#evEnd').value;
        if(sv) p.set('start', new Date(sv).toISOString());
        if(ev) p.set('end', new Date(ev).toISOString());
      } else if(w) { p.set('window', w); }
      const sort=$('#evSort').value; p.set('sort', sort);
      const ps=$('#evPageSize').value; p.set('page_size', ps); p.set('page', page);
      const data = await api('/api/events?'+p.toString());
      state.events = {page:data.page, pageSize:data.page_size, total:data.total, total_pages:data.total_pages, items:data.items||[]};
      renderEventsTable();
      ensureSubtypeOptions(data.items||[]);
    }catch(e){
      $('#eventsTableBody').innerHTML = `<tr><td colspan="8" class="empty-cell">Failed to load events: ${escapeHtml(e.message)}</td></tr>`;
    }
  }
  function ensureSubtypeOptions(items){
    const sel=$('#evSubtype'); const existing=new Set([...sel.options].map(o=>o.value));
    (state.overview?.subtype_counts ? Object.keys(state.overview.subtype_counts) : items.map(i=>i.sub_attack_type)).forEach(v=>{ if(v && !existing.has(v)){ const o=document.createElement('option'); o.value=v; o.textContent=v; sel.appendChild(o); existing.add(v); }});
  }
  function renderEventsTable(){
    const body=$('#eventsTableBody'); const items=state.events.items||[];
    if(!items.length){ body.innerHTML='<tr><td colspan="8" class="empty-cell">No events match the selected filters.</td></tr>'; }
    else {
      body.innerHTML = items.map(ev=>`<tr>
        <td class="mono">${escapeHtml(fmtTime(ev.timestamp))}</td>
        <td>${escapeHtml(ev.source||'?')}</td>
        <td><span class="badge blue">${escapeHtml(ev.http_method||'?')}</span></td>
        <td class="mono" title="${escapeHtml(ev.endpoint||ev.field_name||'')}">${escapeHtml(ev.field_name||ev.endpoint||'?')}</td>
        <td><span class="badge ${badgeClass(ev.attack_type)}">${escapeHtml(ev.attack_type)}</span></td>
        <td><span class="badge purple">${escapeHtml(ev.sub_attack_type||'?')}</span></td>
        <td><div class="conf-bar"><div class="conf-track"><div class="conf-fill" style="width:${Math.round((ev.confidence||0)*100)}%"></div></div><span class="conf-val">${pct(ev.confidence)}</span></div></td>
        <td><button class="btn-ghost small" data-view-event="${escapeHtml(ev.id)}">View</button></td>
      </tr>`).join('');
      body.querySelectorAll('[data-view-event]').forEach(b=>b.addEventListener('click', ()=>openEvent(b.dataset.viewEvent)));
    }
    const total=state.events.total||0; const page=state.events.page||1; const ps=state.events.pageSize||25;
    const start = total? (page-1)*ps+1 : 0; const end = Math.min(total, page*ps);
    setText('eventsSummary', `Showing ${start}-${end} of ${total} events`);
    setText('evPageInfo', `Page ${page} of ${state.events.total_pages||1}`);
  }

  async function openEvent(id){
    if(!id) return;
    try {
      const data = await api(`/api/events/${encodeURIComponent(id)}`);
      const ev=data.event || {};
      $('#modalSubtitle').textContent = `Event ${ev.id || ''}`;
      $('#modalBody').innerHTML = `
        <div class="detail-grid">
          <div class="detail-item"><div class="detail-label">Event ID</div><div class="detail-value mono">${escapeHtml(ev.id||'?')}</div></div>
          <div class="detail-item"><div class="detail-label">Timestamp</div><div class="detail-value">${escapeHtml(fmtTime(ev.timestamp))}</div></div>
          <div class="detail-item"><div class="detail-label">Attack type</div><div class="detail-value"><span class="badge ${badgeClass(ev.attack_type)}">${escapeHtml(ev.attack_type||'?')}</span></div></div>
          <div class="detail-item"><div class="detail-label">Subtype</div><div class="detail-value"><span class="badge purple">${escapeHtml(ev.sub_attack_type||'?')}</span></div></div>
          <div class="detail-item"><div class="detail-label">Confidence</div><div class="detail-value">${pct(ev.confidence)}</div></div>
          <div class="detail-item"><div class="detail-label">Detection result</div><div class="detail-value">${isMalicious(ev.attack_type)?'<span class="badge red">MALICIOUS</span>':'<span class="badge green">BENIGN</span>'}</div></div>
          <div class="detail-item"><div class="detail-label">Source</div><div class="detail-value mono">${escapeHtml(ev.source||'?')}</div></div>
          <div class="detail-item"><div class="detail-label">HTTP method</div><div class="detail-value">${escapeHtml(ev.http_method||'?')}</div></div>
          <div class="detail-item"><div class="detail-label">Endpoint / source</div><div class="detail-value mono">${escapeHtml(ev.endpoint||'?')}</div></div>
          <div class="detail-item"><div class="detail-label">Field name</div><div class="detail-value mono">${escapeHtml(ev.field_name||'?')}</div></div>
          <div class="detail-item detail-span"><div class="detail-label">Payload (stored value)</div><div class="detail-value mono">${escapeHtml(ev.payload||'')}</div></div>
        </div>`;
      $('#eventModal').classList.add('show');
    } catch(e) {
      showToastEl(`<div class="toast-head"><div class="toast-title">Unable to load event</div><button class="toast-close" data-toast-close>?</button></div><div class="toast-body">${escapeHtml(e.message)}</div>`, 'warn');
    }
  }

  // Analytics
  async function loadAnalytics(){
    try{
      const window = $('#analyticsWindow').value || '24h';
      const type = $('#analyticsType').value || '';
      const p = new URLSearchParams({window, limit:'1000'});
      if(type) p.set('attack_type', type);
      const data = await api('/api/dashboard?'+p.toString());
      state.analytics = data;
      const sum=data.summary||{};
      setText('anTotal', sum.total||0);
      setText('anMalicious', sum.malicious||0);
      const topType = Object.entries(data.attack_counts||{}).sort((a,b)=>b[1]-a[1])[0];
      const topSub = Object.entries(data.subtype_counts||{}).sort((a,b)=>b[1]-a[1])[0];
      setText('anTopType', topType ? topType[0] : '?');
      setText('anTopSubtype', topSub ? topSub[0] : '?');
      drawLineChart($('#anTrendChart'), (data.hourly||[]).map(h=>h.hour), [
        {label:'Benign', color:'#4ee59d', data:(data.hourly||[]).map(h=>h.benign||0)},
        {label:'Malicious', color:'#ff6b7a', data:(data.hourly||[]).map(h=>h.malicious||0)},
      ]);
      // confidence buckets
      const buckets = {'0-50%':0,'50-70%':0,'70-85%':0,'85-95%':0,'95-100%':0};
      (data.records||[]).forEach(r=>{ const c=Number(r.confidence)||0; if(c<0.5) buckets['0-50%']++; else if(c<0.7) buckets['50-70%']++; else if(c<0.85) buckets['70-85%']++; else if(c<0.95) buckets['85-95%']++; else buckets['95-100%']++; });
      drawBarChart($('#anConfidenceChart'), Object.keys(buckets), Object.values(buckets), ['#7dd3fc','#4fd1ff','#9b8cff','#ffb068','#ff6b7a']);
      const types = Object.entries(data.attack_counts||{}).sort((a,b)=>b[1]-a[1]);
      drawBarChart($('#anTypeChart'), types.map(x=>x[0]), types.map(x=>x[1]), types.map((x,i)=>colorFor(x[0],i)));
      const fields = Object.entries(data.field_counts||{}).sort((a,b)=>b[1]-a[1]).slice(0,8);
      drawHBarChart($('#anEndpointChart'), fields.map(x=>x[0]), fields.map(x=>x[1]), fields.map((_,i)=>seqColors[i%seqColors.length]));
    } catch(e){ console.warn('analytics failed', e); }
  }

  async function loadSources(){
    try{
      const window = $('#sourcesWindow').value || '24h';
      const data = await api(`/api/dashboard?window=${encodeURIComponent(window)}&limit=1000`);
      state.sources = data;
      const counts = data.source_counts||{};
      const entries = Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0,10);
      drawBarChart($('#sourceBarChart'), entries.map(x=>x[0]), entries.map(x=>x[1]), entries.map((_,i)=>seqColors[i%seqColors.length]));
      // source table detail from records
      const bySource = {};
      (data.records||[]).forEach(r=>{ const s=r.source||'unknown'; bySource[s]=bySource[s]||{source:s,total:0,malicious:0,benign:0}; bySource[s].total++; if(isMalicious(r.attack_type)) bySource[s].malicious++; else bySource[s].benign++; });
      const rows = Object.values(bySource).sort((a,b)=>b.total-a.total);
      const total = rows.reduce((s,r)=>s+r.total,0) || 1;
      $('#sourcesTableBody').innerHTML = rows.length ? rows.map(r=>`<tr><td class="mono">${escapeHtml(r.source)}</td><td>${r.total}</td><td><span class="badge red">${r.malicious}</span></td><td><span class="badge green">${r.benign}</span></td><td><div class="conf-bar"><div class="conf-track"><div class="conf-fill" style="width:${Math.round(r.total/total*100)}%"></div></div><span class="conf-val">${Math.round(r.total/total*100)}%</span></div></td></tr>`).join('') : '<tr><td colspan="5" class="empty-cell">No source data for this period.</td></tr>';
      const fields = Object.entries(data.field_counts||{}).sort((a,b)=>b[1]-a[1]).slice(0,10);
      drawHBarChart($('#sourceFieldChart'), fields.map(x=>x[0]), fields.map(x=>x[1]), fields.map((_,i)=>seqColors[(i+2)%seqColors.length]));
    } catch(e){ console.warn('sources failed', e); }
  }

  async function loadHistory(page=1){
    try{
      const window = $('#historyWindow').value || '';
      const type = $('#historyType').value || '';
      const p = new URLSearchParams({page:String(page), page_size:'20', sort:'newest'});
      if(window) p.set('window', window);
      if(type) p.set('attack_type', type);
      const data = await api('/api/events?'+p.toString());
      state.history = {page:data.page, total:data.total, total_pages:data.total_pages, pageSize:data.page_size, items:data.items||[]};
      const body=$('#historyTableBody');
      if(!data.items?.length) body.innerHTML='<tr><td colspan="7" class="empty-cell">No classification history found.</td></tr>';
      else body.innerHTML = data.items.map(ev=>`<tr>
        <td class="mono">${escapeHtml(fmtTime(ev.timestamp))}</td>
        <td>${escapeHtml(ev.source||'?')}</td>
        <td class="mono">${escapeHtml(ev.field_name||'?')}</td>
        <td><span class="badge ${badgeClass(ev.attack_type)}">${escapeHtml(ev.attack_type)}</span></td>
        <td><span class="badge purple">${escapeHtml(ev.sub_attack_type||'?')}</span></td>
        <td>${pct(ev.confidence)}</td>
        <td class="payload-cell" title="${escapeHtml(ev.payload||'')}">${escapeHtml(ev.payload||'')}</td>
      </tr>`).join('');
      const start=data.total? (data.page-1)*data.page_size+1:0; const end=Math.min(data.total, data.page*data.page_size);
      setText('historySummary', `Showing ${start}-${end} of ${data.total} records`);
      setText('histPageInfo', `Page ${data.page} of ${data.total_pages||1}`);
    } catch(e){ $('#historyTableBody').innerHTML=`<tr><td colspan="7" class="empty-cell">Failed to load history: ${escapeHtml(e.message)}</td></tr>`; }
  }

  async function loadHealth(){
    try{
      const data = await api('/api/health');
      state.health = data;
      const grid = $('#healthGrid');
      const comps = data.components||[];
      grid.innerHTML = comps.map(c=>`
        <div class="panel health-card">
          <div class="health-top"><div class="health-name">${escapeHtml(c.name)}</div><span class="health-badge ${c.ok?'ok':'bad'}">${c.ok?'OPERATIONAL':'ISSUE'}</span></div>
          <div class="health-meta">
            <div><strong>Status:</strong> ${c.ok?'Healthy':'Unavailable'}</div>
            <div><strong>Details:</strong> ${escapeHtml(c.details||'?')}</div>
            ${c.error?`<div><strong>Error:</strong> ${escapeHtml(c.error)}</div>`:''}
            ${c.total_events!==undefined?`<div><strong>Total events:</strong> ${escapeHtml(String(c.total_events))}</div>`:''}
            ${c.latest_event_at?`<div><strong>Last event:</strong> ${escapeHtml(fmtTime(c.latest_event_at))}</div>`:''}
            ${c.users!==undefined?`<div><strong>Users / Posts:</strong> ${escapeHtml(String(c.users))} / ${escapeHtml(String(c.posts))}</div>`:''}
            ${c.holdout_accuracy!==undefined?`<div><strong>Holdout accuracy:</strong> ${escapeHtml(pct(c.holdout_accuracy))}</div>`:''}
            ${c.classes!==undefined?`<div><strong>Classes:</strong> ${escapeHtml(String(c.classes))}</div>`:''}
            ${c.server_time?`<div><strong>Server time:</strong> ${escapeHtml(fmtTime(c.server_time))}</div>`:''}
          </div>
        </div>`).join('');
      setText('healthOverall', (data.status||'unknown').toUpperCase());
      const overall = $('#healthOverall'); overall.className='pill-tag ' + (data.status==='ok'?'':'danger-tag');
      $('#healthDetails').innerHTML = `
        <div class="stat-row"><span>Overall status</span><strong>${escapeHtml(data.status||'?')}</strong></div>
        <div class="stat-row"><span>Last checked</span><strong>${escapeHtml(fmtTime(data.checked_at))}</strong></div>
        <div class="stat-row"><span>Events processed (DB total)</span><strong>${escapeHtml(String(data.events_processed||0))}</strong></div>
      `;
      applyHealthToTopbar(data);
    } catch(e){
      $('#healthGrid').innerHTML = `<div class="panel"><div class="empty-state">Health check failed: ${escapeHtml(e.message)}</div></div>`;
      setPill('#pillFlask', false, 'Error');
      setPill('#pillMongo', false, 'Error');
    }
  }

  function applyHealthToTopbar(data){
    const comps=(data.components||[]);
    const byName = (n)=>comps.find(c=>c.name===n)||{};
    const flask=byName('Flask application'); const mongo=byName('MongoDB'); const stream=byName('Real-time event stream');
    setPill('#pillFlask', flask.ok!==false, flask.ok===false?'Error':'Running');
    setPill('#pillMongo', !!mongo.ok, mongo.ok?'Connected':'Offline');
    // stream pill updated by SSE state too; prefer SSE live state
    if(!state.stream.connected) setPill('#pillStream', mongo.ok?null:false, mongo.ok?'Connecting':'Unavailable');
  }

  function syncLiveStats(){
    const sum = state.overview?.summary || {};
    setText('liveStatTotal', sum.total ?? '0');
    setText('liveStatMalicious', sum.malicious ?? '0');
    setText('liveStatAlerts', state.alertsThisSession);
    setText('liveStatLast', state.stream.lastEventAt ? fmtTime(state.stream.lastEventAt) : '?');
    setText('liveStatStream', state.stream.connected ? 'Connected' : 'Disconnected');
  }

  // Notifications / alerts
  function updateNotifBadge(){
    const unread = state.notifications.filter(n=>!n.read).length;
    state.unread = unread;
    const el = $('#notifCount');
    el.textContent = String(unread);
    el.classList.toggle('show', unread>0);
  }
  function addNotification(ev){
    if(!ev || !ev.id || state.seenEventIds.has(ev.id)) return false;
    state.seenEventIds.add(ev.id);
    state.lastEventId = ev.id;
    const item = {
      id: ev.id,
      attack_type: ev.attack_type,
      sub_attack_type: ev.sub_attack_type,
      confidence: ev.confidence,
      source: ev.source,
      field_name: ev.field_name,
      endpoint: ev.endpoint,
      http_method: ev.http_method,
      timestamp: ev.timestamp,
      payload: ev.payload || '',
      read: false,
    };
    state.notifications.unshift(item);
    state.notifications = state.notifications.slice(0,100);
    saveNotifs();
    renderNotifications();
    updateNotifBadge();
    return true;
  }
  function renderNotifications(){
    const filter = $('#notifFilter').value;
    const items = state.notifications.filter(n=>!filter || n.attack_type===filter);
    const list = $('#notifList');
    if(!items.length){ list.innerHTML = '<div class="empty-state compact">No notifications.</div>'; return; }
    list.innerHTML = items.map(n=>`
      <div class="notif-item ${n.read?'':'unread'}" data-notif-id="${escapeHtml(n.id)}">
        <div class="notif-top">
          <span class="badge ${badgeClass(n.attack_type)}">${escapeHtml(n.attack_type)}</span>
          <span class="notif-title">${escapeHtml(n.sub_attack_type||'')}</span>
          <span class="notif-time">${escapeHtml(shortTime(n.timestamp))}</span>
        </div>
        <div class="notif-meta">
          <div><strong>${pct(n.confidence)}</strong> confidence ? ${escapeHtml(n.http_method||'?')} ${escapeHtml(n.field_name||'')}</div>
          <div>${escapeHtml(n.source||'')} ? ${escapeHtml(fmtTime(n.timestamp))}</div>
        </div>
      </div>`).join('');
    list.querySelectorAll('[data-notif-id]').forEach(el=>el.addEventListener('click', ()=>{
      const id = el.dataset.notifId;
      const n = state.notifications.find(x=>x.id===id); if(n) n.read=true;
      saveNotifs(); renderNotifications(); updateNotifBadge(); openEvent(id);
    }));
  }

  function playAlertSound(){
    if(!state.settings.sound) return;
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const o = ctx.createOscillator(); const g = ctx.createGain();
      o.type='sine'; o.frequency.setValueAtTime(880, ctx.currentTime);
      g.gain.setValueAtTime(0.0001, ctx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.08, ctx.currentTime+0.02);
      g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime+0.35);
      o.connect(g); g.connect(ctx.destination); o.start(); o.stop(ctx.currentTime+0.36);
      o.onended = ()=>ctx.close();
    } catch(e) { /* ignore */ }
  }

  function showAttackAlert(ev){
    if(!state.settings.popups) return;
    if(!isMalicious(ev.attack_type)) return;
    const severity = severityOf(ev);
    const elHtml = `
      <div class="toast-head">
        <div class="toast-icon"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8"><path d="m10.29 3.86-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.71-3.14l-8-14a2 2 0 0 0-3.42 0ZM12 9v4M12 17h.01"/></svg></div>
        <div>
          <div class="toast-title">SECURITY ALERT ? MALICIOUS REQUEST DETECTED</div>
          <div class="toast-sub">${escapeHtml(ev.attack_type)} / ${escapeHtml(ev.sub_attack_type||'UNKNOWN')}</div>
        </div>
        <button class="toast-close" data-toast-close aria-label="Dismiss">?</button>
      </div>
      <div class="toast-body">
        <div class="toast-meta">
          <div><span>Confidence:</span> <strong>${pct(ev.confidence)}</strong></div>
          <div><span>Source:</span> <strong>${escapeHtml(ev.source||'unknown')}</strong></div>
          <div><span>Field:</span> <strong>${escapeHtml(ev.field_name||'?')}</strong></div>
          <div><span>Method:</span> <strong>${escapeHtml(ev.http_method||'?')}</strong></div>
        </div>
        <div style="margin-top:8px"><span style="color:#93a4be">Time:</span> ${escapeHtml(fmtTime(ev.timestamp))}</div>
        <div style="margin-top:6px;color:#93a4be">Payload:</div>
        <div class="feed-payload" style="white-space:normal;max-height:48px;overflow:hidden">${escapeHtml(ev.payload||'')}</div>
        <div class="toast-actions">
          <button class="btn-small primary" data-view-alert="${escapeHtml(ev.id)}">View details</button>
          <button class="btn-small" data-dismiss-alert>Dismiss</button>
        </div>
      </div>`;
    const wrap = $('#toastWrap');
    const node = document.createElement('div');
    node.className = `toast ${severity==='warn'?'warn':''}`;
    node.innerHTML = elHtml;
    wrap.appendChild(node);
    node.querySelector('[data-toast-close]')?.addEventListener('click', ()=>close(node));
    node.querySelector('[data-dismiss-alert]')?.addEventListener('click', ()=>close(node));
    node.querySelector('[data-view-alert]')?.addEventListener('click', ()=>{ openEvent(ev.id); close(node); });
    setTimeout(()=>close(node), 12000);
    function close(n){ if(!n.classList.contains('hide')){ n.classList.add('hide'); setTimeout(()=>n.remove(), 220);} }
  }

  function handleIncomingEvent(ev, fromStream){
    if(!ev || !ev.id) return;
    if(state.seenEventIds.has(ev.id)) return;
    const added = addNotification(ev);
    if(!added) return;

    if(isMalicious(ev.attack_type)){
      state.alertsThisSession += 1;
      showAttackAlert(ev);
      playAlertSound();
      prependLiveFeed(ev);
      prependOverviewFeed(ev);
      // Update counters optimistically
      if(state.overview?.summary){
        state.overview.summary.total = (state.overview.summary.total||0) + 1;
        state.overview.summary.malicious = (state.overview.summary.malicious||0) + 1;
        if((ev.confidence||0) >= 0.9) state.overview.summary.critical = (state.overview.summary.critical||0) + 1;
        state.overview.attack_counts = state.overview.attack_counts || {};
        state.overview.attack_counts[ev.attack_type] = (state.overview.attack_counts[ev.attack_type]||0)+1;
        state.overview.subtype_counts = state.overview.subtype_counts || {};
        state.overview.subtype_counts[ev.sub_attack_type] = (state.overview.subtype_counts[ev.sub_attack_type]||0)+1;
        state.overview.records = [ev, ...(state.overview.records||[])].slice(0,400);
        renderOverviewFromState();
      }
    } else if(state.settings.showBenign) {
      prependLiveFeed(ev);
      prependOverviewFeed(ev);
      if(state.overview?.summary){
        state.overview.summary.total = (state.overview.summary.total||0) + 1;
        state.overview.summary.benign = (state.overview.summary.benign||0) + 1;
        state.overview.attack_counts = state.overview.attack_counts || {};
        state.overview.attack_counts[ev.attack_type] = (state.overview.attack_counts[ev.attack_type]||0)+1;
        state.overview.records = [ev, ...(state.overview.records||[])].slice(0,400);
        renderOverviewFromState();
      }
    }

    state.stream.lastEventAt = ev.timestamp || new Date().toISOString();
    syncLiveStats();
    // Refresh table pages in background when relevant
    if(state.page==='events') loadEvents(1);
    if(state.page==='history') loadHistory(1);
  }

  function prependLiveFeed(ev){
    const cont = $('#liveFeed');
    const empty = cont.querySelector('.empty-state'); if(empty) empty.remove();
    const div = document.createElement('div');
    div.innerHTML = renderFeedItem(ev);
    cont.prepend(div.firstElementChild);
    while(cont.children.length > 80) cont.lastElementChild.remove();
    // update preview
    if(isMalicious(ev.attack_type)){
      $('#lastAlertPreview').innerHTML = `
        <div class="feed-top" style="margin-bottom:8px"><span class="badge ${badgeClass(ev.attack_type)}">${escapeHtml(ev.attack_type)}</span><span class="badge purple">${escapeHtml(ev.sub_attack_type||'')}</span></div>
        <div class="detail-value" style="font-size:13px;line-height:1.7">
          <div><span class="muted">Confidence:</span> <strong>${pct(ev.confidence)}</strong></div>
          <div><span class="muted">Source:</span> ${escapeHtml(ev.source||'?')}</div>
          <div><span class="muted">Field:</span> ${escapeHtml(ev.field_name||'?')}</div>
          <div><span class="muted">Time:</span> ${escapeHtml(fmtTime(ev.timestamp))}</div>
        </div>`;
    }
  }
  function prependOverviewFeed(ev){
    const cont = $('#overviewFeed');
    const empty = cont.querySelector('.empty-state'); if(empty) empty.remove();
    const d=document.createElement('div'); d.innerHTML=renderFeedItem(ev); cont.prepend(d.firstElementChild);
    while(cont.children.length > 8) cont.lastElementChild.remove();
  }
  function renderFeedItem(ev){
    const sev=severityOf(ev); const mal=isMalicious(ev.attack_type);
    return `<div class="feed-item">
        <span class="feed-sev ${sev==='critical'?'critical':sev==='warn'?'warn':'ok'}"></span>
        <div class="feed-main">
          <div class="feed-top">
            <span class="badge ${badgeClass(ev.attack_type)}">${escapeHtml(ev.attack_type)}</span>
            <span class="badge ${mal?'purple':'green'}">${escapeHtml(ev.sub_attack_type||'?')}</span>
            <span class="feed-time">${escapeHtml(fmtTime(ev.timestamp))}</span>
          </div>
          <div class="feed-meta"><strong>${escapeHtml(ev.field_name||'unknown field')}</strong> ? ${escapeHtml(ev.source||'unknown')} ? confidence ${pct(ev.confidence)}</div>
          <div class="feed-payload" title="${escapeHtml(ev.payload||'')}">${escapeHtml(ev.payload||'')}</div>
        </div>
      </div>`;
  }
  function renderOverviewFromState(){
    if(!state.overview) return;
    const sum=state.overview.summary||{}; const total=sum.total||0; const mal=sum.malicious||0;
    setText('kpiTotal', total); setText('kpiAttacks', mal); setText('kpiBenign', sum.benign||0);
    setText('kpiSQLi', (state.overview.attack_counts||{}).SQL_INJECTION||0); setText('kpiXSS', (state.overview.attack_counts||{}).XSS||0);
    setText('kpiRate', total? pct(mal/total):'0%'); setText('kpiAttackRate', total? pct(mal/total):'0%');
    setText('kpiCritical', sum.critical||0); setText('kpiConfidence', pct(sum.average_confidence||0));
    renderDonut(state.overview.attack_counts||{});
  }

  // SSE
  function connectSSE(){
    if(state.sse){ try{ state.sse.close(); }catch{} }
    const params = new URLSearchParams();
    params.set('malicious_only', state.settings.showBenign ? '0' : '1');
    if(state.lastEventId) params.set('since_id', state.lastEventId);
    const es = new EventSource('/api/stream?' + params.toString());
    state.sse = es;
    setText('liveStreamState', 'Connecting?');
    setPill('#pillStream', null, 'Connecting');

    es.addEventListener('ready', (e)=>{
      state.stream.connected = true;
      setText('liveStreamState', 'Connected');
      setPill('#pillStream', true, 'Live');
      $('#liveBadge').style.display='';
      syncLiveStats();
    });
    es.addEventListener('heartbeat', ()=>{ state.stream.connected = true; setPill('#pillStream', true, 'Live'); setText('liveStreamState','Connected'); });
    es.addEventListener('detection', (e)=>{
      try {
        const ev = JSON.parse(e.data);
        handleIncomingEvent(ev, true);
      } catch(err){ console.warn('bad SSE event', err); }
    });
    es.onerror = ()=>{
      state.stream.connected = false;
      setText('liveStreamState', 'Reconnecting?');
      setPill('#pillStream', null, 'Reconnecting');
      syncLiveStats();
      // EventSource auto-reconnects; but we want to preserve since_id on manual reconnect.
      // Close and recreate after delay to include lastEventId.
      try{ es.close(); }catch{}
      if(state.sse === es){
        setTimeout(()=>{ if(state.sse === es) connectSSE(); }, 3000);
      }
    };
  }

  function disconnectSSE(){ if(state.sse){ try{ state.sse.close(); }catch{} state.sse=null; } state.stream.connected=false; setPill('#pillStream', null, 'Off'); setText('liveStreamState','Disconnected'); syncLiveStats(); }

  // UI bindings
  function bindEvents(){
    $('#overviewWindow').addEventListener('change', loadOverview);
    $('#analyticsWindow').addEventListener('change', loadAnalytics);
    $('#analyticsType').addEventListener('change', loadAnalytics);
    $('#sourcesWindow').addEventListener('change', loadSources);
    $('#historyWindow').addEventListener('change', ()=>loadHistory(1));
    $('#historyType').addEventListener('change', ()=>loadHistory(1));
    $('#histPrev').addEventListener('click', ()=>{ if(state.history.page>1) loadHistory(state.history.page-1); });
    $('#histNext').addEventListener('click', ()=>{ if(state.history.page < (state.history.total_pages||1)) loadHistory(state.history.page+1); });

    $('#evApply').addEventListener('click', ()=>loadEvents(1));
    $('#evReset').addEventListener('click', ()=>{ $('#evSearch').value=''; $('#evType').value=''; $('#evSubtype').value=''; $('#evWindow').value=''; $('#evSort').value='newest'; $('#evPageSize').value='25'; $('#evStart').value=''; $('#evEnd').value=''; toggleCustomRange(); loadEvents(1); });
    $('#evPrev').addEventListener('click', ()=>{ if(state.events.page>1) loadEvents(state.events.page-1); });
    $('#evNext').addEventListener('click', ()=>{ if(state.events.page < (state.events.total_pages||1)) loadEvents(state.events.page+1); });
    $('#evSearch').addEventListener('keydown', (e)=>{ if(e.key==='Enter') loadEvents(1); });
    $('#evWindow').addEventListener('change', toggleCustomRange);

    $('#refreshHealth').addEventListener('click', loadHealth);

    // Drawer
    const drawer = $('#notifDrawer'); const backdrop = $('#drawerBackdrop');
    function openDrawer(){ renderNotifications(); drawer.classList.add('show'); backdrop.classList.add('show'); drawer.setAttribute('aria-hidden','false'); }
    function closeDrawer(){ drawer.classList.remove('show'); backdrop.classList.remove('show'); drawer.setAttribute('aria-hidden','true'); }
    $('#notifBtn').addEventListener('click', ()=> drawer.classList.contains('show') ? closeDrawer() : openDrawer());
    $('#closeDrawer').addEventListener('click', closeDrawer);
    backdrop.addEventListener('click', closeDrawer);
    $('#markAllRead').addEventListener('click', ()=>{ state.notifications.forEach(n=>n.read=true); saveNotifs(); renderNotifications(); updateNotifBadge(); });
    $('#clearNotifs').addEventListener('click', ()=>{ state.notifications=[]; saveNotifs(); renderNotifications(); updateNotifBadge(); });
    $('#notifFilter').addEventListener('change', renderNotifications);

    // Modal
    $('#closeModal').addEventListener('click', ()=>$('#eventModal').classList.remove('show'));
    $('#eventModal').addEventListener('click', (e)=>{ if(e.target.id==='eventModal') $('#eventModal').classList.remove('show'); });
    document.addEventListener('keydown', (e)=>{ if(e.key==='Escape'){ $('#eventModal').classList.remove('show'); closeDrawer(); } });

    // Settings
    $('#setPopups').addEventListener('change', e=>{ state.settings.popups = e.target.checked; saveSettings(); });
    $('#setSound').addEventListener('change', e=>{ state.settings.sound = e.target.checked; saveSettings(); $('#soundEnabled').checked = e.target.checked; });
    $('#setShowBenign').addEventListener('change', e=>{ state.settings.showBenign = e.target.checked; saveSettings(); $('#liveMaliciousOnly').checked = !e.target.checked; connectSSE(); });
    $('#setAutoRefresh').addEventListener('change', e=>{ state.settings.autoRefresh = e.target.checked; saveSettings(); setupRefreshTimer(); });
    $('#setDefaultWindow').addEventListener('change', e=>{ state.settings.defaultWindow = e.target.value; saveSettings(); $('#overviewWindow').value = e.target.value; $('#analyticsWindow').value = e.target.value; loadOverview(); });
    $('#liveMaliciousOnly').addEventListener('change', e=>{ state.settings.showBenign = !e.target.checked; $('#setShowBenign').checked = state.settings.showBenign; saveSettings(); connectSSE(); });
    $('#soundEnabled').addEventListener('change', e=>{ state.settings.sound = e.target.checked; $('#setSound').checked = e.target.checked; saveSettings(); });

    window.addEventListener('resize', ()=>{ if(state.overview){ renderOverviewFromState(); const data=state.overview; drawLineChart($('#timelineChart'), (data.hourly||[]).map(h=>h.hour), [{label:'Benign', color:'#4ee59d', data:(data.hourly||[]).map(h=>h.benign||0)},{label:'Malicious', color:'#ff6b7a', data:(data.hourly||[]).map(h=>h.malicious||0)}]); const sub=Object.entries(data.subtype_counts||{}).sort((a,b)=>b[1]-a[1]).slice(0,8); drawHBarChart($('#subtypeChart'), sub.map(x=>x[0]), sub.map(x=>x[1]), sub.map((x,i)=>colorFor(x[0],i))); } if(state.analytics) loadAnalytics(); if(state.sources) renderSourcesFromState(); });
  }

  function toggleCustomRange(){
    const show = $('#evWindow').value === 'custom';
    $('#evStart').style.display = show ? '' : 'none';
    $('#evEnd').style.display = show ? '' : 'none';
  }

  function renderSourcesFromState(){
    if(!state.sources) return;
    const data=state.sources; const counts=data.source_counts||{}; const entries=Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0,10);
    drawBarChart($('#sourceBarChart'), entries.map(x=>x[0]), entries.map(x=>x[1]), entries.map((_,i)=>seqColors[i%seqColors.length]));
    const fields = Object.entries(data.field_counts||{}).sort((a,b)=>b[1]-a[1]).slice(0,10);
    drawHBarChart($('#sourceFieldChart'), fields.map(x=>x[0]), fields.map(x=>x[1]), fields.map((_,i)=>seqColors[(i+2)%seqColors.length]));
  }

  function initSettings(){
    $('#setPopups').checked = !!state.settings.popups;
    $('#setSound').checked = !!state.settings.sound;
    $('#setShowBenign').checked = !!state.settings.showBenign;
    $('#setAutoRefresh').checked = state.settings.autoRefresh !== false;
    $('#setDefaultWindow').value = state.settings.defaultWindow || '24h';
    $('#overviewWindow').value = state.settings.defaultWindow || '24h';
    $('#analyticsWindow').value = state.settings.defaultWindow || '24h';
    $('#soundEnabled').checked = !!state.settings.sound;
    $('#liveMaliciousOnly').checked = !state.settings.showBenign;
  }

  function setupRefreshTimer(){
    if(state.refreshTimer){ clearInterval(state.refreshTimer); state.refreshTimer=null; }
    if(state.settings.autoRefresh === false) return;
    state.refreshTimer = setInterval(()=>{
      if(document.hidden) return;
      loadOverview();
      loadHealth();
      if(state.page==='analytics') loadAnalytics();
      if(state.page==='sources') loadSources();
      if(state.page==='events') loadEvents(state.events.page||1);
      if(state.page==='history') loadHistory(state.history.page||1);
    }, 15000);
  }



  async function init(){
    tickClock(); setInterval(tickClock, 1000);
    initNav();
    initSettings();
    bindEvents();
    updateNotifBadge();
    renderNotifications();
    // Seed seen ids from stored notifications
    state.notifications.forEach(n=>{ if(n.id) state.seenEventIds.add(n.id); });
    saveNotifs();
    await Promise.allSettled([loadOverview(), loadHealth()]);
    connectSSE();
    setupRefreshTimer();
  }

  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
