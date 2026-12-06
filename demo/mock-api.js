'use strict';
// Read-only online demo of the FileAccessMonitor web GUI (GitHub Pages).
// Loaded before the GUI's own scripts: it signs in a demo Admin and answers /api/* in the browser from
// made-up records (fictitious servers, users and files), so the real GUI runs with no server behind it.
// Nothing here is part of the product; the release builds do not contain this folder.
(() => {
  // ── Demo sign-in ───────────────────────────────────────────────────────────
  const b64 = o => btoa(JSON.stringify(o)).replace(/=+$/, '');
  const token = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub: 'demo', exp: 4102444800 })}.demo`;
  localStorage.setItem('jwt_token', token);
  localStorage.setItem('jwt_user', JSON.stringify({ username: 'admin', displayName: 'Demo Admin', roles: ['Admin'] }));
  // Remember the settings page last opened, as the real GUI does; but start on the folders page
  if (!sessionStorage.getItem('demoStarted')) {
    sessionStorage.setItem('demoStarted', '1');
    localStorage.removeItem('settingsPage');
  }

  const lang = () => localStorage.getItem('lang') || (navigator.language?.startsWith('ja') ? 'ja' : 'en');
  const READ_ONLY = () => lang() === 'ja'
    ? 'これは読み取り専用のデモです。設定の変更やスキャンなどの操作はできません。実際に試すには FileAccessMonitor をインストールしてください。'
    : 'This is a read-only demo: settings cannot be changed and scans cannot be run. Install FileAccessMonitor to try it for real.';

  // ── Made-up data ──────────────────────────────────────────────────────────
  let seed = 20261206;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
  const pick = a => a[Math.floor(rnd() * a.length)];
  const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1));

  const VERSION = '1.13.1';
  const LOCAL = 'FS01';
  const SERVERS = [
    { name: 'FS01', os: 'Windows Server 2022 Standard', win: true },
    { name: 'FS02', os: 'Windows Server 2019 Standard', win: true },
    { name: 'nas-linux', os: 'Rocky Linux 9.4', win: false },
  ];
  const MONITORED = {
    FS01: ['D:\\Share\\Sales', 'D:\\Share\\Accounting', 'D:\\Share\\HR', 'D:\\Share\\Projects'],
    FS02: ['E:\\Data\\Engineering'],
    'nas-linux': ['/srv/share/design'],
  };

  // Departments: users, and the folders and files they work on
  const DEPTS = [
    { users: ['a.tanaka', 'j.smith', 'm.suzuki', 'r.garcia'], server: 'FS01', root: 'D:\\Share\\Sales',
      folders: { 'Quotes': ['Quote_ACME_2026-11.xlsx', 'Quote_Globex_Q4.xlsx', 'Quote_Initech_renewal.docx', 'Quote_template.xlsx'],
        'Customers': ['Customer_list.xlsx', 'Visit_report_Globex.docx', 'Visit_report_Umbrella.docx'],
        'Presentations': ['Product_overview_2027.pptx', 'Pricing_FY2027.pptx', 'Case_study_Hooli.pdf'],
        '': ['Sales_targets_FY2026.xlsx', 'Weekly_pipeline.xlsx'] } },
    { users: ['k.sato', 'l.chen', 'y.ito'], server: 'FS01', root: 'D:\\Share\\Accounting',
      folders: { 'Invoices': ['Invoice_2026-11_ACME.pdf', 'Invoice_2026-11_Globex.pdf', 'Invoice_register_2026.xlsx'],
        'Budget': ['Budget_2026_actuals.xlsx', 'Budget_2027_assumptions.docx', 'Cost_centers.xlsx'],
        'Closing': ['Monthly_closing_2026-10.xlsx', 'Monthly_closing_2026-11.xlsx', 'Trial_balance_2026-11.xlsx'],
        '': ['Expense_policy.pdf'] } },
    { users: ['e.watanabe', 'p.brown'], server: 'FS01', root: 'D:\\Share\\HR',
      folders: { 'Recruiting': ['Job_description_Engineer.docx', 'Interview_schedule.xlsx', 'Candidates_2026.xlsx'],
        'Salaries': ['Salary_table_2026.xlsx', 'Bonus_plan_2026.xlsx'],
        'Policies': ['Work_rules.pdf', 'Remote_work_policy.docx', 'Onboarding_checklist.docx'] } },
    { users: ['h.yamamoto', 'd.miller', 'a.tanaka', 'l.chen'], server: 'FS01', root: 'D:\\Share\\Projects',
      folders: { 'Alpha': ['Alpha_plan.docx', 'Alpha_schedule.xlsx', 'Alpha_minutes_2026-11-24.docx', 'Alpha_risks.xlsx'],
        'Beta': ['Beta_requirements.docx', 'Beta_estimate.xlsx', 'Beta_design_review.pptx'],
        'Archive2023': [] } },
    { users: ['t.kobayashi', 's.nakamura', 'd.miller'], server: 'FS02', root: 'E:\\Data\\Engineering',
      folders: { 'CAD': ['Frame_A100.dwg', 'Frame_A200.dwg', 'Bracket_B12.dwg', 'Assembly_main.dwg'],
        'Specs': ['Spec_A100_rev3.pdf', 'Spec_A200_rev1.pdf', 'Test_procedure.docx'],
        'Test results': ['Load_test_2026-11.xlsx', 'Thermal_test_2026-11.xlsx'] } },
    { users: ['n.kato', 'm.suzuki', 'c.wilson'], server: 'nas-linux', root: '/srv/share/design',
      folders: { 'logos': ['logo_main.ai', 'logo_main.svg', 'logo_mono.png'],
        'brochure': ['brochure_2027.indd', 'brochure_2027.pdf', 'photo_office_01.jpg', 'photo_office_02.jpg'],
        'web': ['banner_winter.psd', 'banner_winter.png', 'hero_image.jpg'] } },
  ];
  const DOMAIN = 'CORP';
  const userName = (u, server) => server === 'nas-linux' ? u : `${DOMAIN}\\${u}`;
  const ALL_USERS = [...new Set(DEPTS.flatMap(d => d.users))];
  const machineOf = {}, ipOf = {};
  ALL_USERS.forEach((u, i) => { machineOf[u] = `PC-${String(101 + i * 7).padStart(4, '0')}`; ipOf[u] = `10.0.1.${21 + i * 3}`; });

  const isWin = server => SERVERS.find(s => s.name === server)?.win !== false;
  const sepOf = server => isWin(server) ? '\\' : '/';
  const join = (server, ...parts) => parts.filter(p => p).join(sepOf(server));
  const parentOf = p => p.slice(0, Math.max(p.lastIndexOf('\\'), p.lastIndexOf('/')));
  const nameOf = p => p.slice(Math.max(p.lastIndexOf('\\'), p.lastIndexOf('/')) + 1);

  const records = [];
  let nextId = 1;
  function add(time, server, user, type, path, extra = {}) {
    if (time > now) return;   // a story set later today than the demo was opened
    records.push({
      id: nextId++, accessTime: time.toISOString(), filePath: path, fileName: nameOf(path), folderPath: parentOf(path),
      userName: userName(user, server), accessType: type, isFolder: !!extra.isFolder, serverName: server,
      clientIp: extra.ip ?? ipOf[user] ?? null, clientMachine: extra.machine ?? machineOf[user] ?? null,
      denied: !!extra.denied, newPath: extra.newPath ?? null, detail: extra.detail ?? null, atCreation: !!extra.atCreation,
    });
  }

  // Times in the viewer's own time zone, so the charts show a working day wherever the demo is opened
  const now = new Date();
  const dayStart = back => { const d = new Date(now); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - back); return d; };
  const at = (back, h, m, s = 0) => { const d = dayStart(back); d.setHours(h, m, s); return d; };
  const workTime = back => at(back, pick([8, 9, 9, 10, 10, 11, 13, 13, 14, 14, 15, 16, 16, 17, 18]), int(0, 59), int(0, 59));
  const past = d => d <= now;

  const files = DEPTS.map(d => ({ d, list: Object.entries(d.folders).flatMap(([f, names]) => names.map(n => join(d.server, d.root, f, n))) }));

  // Ordinary work: 45 days of reads and saves, little at weekends
  for (let back = 45; back >= 0; back--) {
    const wd = dayStart(back).getDay();
    const weekend = wd === 0 || wd === 6;
    for (const { d, list } of files) {
      for (const u of d.users) {
        // Some work at weekends too, so a demo opened on a Sunday does not look empty
        const n = weekend ? (rnd() < 0.5 ? int(1, 6) : 0) : int(6, 22);
        for (let i = 0; i < n; i++) {
          const t = workTime(back);
          if (!past(t)) continue;
          const path = pick(list);
          const r = rnd();
          add(t, d.server, u, r < 0.68 ? 'Read' : 'Write', path);
          if (r >= 0.68 && rnd() < 0.5) add(new Date(t.getTime() + int(60, 1800) * 1000), d.server, u, 'Read', path);
        }
        // Now and then a new document
        if (!weekend && rnd() < 0.25) {
          const t = workTime(back);
          if (past(t)) {
            const folder = pick(Object.keys(d.folders).filter(f => d.folders[f].length));
            const path = join(d.server, d.root, folder, `Memo_${dayStart(back).toISOString().slice(0, 10)}_${u.split('.')[1]}.docx`);
            add(t, d.server, u, 'Create', path);
            add(new Date(t.getTime() + 240000), d.server, u, 'Write', path);
          }
        }
      }
    }
  }

  // ── Stories to find in the demo ──
  // 1. A whole folder deleted: D:\Share\Projects\Archive2023 with 186 files, two days ago
  {
    const root = 'D:\\Share\\Projects\\Archive2023';
    let t = at(2, 17, 42, 5);
    const subs = ['Gamma', 'Delta', 'Reports'];
    for (let i = 0; i < 186; i++) {
      const sub = subs[i % 3];
      const ext = pick(['docx', 'xlsx', 'pdf', 'pptx']);
      add(t, 'FS01', 'k.sato', 'Delete', join('FS01', root, sub, `${sub}_${String(i + 1).padStart(3, '0')}.${ext}`));
      t = new Date(t.getTime() + int(150, 700));
    }
    subs.forEach(s => add(t, 'FS01', 'k.sato', 'Delete', join('FS01', root, s), { isFolder: true }));
    add(new Date(t.getTime() + 300), 'FS01', 'k.sato', 'Delete', root, { isFolder: true });
    // Earlier reads of the archive, so it shows up in history too
    for (let back = 30; back > 3; back -= 6) add(workTime(back), 'FS01', 'h.yamamoto', 'Read', join('FS01', root, 'Reports', 'Reports_003.pdf'));
  }
  // 2. A file renamed, then moved: Budget_2027.xlsx -> Budget_2027_final.xlsx -> Accounting\Approved
  {
    const a = 'D:\\Share\\Accounting\\Budget\\Budget_2027.xlsx';
    const b = 'D:\\Share\\Accounting\\Budget\\Budget_2027_final.xlsx';
    const c = 'D:\\Share\\Accounting\\Approved\\Budget_2027_final.xlsx';
    add(at(21, 15, 3, 12), 'FS01', 'k.sato', 'Create', a);
    for (let back = 20; back > 4; back -= 2) add(workTime(back), 'FS01', pick(['k.sato', 'l.chen', 'y.ito']), pick(['Read', 'Write', 'Read']), a);
    add(at(4, 10, 12, 40), 'FS01', 'k.sato', 'Write', a);
    add(at(4, 10, 15, 2), 'FS01', 'k.sato', 'Rename', a, { newPath: b });
    add(at(3, 9, 5, 11), 'FS01', 'l.chen', 'Read', b);
    add(at(3, 16, 31, 9), 'FS01', 'y.ito', 'Rename', b, { newPath: c });
    add(at(1, 11, 2, 44), 'FS01', 'k.sato', 'Read', c);
    add(at(0, 9, 14, 3), 'FS01', 'a.tanaka', 'Read', c);
  }
  // 3. Someone trying the HR salaries folder without access
  {
    for (let i = 0; i < 9; i++) {
      const p = pick(['D:\\Share\\HR\\Salaries\\Salary_table_2026.xlsx', 'D:\\Share\\HR\\Salaries\\Bonus_plan_2026.xlsx', 'D:\\Share\\HR\\Salaries']);
      const folder = p.endsWith('Salaries');
      add(at(1, 19, 3 + i, int(0, 59)), 'FS01', 'r.garcia', folder ? 'Read' : pick(['Read', 'Read', 'Write']), p, { denied: true, isFolder: folder });
    }
    add(at(5, 8, 47, 30), 'FS01', 'c.wilson', 'Read', 'D:\\Share\\HR\\Recruiting\\Candidates_2026.xlsx', { denied: true });
  }
  // 4. Permissions changed on the salaries folder
  add(at(6, 14, 20, 10), 'FS01', 'it.admin', 'Permission', 'D:\\Share\\HR\\Salaries', {
    isFolder: true, ip: '10.0.0.5', machine: 'ADMIN-PC',
    detail: '- allow CORP\\Domain Users: Read & execute (this folder, subfolders and files)\n+ allow CORP\\HR-Staff: Modify (this folder, subfolders and files)\ninheritance: disabled',
  });
  add(at(13, 9, 3, 0), 'FS02', 'it.admin', 'Permission', 'E:\\Data\\Engineering\\Specs\\Spec_A100_rev3.pdf', {
    ip: '10.0.0.5', machine: 'ADMIN-PC', detail: '+ allow CORP\\Partners-ReadOnly: Read & execute',
  });
  // 5. Files renamed in bulk to one new extension on the Linux share, like ransomware: a security drill on a test folder
  {
    let t = at(8, 21, 16, 0);
    for (let i = 1; i <= 24; i++) {
      const p = `/srv/share/design/drill/sample_${String(i).padStart(2, '0')}.${pick(['jpg', 'png', 'pdf', 'docx'])}`;
      add(new Date(t.getTime() - 86400000 * 2), 'nas-linux', 'n.kato', 'Create', p);
      add(t, 'nas-linux', 'c.wilson', 'Rename', p, { newPath: p + '.locked', ip: '10.0.1.250', machine: 'TEST-VM07' });
      t = new Date(t.getTime() + 900);
    }
  }
  records.sort((x, y) => y.accessTime.localeCompare(x.accessTime) || y.id - x.id);

  // ── Queries ──────────────────────────────────────────────────────────────
  const TYPES = ['Read', 'Write', 'Delete', 'Rename', 'Create', 'Permission'];
  const since = days => new Date(now.getTime() - days * 86400000).toISOString();
  const utcHour = iso => iso.slice(0, 13) + ':00:00Z';
  const countBy = (list, key) => { const m = new Map(); list.forEach(r => { const k = key(r); m.set(k, (m.get(k) || 0) + 1); }); return m; };
  const byType = list => [...countBy(list, r => r.accessType)].map(([type, count]) => ({ type, count }));
  const typeCounts = list => Object.fromEntries(TYPES.map(t => [t.toLowerCase(), list.filter(r => r.accessType === t).length]));
  const groupBy = (list, key) => { const m = new Map(); list.forEach(r => { const k = key(r); (m.get(k) || m.set(k, []).get(k)).push(r); }); return m; };
  const maxTime = list => list.reduce((m, r) => r.accessTime > m ? r.accessTime : m, '');
  const hourly = list => [...countBy(list, r => utcHour(r.accessTime))].map(([date, count]) => ({ date, count })).sort((a, b) => a.date.localeCompare(b.date));
  const page = (list, p, size) => {
    p = Math.max(1, +p || 1); size = Math.min(500, Math.max(1, +size || 50));
    return { total: list.length, page: p, pageSize: size, items: list.slice((p - 1) * size, p * size) };
  };

  function base(q) {
    const server = q.get('server');
    return server ? records.filter(r => r.serverName === server) : records;
  }
  const ok = list => list.filter(r => !r.denied);
  const inDays = (list, q, def) => { const s = since(+(q.get('days') || def)); return list.filter(r => r.accessTime >= s); };

  function applyFilter(list, q) {
    const from = q.get('dateFrom'), to = q.get('dateTo'), days = +(q.get('days') ?? 7);
    if (from) { const f = new Date(from + 'T00:00:00').toISOString(); list = list.filter(r => r.accessTime >= f); }
    else if (days > 0) { const s = since(days); list = list.filter(r => r.accessTime >= s); }
    if (to) { const d = new Date(to + 'T00:00:00'); d.setDate(d.getDate() + 1); const e = d.toISOString(); list = list.filter(r => r.accessTime < e); }
    for (const kw of q.getAll('q').filter(k => k.trim())) {
      const k = kw.toLowerCase();
      list = list.filter(r => [r.fileName, r.filePath, r.folderPath, r.newPath, r.userName, r.clientIp, r.clientMachine]
        .some(v => v && v.toLowerCase().includes(k)));
    }
    if (q.get('type')) list = list.filter(r => r.accessType === q.get('type'));
    if (q.get('ip')) list = list.filter(r => r.clientIp?.includes(q.get('ip')));
    return denied(list, q.get('denied'));
  }
  const denied = (list, mode) => mode === 'only' ? list.filter(r => r.denied) : mode === 'exclude' ? list.filter(r => !r.denied) : list;

  function topFiles(list, limit) {
    return [...groupBy(list.filter(r => !r.isFolder), r => r.serverName + '|' + r.filePath).values()].map(g => {
      const users = countBy(g, r => r.userName);
      return { serverName: g[0].serverName, filePath: g[0].filePath, fileName: g[0].fileName, total: g.length, ...typeCounts(g),
        lastAccess: maxTime(g), topUser: [...users].sort((a, b) => b[1] - a[1])[0]?.[0] };
    }).sort((a, b) => b.total - a.total).slice(0, limit);
  }

  // A simplified file history: the path's records, followed through renames forward and backward
  function fileHistory(q) {
    const server = q.get('server') || LOCAL;
    const start = q.get('path');
    const on = records.filter(r => r.serverName === server).slice().reverse();   // oldest first
    const same = (a, b) => isWin(server) ? a?.toLowerCase() === b?.toLowerCase() : a === b;
    let first = start;
    for (let i = 0; i < 20; i++) {
      const into = on.filter(r => r.accessType === 'Rename' && same(r.newPath, first)).pop();
      if (!into) break;
      first = into.filePath;
    }
    const paths = [], steps = [];
    let path = first, from = null, origin = 'unknown', end = 'exists';
    for (let hop = 0; hop < 20; hop++) {
      const own = on.filter(r => same(r.filePath, path) && (!from || r.accessTime >= from));
      if (!own.length && hop === 0) return null;
      if (hop === 0 && own[0]?.accessType === 'Create') origin = 'created';
      const stop = own.find(r => !r.denied && (r.accessType === 'Rename' || r.accessType === 'Delete'));
      const mine = stop ? own.filter(r => r.accessTime <= stop.accessTime && r.id !== stop.id) : own;
      // Repeated reads by one user collapse into one step, as in the real history
      for (const r of mine) {
        const kind = r.denied ? 'denied' : r.accessType.toLowerCase();
        const last = steps[steps.length - 1];
        if (last && kind === 'read' && last.kind === 'read' && last.user === r.userName) {
          last.count++; last.lastTime = r.accessTime; last.time = r.accessTime; continue;
        }
        steps.push({ kind, time: r.accessTime, user: r.userName, type: r.accessType, denied: r.denied, count: 1,
          firstTime: r.accessTime, lastTime: r.accessTime, path: r.filePath, newPath: null, detail: r.detail,
          atCreation: r.atCreation, viaFolder: null, recordId: r.id, clientIp: r.clientIp, clientMachine: r.clientMachine, gap: null });
      }
      paths.push({ path, from: from || own[0]?.accessTime || null, to: stop?.accessTime || null, visible: true });
      if (!stop) break;
      if (stop.accessType === 'Delete') {
        steps.push({ kind: 'delete', time: stop.accessTime, user: stop.userName, type: 'Delete', denied: false, count: 1,
          firstTime: stop.accessTime, lastTime: stop.accessTime, path, recordId: stop.id, clientIp: stop.clientIp, clientMachine: stop.clientMachine });
        end = 'deleted';
        break;
      }
      const moved = parentOf(stop.newPath) !== parentOf(path);
      steps.push({ kind: moved ? 'move' : 'rename', time: stop.accessTime, user: stop.userName, type: 'Rename', denied: false, count: 1,
        firstTime: stop.accessTime, lastTime: stop.accessTime, path, newPath: stop.newPath, recordId: stop.id,
        clientIp: stop.clientIp, clientMachine: stop.clientMachine });
      path = stop.newPath; from = stop.accessTime;
    }
    return { server, path: start, anchorTime: steps[steps.length - 1]?.time, origin, end,
      truncated: { events: false, hops: false, window: false }, paths, steps };
  }

  function unusedFiles(q) {
    const folder = q.get('folder'), server = q.get('server') || LOCAL, days = +(q.get('days') || 90);
    const criterion = q.get('criterion') === 'read' ? 'read' : 'any';
    const s = since(days);
    const sep = sepOf(server);
    const dept = DEPTS.find(d => d.server === server && (d.root === folder || d.root.startsWith(folder + sep) || folder.startsWith(d.root)));
    const recent = new Set(ok(records).filter(r => r.serverName === server && r.accessTime >= s && (criterion === 'any' || r.accessType === 'Read')).map(r => r.filePath));
    const last = new Map();
    records.filter(r => r.serverName === server).forEach(r => { if (!last.has(r.filePath)) last.set(r.filePath, r.accessTime); });
    // The files in use plus old files nobody opens
    const all = [];
    if (dept) {
      Object.entries(dept.folders).forEach(([f, names]) => {
        names.forEach(n => all.push(join(server, dept.root, f, n)));
        for (let i = 1; i <= 6; i++) all.push(join(server, dept.root, f, `old_${f || 'misc'}_${2019 + (i % 4)}_${i}.${pick(['xlsx', 'docx', 'pdf', 'zip'])}`.replace(/ /g, '_')));
      });
    }
    const inFolder = all.filter(p => p === folder || p.startsWith(folder.endsWith(sep) ? folder : folder + sep));
    const scanned = inFolder.map((p, i) => ({ path: p, size: 20000 + ((i * 7919) % 900) * 4096, modified: new Date(now.getTime() - (400 + i * 23) * 86400000).toISOString(), used: recent.has(p) }));
    const unused = scanned.filter(f => !f.used);
    const prefix = folder.endsWith(sep) ? folder : folder + sep;
    const keyOf = p => { const rest = p.slice(prefix.length); const i = rest.indexOf(sep); return i < 0 ? '' : prefix + rest.slice(0, i); };
    const folders = [...groupBy(scanned, f => keyOf(f.path))].map(([k, g]) => ({
      path: k || folder, isSelf: !k, files: g.length, size: g.reduce((a, f) => a + f.size, 0),
      unusedFiles: g.filter(f => !f.used).length, unusedSize: g.filter(f => !f.used).reduce((a, f) => a + f.size, 0),
      lastAccess: g.map(f => last.get(f.path)).filter(Boolean).sort().pop() || null,
    })).sort((a, b) => b.unusedSize - a.unusedSize);
    return { folder, days, criterion, recordingSince: records[records.length - 1].accessTime, scanned: scanned.length, truncated: false,
      total: unused.length, shownCount: unused.length, totalSize: unused.reduce((a, f) => a + f.size, 0),
      items: unused.map(f => ({ path: f.path, fileName: nameOf(f.path), size: f.size, modified: f.modified, lastAccess: last.get(f.path) || null })),
      folders };
  }

  const ago = min => new Date(now.getTime() - min * 60000).toISOString();
  const collector = { connected: true, lastSeen: ago(0.2), auditPolicyOk: true, version: VERSION, outbox: 0, outboxFull: false, os: SERVERS[0].os };
  const agentList = [
    { id: 'a1', name: 'FS02', createdAt: ago(60 * 24 * 40), lastSeenAt: ago(0.4), version: VERSION, disabled: false, outboxCount: 0, auditPolicyOk: true, os: SERVERS[1].os, outboxFull: false, outboxBytes: 0 },
    { id: 'a2', name: 'nas-linux', createdAt: ago(60 * 24 * 38), lastSeenAt: ago(0.7), version: VERSION, disabled: false, outboxCount: 0, auditPolicyOk: true, os: SERVERS[2].os, outboxFull: false, outboxBytes: 0 },
  ];
  const ALL = ['Read', 'Write', 'Delete', 'Rename', 'Create', 'Permission'];
  const pathConfigs = server => (MONITORED[server || LOCAL] || []).map(p => ({ path: p, eventTypes: ALL }));
  const journals = server => isWin(server || LOCAL)
    ? (server === 'FS02' ? [{ volume: 'E:', state: 'on', format: 'NTFS' }] : [{ volume: 'D:', state: 'on', format: 'NTFS' }])
    : null;

  // ── Routes ────────────────────────────────────────────────────────────────
  const GET = {
    '/api/auth/me': () => ({ username: 'admin', displayName: 'Demo Admin', roles: ['Admin'], scopePaths: [], allFolders: true }),
    '/api/stats/servers': () => SERVERS.map(s => s.name).sort(),
    '/api/stats/summary': q => {
      const list = inDays(base(q), q, 7);
      const good = ok(list);
      return { total: good.length, uniqueFiles: new Set(good.filter(r => !r.isFolder).map(r => r.serverName + ':' + r.filePath)).size,
        uniqueUsers: new Set(good.map(r => r.userName)).size, byType: byType(good), denied: list.filter(r => r.denied).length };
    },
    '/api/stats/top-files': q => {
      let list = ok(inDays(base(q), q, 7));
      if (q.get('accessType')) list = list.filter(r => r.accessType === q.get('accessType'));
      return topFiles(list, +(q.get('limit') || 20));
    },
    '/api/stats/top-folders': q => {
      let list = ok(inDays(base(q), q, 7));
      if (q.get('accessType')) list = list.filter(r => r.accessType === q.get('accessType'));
      return [...groupBy(list, r => r.serverName + '|' + r.folderPath).values()].map(g => ({
        serverName: g[0].serverName, folderPath: g[0].folderPath, folderName: nameOf(g[0].folderPath), total: g.length, ...typeCounts(g),
        uniqueFiles: new Set(g.map(r => r.filePath)).size, lastAccess: maxTime(g),
      })).sort((a, b) => b.total - a.total).slice(0, +(q.get('limit') || 20));
    },
    '/api/stats/top-users': q => [...groupBy(ok(inDays(base(q), q, 7)), r => r.userName)].map(([user, g]) => ({ user, total: g.length, ...typeCounts(g) }))
      .sort((a, b) => b.total - a.total).slice(0, +(q.get('limit') || 10)),
    '/api/stats/timeline': q => {
      const list = ok(inDays(base(q), q, 30));
      return [...countBy(list, r => utcHour(r.accessTime) + '|' + r.accessType)]
        .map(([k, count]) => { const [date, accessType] = k.split('|'); return { date, accessType, count }; })
        .sort((a, b) => a.date.localeCompare(b.date));
    },
    '/api/stats/file-detail': q => {
      const list = ok(inDays(base(q), q, 30)).filter(r => r.filePath === q.get('path'));
      return { path: q.get('path'), byUser: [...countBy(list, r => r.userName)].map(([user, count]) => ({ user, count })).sort((a, b) => b.count - a.count),
        byType: byType(list), timeline: hourly(list), recent: list.slice(0, 50) };
    },
    '/api/stats/folder-detail': q => {
      const list = ok(inDays(base(q), q, 30)).filter(r => r.folderPath === q.get('path'));
      return { path: q.get('path'), byUser: [...countBy(list, r => r.userName)].map(([user, count]) => ({ user, count })).sort((a, b) => b.count - a.count),
        byType: byType(list), timeline: hourly(list),
        topFiles: topFiles(list, 20).map(f => ({ serverName: f.serverName, filePath: f.filePath, fileName: f.fileName, count: f.total })) };
    },
    '/api/stats/user-detail': q => {
      const list = ok(inDays(base(q), q, 30)).filter(r => r.userName === q.get('user'));
      return { user: q.get('user'), byType: byType(list),
        byServer: [...countBy(list, r => r.serverName)].map(([server, count]) => ({ server, count })).sort((a, b) => b.count - a.count),
        topFiles: topFiles(list, 100), timeline: hourly(list), recent: list.slice(0, 30) };
    },
    '/api/stats/recent': q => page(denied(base(q), q.get('denied')), q.get('page'), q.get('pageSize')),
    '/api/stats/search': q => page(applyFilter(base(q), q), q.get('page'), q.get('pageSize')),
    '/api/stats/file-history': q => fileHistory(q) ?? { __status: 404, error: lang() === 'ja' ? 'このファイルの記録はありません。' : 'There are no records of this file.' },
    '/api/unused-files': q => unusedFiles(q),

    '/api/settings': q => ({ pathConfigs: pathConfigs(q.get('server')), dnsServer: '10.0.0.10',
      auditApplied: Object.fromEntries(pathConfigs(q.get('server')).map(p => [p.path, 3])), auditVersion: 3,
      os: SERVERS.find(s => s.name === (q.get('server') || LOCAL))?.os, collector: q.get('server') && q.get('server') !== LOCAL ? null : collector,
      journals: journals(q.get('server')) }),
    '/api/settings/servers': () => ({ local: LOCAL, servers: SERVERS.map(s => s.name) }),
    '/api/settings/app': () => ({ version: VERSION, updateCheck: false, localCollection: true, os: SERVERS[0].os, hideRemovedServers: false }),
    '/api/settings/recording': () => ({ excludePatterns: ['Thumbs.db', 'desktop.ini', '~$*', '*.tmp'], excludeUsers: [], excludeProcesses: [], mergeReadMinutes: 5, recordDenied: true }),
    '/api/settings/setup': () => ({ initialPasswordPending: false, done: true,
      local: { name: LOCAL, os: SERVERS[0].os, connected: true, folders: 4, auditPolicyOk: true, excludeUsers: [] },
      agents: agentList.map(a => ({ name: a.name, os: a.os, version: a.version, disabled: false, online: true, folders: MONITORED[a.name].length, auditPolicyOk: true, excludeUsers: [] })),
      folders: 6 }),
    '/api/settings/security-log': () => ({ maxBytes: 1073741824, recommendedBytes: 1073741824, usedBytes: 402653184, records: 812345, mode: 'Circular' }),
    '/api/settings/journals/off': () => ({ servers: [] }),
    '/api/agents': () => ({ featureOn: true, endpointReady: true, port: 8443, serverVersion: VERSION,
      local: { name: LOCAL, status: collector }, agents: agentList }),
    '/api/alerts': () => ({ enabled: true, deleteThreshold: 50, writeThreshold: 200, readThreshold: 0, deniedThreshold: 20, ransomwareEnabled: true,
      windowMinutes: 5, cooldownMinutes: 30, agentOfflineMinutes: 15, language: lang(), webhookFormat: 'teams', webhookUrlSet: true,
      smtpHost: 'mail.example.com', smtpPort: 587, smtpUseSsl: true, smtpUser: 'alerts@example.com', smtpPasswordSet: true,
      mailFrom: 'alerts@example.com', mailTo: 'it-team@example.com', proxyUrl: '', proxyUser: '', proxyPasswordSet: false }),
    '/api/users': () => [
      { id: 'u1', username: 'admin', displayName: 'Demo Admin', email: null, roles: ['Admin'], scopePaths: [], notifyEmail: null, sendReport: true, allFolders: false },
      { id: 'u2', username: 'hr.lead', displayName: 'HR lead', email: 'hr.lead@example.com', roles: ['Viewer'], scopePaths: ['FS01|D:\\Share\\HR'], notifyEmail: 'hr.lead@example.com', sendReport: true, allFolders: false },
      { id: 'u3', username: 'auditor', displayName: 'Internal audit', email: null, roles: ['Viewer'], scopePaths: [], notifyEmail: null, sendReport: false, allFolders: true },
    ],
    '/api/retention': () => ({ retentionDays: 365, totalRecords: records.length, oldestRecord: records[records.length - 1].accessTime, recordsToDelete: 0 }),
    // The notifications the stories above would have sent, and an admin's work
    '/api/auditlog': q => page([
      { time: ago(3), userName: 'admin', action: 'auth.login', detail: null, clientIp: '10.0.0.5' },
      { time: at(1, 19, 9, 12).toISOString(), userName: '(system)', action: 'alert.sent', detail: 'type=Denied, server=FS01, user=CORP\\r.garcia, count=9, channels=[Teams=ok, Mail=ok]', clientIp: null },
      { time: at(1, 9, 5, 40).toISOString(), userName: 'admin', action: 'export.csv', detail: 'rows=190, total=190, truncated=False, completed=True, filter=q=[Archive2023], days=7, from=, to=, type=, ip=, denied=', clientIp: '10.0.0.5' },
      { time: at(1, 9, 2, 3).toISOString(), userName: 'admin', action: 'auth.login', detail: null, clientIp: '10.0.0.5' },
      { time: at(2, 17, 44, 20).toISOString(), userName: '(system)', action: 'alert.sent', detail: 'type=Delete, server=FS01, user=CORP\\k.sato, count=186, channels=[Teams=ok, Mail=ok]', clientIp: null },
      { time: at(8, 21, 16, 30).toISOString(), userName: '(system)', action: 'alert.sent', detail: 'type=Ransomware, rule=extension, server=nas-linux, user=c.wilson, count=24, channels=[Teams=ok, Mail=ok]', clientIp: null },
      { time: at(9, 10, 0, 0).toISOString(), userName: 'admin', action: 'alerts.update', detail: 'enabled=True, deleteThreshold=50, deniedThreshold=20', clientIp: '10.0.0.5' },
      { time: at(9, 9, 41, 0).toISOString(), userName: 'admin', action: 'path.add', detail: 'server=FS02, path=E:\\Data\\Engineering', clientIp: '10.0.0.5' },
      { time: at(9, 9, 38, 0).toISOString(), userName: 'admin', action: 'auth.login', detail: null, clientIp: '10.0.0.5' },
    ], q.get('page'), q.get('pageSize')),
    '/api/web-tls': () => ({ https: true, mode: 'selfSigned', subject: 'CN=FS01', names: ['FS01', 'fs01.corp.example'], fingerprint: 'DEMO',
      notAfter: new Date(now.getTime() + 700 * 86400000).toISOString(), redirectPort: 0, requestIsHttps: true, configured: true, problem: null, loopbackOnly: false }),
    '/api/integrity/status': () => ({
      summary: { state: 'ok', verifiedUpTo: ago(30), lastCheck: ago(30), breaks: 0, firstBreak: null, headSeq: records.length, headHashHex: '9f2c…', legacyRows: 0, anchorLine: null },
      chains: [], running: null, keyAvailable: true, anchorNotify: true }),
    '/api/backups': () => ({ schedule: null, backups: [], latest: null, databaseBytes: 48234496 }),
    '/api/reports/settings': () => ({ enabled: true, frequency: 'weekly', dayOfWeek: 1, dayOfMonth: 1, time: '08:00', csv: true, scopedViewers: true, webhook: false, topN: 10,
      lastSlot: null, lastSentAt: null, nextSlot: null, smtpReady: true, webhookReady: true }),
    '/api/permissions/servers': () => ({ local: LOCAL, servers: SERVERS.map(s => s.name) }),
    '/api/permissions/roots': q => ({ server: q.get('server') || LOCAL,
      roots: (MONITORED[q.get('server') || LOCAL] || []).map(p => ({ path: p, subfolder: false, scannedAt: null, folders: null, files: null, truncated: null, includeFiles: null })),
      canScan: true }),
  };

  function csv(list) {
    const q = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const head = ['Time (UTC)', 'User', 'Type', 'Kind', 'File name', 'Folder', 'Path', 'IP address', 'Machine', 'Server', 'Result', 'New path', 'Detail'];
    return '\uFEFF' + [head.map(q).join(','), ...list.map(r => [r.accessTime, r.userName, r.accessType, r.isFolder ? 'Folder' : 'File', r.fileName,
      r.folderPath, r.filePath, r.clientIp, r.clientMachine, r.serverName, r.denied ? 'Denied' : 'OK', r.newPath, r.detail].map(q).join(','))].join('\r\n');
  }

  // ── The demo banner ─────────────────────────────────────────────────────────
  const REPO = 'https://github.com/nuts-i77/FileAccessMonitor';
  document.addEventListener('DOMContentLoaded', () => {
    const ja = lang() === 'ja';
    const bar = document.createElement('div');
    bar.className = 'alert alert-warning rounded-0 mb-0 py-2 small d-flex align-items-center gap-2 flex-wrap';
    bar.innerHTML = `<i class="bi bi-eye"></i><span><strong>${ja ? 'デモ' : 'Demo'}</strong> — ${ja
      ? '架空のデータを表示する読み取り専用のデモです。サーバー、ユーザー、ファイルはすべて架空のものです。'
      : 'a read-only demo with made-up data. The servers, users and files are fictitious.'}
      ${ja ? '試してみる例:' : 'Things to try:'}
      <a href="#search" class="alert-link" data-demo-q="Archive2023">${ja ? '消えたフォルダ Archive2023 を探す' : 'find the deleted folder Archive2023'}</a>,
      <a href="#search" class="alert-link" data-demo-q="Budget_2027">${ja ? 'Budget_2027.xlsx の行方' : 'where Budget_2027.xlsx went'}</a>,
      <a href="#recent" class="alert-link" data-demo-denied="only">${ja ? '拒否されたアクセス' : 'refused access'}</a></span>
      <span class="ms-auto"><a class="alert-link" href="${REPO}">GitHub</a> · <a class="alert-link" href="${REPO}/releases/latest">${ja ? 'ダウンロード' : 'Download'}</a></span>`;
    document.body.prepend(bar);
    // The GUI's own search: these names are globals of js/app.js
    bar.querySelectorAll('[data-demo-q]').forEach(a => a.addEventListener('click', e => {
      e.preventDefault();
      document.getElementById('searchResult').value = '';
      document.getElementById('searchType').value = '';
      searchKeywords = [a.dataset.demoQ];
      renderSearchTags();
      selectSearchPeriodQuick(7);
      switchTab('search', document.querySelector('#mainTabs [data-tab="search"]'));
      runSearch();
    }));
    bar.querySelector('[data-demo-denied]')?.addEventListener('click', e => { e.preventDefault(); showDeniedLog(); });
  });

  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url, location.href);
    const i = url.pathname.indexOf('/api/');
    if (i < 0) return realFetch(input, init);
    const path = url.pathname.slice(i).replace(/\/$/, '');
    const method = (init.method || 'GET').toUpperCase();
    await new Promise(r => setTimeout(r, 60));   // feels like a server
    if (method === 'GET') {
      if (path === '/api/stats/search/export') {
        return new Response(csv(applyFilter(base(url.searchParams), url.searchParams)), { headers: {
          'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="file-access-demo.csv"' } });
      }
      const handler = GET[path];
      if (handler) {
        const body = handler(url.searchParams);
        if (body && body.__status) { const { __status, ...rest } = body; return json(rest, __status); }
        return json(body);
      }
      return json({ error: READ_ONLY() }, 403);
    }
    if (path === '/api/auth/logout') return json({});
    if (path === '/api/settings/setup/done') return json({ done: true });
    return json({ error: READ_ONLY() }, 403);
  };
})();
