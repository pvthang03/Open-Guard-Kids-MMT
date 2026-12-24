// Các hàm dựng HTML cho từng màn hình. Mọi giá trị từ API đều đi qua e() (escapeHtml) trước khi chèn.
import {categories, days, escapeHtml as e, duration, isOnline} from './core.mjs';
import {childName, date, ownDevices, state} from './session.mjs';

const todayLabel = () => new Date().toLocaleDateString('vi-VN', {
  weekday: 'long', day: 'numeric', month: 'long', timeZone: 'Asia/Ho_Chi_Minh',
});

// ───────────── khối dùng chung ─────────────
export function heading(title, subtitle, actions = '') {
  return `<div class="page-heading">
    <div>
      <span class="eyebrow">GIA ĐÌNH LÀ ĐIỂM TỰA</span>
      <h1 style="margin-top:12px">${e(title)}</h1>
      <p>${e(subtitle)}</p>
    </div>
    ${actions || `<span class="date-label">${todayLabel()}</span>`}
  </div>`;
}

export const empty = text => `<p class="empty">${e(text)}</p>`;

export function card(title, content, aside = '') {
  return `<section class="card">
    <div class="card-title"><h2>${e(title)}</h2>${aside}</div>
    ${content}
  </section>`;
}

const hero = (title, text, symbol) => `<div class="hero">
  <div><h2>${title}</h2><p>${text}</p></div>
  <span class="hero-symbol" aria-hidden="true">${symbol}</span>
</div>`;

function rank(items = [], unit = 'minutes') {
  if (!items.length) return empty('Chưa có hoạt động trong khoảng thời gian này.');
  const max = Math.max(1, ...items.map(item => item[unit]));
  return items.map((item, i) => `<div class="rank-row">
    <span class="rank-number">${String(i + 1).padStart(2, '0')}</span>
    <div class="rank-body">${e(item.subject)}
      <div class="rank-track">
        <div class="rank-fill" style="width:${Math.max(2, item[unit] / max * 100)}%"></div>
      </div>
    </div>
    <span>${e(item[unit])} ${unit === 'minutes' ? 'phút' : 'lần'}</span>
  </div>`).join('');
}

function chart(items = [], weekly = false) {
  const max = Math.max(1, ...items.map(item => item.usage_minutes));
  const label = item => weekly ? item.week : item.date.slice(5).split('-').reverse().join('/');
  const bars = items.map(item => `<div class="bar-column">
    <span class="bar-value">${e(item.usage_minutes)}′</span>
    <div class="bar" style="height:${Math.max(2, item.usage_minutes / max * 145)}px"
      title="${e(item.date || item.week)}: ${e(item.usage_minutes)} phút"></div>
    <span>${e(label(item))}</span>
  </div>`).join('');
  return `<div class="chart" role="img" aria-label="Thời gian sử dụng ${weekly ? 'theo tuần' : 'theo ngày'}">
    ${bars}
  </div>`;
}

function metric(label, value, note) {
  return `<div class="card">
    <div class="metric-label">${label}</div>
    <div class="metric-value">${value}</div>
    <p class="metric-note">${note}</p>
  </div>`;
}

export function reportHTML(report) {
  const blocked = Number(report.blocked.blocked_app) + Number(report.blocked.blocked_domain);
  return `<div class="metrics">
      ${metric(`Thời gian sử dụng · ${e(report.period_start)} — ${e(report.period_end)}`,
               e(duration(report.total_usage_minutes * 60)),
               'Thời gian hoạt động, đã trừ lúc khóa máy và không thao tác lâu.')}
      ${metric('Ứng dụng đã dùng', report.top_apps.length, 'Hiển thị tối đa 10 ứng dụng nổi bật.')}
      ${metric('Lần được bảo vệ', blocked, `${e(report.blocked.blocked_domain)} lần chặn trang · `
               + `${e(report.blocked.blocked_app)} lần chặn ứng dụng`)}
    </div>
    <div class="grid-2">
      ${card('Nhịp sử dụng mỗi ngày', chart(report.daily), '<span class="pill">Giờ Việt Nam</span>')}
      ${card('Ứng dụng nổi bật', rank(report.top_apps))}
    </div>
    <div class="grid-equal">
      ${card('Nhìn lại theo tuần', chart(report.weekly, true))}
      ${card('Những trang con ghé thăm', rank(report.top_domains, 'count'),
             '<span class="pill">Truy vấn DNS được gộp</span>')}
    </div>
    ${card('Nội dung đã bị chặn', rank(report.top_blocked, 'count'))}`;
}

// ───────────── Tổng quan ─────────────
export function overviewHTML(report) {
  return heading(`Một ngày tốt lành, gia đình ${childName()}.`,
                 'Một góc nhỏ để hiểu con hơn và cùng con tìm sự cân bằng.',
                 '<button id="export" class="small">↓ Xuất báo cáo CSV</button>')
    + hero('Cùng con, từng thói quen nhỏ.',
           'Mọi giới hạn đều rõ ràng. Con xem được cùng báo cáo và luôn có thể gửi lời nhắn cho bố mẹ.', '☀')
    + reportHTML(report);
}

export function welcomeHTML() {
  return heading('Bắt đầu hành trình cùng con.', 'Tạo hồ sơ đầu tiên để đặt giới hạn và kết nối máy tính.')
    + '<button class="primary" data-go="devices">Thêm hồ sơ của con ↗</button>';
}

// ───────────── Con & thiết bị ─────────────
function deviceCommands(id) {
  const button = (type, text, extra = '') => {
    const cls = type === 'ADD_TIME_15M' ? 'small primary' : 'small';
    return `<button class="${cls}" data-command="${type}" data-device="${id}"${extra}>${text}</button>`;
  };
  return button('LOCK_NOW', 'Khóa ngay')
    + button('UNLOCK', 'Mở khóa')
    + button('ADD_TIME_15M', '+15 phút')
    + button('PAUSE_2H', 'Tạm nghỉ 2 giờ', ' title="Tạm dừng toàn bộ kiểm soát trong 2 giờ, có ghi nhật ký"')
    + button('RESUME_CONTROL', 'Bật lại kiểm soát');
}

function deviceRow(device) {
  const online = isOnline(device);
  const status = online ? 'Đang hoạt động' : device.is_active ? 'Ngoại tuyến' : 'Chưa ghép / đã gỡ';
  return `<article class="device-row">
    <div class="device-header">
      <h3>▣ ${e(device.name || `Máy ${device.id}`)}</h3>
      <span class="pill ${online ? '' : 'offline'}">${status}</span>
    </div>
    <p>Lần kết nối gần nhất: ${e(date(device.last_seen_at))}<br>
      Đã dùng theo heartbeat gần nhất: ${e(duration(device.quota_used_sec))}
      · Luật v${device.applied_policy_version}</p>
    <div class="actions">
      ${device.is_active ? deviceCommands(device.id) : ''}
      <button class="small danger" data-revoke="${device.id}">Gỡ thiết bị</button>
    </div>
  </article>`;
}

export function devicesHTML() {
  const name = e(childName());
  const showCode = state.code && state.code.child === state.child;
  const childForm = `<form id="child-form">
    <label>Tên hoặc biệt danh<input name="name" required maxlength="100" placeholder="Ví dụ: Bé Na"></label>
    <p class="hint">Dùng biệt danh để hạn chế thông tin cá nhân.</p>
    <button class="primary" type="submit">+ Thêm con</button>
  </form>`;
  const enrollForm = `<form id="enroll-form">
      <label>Tên máy<input name="device_name" required maxlength="100" placeholder="Máy học tập"></label>
      <p class="hint">Đang ghép cho ${name}. Nhập mã trong cửa sổ OpenGuard Kids trên máy của con.</p>
      <button type="submit" class="primary" ${state.child ? '' : 'disabled'}>Tạo mã ghép đôi ↗</button>
    </form>
    <div id="enroll-code" ${showCode ? '' : 'hidden'} class="code-box">Mã dùng một lần`
    + `<strong>${e(state.code?.enrollment_code || '')}</strong><span id="code-countdown"></span></div>`;
  const wipe = `<p class="hint">Xóa báo cáo và yêu cầu trên máy chủ, gửi lệnh xóa bộ đệm tới các máy đang ghép.
      Máy ngoại tuyến cần kết nối lại; kiểm tra xác nhận trên từng máy. Nhật ký kiểm toán được giữ riêng.</p>
    <button class="danger" id="delete-data" ${state.child ? '' : 'disabled'}>Xóa dữ liệu của ${name}</button>`;
  const devices = ownDevices().map(deviceRow).join('');
  return heading('Một gia đình. Cùng kết nối.',
                 'Mỗi máy được ghép đôi bằng mã dùng một lần, có hiệu lực trong 10 phút.')
    + `<div class="grid-equal">${card('Thêm hồ sơ của con', childForm)}${card('Ghép một máy mới', enrollForm)}</div>`
    + card(`Thiết bị của ${childName()}`, devices || empty('Chưa có thiết bị. Tạo mã để ghép máy đầu tiên.'))
    + `<div class="section">${card('Xóa dữ liệu hoạt động', wipe)}</div>`;
}

// ───────────── Luật gia đình ─────────────
const numberInput = (label, name, min, max, value, extra = '') => `<label>${label}`
  + `<input name="${name}" type="number" min="${min}" max="${max}" value="${value}" required>${extra}</label>`;
const option = (value, current, text) =>
  `<option value="${value}" ${current === value ? 'selected' : ''}>${text}</option>`;

export function scheduleHTML() {
  const hours = Array.from({length: 24}, (_, h) => `<span class="hour">${String(h).padStart(2, '0')}</span>`);
  const time = s => `${Math.floor(s / 2)}:${s % 2 ? '30' : '00'}`;
  const rows = state.schedule.map((row, d) => `<span class="day">${days[d]}</span>` + row.map((value, s) =>
    `<button type="button" data-slot="${d},${s}" aria-pressed="${Boolean(value)}"`
    + ` aria-label="${days[d]}, ${time(s)} đến ${time(s + 1)}"></button>`).join(''));
  return `<span></span>${hours.join('')}${rows.join('')}`;
}

export function policyHTML(policy) {
  const c = policy.config_data;
  const apps = values => (values || []).map(r => r.name + (r.sha256 ? ` | ${r.sha256}` : '')).join('\n');
  const scope = policy.child_id == null
    ? 'Con đang dùng luật mặc định. Lưu sẽ tạo luật riêng cho con.'
    : 'Đang chỉnh luật riêng của con.';
  const time = `<div class="form-grid">
      ${numberInput('Ngày thường (phút)', 'weekday', 0, 1440, c.daily_quota.weekday_minutes)}
      ${numberInput('Cuối tuần (phút)', 'weekend', 0, 1440, c.daily_quota.weekend_minutes)}
      ${numberInput('Ân hạn lưu bài (giây)', 'grace', 0, 600, c.grace_seconds)}
      ${numberInput('Không thao tác (phút)', 'idle', 1, 60, c.idle_timeout_minutes)}
      ${numberInput('Nhắc nghỉ mắt 20-20-20 sau mỗi (phút)', 'eye_break', 0, 120, c.eye_break_minutes ?? 20,
                    '<span class="hint">0 = tắt. Nhìn xa 6 mét trong 20 giây.</span>')}
    </div>`;
  const offline = `<div class="form-grid">
      ${numberInput('Giữ luật ngoại tuyến (ngày)', 'offline_days', 1, 90, c.offline.max_days)}
      <label>Sau khoảng thời gian trên<select name="offline_mode">
        ${option('fail_closed', c.offline.on_expire, 'Chỉ mở trang học tập và được phép')}
        ${option('fail_open', c.offline.on_expire, 'Giữ danh sách chặn tường minh')}
      </select></label>
    </div>
    <p class="hint section">Luật thời gian vẫn áp dụng từ bản đệm. Cảnh báo mặc định ở các mốc 10, 5 và 1 phút.</p>`;
  const schedule = `<p class="hint">Mỗi ô = 30 phút. Xanh = được dùng. Bấm ô hoặc dùng Tab và phím cách để đổi.</p>
    <div class="schedule-tools">
      <button type="button" data-schedule="school">07:00–21:00 mỗi ngày</button>
      <button type="button" data-schedule="all">Cho phép cả tuần</button>
      <button type="button" data-schedule="none">Xóa lịch</button>
    </div>
    <div class="schedule-wrap"><div id="schedule-grid" class="schedule">${scheduleHTML()}</div></div>`;
  const appRules = `<label>Chế độ<select name="app_mode">
      ${option('blacklist', c.apps.mode, 'Chặn các ứng dụng trong danh sách')}
      ${option('whitelist', c.apps.mode, 'Chỉ cho phép ứng dụng trong danh sách')}
    </select></label>
    <p class="hint">Mỗi dòng: tên.exe hoặc tên.exe | SHA-256. Mã băm giúp nhận diện ứng dụng bị đổi tên.</p>
    <label>Danh sách chặn<textarea name="app_blacklist">${e(apps(c.apps.blacklist))}</textarea></label>
    <label class="section">Danh sách cho phép`
    + `<textarea name="app_whitelist">${e(apps(c.apps.whitelist))}</textarea></label>`;
  const web = `<label>Miền bị chặn<textarea name="domain_blacklist" placeholder="example.com">`
    + `${e(c.domains.blacklist.join('\n'))}</textarea></label>
    <label class="section">Miền được phép<textarea name="domain_whitelist">`
    + `${e(c.domains.whitelist.join('\n'))}</textarea></label>
    <p class="hint">Mỗi dòng một tên miền, không dán URL. Miền con áp dụng cùng luật.</p>
    <label class="check-label">`
    + `<input type="checkbox" name="safesearch" ${c.domains.enforce_safesearch ? 'checked' : ''}>`
    + `Bật tìm kiếm an toàn</label>`;
  const groups = Object.entries(categories).map(([key, label]) => `<div>
      <label class="check-label"><input type="checkbox" name="blocked_categories" value="${key}"`
    + ` ${c.domains.blocked_categories.includes(key) ? 'checked' : ''}>Chặn nhóm ${e(label)}</label>
      <label class="section">Ngân sách ${e(label)} (phút/ngày)<input type="number" min="0" max="1440"`
    + ` name="budget_${key}" value="${c.category_budgets_minutes[key] ?? ''}"`
    + ` placeholder="Để trống: không giới hạn"></label>
    </div>`).join('');
  return heading(`Luật gia đình, dành cho ${childName()}.`,
                 'Lưu tạo phiên bản mới và ghi nhật ký để con hiểu mọi thay đổi.')
    + `<form id="policy-form">
      <div class="notice">${scope} Không thể chặn Tổng đài 111 và các cổng giáo dục được bảo vệ.</div>
      <div class="grid-equal">${card('Thời gian mỗi ngày', time)}${card('Khi mất kết nối lâu', offline)}</div>
      ${card('Lịch sử dụng trong tuần', schedule)}
      <div class="grid-equal section">${card('Ứng dụng', appRules)}${card('Trang web', web)}</div>
      ${card('Nhóm nội dung & ngân sách', `<div class="form-grid">${groups}</div>`)}
      <div class="policy-sticky">
        <span>Đang xem phiên bản ${policy.version}. Con sẽ thấy thay đổi trong nhật ký.</span>
        <button class="primary" type="submit">Lưu luật gia đình ↗</button>
      </div>
    </form>`;
}

// ───────────── Lời nhắn + nhiệm vụ ─────────────
function requestHTML(row) {
  const title = row.type === 'more_time' ? '◷ Con xin thêm 15 phút' : '♡ Con nghĩ nội dung bị chặn nhầm';
  const status = {pending: 'Đang chờ', approved: 'Đã đồng ý', denied: 'Đã từ chối'}[row.status];
  const answer = row.status === 'pending'
    ? `<form data-decision="${row.id}">
        <label>Lời nhắn cho con<input name="reply" maxlength="200" required
          placeholder="Giải thích ngắn gọn, nhẹ nhàng với con"></label>
        <div class="actions section">
          <button type="submit" name="approve" value="yes" class="primary small">`
      + `Đồng ý${row.type === 'more_time' ? ' +15 phút' : ''}</button>
          <button type="submit" name="approve" value="no" class="small">Chưa đồng ý</button>
        </div>
      </form>`
    : `<p>Bố mẹ: ${e(row.parent_reply || 'Đã phản hồi yêu cầu.')}</p>`;
  return `<article class="request-row">
    <div class="device-header"><h3>${title}</h3><span class="pill">${status}</span></div>
    <p>${e(row.subject || '')} ${row.message ? '· ' + e(row.message) : ''}<br>
      ${e(date(row.created_at))} · Máy ${row.device_id}</p>
    ${answer}
  </article>`;
}

function taskRow(t) {
  const label = {open: 'Chưa xong', claimed: 'Con báo đã xong', rewarded: 'Đã thưởng', cancelled: 'Đã hủy'};
  const claimed = t.claimed_at ? ` · con báo xong lúc ${e(date(t.claimed_at))}` : '';
  const actions = ['open', 'claimed'].includes(t.status)
    ? `<div class="actions">
        <button class="small primary" data-task-reward="${t.id}">Xác nhận và thưởng</button>
        <button class="small danger" data-task-cancel="${t.id}">Hủy</button>
      </div>`
    : '';
  return `<article class="request-row">
    <div class="device-header"><h3>${e(t.title)}</h3><span class="pill">${e(label[t.status] || t.status)}</span></div>
    <p>Thưởng ${e(t.reward_minutes)} phút · giao lúc ${e(date(t.created_at))}${claimed}</p>
    ${actions}
  </article>`;
}

function tasksHTML(tasks) {
  const rewards = [15, 30, 45, 60].map(m => `<option value="${m}">${m} phút</option>`).join('');
  const form = `<form id="task-form" class="form-grid">
    <label>Nhiệm vụ<input name="title" required maxlength="120" placeholder="Ví dụ: Làm xong bài tập toán"></label>
    <label>Thưởng<select name="reward_minutes">${rewards}</select></label>
    <div class="full"><button class="primary" type="submit">Giao nhiệm vụ</button></div>
  </form>`;
  return card('Nhiệm vụ thưởng giờ', `<p class="muted">Con thấy nhiệm vụ trên biểu tượng OpenGuard Kids và bấm
      "Em đã làm xong". Bố mẹ xác nhận thì máy được cộng giờ.</p>
    ${form}
    <div class="section">${tasks.map(taskRow).join('') || empty('Chưa có nhiệm vụ nào.')}</div>`);
}

export function requestsHTML(requests, tasks) {
  const inbox = requests.length
    ? requests.map(requestHTML).join('')
    : empty('Chưa có yêu cầu nào. Khi con gửi lời nhắn, bố mẹ sẽ thấy ở đây.');
  return heading('Con có điều muốn nói.', 'Mỗi lời nhắn đều xứng đáng có một câu trả lời.')
    + card('Hộp lời nhắn', inbox)
    + `<div class="section">${tasksHTML(tasks)}</div>`;
}

// ───────────── Nhật ký ─────────────
const actionNames = {
  'policy.update': 'Bố mẹ cập nhật luật',
  'command.send': 'Bố mẹ gửi lệnh',
  'device.enroll': 'Máy được ghép đôi',
  'device.revoke': 'Máy được gỡ',
  'request.create': 'Con gửi lời nhắn',
  'request.decide': 'Bố mẹ trả lời',
  'child.data_delete': 'Xóa dữ liệu hoạt động',
  'auth.login': 'Đăng nhập',
  'auth.logout': 'Đăng xuất',
  'auth.totp_enable': 'Bật xác thực 2 bước',
  'auth.totp_disable': 'Tắt xác thực 2 bước',
  'auth.totp_failed': 'Nhập sai mã 2 bước',
  'task.create': 'Bố mẹ giao nhiệm vụ',
  'task.claim': 'Con báo đã làm xong nhiệm vụ',
  'task.reward': 'Bố mẹ thưởng giờ',
  'task.cancel': 'Bố mẹ hủy nhiệm vụ',
  'enrollment_code.create': 'Tạo mã ghép đôi',
};
const actorName = {device: 'Máy của con', system: 'Hệ thống'};

export function auditHTML(entries) {
  if (!entries.length) return empty('Chưa có thay đổi nào.');
  return entries.map(row => `<article class="audit-row">
    <strong>${e(actionNames[row.action] || row.action)}</strong>
    <p>${e(date(row.timestamp))} · ${actorName[row.actor_type] || 'Phụ huynh'}</p>
    <details><summary>Xem giá trị trước và sau</summary>
      <pre>${e(JSON.stringify({truoc: row.old_value, sau: row.new_value}, null, 2))}</pre>
    </details>
  </article>`).join('');
}

export function auditPageHTML(entries) {
  return heading('Những thay đổi, luôn rõ ràng.', 'Nhật ký của cả gia đình: ai thay đổi điều gì và khi nào.')
    + card('200 thay đổi gần nhất', auditHTML(entries));
}

// ───────────── Góc của con ─────────────
// Luật viết thành câu và lịch tô màu để trẻ đọc được (thay cho khối JSON thô).
const slotTime = slot => `${String(Math.floor(slot / 2)).padStart(2, '0')}:${slot % 2 ? '30' : '00'}`;

function scheduleRanges(row) {
  const ranges = [];
  let start = null;
  [...row, 0].forEach((allowed, slot) => {
    if (allowed && start === null) start = slot;
    else if (!allowed && start !== null) {
      ranges.push(`${slotTime(start)}–${slotTime(slot)}`);
      start = null;
    }
  });
  return ranges.join(', ') || 'Nghỉ cả ngày';
}

function childScheduleHTML(schedule) {
  const rows = schedule.map((row, d) => `<div class="rule-day">
      <strong>${days[d]}</strong>
      <div class="day-strip" role="img" aria-label="${days[d]}: ${e(scheduleRanges(row))}">
        ${row.map(v => `<i${v ? ' class="on"' : ''}></i>`).join('')}
      </div>
      <span>${e(scheduleRanges(row))}</span>
    </div>`).join('');
  return `<p class="rule-legend"><i class="on"></i> Được dùng máy <i></i> Giờ nghỉ</p>
    <div class="rule-days">${rows}
      <div class="day-scale"><span></span><div><span>0h</span><span>6h</span><span>12h</span>`
    + `<span>18h</span><span>24h</span></div><span></span></div>
    </div>`;
}

function childRulesHTML(config) {
  const apps = config.apps || {};
  const domains = config.domains || {};
  const offline = config.offline || {};
  const names = (items, none) => (items?.length ? items.join(', ') : none);
  const appNames = rules => (rules || []).map(rule => rule.name);
  const warn = config.warn_before_minutes?.length ? config.warn_before_minutes : [10, 5, 1];
  const rows = [
    ['Trang web bị chặn', names(domains.blacklist, 'Không có')],
    ['Trang web luôn mở được', names(domains.whitelist, 'Không có danh sách riêng')],
    ['Nhóm trang bị chặn', names((domains.blocked_categories || []).map(c => categories[c] || c), 'Không có')],
    ['Tìm kiếm an toàn', domains.enforce_safesearch
      ? 'Đang bật: kết quả tìm kiếm được lọc cho phù hợp với em' : 'Đang tắt'],
    apps.mode === 'whitelist'
      ? ['Ứng dụng em được dùng', `Chỉ các ứng dụng: ${names(appNames(apps.whitelist), 'chưa có ứng dụng nào')}`]
      : ['Ứng dụng bị chặn', names(appNames(apps.blacklist), 'Không có')],
    ...Object.entries(config.category_budgets_minutes || {}).map(([category, minutes]) =>
      [`Giới hạn nhóm ${categories[category] || category}`, `${duration(minutes * 60)} mỗi ngày`]),
    ['Khi sắp hết giờ', `Em được nhắc trước ${warn.join(', ')} phút. Hết giờ em còn `
      + `${config.grace_seconds ?? 60} giây để lưu bài.`],
    ['Không tính giờ khi', `Em không dùng chuột và bàn phím quá ${config.idle_timeout_minutes ?? 5} phút.`],
    ['Nghỉ mắt', config.eye_break_minutes
      ? `Cứ ${config.eye_break_minutes} phút máy nhắc em nhìn ra xa 20 giây.` : 'Đang tắt'],
    ['Khi máy mất kết nối lâu', `Sau ${offline.max_days ?? 7} ngày không kết nối được, `
      + (offline.on_expire === 'fail_open'
        ? 'máy chỉ chặn những trang bố mẹ ghi tên.'
        : 'em chỉ mở được trang học tập và trang bố mẹ cho phép.')],
  ];
  return `<ul class="rule-list">${rows.map(([label, text]) =>
    `<li><strong>${e(label)}</strong><span>${e(text)}</span></li>`).join('')}</ul>`;
}

export function childCornerHTML(report, policy, audit) {
  const q = policy.config.daily_quota;
  const rules = `<p>Ngày thường: <strong>${e(duration(q.weekday_minutes * 60))}</strong>
      · Cuối tuần: <strong>${e(duration(q.weekend_minutes * 60))}</strong></p>
    <p>Phiên bản ${policy.version} · Bố mẹ đặt luật này.</p>
    <details><summary>Xem đầy đủ luật và lịch</summary>
      ${childScheduleHTML(policy.config.weekly_schedule || [])}
      ${childRulesHTML(policy.config)}</details>`;
  return `<div class="child-layout">
    ${heading(`Chào ${childName()}! ☀`,
              'Đây là những điều OpenGuard Kids ghi lại về em. Bố mẹ cũng xem cùng số liệu này.')}
    ${hero('Em luôn có tiếng nói.', 'Trên máy của em, bấm biểu tượng OpenGuard Kids để xin thêm giờ, '
           + 'báo chặn nhầm, báo đã làm xong nhiệm vụ hoặc đọc lời nhắn của bố mẹ.', '♡')}
    ${reportHTML(report)}
    <div class="section">${card('Luật đang áp dụng', rules)}</div>
    <div class="section">${card('Bố mẹ đã thay đổi gì?', auditHTML(audit))}</div>
  </div>`;
}

export function noDeviceHTML() {
  return heading('Góc của con', 'Ghép đôi một máy trước để xem luật và nhật ký của con.')
    + empty('Chưa có máy đang được ghép đôi.');
}

// ───────────── Quyền riêng tư + bảo mật tài khoản ─────────────
const privacyItem = (title, text) => `<div class="privacy-item"><strong>${title}</strong>${text}</div>`;

export function privacyHTML() {
  const items = [
    privacyItem('◷ Thời gian & tên ứng dụng', 'Ghi thời gian hoạt động để tính hạn mức và báo cáo. '
      + 'Không đọc nội dung tài liệu, tin nhắn hay email.'),
    privacyItem('▣ Tên miền trang web', 'Chỉ tên miền, không ghi đường dẫn và nội dung trang. '
      + 'Các truy vấn được gộp, không phải số lượt truy cập chính xác.'),
    privacyItem('♡ Con có quyền biết và lên tiếng', 'Con xem cùng báo cáo với bố mẹ, xem luật và nhật ký liên '
      + 'quan tới mình, xin thêm giờ hoặc báo chặn nhầm qua biểu tượng trên máy.'),
    privacyItem('⌁ Lưu trữ & xóa', 'Sự kiện và yêu cầu trên máy chủ được tự xóa sau 90 ngày. Bố mẹ có thể xuất CSV '
      + 'hoặc xóa dữ liệu. Nhật ký kiểm toán được giữ 12 tháng rồi tự xóa. Bố mẹ có thể xóa hẳn tài khoản ở cuối '
      + 'trang này.'),
    privacyItem('☀ Nơi trợ giúp luôn được bảo vệ', 'Tổng đài bảo vệ trẻ em 111 và các cổng giáo dục được bảo vệ '
      + 'không nằm trong danh sách chặn.'),
  ];
  return heading('Một lời hứa với gia đình.', 'Ít dữ liệu hơn. Rõ ràng hơn. Con luôn biết điều gì đang diễn ra.')
    + hero('Đồng hành, không theo dõi lén.', 'Chỉ dùng trên máy tính của trẻ do bạn giám hộ. '
           + 'Biểu tượng OpenGuard Kids luôn hiện để con biết và có thể mở xem.', '♡')
    + card('Ứng dụng biết những gì?', `<div class="privacy-list">${items.join('')}</div>`);
}

const otpInput = (name, label) => `<label>${label}<input name="${name}" inputmode="numeric"`
  + ` autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>`;
const passwordInput = '<label>Mật khẩu<input name="password" type="password" autocomplete="current-password"'
  + ' required maxlength="128"></label>';

function totpCard() {
  const enabled = state.parent?.totp_enabled;
  let body;
  if (enabled) {
    body = `<p class="muted">Đã bật. Mỗi lần đăng nhập cần thêm mã 6 số từ ứng dụng xác thực trên điện thoại.</p>
      <form id="totp-disable-form" class="form-grid">
        ${passwordInput}${otpInput('code', 'Mã 6 số')}
        <div class="full"><button class="danger" type="submit">Tắt xác thực 2 bước</button></div>
      </form>`;
  } else if (state.totpSetup) {
    body = `<p>Mở ứng dụng xác thực (Google Authenticator, Microsoft Authenticator…), chọn
        <strong>nhập khóa thủ công</strong> và dán khóa dưới đây, rồi nhập mã 6 số đầu tiên để xác nhận.</p>
      <div class="code-box"><span class="fine">Khóa bí mật</span>
        <strong id="totp-secret" style="font-size:18px;letter-spacing:2px;overflow-wrap:anywhere">`
      + `${e(state.totpSetup.secret)}</strong>
        <details><summary>Liên kết otpauth://</summary><pre>${e(state.totpSetup.otpauth_uri)}</pre></details>
      </div>
      <form id="totp-enable-form" class="form-grid section">
        ${otpInput('code', 'Mã 6 số')}
        <div class="full"><button class="primary" type="submit">Xác nhận và bật</button></div>
      </form>`;
  } else {
    body = `<p class="muted">Chưa bật. Khi bật, người biết mật khẩu vẫn không vào được nếu không có điện thoại
        của bạn.</p>
      <button class="primary" data-action="totp-setup">Bật xác thực 2 bước</button>`;
  }
  return card('Bảo mật tài khoản · Xác thực 2 bước (TOTP)', body,
              `<span class="pill">${enabled ? 'Đã bật' : 'Chưa bật'}</span>`);
}

function deleteAccountCard() {
  return card('Xóa tài khoản', `<p class="muted">Xóa vĩnh viễn tài khoản cùng mọi hồ sơ của con, thiết bị, luật,
      báo cáo, lời nhắn và nhật ký. Máy của con sẽ tự ngừng hoạt động. Không thể hoàn tác.</p>
    <form id="account-delete-form" class="form-grid">
      ${passwordInput}${state.parent?.totp_enabled ? otpInput('otp', 'Mã 2 bước') : ''}
      <label class="full">Gõ <strong>XOA TAI KHOAN</strong> để xác nhận`
    + `<input name="confirm" required pattern="XOA TAI KHOAN" autocomplete="off"></label>
      <div class="full"><button class="danger" type="submit">Xóa tài khoản vĩnh viễn</button></div>
    </form>`);
}

export function securityHTML() {
  return `<div class="section">${totpCard()}</div><div class="section">${deleteAccountCard()}</div>`;
}

export function errorPageHTML(message) {
  return heading('Chưa tải được dữ liệu', message) + '<button data-action="retry">Thử lại</button>';
}
