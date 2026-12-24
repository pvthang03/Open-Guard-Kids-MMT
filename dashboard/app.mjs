// Điểm vào của dashboard: điều hướng giữa các màn hình và xử lý sự kiện.
// session.mjs = trạng thái + gọi API (cookie + CSRF), views.mjs = dựng HTML, core.mjs = hàm thuần có unit test.
import {days, escapeHtml as e, policyFromForm, remainingCode} from './core.mjs';
import {$, api, busy, confirmAction, ownDevices, signedOut, state, toast} from './session.mjs';
import {
  auditPageHTML, childCornerHTML, devicesHTML, errorPageHTML, noDeviceHTML, overviewHTML, policyHTML,
  privacyHTML, requestsHTML, scheduleHTML, securityHTML, welcomeHTML,
} from './views.mjs';

const titles = {
  overview: 'Tổng quan', devices: 'Con & thiết bị', policy: 'Luật gia đình', requests: 'Lời nhắn của con',
  audit: 'Nhật ký thay đổi', child: 'Góc của con', privacy: 'Quyền riêng tư',
};

// ───────────── tải dữ liệu + vẽ màn hình ─────────────
async function loadFamily() {
  const session = state.csrf;
  const [children, devices] = await Promise.all([api('/children'), api('/devices')]);
  if (session !== state.csrf) return;          // đã đăng xuất trong lúc chờ
  state.children = children;
  state.devices = devices;
  if (!children.some(c => String(c.id) === state.child)) state.child = children[0] ? String(children[0].id) : '';
  $('#child-select').innerHTML = children.length
    ? children.map(c => `<option value="${c.id}">${e(c.name)}</option>`).join('')
    : '<option value="">Chưa có hồ sơ</option>';
  $('#child-select').value = state.child;
}

async function enter() {
  const session = state.csrf;
  await loadFamily();
  if (session !== state.csrf) return;
  $('#login').hidden = true;
  $('#workspace').hidden = false;
  await render();
}

async function loadPolicy() {
  try {
    return await api(`/policies/current?child_id=${state.child}`);
  } catch (error) {
    if (error.message !== 'Chưa có policy') throw error;
    return api('/policies/current');           // con chưa có luật riêng -> luật mặc định của cả nhà
  }
}

async function pageHTML(page, generation) {
  if (page === 'privacy') return privacyHTML() + securityHTML();
  if (page === 'devices') return devicesHTML();
  if (!state.child) return welcomeHTML();
  if (page === 'overview') return overviewHTML(await api(`/reports/children/${state.child}?days=7`));
  if (page === 'policy') {
    const policy = await loadPolicy();
    if (generation !== state.generation) return null;
    state.policy = policy;
    state.policyDirty = false;
    state.schedule = policy.config_data.weekly_schedule.map(row => [...row]);
    return policyHTML(policy);
  }
  if (page === 'requests') {
    const [requests, tasks] = await Promise.all([
      api(`/requests?child_id=${state.child}&limit=200`),
      api(`/tasks?child_id=${state.child}`),
    ]);
    return requestsHTML(requests, tasks);
  }
  if (page === 'audit') return auditPageHTML(await api('/audit?limit=200'));
  if (page === 'child') {
    const device = ownDevices().find(d => d.is_active);
    if (!device) return noDeviceHTML();
    const [report, policy, audit] = await Promise.all([
      api(`/reports/device/${device.id}?days=1`),
      api(`/policy/${device.id}`),
      api(`/audit/device/${device.id}?limit=100`),
    ]);
    return childCornerHTML(report, policy, audit);
  }
  return null;
}

async function render() {
  const generation = ++state.generation;      // lần render mới hơn sẽ thắng
  const page = state.page;
  $('#breadcrumb').textContent = titles[page];
  document.querySelectorAll('[data-page]').forEach(button => {
    button.classList.toggle('active', button.dataset.page === page);
    button.setAttribute('aria-current', button.dataset.page === page ? 'page' : 'false');
  });
  $('#main').innerHTML = '<p class="loading" role="status">Đang tải góc gia đình…</p>';
  const show = html => {
    if (html != null && state.csrf && generation === state.generation) $('#main').innerHTML = html;
  };
  try {
    show(await pageHTML(page, generation));
  } catch (error) {
    show(errorPageHTML(error.message));
  }
}

async function leavePolicy(title, message) {
  return !(state.page === 'policy' && state.policyDirty) || confirmAction(title, message);
}

async function navigate(page) {
  if (!await leavePolicy('Rời trang luật?', 'Các thay đổi chưa lưu sẽ bị bỏ. Tiếp tục rời trang?')) return;
  state.page = page;
  await render();
}

// ───────────── đăng nhập / đăng ký ─────────────
let register = false;
$('#auth-toggle').addEventListener('click', () => {
  register = !register;
  $('#auth-form button').textContent = register ? 'Tạo tài khoản ↗' : 'Đăng nhập ↗';
  $('#auth-toggle').textContent = register ? 'Đã có tài khoản? Đăng nhập' : 'Chưa có tài khoản? Đăng ký';
  $('#auth-form [name=password]').autocomplete = register ? 'new-password' : 'current-password';
  $('#auth-error').textContent = '';
});

$('#auth-form').addEventListener('submit', async event => {
  event.preventDefault();
  $('#auth-error').textContent = '';
  const button = event.submitter;
  button.disabled = true;
  try {
    const data = Object.fromEntries(new FormData(event.target));
    if (register) await api('/auth/parent/register', {method: 'POST', body: data, publicRequest: true});
    if (!data.otp) delete data.otp;
    const response = await api('/auth/session', {method: 'POST', body: data, publicRequest: true});
    state.csrf = response.csrf_token;
    state.parent = response.parent;
    $('#otp-label').hidden = true;
    event.target.reset();
    await enter();
  } catch (error) {
    $('#auth-error').textContent = error.message;
    if (error.twoFactor) {              // tài khoản bật TOTP: hiện ô nhập mã 6 số
      $('#otp-label').hidden = false;
      $('#auth-form [name="otp"]').focus();
    }
  } finally {
    button.disabled = false;
  }
});

$('#logout').addEventListener('click', event => busy(event.currentTarget, async () => {
  await api('/auth/session', {method: 'DELETE'});
  signedOut();
}));

// ───────────── thanh điều hướng ─────────────
$('#navigation').addEventListener('click', event => {
  const page = event.target.closest('[data-page]')?.dataset.page;
  if (page) navigate(page);
});

$('#child-select').addEventListener('change', async event => {
  if (!await leavePolicy('Đổi hồ sơ của con?', 'Các thay đổi luật chưa lưu sẽ bị bỏ.')) {
    event.target.value = state.child;
    return;
  }
  state.child = event.target.value;
  await render();
});

$('#refresh').addEventListener('click', event => busy(event.currentTarget, async () => {
  if (!await leavePolicy('Tải lại luật?', 'Các thay đổi chưa lưu sẽ bị bỏ.')) return;
  await loadFamily();
  await render();
}));

// ───────────── nút trong nội dung trang ─────────────
const COMMAND_CONFIRM = {
  UNLOCK: ['Mở khóa máy?',
           'Nếu máy đã hết giờ hoặc ngoài lịch, lệnh này cho phép dùng trong phần còn lại của ngày.'],
  PAUSE_2H: ['Tạm nghỉ 2 giờ?',
             'Trong 2 giờ máy không khóa, không chặn ứng dụng hay trang web và thời gian dùng không bị trừ vào '
             + 'hạn mức. Con sẽ thấy thông báo, việc này được ghi vào nhật ký.'],
};

async function sendCommand(button) {
  const type = button.dataset.command;
  if (COMMAND_CONFIRM[type] && !await confirmAction(...COMMAND_CONFIRM[type])) return;
  const response = await api(`/devices/${button.dataset.device}/commands`, {method: 'POST', body: {type}});
  toast(response.delivered_realtime
    ? 'Đã gửi lệnh tới máy. Chờ máy xác nhận áp dụng.'
    : 'Đã lưu lệnh. Máy sẽ nhận khi kết nối lại trước khi lệnh hết hạn.');
}

function setSchedule(preset) {
  state.policyDirty = true;
  const allowed = s => preset === 'all' || (preset === 'school' && s >= 14 && s < 42);   // 07:00–21:00
  state.schedule = days.map(() => Array.from({length: 48}, (_, s) => (allowed(s) ? 1 : 0)));
  $('#schedule-grid').innerHTML = scheduleHTML();
}

function toggleSlot(button) {
  const [d, s] = button.dataset.slot.split(',').map(Number);
  state.schedule[d][s] ^= 1;
  state.policyDirty = true;
  button.setAttribute('aria-pressed', Boolean(state.schedule[d][s]));
}

async function exportCsv() {
  const response = await api(`/reports/children/${state.child}/export.csv?days=7`, {raw: true});
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement('a');
  link.href = url;
  link.download = `openguard-${state.child}.csv`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function onMainClick(button) {
  const d = button.dataset;
  if (d.go) return navigate(d.go);
  if (d.action === 'retry') return render();
  if (d.action === 'totp-setup') {
    state.totpSetup = await api('/auth/totp/setup', {method: 'POST'});
    return render();
  }
  if (d.slot) return toggleSlot(button);
  if (d.schedule) return setSchedule(d.schedule);
  if (d.command) return sendCommand(button);
  if (d.taskReward) {
    const result = await api(`/tasks/${d.taskReward}/reward`, {method: 'POST'});
    toast(result.command_ids.length
      ? `Đã thưởng ${result.reward_minutes} phút cho con.`
      : 'Đã ghi nhận. Con chưa có máy nào đang ghép đôi để cộng giờ.');
    return render();
  }
  if (d.taskCancel) {
    if (!await confirmAction('Hủy nhiệm vụ?', 'Nhiệm vụ sẽ không còn hiện trên máy của con.')) return;
    await api(`/tasks/${d.taskCancel}`, {method: 'DELETE'});
    return render();
  }
  if (d.revoke) {
    if (!await confirmAction('Gỡ thiết bị?',
                             'Máy sẽ ngừng ghi nhận và token bị thu hồi. Muốn dùng lại cần ghép đôi mới.')) return;
    await api(`/devices/${d.revoke}`, {method: 'DELETE'});
    await loadFamily();
    await render();
    return toast('Đã gỡ thiết bị.');
  }
  if (button.id === 'delete-data') {
    if (!await confirmAction('Xóa dữ liệu của con?', 'Xóa sự kiện và yêu cầu trên máy chủ. Lệnh xóa bộ đệm được '
        + 'gửi đến các máy đang ghép; máy ngoại tuyến có thể chưa nhận. Nhật ký kiểm toán được giữ riêng.')) return;
    await api(`/children/${state.child}/events`, {method: 'DELETE'});
    return toast('Đã xóa dữ liệu máy chủ và gửi lệnh xóa bộ đệm. Kiểm tra lại các máy ngoại tuyến.');
  }
  if (button.id === 'export') return exportCsv();
}

$('#main').addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || (button.type === 'submit' && button.form)) return;   // nút submit do handler 'submit' lo
  busy(button, () => onMainClick(button));
});

// ───────────── form trong nội dung trang ─────────────
const forms = {
  async 'child-form'(data) {
    const child = await api('/children', {method: 'POST', body: {name: data.get('name')}});
    state.child = String(child.id);
    await loadFamily();
    await render();
    toast('Đã thêm hồ sơ của con.');
  },
  async 'enroll-form'(data) {
    const body = {child_id: Number(state.child), device_name: data.get('device_name')};
    const response = await api('/devices/enrollment-codes', {method: 'POST', body});
    state.code = {...response, child: state.child};
    await loadFamily();
    await render();
  },
  async 'policy-form'(data) {
    const config = policyFromForm(data, state.policy.config_data, state.schedule);
    const result = await api('/policies', {method: 'PUT', body: {child_id: Number(state.child), config}});
    toast(`Đã lưu luật phiên bản ${result.version}. Máy nhận qua kết nối trực tiếp hoặc heartbeat.`);
    await render();
  },
  async 'task-form'(data) {
    const body = {child_id: Number(state.child), title: data.get('title'),
                  reward_minutes: Number(data.get('reward_minutes'))};
    await api('/tasks', {method: 'POST', body});
    toast('Đã giao nhiệm vụ cho con.');
    await render();
  },
  async 'totp-enable-form'(data) {
    state.parent = await api('/auth/totp/enable', {method: 'POST', body: {code: data.get('code')}});
    state.totpSetup = null;
    toast('Đã bật xác thực 2 bước. Lần đăng nhập sau cần mã 6 số.');
    await render();
  },
  async 'totp-disable-form'(data) {
    const body = {password: data.get('password'), code: data.get('code')};
    state.parent = await api('/auth/totp/disable', {method: 'POST', body});
    toast('Đã tắt xác thực 2 bước.');
    await render();
  },
  async 'account-delete-form'(data) {
    if (!await confirmAction('Xóa tài khoản vĩnh viễn?',
                             'Mọi dữ liệu của gia đình sẽ bị xóa và không thể khôi phục.')) return;
    const body = {password: data.get('password'), confirm: data.get('confirm')};
    if (data.get('otp')) body.otp = data.get('otp');
    const result = await api('/auth/account/delete', {method: 'POST', body});
    signedOut();
    toast(`Đã xóa tài khoản: ${result.children} hồ sơ con, ${result.devices} thiết bị, ${result.events} sự kiện.`);
  },
};

async function decideRequest(form, data, button) {
  const body = {approve: button.value === 'yes', reply: data.get('reply'), add_to_whitelist: true};
  await api(`/requests/${form.dataset.decision}/decision`, {method: 'POST', body});
  toast('Đã gửi câu trả lời cho con.');
  await render();
}

$('#main').addEventListener('submit', event => {
  event.preventDefault();
  const form = event.target;
  const button = event.submitter;
  busy(button, async () => {
    const data = new FormData(form);
    if (forms[form.id]) return forms[form.id](data);
    if (form.dataset.decision) return decideRequest(form, data, button);
  });
});

// Trang Luật: đánh dấu có thay đổi chưa lưu để hỏi trước khi rời trang
for (const type of ['input', 'change']) {
  $('#main').addEventListener(type, event => {
    if (event.target.closest('#policy-form')) state.policyDirty = true;
  });
}

// ───────────── hẹn giờ ─────────────
setInterval(() => {
  const label = $('#code-countdown');
  if (!label || !state.code) return;
  const left = remainingCode(state.code.expires_at);
  label.textContent = left === '0:00' ? 'Mã đã hết hạn. Tạo mã mới để ghép đôi.' : `Còn ${left}`;
}, 1000);

// Mỗi phút làm mới các trang chỉ đọc; bỏ qua khi người dùng đang gõ hoặc đang mở hộp xác nhận
setInterval(() => {
  const typing = $('#main input:focus')
    || [...document.querySelectorAll('[data-decision] input')].some(input => input.value);
  if (state.csrf && !document.hidden && ['overview', 'requests', 'child'].includes(state.page)
      && !typing && !$('#confirm-dialog').open) render();
}, 60000);

// Tải lại trang: cookie còn hạn thì lấy lại mã CSRF của phiên và vào thẳng dashboard
api('/auth/session', {quiet: true})
  .then(session => {
    state.csrf = session.csrf_token;
    state.parent = session.parent;
    return enter();
  })
  .catch(() => { if (state.csrf) signedOut(); });
