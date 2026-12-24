// Hàm thuần dùng chung cho hiển thị và kiểm thử, không phụ thuộc DOM.
export const categories = {
  education: 'Học tập', entertainment: 'Giải trí', social_network: 'Mạng xã hội',
  games: 'Trò chơi', age_inappropriate: 'Không phù hợp lứa tuổi', uncategorized: 'Chưa phân loại',
};
export const days = ['Thứ hai', 'Thứ ba', 'Thứ tư', 'Thứ năm', 'Thứ sáu', 'Thứ bảy', 'Chủ nhật'];
const HTML_ESCAPES = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'};
export const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => HTML_ESCAPES[c]);
export function duration(seconds) {
  if (seconds == null) return 'Không giới hạn';
  const minutes = Math.ceil(Math.max(0, Number(seconds) || 0) / 60);
  return minutes >= 60 ? `${Math.floor(minutes / 60)} giờ ${minutes % 60} phút` : `${minutes} phút`;
}
export function isOnline(device, now = Date.now()) {
  const age = now - Date.parse(device.last_seen_at);
  return device.is_active && Number.isFinite(age) && age >= -10000 && age <= 120000;
}
export function remainingCode(expires, now = Date.now()) {
  const seconds = Math.max(0, Math.ceil((Date.parse(expires) - now) / 1000) || 0);
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}
export function lines(value) { return value.split(/\r?\n/).map(v => v.trim()).filter(Boolean); }
export function appRules(value) {
  return lines(value).map(line => {
    const [name, sha256, ...extra] = line.split('|').map(v => v.trim());
    if (!name || extra.length || (sha256 && !/^[a-f\d]{64}$/i.test(sha256))) {
      throw new Error('Mỗi ứng dụng: tên.exe hoặc tên.exe | SHA-256 gồm 64 ký tự hex.');
    }
    return {name, sha256: sha256?.toLowerCase() || null};
  });
}
export function policyFromForm(form, original, schedule) {
  if (schedule.length !== 7 || schedule.some(row => row.length !== 48 || row.some(v => v !== 0 && v !== 1))) {
    throw new Error('Lịch cần đủ 7 ngày, mỗi ngày 48 ô.');
  }
  const number = (key, max) => {
    const raw = form.get(key);
    const n = Number(raw);
    if (raw === null || raw === '' || !Number.isInteger(n) || n < 0 || n > max) {
      throw new Error(`Giá trị ${key} không hợp lệ.`);
    }
    return n;
  };
  const budgets = {};
  for (const category of Object.keys(categories)) {
    if (form.get(`budget_${category}`) !== '') budgets[category] = number(`budget_${category}`, 1440);
  }
  return {
    ...original,
    daily_quota: {weekday_minutes: number('weekday', 1440), weekend_minutes: number('weekend', 1440)},
    weekly_schedule: schedule.map(row => [...row]),
    apps: {
      mode: form.get('app_mode'),
      blacklist: appRules(form.get('app_blacklist')),
      whitelist: appRules(form.get('app_whitelist')),
    },
    domains: {blacklist: lines(form.get('domain_blacklist')), whitelist: lines(form.get('domain_whitelist')),
      blocked_categories: form.getAll('blocked_categories'), enforce_safesearch: form.has('safesearch')},
    category_budgets_minutes: budgets,
    grace_seconds: number('grace', 600), idle_timeout_minutes: number('idle', 60),
    eye_break_minutes: form.get('eye_break') === null ? (original.eye_break_minutes ?? 20) : number('eye_break', 120),
    offline: {max_days: number('offline_days', 90), on_expire: form.get('offline_mode')},
  };
}
export function errorMessage(payload, status, retryAfter) {
  if (status === 429) return `Thao tác quá nhanh hoặc tài khoản tạm khóa. Thử lại sau ${retryAfter || 'ít'} giây.`;
  if (typeof payload?.detail === 'string') return payload.detail;
  if (Array.isArray(payload?.detail)) return payload.detail.map(e => e.msg).join(' · ');
  return `Không hoàn tất được thao tác (${status}).`;
}
