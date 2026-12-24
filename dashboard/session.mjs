// Trạng thái dùng chung + gọi API + tiện ích giao diện nhỏ (toast, hộp xác nhận).
// F5: phiên nằm trong cookie HttpOnly do server đặt; JS chỉ giữ mã chống CSRF (không giữ JWT).
import {errorMessage} from './core.mjs';

export const $ = selector => document.querySelector(selector);

const EMPTY_STATE = {
  csrf: null,          // mã chống CSRF của phiên; null = chưa đăng nhập
  parent: null,        // {id, email, totp_enabled}
  totpSetup: null,     // {secret, otpauth_uri} khi đang bật 2 bước
  children: [],
  devices: [],
  child: '',           // id hồ sơ con đang chọn (chuỗi)
  page: 'overview',
  policy: null,
  policyDirty: false,  // trang Luật có thay đổi chưa lưu
  schedule: [],        // bản sao lưới lịch 7×48 đang sửa
  code: null,          // mã ghép đôi vừa tạo
};
export const state = {...EMPTY_STATE, generation: 0};

export const date = value => value
  ? new Date(value).toLocaleString('vi-VN', {timeZone: 'Asia/Ho_Chi_Minh'})
  : 'Chưa có';
export const childName = () => state.children.find(c => String(c.id) === state.child)?.name || 'con';
export const ownDevices = () => state.devices.filter(d => String(d.child_id) === state.child);

let toastTimer;
export function toast(message) {
  clearTimeout(toastTimer);
  $('#toast').textContent = message;
  $('#toast').hidden = false;
  toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 6500);
}

export function signedOut() {
  state.generation++;   // hủy mọi lần render đang chạy dở
  Object.assign(state, EMPTY_STATE, {children: [], devices: [], schedule: []});
  $('#child-select').replaceChildren();
  $('#workspace').hidden = true;
  $('#login').hidden = false;
  $('#main').replaceChildren();
}

/**
 * Gọi API cùng origin. Cookie phiên tự đi kèm (credentials: same-origin); request ghi gửi thêm X-CSRF-Token.
 * publicRequest: route không cần đăng nhập. quiet: 401 không tự đăng xuất (dùng khi kiểm phiên lúc tải trang).
 * raw: trả nguyên Response (tải CSV).
 */
export async function api(path, {method = 'GET', body, raw = false, publicRequest = false, quiet = false} = {}) {
  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  if (!publicRequest && state.csrf && method !== 'GET') headers['X-CSRF-Token'] = state.csrf;
  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20000),
      cache: 'no-store',
      credentials: 'same-origin',
    });
  } catch {
    throw new Error('Chưa kết nối được máy chủ. Kiểm tra mạng rồi thử lại nhé.');
  }
  if (!response.ok) {
    let payload;
    try { payload = await response.json(); } catch { payload = {}; }
    if (response.status === 401 && !publicRequest && !quiet) {
      signedOut();
      toast('Phiên đã hết hạn. Vui lòng đăng nhập lại.');
    }
    const error = new Error(errorMessage(payload, response.status, response.headers.get('Retry-After')));
    error.twoFactor = response.headers.get('X-OGK-2FA') === 'required';
    throw error;
  }
  if (raw) return response;
  return response.status === 204 ? null : response.json();
}

/** Khóa nút trong lúc chạy action để tránh bấm hai lần; lỗi hiện bằng toast. */
export async function busy(button, action) {
  if (button?.disabled) return;
  if (button) button.disabled = true;
  try {
    await action();
  } catch (error) {
    toast(error.message);
  } finally {
    if (button) button.disabled = false;
  }
}

export function confirmAction(title, message) {
  const dialog = $('#confirm-dialog');
  $('#confirm-title').textContent = title;
  $('#confirm-message').textContent = message;
  dialog.returnValue = 'cancel';
  dialog.showModal();
  return new Promise(resolve => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), {once: true});
  });
}
