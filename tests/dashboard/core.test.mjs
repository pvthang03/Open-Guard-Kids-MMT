import test from 'node:test';
import assert from 'node:assert/strict';
import {escapeHtml, duration, isOnline, remainingCode, appRules, policyFromForm, errorMessage, categories} from '../../dashboard/core.mjs';

test('server-provided names cannot inject markup', () => {
  assert.equal(escapeHtml('<img src=x onerror="alert(1)">'), '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
  assert.equal(escapeHtml(null), '');
});
test('duration handles unlimited, exhausted and rounding at warning boundaries', () => {
  assert.equal(duration(null), 'Không giới hạn');
  assert.equal(duration(-20), '0 phút');
  assert.equal(duration(61), '2 phút');
  assert.equal(duration(3660), '1 giờ 1 phút');
});
test('device goes offline when heartbeat is stale even if websocket says online', () => {
  const now = Date.parse('2026-11-13T08:00:00Z');
  assert.equal(isOnline({is_active:true, online:true, last_seen_at:'2026-11-13T07:59:00Z'},now),true);
  assert.equal(isOnline({is_active:true, online:true, last_seen_at:'2026-11-13T07:57:00Z'},now),false);
  assert.equal(isOnline({is_active:false,last_seen_at:'2026-11-13T08:00:00Z'},now),false);
  assert.equal(isOnline({is_active:true,last_seen_at:null},now),false);
});
test('pairing countdown expires rather than wrapping negative', () => {
  const now = Date.parse('2026-11-13T08:00:00Z');
  assert.equal(remainingCode('2026-11-13T08:10:00Z',now),'10:00');
  assert.equal(remainingCode('2026-11-13T07:00:00Z',now),'0:00');
  assert.equal(remainingCode('invalid',now),'0:00');
});
test('application rules preserve hashes and reject malformed input', () => {
  assert.deepEqual(appRules(`game.exe | ${'A'.repeat(64)}\ncalc.exe`),[{name:'game.exe',sha256:'a'.repeat(64)},{name:'calc.exe',sha256:null}]);
  assert.throws(()=>appRules('game.exe | bad'),/SHA-256/);
  assert.throws(()=>appRules('game.exe | | extra'));
});
function form() {
  const data = new FormData();
  for(const [k,v] of Object.entries({weekday:'90',weekend:'120',app_mode:'blacklist',app_blacklist:'game.exe',app_whitelist:'',domain_blacklist:'blocked.example',domain_whitelist:'school.example',grace:'60',idle:'5',offline_days:'7',offline_mode:'fail_closed'})) data.set(k,v);
  for(const key of Object.keys(categories)) data.set(`budget_${key}`,'');
  data.set('budget_games','30'); data.append('blocked_categories','games'); data.set('safesearch','on');
  return data;
}
test('policy roundtrip preserves unedited settings and copies schedule', () => {
  const schedule = Array.from({length:7},()=>Array(48).fill(1));
  const result = policyFromForm(form(),{warn_before_minutes:[10,5,1]},schedule);
  assert.deepEqual(result.warn_before_minutes,[10,5,1]);
  assert.deepEqual(result.category_budgets_minutes,{games:30});
  assert.deepEqual(result.domains.blocked_categories,['games']);
  assert.equal(result.apps.blacklist[0].name,'game.exe');
  result.weekly_schedule[0][0]=0;
  assert.equal(schedule[0][0],1);
});
test('policy rejects wrong schedule and quota outside server limits', () => {
  assert.throws(()=>policyFromForm(form(),{},[]),/48/);
  const invalid=form(); invalid.set('weekday','1441');
  assert.throws(()=>policyFromForm(invalid,{},Array.from({length:7},()=>Array(48).fill(0))),/weekday/);
});
test('server validation and lockout responses are readable', () => {
  assert.match(errorMessage({},429,'900'),/900/);
  assert.equal(errorMessage({detail:[{msg:'Mã sai'},{msg:'Thử lại'}]},422),'Mã sai · Thử lại');
});
test('eye break 20-20-20 setting is read from form and kept when field absent', () => {
  const schedule = Array.from({length:7},()=>Array(48).fill(1));
  assert.equal(policyFromForm(form(),{eye_break_minutes:15},schedule).eye_break_minutes,15);
  assert.equal(policyFromForm(form(),{},schedule).eye_break_minutes,20);
  const data = form(); data.set('eye_break','0');
  assert.equal(policyFromForm(data,{},schedule).eye_break_minutes,0);
  data.set('eye_break','500');
  assert.throws(()=>policyFromForm(data,{},schedule),/eye_break/);
});
