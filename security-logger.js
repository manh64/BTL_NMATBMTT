// security-logger.js — Ghi log bảo mật dạng JSON Lines.
// Nguyên tắc: KHÔNG bao giờ ghi mật khẩu, khóa bí mật hay token đầy đủ
// (token chỉ hiển thị 8 ký tự đầu qua tokenHint(), xem session.js).
const fs = require('fs');
const path = require('path');

const LOG_DIR = path.join(__dirname, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'security-events.log');
if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });

// Các loại sự kiện được ghi log trong hệ thống (tham khảo mục 4.5 hướng dẫn):
// LOGIN_OK, LOGIN_FAIL, LOGIN_RATE_LIMITED, SESSION_CREATED, SESSION_DESTROYED,
// CV_UPLOADED, CV_DOWNLOAD_OK, ACCESS_DENIED, ROLE_DENIED, INTEGRITY_FAIL,
// EXPIRED, REPLAY_DETECTED, STALE_TIMESTAMP, STORAGE_TAMPERED_DEMO,
// STORAGE_CLEARED_ON_BOOT, CONTENT_SCAN_FAIL, CANDIDATE_REGISTERED,
// CANDIDATE_LOGIN_OK, CANDIDATE_LOGIN_FAIL, CANDIDATE_LOGIN_RATE_LIMITED.
function logEvent(event, fields = {}) {
  const entry = { time: new Date().toISOString(), event, ...fields };
  fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n');
  return entry;
}

function readRecentEvents(limit = 200) {
  try {
    const lines = fs.readFileSync(LOG_FILE, 'utf8').trim().split('\n').filter(Boolean);
    return lines.slice(-limit).map((l) => JSON.parse(l)).reverse();
  } catch (e) {
    return [];
  }
}

function clearLog() {
  fs.writeFileSync(LOG_FILE, '');
}

// ─────────── Chuẩn hóa 1 dòng log thành bảng hiển thị ───────────
// Mỗi loại sự kiện ghi các trường khác nhau (username, candidate_id,
// reason...) tùy ngữ cảnh. Hàm này quy về đúng 5 cột người dùng cần xem:
// Ngày giờ | Hoạt động | User | IP | Kết quả — dùng cho bảng nhật ký bảo
// mật ở giao diện web (mục "Xem nhật ký bảo mật" phía nhà tuyển dụng).
// resultLevel: 'ok' | 'fail' | 'warn' | 'info' — để tô màu badge kết quả.
const EVENT_LABELS = {
  CV_UPLOADED: { activity: 'Ứng viên nộp CV', level: 'ok', result: 'Thành công', userField: 'candidate_id' },
  MISSING_REQUEST_ID: { activity: 'Nộp CV (chống replay)', level: 'fail', result: 'Thiếu request_id', userField: 'candidate_id' },
  REPLAY_DETECTED: { activity: 'Nộp CV (chống replay)', level: 'fail', result: 'Phát hiện gửi lại (replay)', userField: 'candidate_id' },
  STALE_TIMESTAMP: { activity: 'Nộp CV (chống replay)', level: 'fail', result: 'Timestamp không hợp lệ/quá cũ', userField: 'candidate_id' },
  STORAGE_TAMPERED_DEMO: { activity: 'Mô phỏng tấn công (demo)', level: 'warn', result: 'Đã sửa ciphertext trên đĩa (demo)' },
  LOGIN_OK: { activity: 'Nhà tuyển dụng đăng nhập', level: 'ok', result: 'Đăng nhập thành công' },
  LOGIN_FAIL: { activity: 'Nhà tuyển dụng đăng nhập', level: 'fail', result: 'Sai thông tin / chưa cấu hình' },
  LOGIN_RATE_LIMITED: { activity: 'Nhà tuyển dụng đăng nhập', level: 'fail', result: 'Bị chặn (quá nhiều lần thử)' },
  SESSION_CREATED: { activity: 'Tạo phiên đăng nhập', level: 'ok', result: 'Token phiên đã cấp' },
  SESSION_DESTROYED: { activity: 'Đăng xuất', level: 'info', result: 'Phiên đã hủy' },
  ACCESS_DENIED: { activity: 'Gọi API cần phiên', level: 'fail', result: 'Từ chối (phiên không hợp lệ)' },
  ROLE_DENIED: { activity: 'Gọi API / tải CV', level: 'fail', result: 'Từ chối (không đủ quyền)' },
  CV_DOWNLOAD_OK: { activity: 'Tải CV', level: 'ok', result: 'Tải thành công' },
  EXPIRED: { activity: 'Tải CV', level: 'fail', result: 'CV đã hết hạn' },
  INTEGRITY_FAIL: { activity: 'Tải CV', level: 'fail', result: 'Toàn vẹn thất bại' },
  STORAGE_CLEARED_ON_BOOT: { activity: 'Khởi động hệ thống', level: 'info', result: 'Đã dọn storage/', user: 'system' },
  CONTENT_SCAN_FAIL: { activity: 'Nộp CV (quét nội dung)', level: 'fail', result: 'Từ chối — nội dung độc hại', userField: 'candidate_id' },
  CANDIDATE_REGISTERED: { activity: 'Ứng viên đăng ký tài khoản', level: 'ok', result: 'Đăng ký thành công', userField: 'email' },
  CANDIDATE_LOGIN_OK: { activity: 'Ứng viên đăng nhập', level: 'ok', result: 'Đăng nhập thành công', userField: 'email' },
  CANDIDATE_LOGIN_FAIL: { activity: 'Ứng viên đăng nhập', level: 'fail', result: 'Sai email/mật khẩu hoặc chưa đăng ký', userField: 'email' },
  CANDIDATE_LOGIN_RATE_LIMITED: { activity: 'Ứng viên đăng nhập', level: 'fail', result: 'Bị chặn (quá nhiều lần thử)' },
};

function describeEvent(entry) {
  const def = EVENT_LABELS[entry.event] || { activity: entry.event, level: 'info', result: entry.event };

  let user = def.user || entry.username || (def.userField && entry[def.userField]) || entry.candidate_id || '—';

  let result = def.result;
  let level = def.level;
  // Vài sự kiện dùng chung 1 mã nhưng lý do (`reason`) khác nhau -> làm rõ
  // ngay trong cột Kết quả thay vì chỉ ghi chung chung.
  if (entry.event === 'ACCESS_DENIED' && entry.reason) result += ` (${entry.reason})`;
  if (entry.event === 'ROLE_DENIED' && entry.reason) {
    result = entry.reason === 'JOB_NOT_ALLOWED' ? 'Từ chối (sai job_id)' : 'Từ chối (sai vai trò)';
  }
  if (entry.event === 'INTEGRITY_FAIL' && entry.detected_at) {
    result += entry.detected_at === 'sha512_precheck' ? ' — phát hiện qua SHA-512 (trước giải mã)' : ' — phát hiện qua auth tag GCM';
  }
  if (entry.event === 'LOGIN_FAIL' && entry.reason === 'NOT_CONFIGURED') result = 'Tài khoản chưa cấu hình mật khẩu';

  let detail = '';
  if (entry.cv_id) detail = `cv_id=${entry.cv_id}`;
  if (entry.job_id) detail += (detail ? ' · ' : '') + `job_id=${entry.job_id}`;
  if (entry.path) detail += (detail ? ' · ' : '') + entry.path;
  if (entry.event === 'CONTENT_SCAN_FAIL' && Array.isArray(entry.threats)) {
    detail += (detail ? ' · ' : '') + `threats=${entry.threats.join(',')}`;
  }

  return {
    time: entry.time,
    event: entry.event,
    activity: def.activity,
    user,
    ip: entry.ip || '—',
    result,
    resultLevel: level,
    detail,
  };
}

module.exports = { logEvent, readRecentEvents, clearLog, describeEvent, LOG_FILE };
