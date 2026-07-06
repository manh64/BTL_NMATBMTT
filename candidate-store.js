// candidate-store.js — Tài khoản ỨNG VIÊN (người nộp CV).
//
// Bổ sung theo yêu cầu: "người nộp CV phải đăng nhập mới được gửi". Khác
// với nhà tuyển dụng (2 tài khoản cố định, mật khẩu qua biến môi trường —
// xem RECRUITERS trong server.js), ứng viên là số lượng bất kỳ nên cần cơ
// chế TỰ ĐĂNG KÝ (giống hệ thống tuyển dụng thật: ứng viên tạo tài khoản
// bằng email + mật khẩu tự chọn).
//
// Mật khẩu KHÔNG bao giờ lưu dạng rõ: băm bằng scrypt (built-in Node.js,
// không cần thêm dependency) với salt ngẫu nhiên riêng cho mỗi tài khoản.
// Lưu trữ dạng file JSON (giống cv-store.js) — phù hợp phạm vi demo học
// tập, KHÔNG phải giải pháp lưu trữ cho sản phẩm thật (nên dùng DBMS +
// thư viện băm chuyên dụng như argon2/bcrypt trong triển khai thực tế).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const logger = require('./security-logger');

const STORAGE_DIR = path.join(__dirname, 'storage');
const FILE = path.join(STORAGE_DIR, 'candidates.json');
const SCRYPT_KEYLEN = 64;

if (!fs.existsSync(STORAGE_DIR)) fs.mkdirSync(STORAGE_DIR, { recursive: true });

function load() {
  try { return JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { return {}; }
}
function save(data) {
  fs.writeFileSync(FILE, JSON.stringify(data, null, 2));
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

// Băm mật khẩu: salt ngẫu nhiên 16 byte + scrypt (N mặc định của Node).
// Lưu dạng "saltHex:hashHex" trong 1 trường duy nhất, dễ mang theo.
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  return `${salt.toString('hex')}:${hash.toString('hex')}`;
}

// So khớp mật khẩu bằng thời gian không đổi (timing-safe).
function verifyPasswordHash(password, stored) {
  if (typeof stored !== 'string' || !stored.includes(':')) return false;
  const [saltHex, hashHex] = stored.split(':');
  try {
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length);
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch (e) {
    return false;
  }
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Đăng ký tài khoản ứng viên mới. Trả về { ok, code } — code là lý do khi
// ok=false: INVALID_EMAIL | WEAK_PASSWORD | EMAIL_TAKEN.
function registerCandidate(email, password) {
  const norm = normalizeEmail(email);
  if (!EMAIL_RE.test(norm)) return { ok: false, code: 'INVALID_EMAIL' };
  if (typeof password !== 'string' || password.length < 6) return { ok: false, code: 'WEAK_PASSWORD' };

  const data = load();
  if (data[norm]) return { ok: false, code: 'EMAIL_TAKEN' };

  data[norm] = { email: norm, password_hash: hashPassword(password), created_at: new Date().toISOString() };
  save(data);
  logger.logEvent('CANDIDATE_REGISTERED', { email: norm });
  return { ok: true };
}

// Kiểm tra email/mật khẩu đăng nhập. Trả về { ok, code } — code khi
// ok=false: INVALID_EMAIL | NOT_REGISTERED | WRONG_PASSWORD.
function verifyCandidateLogin(email, password) {
  const norm = normalizeEmail(email);
  if (!EMAIL_RE.test(norm)) return { ok: false, code: 'INVALID_EMAIL' };
  const data = load();
  const acc = data[norm];
  if (!acc) return { ok: false, code: 'NOT_REGISTERED' };
  if (!verifyPasswordHash(password, acc.password_hash)) return { ok: false, code: 'WRONG_PASSWORD' };
  return { ok: true, email: norm };
}

function candidateExists(email) {
  return !!load()[normalizeEmail(email)];
}

// Chỉ dùng để test tự động (dọn sạch dữ liệu giữa các test case).
function _resetAll() {
  save({});
}

module.exports = { registerCandidate, verifyCandidateLogin, candidateExists, _resetAll };
