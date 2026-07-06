// cv-store.js — Lưu trữ CV đã mã hóa + metadata; chống replay; kiểm tra hết hạn.
// Đề tài 8, yêu cầu nâng cấp: "CV có metadata gồm candidate_id, job_id,
// upload_time, expire_time, nonce" + "cơ chế từ chối tải CV sau thời gian
// hết hạn" + chống replay (mục 4.4 áp dụng chung cho mọi đề tài truyền file).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const logger = require('./security-logger');

const STORAGE_DIR = path.join(__dirname, 'storage');
const META_FILE = path.join(STORAGE_DIR, 'cv-metadata.json');
const REPLAY_WINDOW_MS = 5 * 60 * 1000; // cửa sổ chống replay: 5 phút
const DEFAULT_TTL_MINUTES = Number(process.env.CV_TTL_MINUTES) || 5;

if (!fs.existsSync(STORAGE_DIR)) fs.mkdirSync(STORAGE_DIR, { recursive: true });

function loadMeta() {
  try { return JSON.parse(fs.readFileSync(META_FILE, 'utf8')); } catch (e) { return {}; }
}
function saveMeta(meta) {
  fs.writeFileSync(META_FILE, JSON.stringify(meta, null, 2));
}

// request_id đã gặp -> thời điểm gặp (dọn dẹp định kỳ theo cửa sổ replay)
const seenRequests = new Map();

// Chống replay: từ chối nếu request_id đã gặp (REPLAY_DETECTED) hoặc
// timestamp lệch quá xa hiện tại (STALE_TIMESTAMP, cũng chặn luôn timestamp
// tương lai bất thường).
function checkReplay(requestId, timestampMs) {
  const now = Date.now();
  for (const [id, ts] of seenRequests) {
    if (now - ts > REPLAY_WINDOW_MS) seenRequests.delete(id);
  }
  if (!requestId) return { ok: false, code: 'MISSING_REQUEST_ID' };
  if (seenRequests.has(requestId)) return { ok: false, code: 'REPLAY_DETECTED' };
  if (!Number.isFinite(timestampMs) || Math.abs(now - timestampMs) > REPLAY_WINDOW_MS) {
    return { ok: false, code: 'STALE_TIMESTAMP' };
  }
  seenRequests.set(requestId, now);
  return { ok: true };
}

// Chuẩn bị metadata TRƯỚC khi mã hóa, vì metadata được dùng làm AAD của
// AES-GCM (xem crypto-core.js) — phải cố định trước lúc gọi aesEncrypt().
function prepareMetadata(candidateId, jobId, ttlMinutes) {
  const cvId = crypto.randomUUID();
  const nonce = crypto.randomBytes(8).toString('hex');
  const uploadTime = new Date();
  const ttl = typeof ttlMinutes === 'number' ? ttlMinutes : DEFAULT_TTL_MINUTES;
  const expireTime = new Date(uploadTime.getTime() + ttl * 60 * 1000);
  return {
    cv_id: cvId,
    candidate_id: candidateId,
    job_id: jobId,
    upload_time: uploadTime.toISOString(),
    expire_time: expireTime.toISOString(),
    nonce,
  };
}

// Chuỗi AAD chính tắc dùng cho cả lúc mã hóa (sender.js) và giải mã
// (receiver.js) — phải giống hệt nhau ở cả hai đầu.
function aadString(metadata) {
  return JSON.stringify({
    cv_id: metadata.cv_id,
    candidate_id: metadata.candidate_id,
    job_id: metadata.job_id,
    upload_time: metadata.upload_time,
    expire_time: metadata.expire_time,
    nonce: metadata.nonce,
  });
}

function persistCV(metadata, cryptoFields) {
  const meta = loadMeta();
  const record = {
    ...metadata,
    sender_ip: cryptoFields.senderIP,
    encrypted_key: cryptoFields.encryptedKey,
    iv: cryptoFields.iv,
    cipher: cryptoFields.cipher,
    auth_tag: cryptoFields.authTag,
    sig: cryptoFields.sig,
    sha256: cryptoFields.sha256,
    cipher_sha512: cryptoFields.cipherSha512,
  };
  meta[metadata.cv_id] = record;
  saveMeta(meta);
  logger.logEvent('CV_UPLOADED', {
    cv_id: metadata.cv_id, candidate_id: metadata.candidate_id, job_id: metadata.job_id,
    upload_time: metadata.upload_time, expire_time: metadata.expire_time,
    sha256: cryptoFields.sha256, cipher_sha512: cryptoFields.cipherSha512, ip: cryptoFields.senderIP,
  });
  return record;
}

// ─────────── Kiểm tra toàn vẹn bằng SHA-512, TRƯỚC KHI thử giải mã ───────────
// Đọc lại (iv, cipher, auth_tag) HIỆN TẠI trên đĩa (qua getCV -> loadMeta,
// luôn đọc tươi từ file), tính lại SHA-512 và so (timing-safe) với
// `cipher_sha512` đã lưu lúc nộp CV. Đây là bước rẻ, không cần khóa riêng
// RSA và không cần chạy AES-GCM — nên đứng TRƯỚC bước giải mã thật sự.
// Không thay thế auth tag GCM (vẫn luôn kiểm tra ở receiver.decryptStoredCV)
// — hai lớp độc lập, sửa 1 byte ciphertext/iv/tag sẽ bị CẢ HAI phát hiện.
function verifyCipherIntegrity(record) {
  const ivBuf = Buffer.from(record.iv, 'base64');
  const cipherBuf = Buffer.from(record.cipher, 'base64');
  const tagBuf = Buffer.from(record.auth_tag, 'base64');
  const actual = crypto.createHash('sha512').update(Buffer.concat([ivBuf, cipherBuf, tagBuf])).digest('hex');
  const expected = record.cipher_sha512;
  const ok = typeof expected === 'string' && expected.length === actual.length &&
    crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
  return { ok, expected, actual };
}

function listCVs() {
  return Object.values(loadMeta());
}

function getCV(cvId) {
  return loadMeta()[cvId] || null;
}

function isExpired(record) {
  return Date.now() > new Date(record.expire_time).getTime();
}

// CHỈ dùng để demo/kiểm thử kịch bản "kẻ tấn công chiếm quyền đọc-ghi thư
// mục lưu trữ, sửa trực tiếp file .enc" — lật 1 byte ciphertext đã lưu.
function tamperStoredCipher(cvId) {
  const meta = loadMeta();
  const rec = meta[cvId];
  if (!rec) return false;
  const buf = Buffer.from(rec.cipher, 'base64');
  if (buf.length === 0) return false;
  buf[0] = buf[0] ^ 0xff;
  rec.cipher = buf.toString('base64');
  saveMeta(meta);
  return true;
}

// Dọn toàn bộ CV đã lưu. Server gọi khi khởi động: cặp khóa RSA sinh mới
// mỗi lần chạy và chỉ tồn tại trong bộ nhớ, nên ciphertext của phiên trước
// vĩnh viễn không giải mã được — giữ lại chỉ gây lỗi INTEGRITY_FAIL gây
// hiểu lầm khi nhà tuyển dụng bấm tải.
function clearAll() {
  saveMeta({});
}

// Chỉ dùng để test tự động (dọn sạch dữ liệu giữa các test case).
function _resetAll() {
  clearAll();
  seenRequests.clear();
}

module.exports = {
  checkReplay, prepareMetadata, aadString, persistCV, listCVs, getCV, isExpired,
  verifyCipherIntegrity, tamperStoredCipher, clearAll, _resetAll,
  REPLAY_WINDOW_MS, DEFAULT_TTL_MINUTES,
};
