// server.js — Hệ thống gửi CV an toàn có kiểm tra IP (Đề tài 8)
// Kết hợp: chức năng nền (handshake IP + ký RSA + mã hóa AES-GCM) và toàn bộ
// phần nâng cấp bắt buộc (token phiên, metadata đầy đủ, chống replay, log
// bảo mật, hết hạn, phân quyền tải CV theo job_id).
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const c = require('./crypto-core');
const sender = require('./sender');
const receiver = require('./receiver');
const session = require('./session');
const cvStore = require('./cv-store');
const logger = require('./security-logger');
const contentScanner = require('./content-scanner');
const candidateStore = require('./candidate-store');

const app = express();
const PORT = process.env.PORT || 3000;

// DEMO_MODE bật các công tắc MÔ PHỎNG TẤN CÔNG chỉ dùng để trình diễn/kiểm
// thử: giả mạo IP trong gói tin (spoofIP) và sửa trực tiếp ciphertext trên
// đĩa (tamperAfterStore). MẶC ĐỊNH TẮT — "secure by default": trong triển
// khai thật, client KHÔNG được phép tự giả mạo IP hay sửa ciphertext, nên
// hai công tắc này bị vô hiệu hoàn toàn khi DEMO_MODE != "true".
// Bật khi demo:  $env:DEMO_MODE = "true"   (PowerShell)
// Lưu ý: cơ chế PHÁT HIỆN replay và PHÁT HIỆN sửa đổi (auth tag) LUÔN bật,
// không phụ thuộc DEMO_MODE — đó là tính năng bảo mật thật, không phải mô phỏng.
const DEMO_MODE = process.env.DEMO_MODE === 'true';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Render template đơn giản: đọc file HTML và thay các placeholder {{KEY}}.
const TEMPLATE = fs.readFileSync(path.join(__dirname, 'views', 'index.html'), 'utf8');
function renderIndex(vars) {
  let html = TEMPLATE;
  for (const [key, val] of Object.entries(vars)) {
    html = html.split('{{' + key + '}}').join(val);
  }
  return html;
}

// Upload file vào bộ nhớ (không ghi đĩa vội). Giới hạn 10MB chống upload quá khổ.
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

// ─────────── Sinh sẵn khóa cho hai bên khi khởi động ───────────
// Trong thực tế mỗi bên tự giữ khóa riêng; ở đây server mô phỏng cả hai để
// chạy trọn luồng trên một máy duy nhất (ghi rõ trong README).
const senderKeys = c.generateRSAKeyPair();
const receiverKeys = c.generateRSAKeyPair();
console.log('Da sinh cap khoa RSA-1024 cho nguoi gui va nguoi nhan.');

// Whitelist IP hợp lệ cho ỨNG VIÊN (có thể sửa qua API demo để thử nghiệm).
let allowedIPs = ['192.168.1.100', '127.0.0.1', '::1'];

// ─────────── Tài khoản nhà tuyển dụng — KHÔNG hard-code mật khẩu ───────────
// Mật khẩu lấy từ biến môi trường. Nếu chưa cấu hình, tài khoản đó tạm khóa
// (API đăng nhập trả 503) cho tới khi biến môi trường được thiết lập.
//   PowerShell : $env:RECRUITER_PASSWORD = "MatKhauManh@2026"; npm start
//   macOS/Linux: RECRUITER_PASSWORD="MatKhauManh@2026" npm start
// recruiter2 dùng để demo kịch bản "nhà tuyển dụng không có quyền tải CV":
// tài khoản này chỉ được cấp quyền với job_id = 'JOB-DEMO-001'.
const RECRUITERS = [
  { username: 'recruiter1', passwordEnv: 'RECRUITER_PASSWORD', allowedJobIds: '*' },
  { username: 'recruiter2', passwordEnv: 'RECRUITER2_PASSWORD', allowedJobIds: ['JOB-DEMO-001'] },
];

function clientIp(req) {
  return req.header('x-demo-ip') || req.ip;
}

// ─────────── Rate limiting đăng nhập (chống brute-force) ───────────
// Cài tự viết, không thêm dependency mới: tối đa 5 lần / 60 giây / IP.
// Factory dùng chung cho cả nhà tuyển dụng VÀ ứng viên — mỗi vai trò có bộ
// đếm RIÊNG (không dùng chung Map) để không bị ảnh hưởng chéo lẫn nhau.
function createRateLimiter(maxAttempts = 5, windowMs = 60 * 1000) {
  const attempts = new Map();
  return {
    check(ip) {
      const now = Date.now();
      const arr = (attempts.get(ip) || []).filter((t) => now - t < windowMs);
      arr.push(now);
      attempts.set(ip, arr);
      return arr.length > maxAttempts;
    },
    reset() { attempts.clear(); },
  };
}

const recruiterLoginLimiter = createRateLimiter();
const candidateLoginLimiter = createRateLimiter();

function loginRateLimited(ip) { return recruiterLoginLimiter.check(ip); }

// Chỉ dùng để test tự động (xóa bộ đếm rate-limit giữa các test case).
function _resetLoginAttempts() {
  recruiterLoginLimiter.reset();
  candidateLoginLimiter.reset();
}

// ─────────────────────── Trang giao diện ───────────────────────
app.get('/', (req, res) => {
  res.send(renderIndex({
    SENDER_PUBKEY: senderKeys.publicKey,
    RECEIVER_PUBKEY: receiverKeys.publicKey,
    ALLOWED_IPS: allowedIPs.join(', '),
  }));
});

// ─────────────────────── API: Handshake (ứng viên) ───────────────────────
app.post('/api/handshake', (req, res) => {
  const { senderIP } = req.body;
  const hello = sender.createHello(senderIP);
  const result = receiver.handleHandshake(hello, allowedIPs);
  res.json({ hello, ...result });
});

// ─────────────────────── API: Ứng viên đăng ký tài khoản ───────────────────────
// Bổ sung theo yêu cầu: "người nộp CV phải đăng nhập mới được gửi". Ứng
// viên tự đăng ký bằng email + mật khẩu (KHÔNG hard-code, không giới hạn số
// lượng tài khoản như nhà tuyển dụng) — xem candidate-store.js.
app.post('/api/candidate/register', (req, res) => {
  const { email, password } = req.body || {};
  const result = candidateStore.registerCandidate(email, password);
  if (!result.ok) {
    const messages = {
      INVALID_EMAIL: 'Email không hợp lệ',
      WEAK_PASSWORD: 'Mật khẩu phải có ít nhất 6 ký tự',
      EMAIL_TAKEN: 'Email này đã đăng ký tài khoản',
    };
    const statusCode = result.code === 'EMAIL_TAKEN' ? 409 : 400;
    return res.status(statusCode).json({ ok: false, error: result.code, message: messages[result.code] });
  }
  res.status(201).json({ ok: true, message: 'Đăng ký thành công — hãy đăng nhập để nộp CV.' });
});

// ─────────────────────── API: Ứng viên đăng nhập (cấp token phiên) ───────────────────────
app.post('/api/candidate/login', (req, res) => {
  const ip = clientIp(req);
  if (candidateLoginLimiter.check(ip)) {
    logger.logEvent('CANDIDATE_LOGIN_RATE_LIMITED', { ip });
    return res.status(429).json({ ok: false, error: 'RATE_LIMITED', message: 'Quá nhiều lần đăng nhập. Thử lại sau 60 giây.' });
  }

  const { email, password } = req.body || {};
  const result = candidateStore.verifyCandidateLogin(email, password);
  if (!result.ok) {
    logger.logEvent('CANDIDATE_LOGIN_FAIL', { email, ip, reason: result.code });
    const messages = {
      INVALID_EMAIL: 'Email không hợp lệ',
      NOT_REGISTERED: 'Email chưa đăng ký — hãy đăng ký tài khoản trước',
      WRONG_PASSWORD: 'Sai email hoặc mật khẩu',
    };
    return res.status(401).json({ ok: false, error: 'INVALID_CREDENTIALS', message: messages[result.code] || messages.WRONG_PASSWORD });
  }

  // role='candidate' — dùng chung cơ chế token phiên 256-bit với nhà tuyển
  // dụng (session.js), chỉ khác role, nên middleware requireSession() tái
  // sử dụng được nguyên vẹn cho cả hai phía.
  const { token, sessionId, expiresAt } = session.createSession({
    username: result.email, role: 'candidate', ip, allowedJobIds: '*',
  });
  logger.logEvent('CANDIDATE_LOGIN_OK', { email: result.email, ip, session_id: sessionId });
  res.json({ ok: true, token, expiresAt, email: result.email });
});

app.post('/api/candidate/logout', session.requireSession('candidate'), (req, res) => {
  session.destroySession(req.sessionToken);
  res.json({ ok: true });
});

// ─────────────────────── API: Ứng viên gửi CV ───────────────────────
// Nhận file + candidate_id + job_id + request_id/timestamp (chống replay) +
// IP + tùy chọn kịch bản test (tamperAfterStore / spoofIP).
// BẮT BUỘC phiên đăng nhập ứng viên hợp lệ (session.requireSession) TRƯỚC
// khi cho phép nộp CV — "không chỉ dựa vào IP", và danh tính candidate_id
// giờ lấy từ TÀI KHOẢN ĐÃ ĐĂNG NHẬP (req.session.username), không còn tin
// tưởng mù quáng vào chuỗi candidateId người dùng tự gõ trong form (chống
// giả mạo danh tính — nộp CV mạo danh người khác).
app.post('/api/cv/upload', session.requireSession('candidate'), upload.single('cv'), (req, res) => {
  if (!req.file) return res.status(400).json({ ok: false, error: 'NO_FILE', message: 'Chưa chọn file CV' });

  const candidateId = req.session.username; // danh tính lấy từ phiên đã xác thực, KHÔNG lấy từ form
  const { jobId, requestId } = req.body;
  const senderIP = req.body.senderIP || '';
  const timestamp = Number(req.body.timestamp);
  // Hai công tắc mô phỏng tấn công chỉ có tác dụng khi DEMO_MODE bật. Khi
  // tắt (mặc định), dù client có gửi cờ thì server vẫn coi như false — không
  // ai có thể giả mạo IP hay sửa ciphertext qua API.
  const tamperAfterStore = DEMO_MODE && req.body.tamperAfterStore === 'true';
  const spoofIP = DEMO_MODE && req.body.spoofIP === 'true';

  if (!candidateId || !jobId) {
    return res.status(400).json({ ok: false, error: 'MISSING_FIELDS', message: 'Thiếu candidate_id hoặc job_id' });
  }

  // ── Bước 1: Handshake kiểm tra IP ──
  const hello = sender.createHello(senderIP);
  const hs = receiver.handleHandshake(hello, allowedIPs);
  if (!hs.ok && !spoofIP) {
    return res.json({
      ok: true, phase: 'handshake', handshake: { hello, ...hs }, aborted: true,
      message: 'Handshake thất bại — dừng trước khi truyền dữ liệu.',
    });
  }

  // ── Bước 2: Chống replay (request_id + timestamp, cửa sổ 5 phút) ──
  const replay = cvStore.checkReplay(requestId, timestamp);
  if (!replay.ok) {
    logger.logEvent(replay.code, { request_id: requestId, ip: senderIP, candidate_id: candidateId, job_id: jobId });
    return res.status(409).json({
      ok: true, phase: 'replay', aborted: true, error: replay.code,
      message: replay.code === 'REPLAY_DETECTED'
        ? 'Phát hiện gói tin bị gửi lại (replay) — từ chối.'
        : 'request_id thiếu hoặc timestamp không hợp lệ/quá cũ — từ chối.',
    });
  }

  // IP thực sự dùng để đóng gói (có thể bị "giả mạo" trong kịch bản test)
  const effectiveSenderIP = spoofIP ? '10.66.66.66' : senderIP;

  // ── Bước 3: Chuẩn bị metadata (đủ 6 trường), ký + mã hóa AES-256-GCM ──
  const metadata = cvStore.prepareMetadata(candidateId, jobId);
  const { packet, steps } = sender.buildPacket(
    req.file.buffer, metadata, effectiveSenderIP, senderKeys.privateKey, receiverKeys.publicKey
  );

  // ── Bước 3b: Quét NỘI DUNG CV (bản rõ) tìm dấu hiệu độc hại — lớp bổ
  // sung ngoài yêu cầu gốc của đề, để CV không an toàn bị TỪ CHỐI ngay lúc
  // nộp dù IP hợp lệ, thay vì chỉ được "trung hòa" lúc tải như trước.
  const scanResult = contentScanner.scanCV(req.file.buffer, req.file.originalname);

  // ── Bước 4: Người nhận xác thực người gửi (IP + chữ ký + nội dung) ──
  const result = receiver.processPacket(packet, allowedIPs, senderKeys.publicKey, scanResult);

  if (!scanResult.safe) {
    logger.logEvent('CONTENT_SCAN_FAIL', {
      candidate_id: candidateId, job_id: jobId, ip: effectiveSenderIP,
      filename: req.file.originalname, threats: scanResult.threats.map((t) => t.name),
    });
  }

  let record = null;
  if (result.accepted) {
    record = cvStore.persistCV(metadata, {
      senderIP: effectiveSenderIP, encryptedKey: packet.encryptedKey, iv: packet.iv,
      cipher: packet.cipher, authTag: packet.authTag, sig: packet.sig, sha256: packet.hash,
      cipherSha512: packet.cipherSha512,
    });

    // Kịch bản test: mô phỏng kẻ tấn công chiếm quyền ghi thư mục lưu trữ,
    // sửa trực tiếp ciphertext ĐÃ LƯU (không phải sửa lúc truyền — CV đã
    // "đến nơi" an toàn; cuộc tấn công xảy ra SAU đó, trên đĩa).
    if (tamperAfterStore) {
      cvStore.tamperStoredCipher(record.cv_id);
      logger.logEvent('STORAGE_TAMPERED_DEMO', {
        cv_id: record.cv_id, note: 'Da mo phong ke tan cong sua ciphertext tren dia sau khi luu.',
      });
    }
  }

  const shorten = (s, n = 64) => (s && s.length > n ? s.slice(0, n) + '…' : s);
  res.json({
    ok: true,
    phase: 'complete',
    handshake: { hello, ...hs },
    senderSteps: steps,
    packet: {
      metadata,
      encryptedKey: shorten(packet.encryptedKey),
      iv: packet.iv,
      cipher: shorten(packet.cipher, 80),
      authTag: packet.authTag,
      hash: packet.hash,
      cipherSha512: packet.cipherSha512,
      sig: shorten(packet.sig),
      senderIP: effectiveSenderIP,
      cipherFullLength: Buffer.from(packet.cipher, 'base64').length,
    },
    receiverChecks: result.checks,
    accepted: result.accepted,
    response: result.response,
    resultMessage: result.message,
    cvId: record ? record.cv_id : null,
    tampered: tamperAfterStore && result.accepted,
  });
});

// ─────────────────────── API: Cập nhật whitelist IP (demo) ───────────────────────
// Tiện ích demo/kiểm thử, KHÔNG dùng trong triển khai thực tế (không có xác
// thực bảo vệ endpoint này — xem giới hạn trong README).
app.post('/api/set-ips', (req, res) => {
  if (Array.isArray(req.body.ips)) {
    allowedIPs = req.body.ips.filter((x) => x && x.trim());
  }
  res.json({ ok: true, allowedIPs });
});

// ─────────────────────── API: Nhà tuyển dụng đăng nhập (cấp token phiên) ───────────────────────
app.post('/api/recruiter/login', (req, res) => {
  const ip = clientIp(req);
  if (loginRateLimited(ip)) {
    logger.logEvent('LOGIN_RATE_LIMITED', { ip });
    return res.status(429).json({ ok: false, error: 'RATE_LIMITED', message: 'Quá nhiều lần đăng nhập. Thử lại sau 60 giây.' });
  }

  const { username, password } = req.body || {};
  const acc = RECRUITERS.find((r) => r.username === username);
  const expectedPassword = acc ? process.env[acc.passwordEnv] : null;

  if (!acc || !expectedPassword) {
    logger.logEvent('LOGIN_FAIL', { username, ip, reason: 'NOT_CONFIGURED' });
    return res.status(503).json({
      ok: false, error: 'RECRUITER_NOT_CONFIGURED',
      message: `Tài khoản chưa được cấu hình. Hãy đặt biến môi trường ${acc ? acc.passwordEnv : 'RECRUITER_PASSWORD'} trước khi npm start.`,
    });
  }
  if (password !== expectedPassword) {
    logger.logEvent('LOGIN_FAIL', { username, ip });
    return res.status(401).json({ ok: false, error: 'INVALID_CREDENTIALS', message: 'Sai tên đăng nhập hoặc mật khẩu' });
  }

  const { token, sessionId, expiresAt } = session.createSession({
    username, role: 'recruiter', ip, allowedJobIds: acc.allowedJobIds,
  });
  logger.logEvent('LOGIN_OK', { username, ip, session_id: sessionId });
  res.json({ ok: true, token, expiresAt, allowedJobIds: acc.allowedJobIds, username });
});

app.post('/api/recruiter/logout', session.requireSession('recruiter'), (req, res) => {
  session.destroySession(req.sessionToken);
  res.json({ ok: true });
});

// ─────────────────────── API: Danh sách CV (nhà tuyển dụng) ───────────────────────
app.get('/api/cv/list', session.requireSession('recruiter'), (req, res) => {
  const all = cvStore.listCVs();
  const list = all.map((r) => ({
    cv_id: r.cv_id,
    candidate_id: r.candidate_id,
    job_id: r.job_id,
    upload_time: r.upload_time,
    expire_time: r.expire_time,
    expired: cvStore.isExpired(r),
    accessible: req.session.allowedJobIds === '*' || req.session.allowedJobIds.includes(r.job_id),
  }));
  res.json({ ok: true, cvs: list, allowedJobIds: req.session.allowedJobIds });
});

// ─────────────────────── API: Tải + giải mã CV (nhà tuyển dụng) ───────────────────────
// Thứ tự kiểm tra: phiên (token+IP+TTL, middleware) → quyền theo job_id →
// hết hạn → toàn vẹn (giải mã GCM). Sai bước nào trả lỗi tương ứng + ghi log.
app.get('/api/cv/download/:cvId', session.requireSession('recruiter'), (req, res) => {
  const ip = clientIp(req);
  const record = cvStore.getCV(req.params.cvId);
  if (!record) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });

  const allowed = req.session.allowedJobIds === '*' || req.session.allowedJobIds.includes(record.job_id);
  if (!allowed) {
    logger.logEvent('ROLE_DENIED', {
      username: req.session.username, cv_id: record.cv_id, job_id: record.job_id, ip, reason: 'JOB_NOT_ALLOWED',
    });
    return res.status(403).json({ ok: false, error: 'ACCESS_DENIED', message: 'Bạn không có quyền tải CV của job_id này' });
  }

  if (cvStore.isExpired(record)) {
    logger.logEvent('EXPIRED', { cv_id: record.cv_id, username: req.session.username, ip });
    return res.status(410).json({ ok: false, error: 'EXPIRED', message: 'CV đã hết hạn tải xuống' });
  }

  let plaintext;
  try {
    plaintext = receiver.decryptStoredCV(record, receiverKeys.privateKey);
  } catch (e) {
    // Phân biệt lớp phát hiện: SHA512_MISMATCH nghĩa là bị chặn ngay ở bước
    // so sánh checksum, TRƯỚC KHI kịp thử giải mã (rẻ hơn, nhanh hơn); mọi
    // lỗi khác nghĩa là đã qua được checksum nhưng auth tag GCM (khi giải
    // mã thật) phát hiện sai khóa/AAD/ciphertext. Cả hai đều trả 409 +
    // error 'INTEGRITY_FAIL' như trước (không đổi hợp đồng API cũ), chỉ
    // thêm chi tiết `detectedAt` để phục vụ log/kiểm thử/trình diễn.
    const detectedAt = e.code === 'SHA512_MISMATCH' ? 'sha512_precheck' : 'gcm_auth_tag';
    logger.logEvent('INTEGRITY_FAIL', {
      cv_id: record.cv_id, username: req.session.username, ip, error: e.message, detected_at: detectedAt,
    });
    return res.status(409).json({
      ok: false, error: 'INTEGRITY_FAIL', detectedAt,
      message: detectedAt === 'sha512_precheck'
        ? 'Checksum SHA-512 của ciphertext không khớp — CV đã bị sửa đổi trên đĩa (phát hiện TRƯỚC khi thử giải mã)'
        : 'CV đã bị sửa đổi hoặc sai khóa — giải mã thất bại (phát hiện qua auth tag AES-GCM)',
    });
  }

  logger.logEvent('CV_DOWNLOAD_OK', {
    cv_id: record.cv_id, username: req.session.username, ip, token_hint: session.tokenHint(req.sessionToken),
  });
  res.setHeader('Content-Disposition', `attachment; filename="${record.cv_id}.bin"`);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.send(plaintext);
});

// ─────────────────────── API: Nhật ký bảo mật (nhà tuyển dụng) ───────────────────────
app.get('/api/security-log', session.requireSession('recruiter'), (req, res) => {
  const events = logger.readRecentEvents(100);
  res.json({ ok: true, events, table: events.map(logger.describeEvent) });
});

// Chỉ gọi app.listen khi chạy trực tiếp (node server.js / npm start).
// Khi tests/ require('../server') để lấy `app`, KHÔNG tự mở cổng — test tự
// khởi động server trên cổng ngẫu nhiên và tự đóng sau khi xong.
if (require.main === module) {
  // Cặp khóa RSA sinh mới mỗi lần chạy (chỉ trong bộ nhớ) → CV của phiên
  // trước không còn giải mã được. Dọn storage khi khởi động để danh sách
  // không hiện CV "mồ côi" gây lỗi INTEGRITY_FAIL gây hiểu lầm.
  cvStore.clearAll();
  logger.logEvent('STORAGE_CLEARED_ON_BOOT', {
    note: 'Khoa RSA sinh moi moi lan chay nen CV phien truoc khong the giai ma.',
  });
  app.listen(PORT, () => {
    console.log('He thong gui CV an toan chay tai http://localhost:' + PORT);
    console.log('DEMO_MODE = ' + (DEMO_MODE
      ? 'BAT (cho phep cong tac mo phong tan cong - CHI dung khi demo)'
      : 'TAT (secure by default - cong tac gia mao IP/sua ciphertext bi vo hieu)'));
  });
}

module.exports = { app, _resetLoginAttempts };
