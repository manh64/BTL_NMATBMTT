// tests/api-security.test.js — Kiểm thử API mức tích hợp: luồng hợp lệ +
// toàn bộ kịch bản tấn công bắt buộc của Đề tài 8 và mục 4.6 hướng dẫn chung.
// Chạy: npm test
//
// Thiết lập biến môi trường TRƯỚC khi require('../server') vì cv-store.js và
// server.js đọc process.env ngay lúc load module (TTL) hoặc lúc xử lý request
// (mật khẩu recruiter).
process.env.RECRUITER_PASSWORD = process.env.RECRUITER_PASSWORD || 'MatKhauManh@2026';
process.env.RECRUITER2_PASSWORD = process.env.RECRUITER2_PASSWORD || 'MatKhauHanChe@2026';
process.env.CV_TTL_MINUTES = String(1 / 60); // ~1 giây — đủ để test hết hạn nhanh
process.env.SESSION_TTL_MINUTES = '15';
process.env.DEMO_MODE = 'true'; // test cần chạy các kịch bản mô phỏng tấn công (spoofIP, tamperAfterStore)

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');

const { app, _resetLoginAttempts } = require('../server');
const cvStore = require('../cv-store');
const session = require('../session');
const candidateStore = require('../candidate-store');

let server, baseUrl;

test.before(async () => {
  server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test.beforeEach(() => {
  cvStore._resetAll();
  session._resetAllSessions();
  candidateStore._resetAll();
  _resetLoginAttempts();
});

// ── Tiện ích dùng chung ──
const SAMPLE_CV = fs.readFileSync(path.join(__dirname, '..', 'sample_data', 'cv-mau.txt'));
const DEFAULT_CANDIDATE_EMAIL = 'ungvien.test@example.com';
const DEFAULT_CANDIDATE_PASSWORD = 'MatKhauUngVien@123';

async function registerCandidate(email = DEFAULT_CANDIDATE_EMAIL, password = DEFAULT_CANDIDATE_PASSWORD) {
  const res = await fetch(baseUrl + '/api/candidate/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  return { status: res.status, body: await res.json() };
}

async function loginCandidate(email = DEFAULT_CANDIDATE_EMAIL, password = DEFAULT_CANDIDATE_PASSWORD, ip = '192.168.1.100') {
  const res = await fetch(baseUrl + '/api/candidate/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-demo-ip': ip },
    body: JSON.stringify({ email, password }),
  });
  return { status: res.status, body: await res.json() };
}

// Đăng ký (bỏ qua nếu đã tồn tại) rồi đăng nhập, trả về token phiên ứng
// viên — dùng làm tiền đề cho hầu hết các test nộp CV bên dưới.
async function candidateAuth(email = DEFAULT_CANDIDATE_EMAIL, password = DEFAULT_CANDIDATE_PASSWORD, ip = '192.168.1.100') {
  await registerCandidate(email, password); // 409 nếu đã có — bỏ qua, không quan trọng với test
  const login = await loginCandidate(email, password, ip);
  return { token: login.body.token, ip };
}

function uploadForm({ jobId = 'JOB-DEMO-001', senderIP = '192.168.1.100', requestId, timestamp, tamperAfterStore, spoofIP, content } = {}) {
  const form = new FormData();
  form.append('cv', new Blob([content || SAMPLE_CV]), 'cv-mau.txt');
  form.append('jobId', jobId);
  form.append('senderIP', senderIP);
  form.append('requestId', requestId || crypto.randomUUID());
  form.append('timestamp', String(timestamp || Date.now()));
  if (tamperAfterStore) form.append('tamperAfterStore', 'true');
  if (spoofIP) form.append('spoofIP', 'true');
  return form;
}

// Mặc định: đăng ký + đăng nhập một ứng viên rồi nộp CV bằng token đó.
// opts.auth cho phép truyền sẵn { token, ip } (vd. để test dùng token sai/hết hạn).
async function upload(opts = {}) {
  const auth = opts.auth || (await candidateAuth(opts.candidateEmail, opts.candidatePassword, opts.candidateIp));
  const res = await fetch(baseUrl + '/api/cv/upload', {
    method: 'POST',
    headers: { 'x-session-token': auth.token, 'x-demo-ip': auth.ip },
    body: uploadForm(opts),
  });
  return { status: res.status, body: await res.json() };
}

async function loginRecruiter(username, password, ip = '192.168.1.50') {
  const res = await fetch(baseUrl + '/api/recruiter/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-demo-ip': ip },
    body: JSON.stringify({ username, password }),
  });
  return { status: res.status, body: await res.json() };
}

function authHeaders(token, ip) {
  return { 'x-session-token': token, 'x-demo-ip': ip };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── 1. Luồng hợp lệ end-to-end ──
test('Luồng hợp lệ: ứng viên gửi CV -> nhà tuyển dụng đăng nhập -> list -> download đúng nội dung gốc', async () => {
  const up = await upload({});
  assert.equal(up.status, 200);
  assert.equal(up.body.accepted, true);
  assert.ok(up.body.cvId);
  assert.equal(up.body.packet.metadata.candidate_id, 'ungvien.test@example.com');
  assert.equal(up.body.packet.metadata.job_id, 'JOB-DEMO-001');
  assert.ok(up.body.packet.metadata.nonce);
  assert.ok(up.body.packet.metadata.expire_time);

  const login = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, '192.168.1.50');
  assert.equal(login.status, 200);
  assert.ok(login.body.token);

  const list = await fetch(baseUrl + '/api/cv/list', { headers: authHeaders(login.body.token, '192.168.1.50') }).then((r) => r.json());
  assert.equal(list.ok, true);
  assert.equal(list.cvs.length, 1);
  assert.equal(list.cvs[0].cv_id, up.body.cvId);

  const dl = await fetch(baseUrl + '/api/cv/download/' + up.body.cvId, { headers: authHeaders(login.body.token, '192.168.1.50') });
  assert.equal(dl.status, 200);
  const buf = Buffer.from(await dl.arrayBuffer());
  assert.equal(buf.toString(), SAMPLE_CV.toString(), 'Nội dung giải mã phải khớp 100% với file gốc');
});

// ── 1b. Quét nội dung CV — bổ sung ngoài yêu cầu gốc của đề ──
// Dù IP nằm trong whitelist và chữ ký hợp lệ, CV có nội dung độc hại vẫn
// phải bị TỪ CHỐI ngay lúc nộp (không lưu trữ), không đợi tới lúc tải.
test('CV chứa payload XSS (<script>) -> bị TỪ CHỐI ngay lúc nộp dù IP hợp lệ, không được lưu trữ', async () => {
  const xssContent = Buffer.from('<html><script>alert(document.cookie)</script></html>');
  const up = await upload({ senderIP: '192.168.1.100', content: xssContent });
  assert.equal(up.status, 200); // request xử lý thành công, nhưng KẾT QUẢ là NACK
  assert.equal(up.body.accepted, false);
  assert.match(up.body.response.reason, /nội dung CV chứa dấu hiệu độc hại/);
  assert.equal(up.body.cvId, null, 'CV độc không được cấp cv_id / lưu trữ');

  const contentCheck = up.body.receiverChecks.find((c) => c.name.includes('Quét nội dung'));
  assert.ok(contentCheck, 'Phải có mục kiểm tra "Quét nội dung CV" trong danh sách checks');
  assert.equal(contentCheck.ok, false);

  // Xác nhận danh sách CV của nhà tuyển dụng KHÔNG có CV này (không lưu trữ CV độc)
  const login = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, '192.168.1.50');
  const list = await fetch(baseUrl + '/api/cv/list', { headers: authHeaders(login.body.token, '192.168.1.50') }).then((r) => r.json());
  assert.equal(list.cvs.length, 0);
});

test('CV chứa payload SQL injection -> bị TỪ CHỐI ngay lúc nộp', async () => {
  const sqli = Buffer.from(`Email: admin' OR '1'='1\nNote: '; DROP TABLE candidates; --`);
  const up = await upload({ senderIP: '192.168.1.100', content: sqli });
  assert.equal(up.body.accepted, false);
  assert.match(up.body.response.reason, /nội dung CV chứa dấu hiệu độc hại/);
});

test('CV chứa dấu hiệu command injection / path traversal -> bị TỪ CHỐI ngay lúc nộp', async () => {
  const payload = Buffer.from('Ghi chu: ../../../../etc/passwd va $(whoami)');
  const up = await upload({ senderIP: '192.168.1.100', content: payload });
  assert.equal(up.body.accepted, false);
});

test('CV sạch (không có payload độc hại) vẫn được ACK bình thường dù cùng cơ chế quét đang bật', async () => {
  const up = await upload({ senderIP: '192.168.1.100', content: SAMPLE_CV });
  assert.equal(up.body.accepted, true);
  assert.ok(up.body.cvId);
  const contentCheck = up.body.receiverChecks.find((c) => c.name.includes('Quét nội dung'));
  assert.equal(contentCheck.ok, true);
});

// ── 2. Đăng nhập với token giả mạo ──
test('Token giả mạo gọi /api/cv/list -> 401 INVALID_TOKEN', async () => {
  const res = await fetch(baseUrl + '/api/cv/list', { headers: authHeaders('token-gia-mao-khong-ton-tai', '192.168.1.50') });
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.error, 'INVALID_TOKEN');
});

test('Không có token -> 401 NO_TOKEN', async () => {
  const res = await fetch(baseUrl + '/api/cv/list');
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.error, 'NO_TOKEN');
});

// ── 3. Token hợp lệ nhưng IP khác lúc đăng nhập ──
test('Token hợp lệ nhưng request đến từ IP khác IP đăng nhập -> IP_MISMATCH', async () => {
  const login = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, '192.168.1.50');
  const res = await fetch(baseUrl + '/api/cv/list', { headers: authHeaders(login.body.token, '192.168.1.51') });
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.error, 'IP_MISMATCH');
});

// ── 4. Sửa file CV (tấn công vào storage) -> phát hiện lúc tải ──
test('Sửa 1 byte ciphertext trong storage/ sau khi lưu -> tải xuống bị từ chối 409 INTEGRITY_FAIL (phát hiện bởi so sánh SHA-512, TRƯỚC khi giải mã)', async () => {
  const up = await upload({ tamperAfterStore: true });
  assert.equal(up.body.accepted, true);

  const login = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, '192.168.1.50');
  const dl = await fetch(baseUrl + '/api/cv/download/' + up.body.cvId, { headers: authHeaders(login.body.token, '192.168.1.50') });
  assert.equal(dl.status, 409);
  const body = await dl.json();
  assert.equal(body.error, 'INTEGRITY_FAIL');
  // tamperStoredCipher chỉ sửa `cipher`, không cập nhật lại `cipher_sha512` đã
  // lưu lúc nộp CV -> lớp kiểm tra thứ nhất (so sánh checksum SHA-512) phải
  // bắt được NGAY, trước khi kịp thử giải mã AES-GCM.
  assert.equal(body.detectedAt, 'sha512_precheck');
});

test('Ciphertext KHÔNG đổi nhưng checksum SHA-512 đã lưu bị sửa (giả lập tấn công vào chính trường checksum) -> vẫn bị chặn ở bước so sánh trước giải mã', async () => {
  const up = await upload({});
  assert.equal(up.body.accepted, true);

  // Giả lập kẻ tấn công (hoặc lỗi ghi đĩa) làm sai lệch riêng trường
  // cipher_sha512 đã lưu, mà không đụng vào cipher/iv/auth_tag thật.
  const record = cvStore.getCV(up.body.cvId);
  record.cipher_sha512 = '0'.repeat(128);
  cvStore.persistCV(record, {
    senderIP: record.sender_ip, encryptedKey: record.encrypted_key, iv: record.iv,
    cipher: record.cipher, authTag: record.auth_tag, sig: record.sig, sha256: record.sha256,
    cipherSha512: record.cipher_sha512,
  });

  const login = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, '192.168.1.50');
  const dl = await fetch(baseUrl + '/api/cv/download/' + up.body.cvId, { headers: authHeaders(login.body.token, '192.168.1.50') });
  assert.equal(dl.status, 409);
  const body = await dl.json();
  assert.equal(body.error, 'INTEGRITY_FAIL');
  assert.equal(body.detectedAt, 'sha512_precheck');
});

// ── 5. Tải CV sau thời gian hết hạn ──
test('Tải CV sau thời gian hết hạn -> 410 Gone', async () => {
  const up = await upload({});
  assert.equal(up.body.accepted, true);
  await sleep(1300); // CV_TTL_MINUTES ~= 1 giây cho môi trường test

  const login = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, '192.168.1.50');
  const dl = await fetch(baseUrl + '/api/cv/download/' + up.body.cvId, { headers: authHeaders(login.body.token, '192.168.1.50') });
  assert.equal(dl.status, 410);
  const body = await dl.json();
  assert.equal(body.error, 'EXPIRED');
});

// ── 6. Ứng viên/nhà tuyển dụng sai vai trò/quyền gọi API không thuộc về mình ──
test('Nhà tuyển dụng không có quyền (sai job_id) tải CV -> 403 ACCESS_DENIED', async () => {
  const up = await upload({ jobId: 'JOB-KHAC-KHONG-DUOC-PHEP' });
  assert.equal(up.body.accepted, true);

  const login = await loginRecruiter('recruiter2', process.env.RECRUITER2_PASSWORD, '192.168.1.50');
  assert.equal(login.status, 200);
  assert.deepEqual(login.body.allowedJobIds, ['JOB-DEMO-001']);

  const dl = await fetch(baseUrl + '/api/cv/download/' + up.body.cvId, { headers: authHeaders(login.body.token, '192.168.1.50') });
  assert.equal(dl.status, 403);
  const body = await dl.json();
  assert.equal(body.error, 'ACCESS_DENIED');
});

test('Nhà tuyển dụng recruiter2 vẫn tải được CV đúng job_id được cấp quyền', async () => {
  const up = await upload({ jobId: 'JOB-DEMO-001' });
  const login = await loginRecruiter('recruiter2', process.env.RECRUITER2_PASSWORD, '192.168.1.50');
  const dl = await fetch(baseUrl + '/api/cv/download/' + up.body.cvId, { headers: authHeaders(login.body.token, '192.168.1.50') });
  assert.equal(dl.status, 200);
});

// ── 7. Replay: gửi lại nguyên gói upload cũ (cùng request_id) ──
test('Replay: gửi lại đúng request_id + timestamp cũ -> 409 REPLAY_DETECTED', async () => {
  const requestId = crypto.randomUUID();
  const timestamp = Date.now();

  const first = await upload({ requestId, timestamp });
  assert.equal(first.body.accepted, true);

  const replayed = await upload({ requestId, timestamp });
  assert.equal(replayed.status, 409);
  assert.equal(replayed.body.error, 'REPLAY_DETECTED');
});

// ── 7b. Timestamp cũ hơn cửa sổ cho phép ──
test('Gói tin có timestamp cũ hơn cửa sổ chống replay -> 409 STALE_TIMESTAMP', async () => {
  const staleTimestamp = Date.now() - 10 * 60 * 1000; // 10 phút trước, cửa sổ là 5 phút
  const res = await upload({ timestamp: staleTimestamp });
  assert.equal(res.status, 409);
  assert.equal(res.body.error, 'STALE_TIMESTAMP');
});

// ── 8. Người gửi hoặc thiết bị không hợp lệ (IP sai) ──
test('Ứng viên gửi CV từ IP không hợp lệ -> dừng ở handshake, không truyền dữ liệu', async () => {
  const res = await upload({ senderIP: '203.0.113.7' });
  assert.equal(res.body.aborted, true);
  assert.equal(res.body.phase, 'handshake');
  assert.equal(res.body.handshake.ok, false);
});

// ── 9. Giả mạo IP trong gói tin (bỏ qua handshake nhưng đổi IP lúc đóng gói) ──
test('IP giả mạo trong gói tin -> nhà tuyển dụng (xác thực người gửi) từ chối NACK', async () => {
  const res = await upload({ senderIP: '192.168.1.100', spoofIP: true });
  assert.equal(res.body.accepted, false);
  assert.equal(res.body.response.type, 'NACK');
  assert.match(res.body.response.reason, /IP/);
});

// ── 10. Sai mật khẩu đăng nhập ──
test('Sai mật khẩu đăng nhập nhà tuyển dụng -> 401 INVALID_CREDENTIALS', async () => {
  const res = await loginRecruiter('recruiter1', 'mat-khau-sai', '192.168.1.50');
  assert.equal(res.status, 401);
  assert.equal(res.body.error, 'INVALID_CREDENTIALS');
});

// ── 11. Chống brute-force đăng nhập (rate limit) ──
test('Quá 5 lần đăng nhập sai trong 60 giây -> 429 RATE_LIMITED', async () => {
  const ip = '192.168.9.9';
  let last;
  for (let i = 0; i < 6; i++) {
    last = await loginRecruiter('recruiter1', 'sai-mat-khau', ip);
  }
  assert.equal(last.status, 429);
  assert.equal(last.body.error, 'RATE_LIMITED');
});

// ── 12. Ứng viên BẮT BUỘC đăng nhập mới được nộp CV ──
test('Nộp CV mà KHÔNG đăng nhập (không có token) -> 401 NO_TOKEN, không lưu trữ gì', async () => {
  const form = uploadForm({});
  const res = await fetch(baseUrl + '/api/cv/upload', { method: 'POST', body: form });
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.error, 'NO_TOKEN');
});

test('Nộp CV với token giả mạo -> 401 INVALID_TOKEN', async () => {
  const res = await fetch(baseUrl + '/api/cv/upload', {
    method: 'POST',
    headers: { 'x-session-token': 'token-gia-mao-khong-ton-tai', 'x-demo-ip': '192.168.1.100' },
    body: uploadForm({}),
  });
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.error, 'INVALID_TOKEN');
});

test('Đăng ký tài khoản ứng viên: email hợp lệ + mật khẩu đủ mạnh -> 201, đăng ký trùng email -> 409 EMAIL_TAKEN', async () => {
  const r1 = await registerCandidate('nguoimoi@example.com', 'MatKhau123456');
  assert.equal(r1.status, 201);
  assert.equal(r1.body.ok, true);

  const r2 = await registerCandidate('nguoimoi@example.com', 'MatKhauKhac123');
  assert.equal(r2.status, 409);
  assert.equal(r2.body.error, 'EMAIL_TAKEN');
});

test('Đăng ký tài khoản ứng viên: email không hợp lệ -> 400 INVALID_EMAIL', async () => {
  const res = await registerCandidate('khong-phai-email', 'MatKhau123456');
  assert.equal(res.status, 400);
  assert.equal(res.body.error, 'INVALID_EMAIL');
});

test('Đăng ký tài khoản ứng viên: mật khẩu quá ngắn -> 400 WEAK_PASSWORD', async () => {
  const res = await registerCandidate('nguoi.khac@example.com', '123');
  assert.equal(res.status, 400);
  assert.equal(res.body.error, 'WEAK_PASSWORD');
});

test('Đăng nhập ứng viên chưa đăng ký -> 401 INVALID_CREDENTIALS', async () => {
  const res = await loginCandidate('chua-dang-ky@example.com', 'MatKhauBatKy123');
  assert.equal(res.status, 401);
  assert.equal(res.body.error, 'INVALID_CREDENTIALS');
});

test('Đăng nhập ứng viên sai mật khẩu -> 401 INVALID_CREDENTIALS', async () => {
  await registerCandidate('ung.vien.b@example.com', 'MatKhauDung123');
  const res = await loginCandidate('ung.vien.b@example.com', 'MatKhauSai999');
  assert.equal(res.status, 401);
  assert.equal(res.body.error, 'INVALID_CREDENTIALS');
});

test('Đăng nhập ứng viên đúng -> nhận token phiên, dùng token đó nộp CV thành công', async () => {
  await registerCandidate('ung.vien.c@example.com', 'MatKhauDung123');
  const login = await loginCandidate('ung.vien.c@example.com', 'MatKhauDung123', '192.168.1.100');
  assert.equal(login.status, 200);
  assert.ok(login.body.token);

  const up = await upload({ auth: { token: login.body.token, ip: '192.168.1.100' } });
  assert.equal(up.body.accepted, true);
  assert.equal(up.body.packet.metadata.candidate_id, 'ung.vien.c@example.com');
});

test('candidate_id trong metadata LUÔN lấy từ tài khoản đã đăng nhập — giá trị "candidateId" tự thêm vào form (nếu có, để giả mạo danh tính) bị BỎ QUA', async () => {
  const auth = await candidateAuth('chu.that@example.com', 'MatKhauThat123', '192.168.1.100');
  const form = uploadForm({});
  form.append('candidateId', 'nguoi.bi.mao.danh@example.com'); // cố gắng giả mạo danh tính người khác
  const res = await fetch(baseUrl + '/api/cv/upload', {
    method: 'POST',
    headers: { 'x-session-token': auth.token, 'x-demo-ip': auth.ip },
    body: form,
  });
  const body = await res.json();
  assert.equal(body.accepted, true);
  assert.equal(body.packet.metadata.candidate_id, 'chu.that@example.com', 'candidate_id phải lấy từ phiên đăng nhập, không lấy từ form');
});

test('Rate limit đăng nhập ứng viên tách biệt với nhà tuyển dụng: quá 5 lần sai của ứng viên KHÔNG ảnh hưởng tới đăng nhập nhà tuyển dụng cùng IP', async () => {
  const ip = '192.168.9.10';
  await registerCandidate('rate.limit.test@example.com', 'MatKhauDung123');
  let last;
  for (let i = 0; i < 6; i++) {
    last = await loginCandidate('rate.limit.test@example.com', 'mat-khau-sai', ip);
  }
  assert.equal(last.status, 429);
  assert.equal(last.body.error, 'RATE_LIMITED');

  const recruiterLogin = await loginRecruiter('recruiter1', process.env.RECRUITER_PASSWORD, ip);
  assert.equal(recruiterLogin.status, 200, 'Bộ đếm rate-limit của ứng viên và nhà tuyển dụng phải tách biệt');
});
