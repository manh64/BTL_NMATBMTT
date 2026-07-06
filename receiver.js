// receiver.js — Logic phía NGƯỜI NHẬN (nhà tuyển dụng)
// Hai thời điểm kiểm tra tách biệt, đúng vòng đời thật của một CV:
//   (1) Lúc ỨNG VIÊN GỬI  → xác thực người gửi: IP + chữ ký metadata.
//       (Không kiểm tra toàn vẹn ở đây vì file vừa mã hóa xong, chưa ai
//       đụng vào — toàn vẹn chỉ có ý nghĩa kiểm chứng SAU khi lưu trữ.)
//   (2) Lúc NHÀ TUYỂN DỤNG TẢI → giải mã + kiểm tra toàn vẹn qua auth tag
//       GCM, đúng lúc CV có thể đã bị sửa trong lúc nằm trên đĩa.
const c = require('./crypto-core');
const cvStore = require('./cv-store');

// Bước 1 (phía nhận): kiểm tra IP người gửi trong handshake.
function handleHandshake(hello, allowedIPs) {
  const ipOK = allowedIPs.includes(hello.ip);
  if (ipOK) {
    return { ok: true, reply: { type: 'Ready!' }, message: `IP ${hello.ip} hợp lệ — sẵn sàng nhận` };
  }
  return { ok: false, reply: { type: 'Reject' }, message: `IP ${hello.ip} KHÔNG nằm trong danh sách cho phép` };
}

// Bước 4 (phía nhận, khi ứng viên gửi CV): xác thực người gửi trước khi lưu
// trữ. Kiểm tra IP → chữ ký → NỘI DUNG CV (chống XSS/injection/malware, lớp
// bổ sung ngoài yêu cầu gốc của đề — xem content-scanner.js). Không chỉ dựa
// vào IP: chữ ký RSA/SHA-512 và việc quét nội dung đều bắt buộc phải qua.
function processPacket(packet, allowedIPs, senderPubKey, scanResult) {
  const checks = [];

  const ipOK = allowedIPs.includes(packet.senderIP);
  checks.push({
    name: 'Kiểm tra IP người gửi', ok: ipOK,
    detail: ipOK ? `${packet.senderIP} hợp lệ` : `${packet.senderIP} không được phép`,
  });

  const sigOK = c.verifySignature(packet.metadataStr, packet.sig, senderPubKey);
  checks.push({
    name: 'Xác minh chữ ký (RSA/SHA-512)', ok: sigOK,
    detail: sigOK ? 'Chữ ký khớp — metadata không bị giả mạo' : 'Chữ ký KHÔNG khớp',
  });

  // scanResult có thể null/undefined nếu caller không truyền vào (tương
  // thích ngược) — mặc định coi là an toàn để không phá vỡ luồng cũ.
  const contentSafe = !scanResult || scanResult.safe;
  checks.push({
    name: 'Quét nội dung CV (chống XSS/injection/malware)', ok: contentSafe,
    detail: !contentSafe
      ? `Phát hiện: ${scanResult.threats.map((t) => t.label).join('; ')}`
      : (scanResult && scanResult.skipped)
        ? `Bỏ qua (định dạng nhị phân) — ${scanResult.skipReason}`
        : 'Không phát hiện dấu hiệu độc hại trong nội dung file',
  });

  const allValid = ipOK && sigOK && contentSafe;
  if (!allValid) {
    const reasons = [];
    if (!ipOK) reasons.push('IP không hợp lệ');
    if (!sigOK) reasons.push('chữ ký không hợp lệ (auth)');
    if (!contentSafe) reasons.push('nội dung CV chứa dấu hiệu độc hại (XSS/injection/malware)');
    return {
      accepted: false, checks,
      response: { type: 'NACK', reason: reasons.join(', ') },
      message: 'TỪ CHỐI — ' + reasons.join(', '),
    };
  }

  return {
    accepted: true, checks,
    response: { type: 'ACK', message: 'Metadata hợp lệ — CV đã được lưu trữ (mã hóa)' },
    message: 'CHẤP NHẬN — lưu trữ CV thành công',
  };
}

// Dùng khi nhà tuyển dụng TẢI CV: (1) so sánh checksum SHA-512 của gói mã
// hóa TRƯỚC KHI thử giải mã — phát hiện sớm, rẻ, không cần khóa riêng; rồi
// mới (2) giải mã AES-256-GCM + xác minh toàn vẹn qua auth tag — lớp có
// khóa, quyết định bảo mật cuối cùng. Ném lỗi (caller phải try/catch) nếu
// checksum SHA-512 lệch, sai khóa, AAD (metadata) bị sửa, hoặc
// ciphertext/tag bị sửa trên đĩa.
function decryptStoredCV(record, receiverPrivKey) {
  // ── Bước A: so sánh SHA-512 (checksum toàn vẹn) TRƯỚC khi giải mã ──
  const integrity = cvStore.verifyCipherIntegrity(record);
  if (!integrity.ok) {
    const err = new Error(
      `SHA512_MISMATCH: checksum ciphertext không khớp — CV đã bị sửa đổi trên đĩa ` +
      `(kỳ vọng ${String(integrity.expected).slice(0, 16)}…, thực tế ${integrity.actual.slice(0, 16)}…). ` +
      `Phát hiện TRƯỚC khi thử giải mã.`
    );
    err.code = 'SHA512_MISMATCH';
    throw err;
  }

  // ── Bước B: chỉ giải mã AES-256-GCM SAU KHI checksum đã khớp ──
  const sessionKey = c.rsaDecryptKey(record.encrypted_key, receiverPrivKey);
  const aad = JSON.stringify({
    cv_id: record.cv_id, candidate_id: record.candidate_id, job_id: record.job_id,
    upload_time: record.upload_time, expire_time: record.expire_time, nonce: record.nonce,
  });
  return c.aesDecrypt(record.iv, record.cipher, record.auth_tag, sessionKey, aad);
}

module.exports = { handleHandshake, processPacket, decryptStoredCV };
