// crypto-core.js — Các nguyên hàm mật mã cho hệ thống gửi CV an toàn
// Đề tài 8: RSA-1024 (ký số + trao khóa), AES-256-GCM (mã hóa có xác thực).
const crypto = require('crypto');

// ─────────────────────────────────────────────────────────────
// GHI CHÚ KỸ THUẬT QUAN TRỌNG:
// Đề yêu cầu "RSA 1024-bit (OAEP + SHA-512)". Tuy nhiên, mã hóa OAEP
// với SHA-512 cần đệm 2*64+2 = 130 byte, vượt quá 128 byte của RSA-1024
// → BẤT KHẢ THI về mặt toán học (OpenSSL báo "data too large for key size").
//
// Cách xử lý đúng và khả thi, bám theo luồng của đề:
//   • KÝ SỐ metadata     : RSA-1024 + SHA-512   (đề ghi rõ "ký bằng RSA/SHA-512")
//   • MÃ HÓA SessionKey  : RSA-1024 + OAEP + SHA-256  (đề chỉ ghi "OAEP")
//   • MÃ HÓA FILE        : AES-256-GCM — mã hóa có xác thực (AEAD), đúng
//     khuyến nghị mục 4.1 của hướng dẫn bài tập lớn. Thay cho AES-CBC +
//     SHA-512(IV‖cipher) rời của bản trước: hash rời KHÔNG có khóa nên một
//     kẻ tấn công có thể sửa ciphertext rồi tự tính lại hash cho khớp —
//     không phát hiện được. GCM dùng auth tag 128-bit ràng buộc với khóa bí
//     mật nên không thể giả mạo nếu không biết khóa.
// Nếu bắt buộc OAEP-SHA512 thì phải nâng RSA ≥ 2048-bit.
// ─────────────────────────────────────────────────────────────

const RSA_MODULUS = 1024;         // đúng theo đề
const OAEP_HASH = 'sha256';       // cho khâu mã hóa khóa (SHA-512 bất khả thi ở 1024-bit)
const SIGN_HASH = 'sha512';       // cho khâu ký số — đúng theo đề
const AES_ALGO = 'aes-256-gcm';   // AES-GCM: mã hóa có xác thực (AEAD)
const AES_KEY_LEN = 32;           // 256-bit
const GCM_IV_LEN = 12;            // 96-bit nonce — khuyến nghị chuẩn cho GCM
const GCM_TAG_LEN = 16;           // 128-bit auth tag

// Sinh cặp khóa RSA (dùng cho cả ký số và trao khóa).
function generateRSAKeyPair() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: RSA_MODULUS,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

// Ký số dữ liệu bằng RSA + SHA-512. Trả về chữ ký dạng Base64.
function signData(data, privateKeyPem) {
  const signer = crypto.createSign(SIGN_HASH);
  signer.update(data);
  signer.end();
  return signer.sign(privateKeyPem).toString('base64');
}

// Xác minh chữ ký RSA/SHA-512. Trả về true/false.
function verifySignature(data, signatureB64, publicKeyPem) {
  const verifier = crypto.createVerify(SIGN_HASH);
  verifier.update(data);
  verifier.end();
  try {
    return verifier.verify(publicKeyPem, Buffer.from(signatureB64, 'base64'));
  } catch (e) {
    return false;
  }
}

// Mã hóa SessionKey bằng RSA-OAEP (khóa công khai người nhận).
function rsaEncryptKey(sessionKey, publicKeyPem) {
  const enc = crypto.publicEncrypt(
    { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: OAEP_HASH },
    sessionKey
  );
  return enc.toString('base64');
}

// Giải mã SessionKey bằng RSA-OAEP (khóa riêng người nhận).
function rsaDecryptKey(encryptedKeyB64, privateKeyPem) {
  return crypto.privateDecrypt(
    { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: OAEP_HASH },
    Buffer.from(encryptedKeyB64, 'base64')
  );
}

// Sinh SessionKey ngẫu nhiên cho AES-256 (32 byte). Một khóa riêng cho mỗi CV.
function generateSessionKey() {
  return crypto.randomBytes(AES_KEY_LEN);
}

// Mã hóa có xác thực AES-256-GCM.
// `aad` (Additional Authenticated Data — thường là metadata dạng JSON) được
// "khóa" cùng với ciphertext trong auth tag: sửa aad HOẶC ciphertext HOẶC
// tag đều làm decrypt ném lỗi. Nhờ vậy sửa expire_time/job_id trong metadata
// để "gia hạn" hay "đổi chủ" CV cũng bị phát hiện, không chỉ sửa nội dung file.
function aesEncrypt(plaintextBuffer, sessionKey, aad) {
  const iv = crypto.randomBytes(GCM_IV_LEN);
  const cipher = crypto.createCipheriv(AES_ALGO, sessionKey, iv, { authTagLength: GCM_TAG_LEN });
  if (aad) cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    cipher: ciphertext.toString('base64'),
    authTag: authTag.toString('base64'),
    ivBuf: iv,
    cipherBuf: ciphertext,
    tagBuf: authTag,
  };
}

// Giải mã AES-256-GCM. Ném lỗi nếu sai khóa, sai AAD, hoặc ciphertext/tag bị sửa.
function aesDecrypt(ivB64, cipherB64, authTagB64, sessionKey, aad) {
  const iv = Buffer.from(ivB64, 'base64');
  const ciphertext = Buffer.from(cipherB64, 'base64');
  const authTag = Buffer.from(authTagB64, 'base64');
  const decipher = crypto.createDecipheriv(AES_ALGO, sessionKey, iv, { authTagLength: GCM_TAG_LEN });
  if (aad) decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// SHA-256 của bản rõ — lưu trong metadata làm đối chiếu chéo bổ sung khi
// demo/thanh tra thủ công (không thay thế auth tag GCM cho quyết định bảo mật).
function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// SHA-512 của GÓI TIN ĐÃ MÃ HÓA (iv ‖ ciphertext ‖ authTag) — dùng làm
// "checksum toàn vẹn" tính TẠI LÚC LƯU TRỮ và so sánh lại TRƯỚC KHI thử
// giải mã (xem receiver.decryptStoredCV). Đây là lớp kiểm tra thứ nhất,
// rẻ và nhanh (không cần khóa riêng RSA, không cần chạy AES-GCM): nếu
// checksum lệch, ta biết ngay ciphertext trên đĩa đã bị đổi mà KHÔNG cần
// tốn công giải mã. Lớp thứ hai (auth tag GCM, có khóa) vẫn luôn chạy sau
// đó như một lưới an toàn thứ hai — SHA-512 ở đây không khóa nên tự nó
// không thay thế được auth tag cho quyết định bảo mật cuối cùng, nhưng
// giúp phát hiện sớm và phân biệt rõ "bị sửa trên đĩa" với "sai khóa".
function sha512Hex(buf) {
  return crypto.createHash('sha512').update(buf).digest('hex');
}

// So sánh hai chuỗi hex bằng thời gian không đổi (timing-safe) để tránh
// lộ thông tin qua kênh thời gian khi so khớp checksum.
function timingSafeHexEqual(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') return false;
  const a = Buffer.from(hexA, 'hex');
  const b = Buffer.from(hexB, 'hex');
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

module.exports = {
  RSA_MODULUS, OAEP_HASH, SIGN_HASH, AES_ALGO, GCM_IV_LEN, GCM_TAG_LEN,
  generateRSAKeyPair, signData, verifySignature,
  rsaEncryptKey, rsaDecryptKey, generateSessionKey,
  aesEncrypt, aesDecrypt, sha256Hex, sha512Hex, timingSafeHexEqual,
};
