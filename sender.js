// sender.js — Logic phía NGƯỜI GỬI (ứng viên gửi CV)
// Thực hiện các bước: handshake, ký metadata, mã hóa khóa, mã hóa file có
// xác thực (AES-256-GCM với AAD = metadata), đóng gói.
const c = require('./crypto-core');

// Bước 1 (phía gửi): tạo lời chào handshake kèm IP.
function createHello(senderIP) {
  return { type: 'Hello!', ip: senderIP };
}

// Bước 2 + 3 (phía gửi): sau khi nhận "Ready!", tạo gói tin hoàn chỉnh.
// Tham số:
//   fileBuffer     : nội dung file CV
//   metadata       : { cv_id, candidate_id, job_id, upload_time, expire_time, nonce }
//                    (đã chuẩn bị sẵn bởi cv-store.prepareMetadata — cố định
//                    TRƯỚC khi mã hóa vì được dùng làm AAD)
//   senderIP       : IP người gửi (để người nhận đối chiếu whitelist)
//   senderPrivKey  : khóa riêng người gửi (để ký)
//   receiverPubKey : khóa công khai người nhận (để mã hóa SessionKey)
function buildPacket(fileBuffer, metadata, senderIP, senderPrivKey, receiverPubKey) {
  const steps = [];

  // Sinh SessionKey ngẫu nhiên riêng cho CV này
  const sessionKey = c.generateSessionKey();
  steps.push({ step: 'Sinh SessionKey', detail: `AES-256 key ngẫu nhiên (${sessionKey.length} byte), riêng cho CV ${metadata.cv_id}` });

  // Ký metadata đầy đủ (cv_id, candidate_id, job_id, upload_time, expire_time, nonce)
  const metadataStr = JSON.stringify({
    cv_id: metadata.cv_id, candidate_id: metadata.candidate_id, job_id: metadata.job_id,
    upload_time: metadata.upload_time, expire_time: metadata.expire_time, nonce: metadata.nonce,
  });
  const sig = c.signData(metadataStr, senderPrivKey);
  steps.push({ step: 'Ký metadata (RSA/SHA-512)', detail: `metadata = ${metadataStr}` });

  // Mã hóa SessionKey bằng RSA-OAEP (khóa công khai người nhận)
  const encryptedKey = c.rsaEncryptKey(sessionKey, receiverPubKey);
  steps.push({ step: 'Mã hóa SessionKey (RSA-OAEP)', detail: 'SessionKey được bọc bằng khóa công khai người nhận' });

  // Mã hóa file bằng AES-256-GCM, AAD = metadata → sửa metadata (vd. đổi
  // expire_time để "gia hạn") cũng làm giải mã thất bại như sửa ciphertext.
  const { iv, cipher, authTag, ivBuf, cipherBuf, tagBuf } = c.aesEncrypt(fileBuffer, sessionKey, metadataStr);
  steps.push({ step: 'Mã hóa file (AES-256-GCM)', detail: `IV ${ivBuf.length} byte + ciphertext ${cipherBuf.length} byte + auth tag 16 byte (AAD = metadata)` });

  // Băm SHA-256 bản rõ — đối chiếu chéo bổ sung, không thay auth tag GCM
  const sha256 = c.sha256Hex(fileBuffer);
  steps.push({ step: 'Băm SHA-256 bản rõ (đối chiếu chéo)', detail: sha256 });

  // Băm SHA-512 của GÓI ĐÃ MÃ HÓA (iv‖cipher‖authTag) — checksum toàn vẹn
  // được lưu cùng CV và so sánh lại TRƯỚC KHI thử giải mã lúc tải xuống
  // (xem receiver.decryptStoredCV). Phát hiện sớm, không cần khóa riêng.
  const cipherSha512 = c.sha512Hex(Buffer.concat([ivBuf, cipherBuf, tagBuf]));
  steps.push({ step: 'Băm SHA-512 gói mã hóa (kiểm tra toàn vẹn trước giải mã)', detail: cipherSha512 });

  const packet = {
    metadata,          // object đầy đủ 6 trường
    metadataStr,       // chuỗi JSON chính tắc đã ký + dùng làm AAD
    encryptedKey,      // SessionKey đã mã hóa RSA-OAEP
    iv,                // Base64
    cipher,            // Base64
    authTag,           // Base64 — auth tag GCM 128-bit
    hash: sha256,      // hex — SHA-256(plaintext), đối chiếu chéo
    cipherSha512,      // hex — SHA-512(iv‖cipher‖authTag), checksum toàn vẹn trước giải mã
    sig,               // Base64 — chữ ký RSA/SHA-512 trên metadataStr
    senderIP,
  };

  return { packet, steps };
}

module.exports = { createHello, buildPacket };
