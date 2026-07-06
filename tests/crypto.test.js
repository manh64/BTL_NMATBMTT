// tests/crypto.test.js — Kiểm thử đơn vị các nguyên hàm mật mã (crypto-core.js)
// Chạy: npm test  (dùng node:test có sẵn trong Node.js, không cần cài thêm)
const test = require('node:test');
const assert = require('node:assert/strict');
const c = require('../crypto-core');

test('RSA keypair + AES-GCM: mã hóa rồi giải mã cùng khóa/AAD khôi phục đúng bản rõ', () => {
  const keys = c.generateRSAKeyPair();
  const sessionKey = c.generateSessionKey();
  const plaintext = Buffer.from('Noi dung CV mau - test roundtrip');
  const aad = JSON.stringify({ cv_id: 'abc', job_id: 'JOB-1' });

  const { iv, cipher, authTag } = c.aesEncrypt(plaintext, sessionKey, aad);
  const decrypted = c.aesDecrypt(iv, cipher, authTag, sessionKey, aad);

  assert.equal(decrypted.toString(), plaintext.toString());

  // Trao khóa qua RSA-OAEP cũng phải khôi phục đúng sessionKey
  const wrapped = c.rsaEncryptKey(sessionKey, keys.publicKey);
  const unwrapped = c.rsaDecryptKey(wrapped, keys.privateKey);
  assert.ok(unwrapped.equals(sessionKey));
});

test('Nonce (IV) ngẫu nhiên: mã hóa cùng nội dung 2 lần cho IV và ciphertext khác nhau', () => {
  const sessionKey = c.generateSessionKey();
  const plaintext = Buffer.from('noi dung giong het nhau');
  const a = c.aesEncrypt(plaintext, sessionKey, 'aad');
  const b = c.aesEncrypt(plaintext, sessionKey, 'aad');
  assert.notEqual(a.iv, b.iv, 'IV không được trùng giữa hai lần mã hóa (không tái sử dụng nonce)');
  assert.notEqual(a.cipher, b.cipher);
});

test('Phát hiện ciphertext bị sửa (lật 1 byte) — decrypt phải ném lỗi', () => {
  const sessionKey = c.generateSessionKey();
  const plaintext = Buffer.from('noi dung CV nhay cam');
  const { iv, cipher, authTag } = c.aesEncrypt(plaintext, sessionKey, 'aad');

  const tampered = Buffer.from(cipher, 'base64');
  tampered[0] ^= 0xff;

  assert.throws(() => c.aesDecrypt(iv, tampered.toString('base64'), authTag, sessionKey, 'aad'));
});

test('Phát hiện AAD (metadata) bị sửa — vd sửa expire_time để "gia hạn" CV', () => {
  const sessionKey = c.generateSessionKey();
  const plaintext = Buffer.from('noi dung CV');
  const { iv, cipher, authTag } = c.aesEncrypt(plaintext, sessionKey, JSON.stringify({ expire_time: '2026-01-01' }));

  assert.throws(() => c.aesDecrypt(iv, cipher, authTag, sessionKey, JSON.stringify({ expire_time: '2099-01-01' })));
});

test('Giải mã bằng sai khóa (master key khác) phải thất bại', () => {
  const keyA = c.generateSessionKey();
  const keyB = c.generateSessionKey();
  const plaintext = Buffer.from('bi mat');
  const { iv, cipher, authTag } = c.aesEncrypt(plaintext, keyA, 'aad');
  assert.throws(() => c.aesDecrypt(iv, cipher, authTag, keyB, 'aad'));
});

test('Chữ ký RSA/SHA-512: verify đúng dữ liệu trả true, dữ liệu bị đổi trả false', () => {
  const keys = c.generateRSAKeyPair();
  const data = JSON.stringify({ cv_id: 'x', job_id: 'JOB-1' });
  const sig = c.signData(data, keys.privateKey);

  assert.equal(c.verifySignature(data, sig, keys.publicKey), true);
  assert.equal(c.verifySignature(JSON.stringify({ cv_id: 'x', job_id: 'JOB-2' }), sig, keys.publicKey), false);
});

test('Sửa auth tag (tương đương sai HMAC/chữ ký của bản mã) bị từ chối giải mã', () => {
  const sessionKey = c.generateSessionKey();
  const plaintext = Buffer.from('noi dung CV');
  const { iv, cipher, authTag } = c.aesEncrypt(plaintext, sessionKey, 'aad');

  const tag = Buffer.from(authTag, 'base64');
  tag[0] ^= 0xff;

  assert.throws(() => c.aesDecrypt(iv, cipher, tag.toString('base64'), sessionKey, 'aad'));
});

test('SHA-512 checksum của gói mã hóa: cùng nội dung cho cùng hash, đổi 1 byte làm hash khác', () => {
  const sessionKey = c.generateSessionKey();
  const plaintext = Buffer.from('noi dung CV mau de test checksum SHA-512');
  const { ivBuf, cipherBuf, tagBuf } = c.aesEncrypt(plaintext, sessionKey, 'aad');

  const packed = Buffer.concat([ivBuf, cipherBuf, tagBuf]);
  const hashA = c.sha512Hex(packed);
  const hashB = c.sha512Hex(Buffer.concat([ivBuf, cipherBuf, tagBuf]));
  assert.equal(hashA, hashB, 'Băm lại cùng dữ liệu phải cho cùng kết quả');
  assert.equal(hashA.length, 128, 'SHA-512 hex phải dài 128 ký tự');

  const tamperedCipher = Buffer.from(cipherBuf);
  tamperedCipher[0] ^= 0xff;
  const hashTampered = c.sha512Hex(Buffer.concat([ivBuf, tamperedCipher, tagBuf]));
  assert.notEqual(hashA, hashTampered, 'Sửa 1 byte ciphertext phải làm checksum SHA-512 lệch — phát hiện TRƯỚC khi giải mã');
});

test('timingSafeHexEqual: so khớp đúng trả true, lệch (kể cả khác độ dài) trả false', () => {
  assert.equal(c.timingSafeHexEqual('ab12', 'ab12'), true);
  assert.equal(c.timingSafeHexEqual('ab12', 'ab13'), false);
  assert.equal(c.timingSafeHexEqual('ab12', 'ab1234'), false);
  assert.equal(c.timingSafeHexEqual(undefined, 'ab12'), false);
});
