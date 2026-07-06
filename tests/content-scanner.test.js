// tests/content-scanner.test.js — Kiểm thử bộ quét nội dung CV (content-scanner.js)
// Bổ sung ngoài yêu cầu gốc của Đề tài 8: CV có nội dung độc hại phải bị
// TỪ CHỐI ngay lúc nộp, dù IP hợp lệ (xem receiver.processPacket + server.js).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const scanner = require('../content-scanner');

const SAMPLE_DIR = path.join(__dirname, '..', 'sample_data');

test('Phát hiện đủ 3 file CV độc mẫu của dự án (sample_data)', () => {
  const r1 = scanner.scanCV(fs.readFileSync(path.join(SAMPLE_DIR, 'cv-doc-1-xss.html')), 'cv-doc-1-xss.html');
  assert.equal(r1.safe, false);
  assert.ok(r1.threats.some((t) => t.name === 'XSS_SCRIPT_TAG'));

  const r2 = scanner.scanCV(fs.readFileSync(path.join(SAMPLE_DIR, 'cv-doc-2-injection.txt')), 'cv-doc-2-injection.txt');
  assert.equal(r2.safe, false);
  assert.ok(r2.threats.some((t) => t.name === 'SQL_INJECTION'));
  assert.ok(r2.threats.some((t) => t.name === 'PATH_TRAVERSAL'));

  const r3 = scanner.scanCV(fs.readFileSync(path.join(SAMPLE_DIR, 'cv-doc-3-malware-gia.txt')), 'cv-doc-3-malware-gia.txt');
  assert.equal(r3.safe, false);
  assert.ok(r3.threats.some((t) => t.name === 'SUSPICIOUS_MACRO_PAYLOAD'));
});

test('Các file CV hợp lệ dạng văn bản (sample_data) đều được coi là an toàn', () => {
  for (const f of ['cv-hople-1-nguyenvana.txt', 'cv-hople-2-tranthib.txt', 'cv-mau.txt']) {
    const r = scanner.scanCV(fs.readFileSync(path.join(SAMPLE_DIR, f)), f);
    assert.equal(r.safe, true, `${f} phải được coi là an toàn`);
  }
});

test('File .docx (nhị phân, dữ liệu nén) KHÔNG bị báo sai (false positive) — quét chữ ký được bỏ qua cho định dạng nhị phân', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'cv-hople-3-levanc.docx'));
  const r = scanner.scanCV(buf, 'cv-hople-3-levanc.docx');
  assert.equal(r.safe, true);
  assert.equal(r.skipped, true, 'Phải đánh dấu là đã bỏ qua quét chữ ký (định dạng nhị phân)');
});

test('detectBinaryFormat nhận diện đúng magic bytes phổ biến (ZIP/OOXML, PDF)', () => {
  const zipHeader = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0, 0, 0]);
  assert.match(scanner.detectBinaryFormat(zipHeader), /ZIP/);

  const pdfHeader = Buffer.from('%PDF-1.4\n...');
  assert.match(scanner.detectBinaryFormat(pdfHeader), /PDF/);

  const plainText = Buffer.from('Ho ten: Nguyen Van A');
  assert.equal(scanner.detectBinaryFormat(plainText), null);
});
