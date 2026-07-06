// content-scanner.js — Quét NỘI DUNG CV (bản rõ, TRƯỚC khi mã hóa) tìm dấu
// hiệu độc hại, dùng làm điều kiện CHẤP NHẬN/TỪ CHỐI khi ứng viên nộp CV.
//
// LƯU Ý TRUNG THỰC (đúng tinh thần README/HUONG-DAN-DEMO của dự án): quét
// nội dung chống mã độc/macro là một lớp phòng thủ ỨNG DỤNG, NẰM NGOÀI yêu
// cầu bắt buộc của Đề tài 8 (đề chỉ yêu cầu bảo mật, toàn vẹn, xác thực,
// phân quyền ở tầng truyền/lưu trữ). Đây là bổ sung theo yêu cầu thực tế:
// "CV không an toàn thì phải bị từ chối ngay lúc nộp, dù IP hợp lệ" — thay
// vì trước đây hệ thống vẫn NHẬN CV độc hại và chỉ "trung hòa" nó lúc tải
// (mã hóa + trả về dạng tệp nhị phân, không bao giờ render).
//
// Đây là bộ quét dựa trên CHỮ KÝ/REGEX (signature-based) — đơn giản, không
// thay thế được antivirus/CDR thật (ClamAV, sandbox...) cho macro/mã độc nhị
// phân thực sự, nhưng đủ để chặn các payload văn bản phổ biến: XSS, SQL/command
// injection, path traversal, SSTI (template injection), và một vài dấu hiệu
// "macro tải payload" thường gặp trong social-engineering nhắm vào nhân sự.
const PATTERNS = [
  { name: 'XSS_SCRIPT_TAG', label: 'Thẻ <script> (XSS)', re: /<script\b[^>]*>/i },
  { name: 'XSS_EVENT_HANDLER', label: 'Thuộc tính sự kiện HTML kèm alert/eval/cookie (XSS)', re: /on(error|load|click|mouseover|focus)\s*=\s*["']?[^"'>]{0,80}\b(alert|eval|document\.cookie)/i },
  { name: 'XSS_JS_URI', label: 'javascript: URI (XSS)', re: /javascript\s*:/i },
  { name: 'SQL_INJECTION', label: 'Chuỗi nghi vấn SQL injection', re: /(\bunion\b[\s\S]{0,20}\bselect\b)|(\bdrop\s+table\b)|('|")\s*or\s*('|")?\s*1\s*('|")?\s*=\s*('|")?\s*1/i },
  { name: 'COMMAND_INJECTION', label: 'Chuỗi nghi vấn command injection', re: /(\brm\s+-rf\b)|(\$\([^)]{1,60}\))|(`[^`]{1,60}`)|(;\s*shutdown\b)/i },
  { name: 'PATH_TRAVERSAL', label: 'Path traversal (../../...)', re: /(\.\.\/){2,}/ },
  { name: 'TEMPLATE_INJECTION', label: 'Server-side template injection (SSTI)', re: /(\{\{[^{}]{1,40}\}\})|(\$\{[^${}]{0,20}\d[^${}]{0,20}\})|(#\{[^{}]{1,40}\})/ },
  { name: 'SUSPICIOUS_MACRO_PAYLOAD', label: 'Dấu hiệu macro/payload tải mã độc', re: /(auto[_ ]?open)|(payload\.exe)|(attacker\.example)|(powershell\s+-enc)/i },
];

// Quét buffer (nội dung file gốc, CHƯA mã hóa). Dùng 'latin1' để đọc từng
// byte nguyên vẹn (an toàn cho cả file nhị phân) mà không làm vỡ chuỗi khi
// gặp byte không phải UTF-8 hợp lệ — các pattern trên chỉ cần so khớp ASCII
// nên không ảnh hưởng độ chính xác.
//
// GIỚI HẠN QUAN TRỌNG (trung thực, đúng tinh thần README): bộ quét regex
// này chỉ đáng tin cậy trên nội dung DẠNG VĂN BẢN/HTML (payload XSS,
// injection thường ở dạng chuỗi rõ). Với các ĐỊNH DẠNG NHỊ PHÂN có cấu trúc
// nén (docx/xlsx/pptx là file ZIP, pdf...), dữ liệu nén giống chuỗi ngẫu
// nhiên và có thể VÔ TÌNH khớp một pattern ngắn (vd dấu backtick, "$(...)")
// dẫn đến báo sai (false positive) — đã kiểm chứng thực tế với file .docx
// mẫu của dự án. Vì vậy: nhận diện các định dạng nhị phân phổ biến qua
// "magic bytes" và BỎ QUA quét chữ ký cho chúng, thay vì báo sai. Quét
// macro/mã độc nhị phân thật sự (vd macro VBA trong .docx) nằm NGOÀI phạm
// vi Đề tài 8 — cần antivirus/CDR thật (ClamAV, sandbox...), như đã nêu rõ
// trong sample_data/HUONG-DAN-DEMO.md.
const BINARY_MAGIC = [
  { name: 'ZIP/OOXML (docx, xlsx, pptx, zip...)', bytes: [0x50, 0x4b, 0x03, 0x04] }, // PK\x03\x04
  { name: 'ZIP (rỗng)', bytes: [0x50, 0x4b, 0x05, 0x06] },
  { name: 'PDF', bytes: [0x25, 0x50, 0x44, 0x46] }, // %PDF
  { name: 'MS Office cũ (doc/xls/ppt, OLE2)', bytes: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1] },
  { name: 'JPEG', bytes: [0xff, 0xd8, 0xff] },
  { name: 'PNG', bytes: [0x89, 0x50, 0x4e, 0x47] },
  { name: 'GZIP', bytes: [0x1f, 0x8b] },
];

function detectBinaryFormat(buffer) {
  for (const fmt of BINARY_MAGIC) {
    if (buffer.length >= fmt.bytes.length && fmt.bytes.every((b, i) => buffer[i] === b)) return fmt.name;
  }
  return null;
}

function scanCV(buffer, filename) {
  const binaryFormat = detectBinaryFormat(buffer);
  if (binaryFormat) {
    return {
      safe: true, threats: [], filename: filename || null,
      skipped: true,
      skipReason: `Định dạng nhị phân (${binaryFormat}) — quét chữ ký văn bản bị bỏ qua để tránh báo sai; quét macro/mã độc nhị phân thật cần antivirus/CDR (ngoài phạm vi hệ thống này)`,
    };
  }
  const text = buffer.toString('latin1');
  const threats = [];
  for (const p of PATTERNS) {
    if (p.re.test(text)) threats.push({ name: p.name, label: p.label });
  }
  return { safe: threats.length === 0, threats, filename: filename || null, skipped: false };
}

module.exports = { scanCV, detectBinaryFormat, PATTERNS };
