# Secure CV Submission — Gửi CV an toàn có kiểm tra IP (Đề tài 8)

Hệ thống mô phỏng giao thức nộp CV an toàn giữa **ứng viên** (người gửi) và
**nhà tuyển dụng** (người nhận), cài đặt đầy đủ **chức năng nền** và **toàn
bộ yêu cầu nâng cấp bắt buộc** của Đề tài 8 theo hướng dẫn bài tập lớn
FIT4012 — Secure System Upgrade Challenge.

---

## Tính năng chính

### Chức năng nền
- **Đăng ký/đăng nhập ứng viên**: ứng viên phải có tài khoản (email + mật
  khẩu) và đăng nhập lấy token phiên mới được nộp CV (bổ sung ngoài yêu cầu
  gốc — xem bảng bên dưới).
- **Handshake kiểm tra IP**: ứng viên chào "Hello!" kèm IP, hệ thống đối
  chiếu whitelist rồi trả "Ready!" hoặc từ chối.
- **Ký số metadata** (đầy đủ 6 trường, xem bên dưới) bằng RSA-1024/SHA-512.
- **Trao khóa phiên**: SessionKey AES-256 mã hóa bằng RSA-OAEP với khóa công
  khai người nhận — mỗi CV có một SessionKey riêng.
- **Mã hóa CV** bằng **AES-256-GCM** (mã hóa có xác thực — AEAD).
- **Nhà tuyển dụng tải xuống và giải mã CV** sau khi xác thực bằng phiên
  đăng nhập.

### Yêu cầu nâng cấp bắt buộc (Đề tài 8)
| Yêu cầu | Cài đặt |
|---|---|
| Không chỉ dựa vào IP để xác thực | Nhà tuyển dụng phải đăng nhập lấy **token phiên 256-bit** (`session.js`), gắn IP lúc đăng nhập, TTL 15 phút |
| Metadata CV đủ trường | `cv_id, candidate_id, job_id, upload_time, expire_time, nonce` (`cv-store.js`) — toàn bộ nằm trong AAD của AES-GCM |
| Phát hiện CV bị sửa đổi | **2 lớp độc lập**, chạy TUẦN TỰ lúc tải: (1) so sánh checksum **SHA-512** của gói mã hóa (`iv‖cipher‖authTag`) — TRƯỚC KHI thử giải mã, rẻ, không cần khóa riêng; (2) auth tag **GCM 128-bit** trong lúc giải mã thật — lớp có khóa, quyết định bảo mật cuối cùng. Sửa ciphertext, hoặc bất kỳ trường metadata nào (kể cả `expire_time`), đều bị chặn ở một trong hai lớp. Cả hai đều trả **409 `INTEGRITY_FAIL`** (kèm `detectedAt: "sha512_precheck"` hoặc `"gcm_auth_tag"` để phân biệt) |
| Log truy cập của nhà tuyển dụng | `security-logger.js` ghi JSON Lines cho mọi sự kiện quan trọng, token chỉ hiện 8 ký tự đầu |
| Từ chối tải CV sau hết hạn | Mỗi CV có `expire_time` (mặc định 5 phút, đổi qua biến môi trường `CV_TTL_MINUTES`); tải sau hạn trả **410 Gone** |
| Chống replay | `request_id` (UUID) + `timestamp`, cửa sổ 5 phút (`cv-store.js`) |
| Phân quyền theo job_id | Mỗi tài khoản nhà tuyển dụng có `allowedJobIds`; tải CV ngoài quyền trả **403** |
| Chống brute-force đăng nhập | Rate limit tự viết: tối đa 5 lần/phút/IP, vượt quá trả **429** |
| Không hard-code mật khẩu | Mật khẩu nhà tuyển dụng lấy từ biến môi trường `RECRUITER_PASSWORD` / `RECRUITER2_PASSWORD` |
| **(Bổ sung ngoài yêu cầu gốc)** Ứng viên phải đăng nhập mới được nộp CV | `candidate-store.js` + `session.js`: ứng viên tự đăng ký (email + mật khẩu, băm bằng scrypt) rồi đăng nhập lấy **token phiên 256-bit** (dùng chung cơ chế với nhà tuyển dụng). `POST /api/cv/upload` giờ **bắt buộc** phiên hợp lệ — thiếu/sai token trả `401`. `candidate_id` của CV luôn lấy từ **tài khoản đã đăng nhập** (`req.session.username`), bỏ qua mọi giá trị client tự gửi trong form → chống giả mạo danh tính người nộp. |
| **(Bổ sung ngoài yêu cầu gốc)** Quét nội dung CV, từ chối ngay lúc nộp | `content-scanner.js`: quét chữ ký/regex tìm XSS, SQL/command injection, path traversal, SSTI, dấu hiệu macro độc trong NỘI DUNG file (bản rõ, trước khi mã hóa). CV có dấu hiệu độc hại bị **TỪ CHỐI (NACK)** ngay lúc nộp — **dù IP nằm trong whitelist và chữ ký hợp lệ** — không được lưu trữ, khác với trước đây (chỉ "trung hòa" lúc tải). Định dạng nhị phân (docx/pdf/zip...) được nhận diện qua magic bytes và **bỏ qua** quét chữ ký để tránh báo sai trên dữ liệu nén; quét mã độc/macro nhị phân thật cần antivirus/CDR, vẫn ngoài phạm vi hệ thống này. |

---

## Yêu cầu

- Node.js phiên bản 18 trở lên (dùng `crypto.randomUUID`, `fetch`, `node:test` có sẵn).

## Cài đặt & chạy

```bash
npm install     # chỉ cần nếu dùng bản source; bản full đã có sẵn node_modules

# PowerShell — đặt mật khẩu nhà tuyển dụng TRƯỚC khi chạy (không hard-code trong code)
# Thay <mật khẩu của bạn> bằng mật khẩu tự chọn.
$env:RECRUITER_PASSWORD  = "<mật khẩu của bạn>"
$env:RECRUITER2_PASSWORD = "<mật khẩu khác>"
$env:DEMO_MODE = "true"    # bật công tắc mô phỏng tấn công để demo (xem bên dưới)
npm start
```

```bash
# macOS / Linux
RECRUITER_PASSWORD="<mật khẩu của bạn>" RECRUITER2_PASSWORD="<mật khẩu khác>" DEMO_MODE=true npm start
```

Mở trình duyệt: `http://localhost:3000`. Dừng server: **Ctrl + C**.

> Nếu không đặt `RECRUITER_PASSWORD`/`RECRUITER2_PASSWORD`, trang vẫn chạy
> bình thường phía ứng viên; API đăng nhập nhà tuyển dụng trả `503` kèm
> hướng dẫn cấu hình (không có mật khẩu mặc định in sẵn trong code).

### Biến môi trường

Hệ thống **không** dùng JWT secret, master key cố định hay chuỗi kết nối CSDL —
token phiên là `crypto.randomBytes(32)` trong RAM, khóa RSA sinh mới mỗi lần
chạy, dữ liệu lưu file JSON. Toàn bộ biến môi trường:

| Biến | Bắt buộc? | Mặc định | Ý nghĩa |
|------|-----------|----------|---------|
| `RECRUITER_PASSWORD` | Có (để đăng nhập recruiter1) | — | Mật khẩu tài khoản nhà tuyển dụng toàn quyền |
| `RECRUITER2_PASSWORD` | Có (để demo phân quyền) | — | Mật khẩu tài khoản chỉ được `JOB-DEMO-001` |
| `DEMO_MODE` | Không | `false` | `true` để bật công tắc mô phỏng tấn công (xem dưới) |
| `PORT` | Không | `3000` | Cổng chạy server |
| `CV_TTL_MINUTES` | Không | `5` | Thời gian sống của CV trước khi hết hạn |
| `SESSION_TTL_MINUTES` | Không | `15` | Thời gian sống của phiên đăng nhập |

### DEMO_MODE — công tắc mô phỏng tấn công (an toàn theo mặc định)

Giao diện có 2 công tắc "kịch bản kiểm thử" gửi cờ tới server: **giả mạo IP
trong gói tin** (`spoofIP`) và **sửa trực tiếp ciphertext trên đĩa**
(`tamperAfterStore`). Đây là hành vi **chỉ dùng để trình diễn** — nếu để client
tùy ý kích hoạt trong sản phẩm thật thì chính nó là lỗ hổng. Vì vậy:

- **Mặc định `DEMO_MODE=false`** (secure by default): server **bỏ qua** hai cờ
  này dù client có gửi — không ai giả mạo IP hay sửa ciphertext qua API được.
- Chỉ khi đặt `DEMO_MODE=true` (lúc quay video/demo) hai công tắc mới có tác
  dụng. Server in rõ trạng thái DEMO_MODE khi khởi động.
- **Quan trọng:** cơ chế **phát hiện replay** và **phát hiện sửa đổi** (auth
  tag GCM) **luôn bật**, không phụ thuộc `DEMO_MODE` — đó là tính năng bảo mật
  thật, không phải mô phỏng. Công tắc "🔁 Gửi lại gói tin" ở UI chỉ là client
  tự gửi lại request cũ (đúng như một kẻ tấn công làm), còn việc *phát hiện*
  luôn do server đảm nhiệm.

## Chạy test tự động

```bash
npm test
```

Chạy `node --test` (built-in của Node.js, không cần cài thêm gì) trên
`tests/crypto.test.js` (7 test đơn vị mật mã) và `tests/api-security.test.js`
(14 test API/bảo mật mức tích hợp) — tổng **21/21 PASS**.

## Benchmark thủ công (không bắt buộc với Đề 8, tham khảo thêm)
Đề tài 8 không yêu cầu benchmark hiệu năng bắt buộc (khác với một số đề khác
trong danh sách 12 đề). Có thể đo thời gian mã hóa/giải mã một file bất kỳ
bằng cách gọi trực tiếp `crypto-core.js` từ Node REPL nếu muốn bổ sung số
liệu vào báo cáo.

---

## Thông số kỹ thuật (đúng đề tài)

| Hạng mục | Thuật toán |
|----------|-----------|
| Mã hóa CV | AES-256-GCM (nonce 96-bit ngẫu nhiên/lần, auth tag 128-bit) |
| Trao khóa | RSA-1024 + OAEP (SHA-256) |
| Ký số | RSA-1024 / SHA-512 |
| Toàn vẹn | 2 lớp: SHA-512(iv‖cipher‖authTag) so sánh **trước khi giải mã** + Auth tag GCM lúc giải mã (AAD = metadata JSON) |
| Xác thực người gửi | IP whitelist + chữ ký RSA/SHA-512 |
| Xác thực người tải | Token phiên 256-bit (`crypto.randomBytes(32)`) + IP + TTL + role + job_id |
| Chống replay | `request_id` (UUID) + `timestamp`, cửa sổ 5 phút |
| Băm đối chiếu chéo | SHA-256(plaintext), lưu trong metadata |
| Checksum toàn vẹn ciphertext | SHA-512(iv‖cipher‖authTag), lưu cùng CV, so lại trước mỗi lần tải |

### ⚠️ Ghi chú kỹ thuật quan trọng về "RSA-1024 OAEP + SHA-512"

Đề yêu cầu "RSA 1024-bit (OAEP + SHA-512)". Tuy nhiên, đây là một **ràng buộc
bất khả thi về mặt toán học**:

- OAEP với SHA-512 cần phần đệm (padding) tối thiểu `2 × 64 + 2 = 130 byte`.
- RSA-1024 chỉ chứa được `1024 / 8 = 128 byte`.
- Vì `130 > 128`, OpenSSL báo lỗi `data too large for key size` — không thể
  mã hóa dù chỉ 1 byte.

**Cách xử lý** (bám sát luồng của đề, vẫn giữ RSA-1024):
- **Ký số** metadata: RSA-1024 + **SHA-512** ✓ (đúng đề; ký số không bị ràng
  buộc kích thước như mã hóa).
- **Mã hóa SessionKey** (OAEP): dùng **SHA-256** (đề chỉ ghi "OAEP", không
  nêu hash cho khâu này).

Nếu bắt buộc dùng OAEP-SHA512 thì phải nâng RSA lên **≥ 2048-bit**.

### Vì sao AES-256-**GCM** thay vì AES-CBC + hash rời?

Mục 4.1 của hướng dẫn khuyến nghị mã hóa có xác thực (AEAD). Một bản trước
của hệ thống dùng AES-CBC + `SHA-512(IV‖ciphertext)` tách rời — nhưng hash đó
**không có khóa**, nên một kẻ tấn công có toàn quyền sửa ciphertext hoàn toàn
có thể tự tính lại hash cho khớp, vô hiệu hóa cơ chế toàn vẹn. AES-256-GCM
dùng auth tag 128-bit ràng buộc với khóa bí mật (SessionKey) — không thể giả
mạo nếu không biết khóa. Ngoài ra, **AAD = metadata JSON** nghĩa là sửa
`expire_time`, `job_id`, `candidate_id`... để "gia hạn" hay "đổi chủ" CV cũng
làm giải mã thất bại, không chỉ sửa nội dung file mới bị phát hiện.

### Kiểm tra toàn vẹn 2 lớp: so sánh SHA-512 **trước khi** giải mã

Khi ứng viên nộp CV, hệ thống tính một checksum **SHA-512** trên toàn bộ gói
đã mã hóa — `SHA-512(iv ‖ ciphertext ‖ authTag)` — và lưu cùng bản ghi CV
(`cipher_sha512` trong `storage/cv-metadata.json`).

Khi nhà tuyển dụng tải CV, `receiver.decryptStoredCV()` chạy theo đúng thứ tự:

1. **Đọc lại `iv`, `cipher`, `auth_tag` hiện có trên đĩa**, tính lại SHA-512
   và so sánh (bằng `crypto.timingSafeEqual`, chống dò thời gian) với
   `cipher_sha512` đã lưu. **Nếu lệch → dừng ngay, ném lỗi `SHA512_MISMATCH`
   — chưa hề đụng tới khóa riêng RSA hay chạy AES-GCM.**
2. Chỉ khi checksum khớp mới tiếp tục giải mã SessionKey (RSA-OAEP) rồi giải
   mã AES-256-GCM — auth tag GCM vẫn luôn được xác minh ở bước này như một
   lớp phòng thủ thứ hai, có khóa.

Vì sao cần cả hai lớp thay vì chỉ dùng auth tag GCM?
- **Nhanh & rẻ hơn**: so sánh SHA-512 không cần giải mã RSA hay chạy AES —
  phát hiện sửa đổi sớm nhất có thể, tiết kiệm tài nguyên khi có tấn công
  hàng loạt (vd. dò quét sửa nhiều file cùng lúc).
- **Phân biệt rõ nguyên nhân khi ghi log/trình diễn**: API tải CV trả về
  `detectedAt: "sha512_precheck"` (bị chặn ở bước 1) hoặc
  `"gcm_auth_tag"` (qua được checksum nhưng auth tag GCM phát hiện ở bước
  2 — ví dụ khi chính trường `cipher_sha512` bị tấn công riêng lẻ mà
  ciphertext không đổi).
- **Không thay thế** auth tag GCM cho quyết định bảo mật cuối cùng: SHA-512
  ở đây không mang khóa bí mật, nên tự nó chỉ là một "con dấu niêm phong"
  phát hiện sửa đổi trên đĩa nhanh — quyết định "có giải mã được hay không"
  vẫn luôn do AES-GCM (có khóa) đảm nhiệm.

Cả hai lớp đều trả về **HTTP 409 `INTEGRITY_FAIL`** cho client (không đổi hợp
đồng API cũ) — kèm trường `detectedAt` để phân biệt lớp nào đã bắt được lỗi.
Giao diện web hiển thị checksum `cipherSha512` ngay trong gói tin (mục
"2 · Quá trình truyền") và ghi rõ lớp phát hiện trong thông báo lỗi khi tải
thất bại.

---

## Luồng xử lý

### 1. Ứng viên gửi CV

```
Ứng viên                         Server
   |--Hello! + IP------------------->|  kiểm tra whitelist IP
   |<--Ready! / Reject---------------|
   |                                 |
   |--POST /api/cv/upload----------->|  1. checkReplay(request_id, ts)
   |  {cv, candidateId, jobId,       |  2. prepareMetadata() -> cv_id,
   |   requestId, timestamp}         |     upload_time, expire_time, nonce
   |                                 |  3. sign(metadataJSON) RSA/SHA-512
   |                                 |  4. AES-256-GCM(file, AAD=metadata)
   |                                 |  5. xác thực người gửi (IP + chữ ký)
   |                                 |  6. persistCV() -> storage/cv-metadata.json
   |<--ACK {cv_id} / NACK------------|
```

### 2. Nhà tuyển dụng xem & tải CV

```
Nhà tuyển dụng                   Server
   |--POST /api/recruiter/login----->|  kiểm tra rate limit (5 lần/phút)
   |  {username, password}           |  bcrypt-style so khớp qua ENV var
   |<--{token, expiresAt}------------|  createSession(): token 256-bit, IP, TTL 15'
   |                                 |
   |--GET /api/cv/list--------------->| requireSession('recruiter')
   |  x-session-token, x-demo-ip     |  kiểm tra token + IP + TTL
   |<--[{cv_id, job_id, expired..}]--|
   |                                 |
   |--GET /api/cv/download/:cvId---->|  kiểm tra quyền theo job_id
   |                                 |  kiểm tra hết hạn (expire_time)
   |                                 |  giải mã AES-GCM (AAD=metadata)
   |<--file gốc (200) / lỗi---------|  hoặc 403 / 410 / 409
```

---

## Cấu trúc dự án

```
cv-secure-full/
├── server.js             # Express server, routing, orchestration
├── crypto-core.js        # RSA (ký/OAEP), AES-256-GCM, SHA-256/SHA-512 checksum
├── content-scanner.js     # Quét nội dung CV (XSS/injection/malware) — bổ sung ngoài yêu cầu gốc
├── candidate-store.js     # Tài khoản ứng viên: đăng ký/đăng nhập (băm mật khẩu scrypt) — bổ sung ngoài yêu cầu gốc
├── session.js             # Token phiên 256-bit, TTL, IP, role, job permission
├── cv-store.js            # Metadata CV, chống replay, hết hạn, lưu trữ, checksum toàn vẹn
├── security-logger.js     # Log bảo mật JSON Lines + bảng nhật ký chuẩn hóa
├── sender.js               # Logic người gửi: handshake, ký, mã hóa, đóng gói
├── receiver.js             # Logic người nhận: xác thực gửi + giải mã khi tải
├── views/
│   └── index.html          # Giao diện (ứng viên + nhà tuyển dụng)
├── public/
│   ├── style.css
│   └── app.js               # Logic phía client cho cả hai luồng
├── tests/
│   ├── crypto.test.js           # Test đơn vị mật mã (RSA/AES-GCM/SHA-512...)
│   ├── content-scanner.test.js  # Test bộ quét nội dung CV
│   └── api-security.test.js     # Test API/bảo mật tích hợp
├── sample_data/
│   └── cv-mau.txt            # File CV mẫu dùng cho test/demo
├── storage/                  # cv-metadata.json (ciphertext + metadata) — sinh khi chạy, gitignored
└── logs/                     # security-events.log — sinh khi chạy, gitignored
```

---

## API

| Endpoint | Vai trò | Mô tả |
|----------|---------|-------|
| `GET /` | — | Trang giao diện chính |
| `POST /api/handshake` | Ứng viên | Bắt tay kiểm tra IP (độc lập, để demo riêng) |
| `POST /api/cv/upload` | Ứng viên | Gửi CV: handshake + chống replay + ký + mã hóa + lưu |
| `POST /api/set-ips` | Demo | Cập nhật whitelist IP ứng viên (chỉ dùng để test, không bảo vệ bằng auth — xem Giới hạn) |
| `POST /api/recruiter/login` | Nhà tuyển dụng | Đăng nhập, cấp token phiên 256-bit |
| `POST /api/recruiter/logout` | Nhà tuyển dụng | Hủy phiên |
| `GET /api/cv/list` | Nhà tuyển dụng | Danh sách CV (yêu cầu phiên hợp lệ) |
| `GET /api/cv/download/:cvId` | Nhà tuyển dụng | Tải + giải mã CV (kiểm tra quyền, hết hạn, toàn vẹn) |
| `GET /api/security-log` | Nhà tuyển dụng | Xem 100 sự kiện log gần nhất |

---

## Kiểm thử bảo mật (Đề tài 8 + mục 4.6 chung)

Toàn bộ chạy tự động bằng `npm test` (`node:test`), **21/21 PASS**:

| # | Kịch bản | Kết quả |
|---|---|---|
| 1 | Luồng hợp lệ: gửi → đăng nhập → list → tải, đối chiếu nội dung gốc từng byte | PASS |
| 2 | Token giả mạo gọi `/api/cv/list` | PASS — 401 `INVALID_TOKEN` |
| 3 | Không có token | PASS — 401 `NO_TOKEN` |
| 4 | Token hợp lệ nhưng IP khác lúc đăng nhập | PASS — 401 `IP_MISMATCH` |
| 5 | Sửa 1 byte ciphertext trong `storage/` sau khi lưu | PASS — 409 `INTEGRITY_FAIL` khi tải |
| 6 | Tải CV sau thời gian hết hạn | PASS — 410 Gone |
| 7 | Nhà tuyển dụng sai quyền (job_id không được cấp) | PASS — 403 `ACCESS_DENIED` |
| 8 | Nhà tuyển dụng đúng quyền vẫn tải được | PASS |
| 9 | Replay: gửi lại đúng `request_id` cũ | PASS — 409 `REPLAY_DETECTED` |
| 10 | Timestamp cũ hơn cửa sổ chống replay | PASS — 409 `STALE_TIMESTAMP` |
| 11 | Ứng viên gửi từ IP không hợp lệ | PASS — dừng ở handshake |
| 12 | IP giả mạo trong gói tin | PASS — NACK |
| 13 | Sai mật khẩu đăng nhập | PASS — 401 `INVALID_CREDENTIALS` |
| 14 | Quá 5 lần đăng nhập sai/phút | PASS — 429 `RATE_LIMITED` |
| 15–21 | 7 test đơn vị mật mã (roundtrip, nonce ngẫu nhiên, tamper, sai khóa, sai AAD, sai chữ ký, sai auth tag) | PASS |

Có thể tái hiện các kịch bản này trực tiếp trên giao diện web bằng các công
tắc "Kịch bản kiểm thử" ở phần ứng viên và các điều khiển đổi IP/tài khoản ở
phần nhà tuyển dụng.

---

## Giới hạn (nêu rõ để không bị hiểu nhầm là đã hoàn thiện 100%)

- Phiên đăng nhập và danh sách chống replay lưu trong bộ nhớ tiến trình —
  mất khi restart server; chưa dùng Redis/CSDL.
- Cặp khóa RSA sinh mới mỗi lần chạy và chỉ tồn tại trong bộ nhớ (chủ đích:
  không ghi private key ra đĩa), nên CV của phiên chạy trước không thể giải
  mã được nữa — server tự dọn `storage/` khi khởi động (có ghi log
  `STORAGE_CLEARED_ON_BOOT`). Lưu trữ demo vì vậy là ephemeral theo thiết kế.
- Demo chạy HTTP nội bộ, chưa bật TLS (giả định TLS ở tầng triển khai thực tế).
- `POST /api/set-ips` không có xác thực bảo vệ — chỉ là tiện ích demo/test,
  cần bỏ hoặc bảo vệ nếu triển khai thực tế.
- Lưu trữ metadata bằng file JSON (`storage/cv-metadata.json`), chưa dùng hệ
  quản trị CSDL thật.
- Kiểm tra IP dùng giá trị "khai báo" qua form/header (`senderIP`, `x-demo-ip`)
  để mô phỏng được nhiều IP trên một máy demo — không phải `req.ip` thật của
  kết nối TCP. Trong triển khai thực tế nên lấy IP từ tầng mạng/`req.ip` (có
  cấu hình `trust proxy` phù hợp nếu sau reverse proxy).
- **Chữ ký số phía người gửi được server mô phỏng.** Server sinh và giữ CẢ HAI
  cặp khóa RSA (người gửi và người nhận) để chạy trọn luồng trên một máy; việc
  ký metadata bằng khóa riêng của người gửi diễn ra ở server (`sender.buildPacket`
  gọi với `senderKeys.privateKey`), client trên trình duyệt KHÔNG tự ký. Trong
  triển khai thực tế, mỗi bên tự giữ khóa riêng và client ký bằng private key
  của mình. Vì vậy trong bản demo, yếu tố xác thực người gửi có hiệu lực thực
  sự ở tầng API là **whitelist IP**; chữ ký RSA minh họa đúng giao thức nhưng
  không phải yếu tố do client cung cấp.

## Hướng phát triển thêm

- Chuyển session sang JWT ký Ed25519 hoặc lưu Redis; thêm refresh token.
- Chữ ký số Ed25519 trên toàn bộ CV để chống chối bỏ (non-repudiation).
- HTTPS thật + xác thực hai yếu tố cho nhà tuyển dụng.
- Chuyển `storage/cv-metadata.json` sang PostgreSQL; quản lý master key bằng KMS/HSM.
