# Hướng dẫn demo & thuyết trình — bộ CV mẫu

Bộ file trong thư mục `sample_data/` phục vụ demo Đề tài 8 (Secure Recruitment
Submission). Chia làm 2 nhóm: **CV hợp lệ** (để demo luồng đúng) và **CV độc**
(để demo hệ thống phòng thủ). Tất cả file độc đều **vô hại** — chỉ là văn bản
chứa payload minh họa, không có mã độc thật.

---

## 0. Chuẩn bị trước khi demo

```powershell
# PowerShell — thay <mật khẩu ...> bằng mật khẩu tự chọn (KHÔNG hard-code trong code).
$env:RECRUITER_PASSWORD  = "<mật khẩu recruiter1 của bạn>"
$env:RECRUITER2_PASSWORD = "<mật khẩu recruiter2 của bạn>"
$env:DEMO_MODE = "true"     # BẮT BUỘC khi demo: bật công tắc mô phỏng tấn công
npm start
```

> **Vì sao cần `DEMO_MODE=true`?** Hai công tắc "🔨 Sửa ciphertext" và
> "🎭 Giả mạo IP" là hành vi *mô phỏng tấn công*. Để bảo mật, mặc định server
> **vô hiệu** chúng (secure by default) — nếu quên đặt `DEMO_MODE=true` thì bật
> công tắc cũng không có tác dụng và Màn 2 / Màn 4 sẽ không diễn ra như mô tả.
> Cơ chế *phát hiện* replay và *phát hiện* sửa đổi thì luôn bật, không cần cờ này.

Mở `http://localhost:3000`. Hai tài khoản nhà tuyển dụng:

| Tài khoản | Mật khẩu | Quyền | Dùng để |
|-----------|----------|-------|---------|
| `recruiter1` | *(giá trị bạn đặt ở trên)* | Tất cả job_id | Demo luồng đúng, xem log |
| `recruiter2` | *(giá trị bạn đặt ở trên)* | Chỉ `JOB-DEMO-001` | Demo phân quyền (bị 403) |

> Lưu ý: khóa RSA sinh mới mỗi lần chạy nên server tự xóa CV cũ khi khởi
> động. Cứ nộp CV mới trong cùng phiên demo là được.

---

## 1. Danh sách file và vai trò

### CV hợp lệ (nhóm "sạch")
| File | Định dạng | job_id | Điểm nhấn khi demo |
|------|-----------|--------|--------------------|
| `cv-hople-1-nguyenvana.txt` | .txt | JOB-DEMO-001 | Luồng chuẩn: nộp → mã hóa → tải, khớp 100% |
| `cv-hople-2-tranthib.txt` | .txt | JOB-2026-FE | Phân quyền: recruiter2 KHÔNG tải được |
| `cv-hople-3-levanc.docx` | .docx | JOB-DEMO-001 | Hệ thống nhận MỌI định dạng, không chỉ .txt |
| `cv-mau.txt` | .txt | (tùy) | File mẫu gốc, bộ test tự động dùng file này |

### CV độc (nhóm "tấn công" — vô hại, chỉ minh họa)
| File | Kiểu tấn công | Hệ thống phòng thủ thế nào |
|------|---------------|----------------------------|
| `cv-doc-1-xss.html` | XSS trong nội dung file | **Bị từ chối (NACK) ngay lúc nộp** bởi quét nội dung (`content-scanner.js`); dự phòng: mã hóa + tải về dạng attachment → không bao giờ render → script không chạy |
| `cv-doc-2-injection.txt` | SQLi / command / path / template injection | **Bị từ chối (NACK) ngay lúc nộp** bởi quét nội dung; dự phòng: không có SQL (lưu JSON), metadata được encode trước khi render |
| `cv-doc-3-malware-gia.txt` | CV đính kèm "mã độc" (mô phỏng) | **Bị từ chối (NACK) ngay lúc nộp** nhờ pattern nhận diện macro/payload; quét virus/CDR nhị phân thật vẫn ngoài phạm vi đề, đề xuất ở hướng phát triển |

---

## 2. Kịch bản demo theo trình tự (gợi ý ~7 phút)

> **Về thời lượng:** 8 màn trong 6–7 phút là khá gấp (trung bình <1 phút/màn
> kể cả thao tác + chờ phản hồi). Nên **chạy thử full một lần và bấm giờ thật**.
> Nếu quá 7 phút, cắt bớt **Màn 4 (giả mạo IP)** hoặc **Màn 7 (malware)** —
> giữ chắc Màn 1, 2, 3, 5, 6, 8 vì bao trọn các yêu cầu bắt buộc của đề.

Thứ tự đã sắp lại cho liền mạch câu chuyện *truyền dữ liệu → xác thực → phân
quyền → tầng ứng dụng → truy vết*:

### Màn 1 — Luồng hợp lệ (CV sạch)
1. Ở mục "0 · Đăng ký / Đăng nhập ứng viên": nhập email `nguyenvana@example.com`,
   mật khẩu bất kỳ (≥6 ký tự) → bấm **Đăng ký** rồi **Đăng nhập**. Candidate
   ID ở mục 1 tự điền theo email vừa đăng nhập, nút gửi CV mới được bật.
   > Câu chốt: **"Ứng viên phải đăng nhập lấy token phiên mới được nộp CV —
   > không chỉ dựa vào IP; candidate_id của CV luôn lấy từ tài khoản đã đăng
   > nhập, không lấy từ ô nhập tay, nên không thể mạo danh người khác."**
2. Kéo `cv-hople-1-nguyenvana.txt` vào ô nộp, Job ID: `JOB-DEMO-001`, IP: `192.168.1.100`.
3. Bấm gửi → xem từng bước: ký metadata → mã hóa SessionKey → **AES-256-GCM** → **✓ ACK**, có `cv_id`.
4. Xuống phần nhà tuyển dụng: đăng nhập `recruiter1` → **Xem danh sách CV** → **Tải** → mở file, giống hệt bản gốc.
> Câu chốt: "Trên đĩa chỉ có ciphertext; chỉ nhà tuyển dụng có phiên hợp lệ mới giải mã được."
> Câu trả lời sẵn cho *'tại sao dùng GCM?'*: **"Authentication Tag của GCM cung
> cấp xác thực và toàn vẹn cho ciphertext và AAD, vì vậy không cần ghép thêm HMAC."**

### Màn 2 — Toàn vẹn (phát hiện sửa CV)
1. Nộp lại một CV bất kỳ, **bật công tắc "🔨 Sửa ciphertext trong storage/"**.
2. Đăng nhập recruiter1 → Xem danh sách → **Tải** CV vừa nộp → báo lỗi **409 INTEGRITY_FAIL**.
> Câu chốt: **"Hash thông thường chỉ phát hiện thay đổi nếu người nhận có giá
> trị hash đáng tin cậy để đối chiếu; AES-GCM tích hợp Authentication Tag và
> khóa bí mật nên việc kiểm tra toàn vẹn gắn liền với quá trình giải mã."**

### Màn 3 — Chống replay (mở rộng của truyền dữ liệu)
1. Nộp CV bình thường (ACK).
2. **Bật "🔁 Gửi lại y hệt gói tin trước"** rồi gửi lại → **409 REPLAY_DETECTED**.
> Câu chốt: **"Server lưu các request_id đã xử lý trong cửa sổ 5 phút, kết hợp
> kiểm tra timestamp — gói cũ gửi lại (trùng request_id hoặc timestamp quá cũ)
> đều bị chặn. Việc *phát hiện* luôn do server đảm nhiệm."**

### Màn 4 — Xác thực & giả mạo IP (Authentication)
1. Nộp CV, **bật "🎭 Giả mạo IP trong gói tin"** → hệ thống trả **NACK** (IP không hợp lệ).
2. Hoặc chọn IP `203.0.113.7` từ đầu → dừng ngay ở handshake, không truyền dữ liệu.
> Câu chốt: "Ở màn này, IP giả mạo bị chặn bởi bước kiểm tra whitelist IP."
> Trả lời khi bị hỏi *'không chỉ dựa vào IP nghĩa là sao?'*: **"Giao thức còn
> ràng buộc chữ ký số RSA/SHA-512 trên metadata ở phía người gửi và token phiên
> ở phía nhà tuyển dụng."**
> **Lưu ý trung thực (rất quan trọng, tránh bị bắt bẻ):** trong bản demo này,
> server mô phỏng cả hai bên nên GIỮ khóa của người gửi và ký thay — client
> trên trình duyệt KHÔNG tự ký. Triển khai thật thì mỗi bên tự giữ khóa riêng
> và client ký bằng private key của mình (đã ghi rõ ở README và mục Hạn chế).

### Màn 5 — Phân quyền theo job (Authorization, CV hợp lệ #2)
1. Nộp `cv-hople-2-tranthib.txt` với Job ID `JOB-2026-FE`.
2. Đăng nhập **`recruiter2`** (chỉ được `JOB-DEMO-001`) → Xem danh sách → CV này hiện khóa 🔒 → bấm Tải → **403 ACCESS_DENIED**.
3. Đăng nhập lại `recruiter1` → tải được.
> Câu chốt: "Token phiên còn mang quyền theo job_id — xác thực (bạn là ai) khác phân quyền (bạn được làm gì)."

### Màn 6 — Chống XSS ở tầng hiển thị
1. Nộp một CV bất kỳ nhưng ở ô **Candidate ID gõ**: `<img src=x onerror=alert(1)>`.
2. Đăng nhập recruiter1 → Xem danh sách → chuỗi hiện **nguyên văn**, KHÔNG bung hộp thoại.
> Câu chốt: **"Dữ liệu luôn được encode trước khi render ra HTML, vì vậy trình
> duyệt hiển thị dưới dạng văn bản thay vì thực thi JavaScript."**

### Màn 7 — CV độc nội dung (XSS/injection/malware) + trả lời phản biện
1. Nộp `cv-doc-1-xss.html` → hệ thống **quét nội dung ngay lúc nộp** và trả về
   **NACK** (từ chối), lý do "nội dung CV chứa dấu hiệu độc hại" — CV này
   **không được lưu trữ**, không cần đợi tới lúc tải mới phát hiện.
   - *Vì sao chặn được ngay từ lúc nộp?* **"Server quét nội dung file (bản rõ,
     trước khi mã hóa) bằng bộ so khớp chữ ký/regex tìm các payload XSS,
     injection, macro độc — nếu khớp, từ chối ngay ở bước xác thực người gửi,
     cùng lúc với kiểm tra IP và chữ ký."**
   - *Còn nếu bộ quét bỏ sót (regex không bắt được biến thể lạ)?* Lớp phòng
     thủ thứ hai vẫn còn nguyên: CV vẫn được mã hóa AES-256-GCM khi lưu, và
     khi tải về server luôn trả `Content-Disposition: attachment` +
     `Content-Type: application/octet-stream` → trình duyệt tải file xuống
     thay vì render → script không bao giờ chạy dù có lọt qua bộ quét.
2. Nộp `cv-doc-2-injection.txt` (SQL/command injection, path traversal) →
   cũng bị **NACK** ngay lúc nộp vì cùng cơ chế quét nội dung.
   Về SQL injection nói riêng: **"Phiên bản demo không dùng DBMS nên không
   phát sinh SQL Injection thật; nếu sau này chuyển sang DBMS thì phải dùng
   Prepared Statement / Parameterized Query."**
3. Nộp `cv-doc-3-malware-gia.txt` (mô phỏng macro độc) → cũng bị **NACK**
   nhờ pattern nhận diện dấu hiệu macro/payload tải mã độc.
   **Trả lời trung thực khi bị hỏi sâu**: **"Bộ quét ở đây dựa trên
   chữ ký/regex — bắt được các payload văn bản phổ biến, nhưng KHÔNG thay
   thế được antivirus/CDR thật cho macro/mã độc nhị phân (vd. file .docx
   chứa macro VBA thật). Với các định dạng nhị phân (docx/pdf/zip...), hệ
   thống chủ động BỎ QUA quét chữ ký (nhận diện qua magic bytes) để tránh
   báo sai trên dữ liệu nén — quét mã độc nhị phân thật cần tích hợp
   ClamAV/CDR, nằm ngoài phạm vi Đề 8, đã nêu rõ ở hướng phát triển."**
4. (Tuỳ chọn) Để chứng minh lớp phòng thủ dự phòng vẫn còn: dùng một payload
   độc không khớp pattern nào của bộ quét để CV được ACK "lọt qua" — rồi tải
   về để cho thấy file tải về vẫn là dạng `attachment`/`octet-stream`, script
   vẫn không chạy. Đây là minh chứng phòng thủ theo chiều sâu (defense in
   depth): quét nội dung là lớp MỚI bổ sung, còn mã hóa + tải về dạng nhị
   phân vẫn luôn là lớp NỀN không phụ thuộc vào bộ quét.

### Màn 8 — Nhật ký bảo mật (Audit)
1. Đăng nhập recruiter1 → **Xem nhật ký bảo mật** → chỉ ra các sự kiện `CV_UPLOADED`, `LOGIN_OK`, `CV_DOWNLOAD_OK`, `INTEGRITY_FAIL`, `REPLAY_DETECTED`...
> Câu chốt: **"Token chỉ hiện 8 ký tự đầu — điều này giúp phục vụ truy vết mà
> vẫn tránh lộ thông tin nhạy cảm. Log không chứa mật khẩu hay khóa bí mật.
> Audit Log chỉ phục vụ truy vết, không phải nguồn dữ liệu để xác thực."**

---

## 3. Bảng tra nhanh kết quả kỳ vọng

| Thao tác | Kết quả |
|----------|---------|
| CV sạch, IP hợp lệ, không bật gì | ✓ ACK, tải khớp bản gốc |
| Bật "Sửa ciphertext" *(cần DEMO_MODE=true)* | 409 INTEGRITY_FAIL khi tải (`detectedAt: sha512_precheck`) |
| Bật "Gửi lại gói tin" | 409 REPLAY_DETECTED |
| Bật "Giả mạo IP" *(cần DEMO_MODE=true)* | NACK |
| Chọn IP 203.0.113.7 | Dừng ở handshake |
| Nộp `cv-doc-1/2/3` (XSS/injection/malware) | NACK ngay lúc nộp — "nội dung CV chứa dấu hiệu độc hại", không lưu trữ |
| Nộp file .docx/.pdf hợp lệ (nhị phân) | ✓ ACK bình thường — quét chữ ký được bỏ qua cho định dạng nhị phân |
| recruiter2 tải CV JOB-2026-FE | 403 ACCESS_DENIED |
| Token sai / IP khác lúc đăng nhập | 401 INVALID_TOKEN / IP_MISMATCH |
| Candidate ID = payload XSS | Hiện nguyên văn, không chạy |

Toàn bộ các kịch bản trên cũng được kiểm chứng tự động bằng `npm test` (42/42 PASS).
