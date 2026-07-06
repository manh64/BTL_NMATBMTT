# Kịch bản thuyết trình chi tiết (7–8 phút) — Đề tài 8

> **QUY TẮC VÀNG (đọc trước khi quay/thuyết trình):**
> 1. **Trước MỖI màn, tắt hết 3 công tắc kịch bản**, chỉ bật đúng công tắc của
>    màn đó. Quên tắt công tắc "🔁 Gửi lại" là nguyên nhân số 1 khiến màn sau
>    báo `REPLAY_DETECTED` sai.
> 2. Trên giao diện **không có nút tên "Submit"** — nút gửi CV là
>    **"🚀 Bắt đầu gửi CV an toàn"**, nút đăng nhập là **"🔑 Đăng nhập"**.
> 3. Mỗi lần đăng nhập phải **nhập lại mật khẩu** và **chọn IP đăng nhập**.
>    `recruiter1` và `recruiter2` dùng **mật khẩu khác nhau**.
> 4. Sau Màn 2 trở đi danh sách có **nhiều CV** — nhớ bấm Tải đúng CV vừa nộp
>    (đối chiếu `cv_id` hiện ở thông báo sau khi gửi).

---

## Mở đầu (20–30 giây)

> "Xin chào thầy/cô. Em xin trình bày Đề tài 8 – Secure Recruitment Submission.
> Mục tiêu của hệ thống là đảm bảo bảo mật khi ứng viên nộp CV cho nhà tuyển
> dụng. Trong phần demo em sẽ lần lượt chứng minh: tính bí mật, tính toàn vẹn,
> chống Replay, xác thực, phân quyền, chống XSS và ghi nhật ký bảo mật. Đầu
> tiên em khởi động hệ thống."

---

## Bước 0 — Khởi động hệ thống

**Thao tác** — mở PowerShell trong thư mục `cv-secure-full`, nhập:

```powershell
$env:RECRUITER_PASSWORD="MatKhauDemo@2026"
$env:RECRUITER2_PASSWORD="MatKhauDemo2@2026"
$env:DEMO_MODE="true"
npm start
```

Đợi thấy dòng `He thong gui CV an toan chay tai http://localhost:3000` và
`DEMO_MODE = BAT ...`, rồi mở trình duyệt vào `http://localhost:3000`.

> "Trước khi demo em bật DEMO_MODE. Chế độ này chỉ phục vụ mô phỏng các cuộc
> tấn công như sửa ciphertext hoặc giả mạo IP. Ở chế độ bình thường (mặc định)
> các chức năng này bị vô hiệu để đảm bảo nguyên tắc Secure by Default."

---

## Màn 1 — Luồng hợp lệ (Confidentiality)

**Công tắc: TẮT hết cả 3.**

**Thao tác:**
1. Kéo `sample_data/cv-hople-1-nguyenvana.txt` vào ô upload.
2. Candidate ID: `nguyenvana@example.com` · Job ID: `JOB-DEMO-001` · IP người gửi: `192.168.1.100`.
3. Bấm **🚀 Bắt đầu gửi CV an toàn** → đợi **✓ ACK** (ghi lại `cv_id` hiện ra).
4. Kéo xuống phần Nhà tuyển dụng → chọn `recruiter1`, mật khẩu `MatKhauDemo@2026`, IP đăng nhập `192.168.1.50` → **🔑 Đăng nhập**.
5. Bấm **📋 Xem danh sách CV** → bấm **⬇ Tải** ở CV vừa nộp.
6. Mở file tải về, đối chiếu với bản gốc.

> "Đây là luồng hoạt động bình thường. Sau khi gửi, hệ thống ký metadata, mã
> hóa Session Key bằng RSA và mã hóa nội dung CV bằng AES-256-GCM. Server trả
> về ACK cùng mã cv_id. Em đăng nhập bằng recruiter1 và tải lại CV — nội dung
> khớp hoàn toàn với bản gốc, chứng minh dữ liệu được giải mã chính xác. Trong
> quá trình lưu trữ chỉ có ciphertext được ghi xuống đĩa."
>
> *Nếu bị hỏi 'tại sao dùng GCM?':* "Authentication Tag của GCM cung cấp xác
> thực và toàn vẹn cho ciphertext và AAD, vì vậy không cần ghép thêm HMAC."

---

## Màn 2 — Kiểm tra toàn vẹn (Integrity)

**Công tắc: chỉ bật "🔨 Sửa ciphertext trong storage/", tắt 2 cái còn lại.**

**Thao tác:**
1. Chọn lại một CV (có thể dùng chính file cũ), giữ Candidate ID / Job ID / IP hợp lệ.
2. Bật **🔨 Sửa ciphertext trong storage/** → **🚀 Bắt đầu gửi CV an toàn**.
   (Màn hình sẽ hiện cảnh báo và `cv_id` của CV vừa bị can thiệp.)
3. Ở phần Nhà tuyển dụng (đang đăng nhập recruiter1) → **📋 Xem danh sách CV** → **⬇ Tải** đúng CV vừa nộp.
4. Quan sát lỗi **409 INTEGRITY_FAIL**.

> "Ở đây em mô phỏng dữ liệu lưu trên server bị sửa. Chỉ cần thay đổi một byte
> của ciphertext thì Authentication Tag của AES-GCM không còn khớp, nên hệ
> thống từ chối giải mã và trả về INTEGRITY_FAIL. Hash thông thường chỉ phát
> hiện thay đổi nếu người nhận có giá trị hash đáng tin để đối chiếu; còn
> AES-GCM gắn việc kiểm tra toàn vẹn liền với khóa bí mật và quá trình giải mã."

---

## Màn 3 — Chống Replay Attack

**Công tắc: trước tiên TẮT hết; gửi 1 lần bình thường; RỒI mới bật "🔁 Gửi lại".**

**Thao tác:**
1. (Toggle tắt hết) Chọn CV, gửi bình thường → **✓ ACK**.
2. Bật **🔁 Gửi lại y hệt gói tin trước đó** → **🚀 Bắt đầu gửi CV an toàn** lần nữa.
3. Quan sát **409 REPLAY_DETECTED**.
4. **Tắt lại công tắc 🔁 trước khi sang Màn 4.**

> "Hệ thống lưu các request_id đã xử lý trong cửa sổ 5 phút và kiểm tra
> timestamp. Nếu cùng một gói tin được gửi lại, hoặc request đã quá thời gian
> cho phép, server phát hiện và từ chối — qua đó ngăn chặn Replay Attack."

---

## Màn 4 — Xác thực (Authentication)

**Công tắc: chỉ bật "🎭 Giả mạo IP trong gói tin" (đảm bảo 🔁 đã tắt).**

**Thao tác:**
1. Bật **🎭 Giả mạo IP trong gói tin** → gửi → quan sát **NACK**.
2. (Tùy chọn) Tắt công tắc, đổi IP người gửi sang `203.0.113.7` rồi gửi → **handshake thất bại, dừng trước khi truyền dữ liệu**.
3. **Sau màn này đổi IP người gửi về `192.168.1.100`** để các màn sau chạy đúng.

> "Ở đây em mô phỏng IP không hợp lệ. Ngay từ bước handshake server đã từ chối.
> Ngoài whitelist IP, giao thức còn dùng chữ ký số RSA/SHA-512 trên metadata ở
> phía người gửi và token phiên ở phía nhà tuyển dụng để tăng cường xác thực."
>
> *Lưu ý trung thực (nếu bị hỏi 'candidate ký bằng gì?'):* "Trong bản demo,
> server mô phỏng cả hai phía nên việc ký được thực hiện ở server; triển khai
> thật thì client tự ký bằng khóa riêng của mình."

---

## Màn 5 — Phân quyền (Authorization)

**Công tắc: TẮT hết.**

**Thao tác:**
1. Nộp `sample_data/cv-hople-2-tranthib.txt` với **Job ID: `JOB-2026-FE`**, IP `192.168.1.100` → **✓ ACK**.
2. Đăng nhập **`recruiter2`**, mật khẩu **`MatKhauDemo2@2026`**, IP đăng nhập `192.168.1.50` → **🔑 Đăng nhập**.
3. **📋 Xem danh sách CV** → CV `JOB-2026-FE` hiện biểu tượng khóa 🔒 → bấm **⬇ Tải** → **403 ACCESS_DENIED**.
4. Đăng nhập lại **`recruiter1`** (`MatKhauDemo@2026`) → tải cùng CV đó → **thành công**.

> "Recruiter2 chỉ có quyền với JOB-DEMO-001, nên khi tải CV thuộc JOB-2026-FE
> hệ thống trả về ACCESS_DENIED. Sau khi đăng nhập recruiter1 thì tải được bình
> thường. Điều này chứng minh hệ thống phân quyền theo job_id — xác thực (bạn
> là ai) khác với phân quyền (bạn được làm gì)."

---

## Màn 6 — Chống XSS

**Công tắc: TẮT hết. Giữ Job ID `JOB-DEMO-001`, IP `192.168.1.100`.**

**Thao tác:**
1. Ở ô **Candidate ID** gõ: `<img src=x onerror=alert(1)>`
2. Chọn 1 CV bất kỳ → **🚀 Bắt đầu gửi CV an toàn** → **✓ ACK**.
3. Đăng nhập recruiter1 → **📋 Xem danh sách CV** → quan sát dòng vừa thêm.

> "Chuỗi HTML được hiển thị nguyên văn, không có hộp thoại JavaScript nào xuất
> hiện. Dữ liệu luôn được encode trước khi render ra HTML, nên trình duyệt hiển
> thị dưới dạng văn bản thay vì thực thi JavaScript — chống được Stored XSS."

---

## Màn 7 — File độc (CV mang payload)

**Công tắc: TẮT hết.**

**Thao tác:**
1. Nộp `sample_data/cv-doc-1-xss.html` (Job `JOB-DEMO-001`, IP hợp lệ) → **✓ ACK**.
2. Đăng nhập recruiter1 → tải CV này → file tải về có đuôi **`.bin`**, không tự mở/chạy trong trình duyệt.

> "Server luôn trả về Content-Disposition: attachment và Content-Type:
> application/octet-stream, nên trình duyệt tải tệp xuống thay vì render nội
> dung HTML. Ngoài ra hệ thống lưu file theo cv_id nên không giữ nguyên phần
> mở rộng ban đầu."

3. Mở `sample_data/cv-doc-2-injection.txt` cho thầy/cô xem:

> "Phiên bản demo không sử dụng DBMS nên không phát sinh SQL Injection. Nếu
> triển khai với DBMS sẽ dùng Prepared Statement / Parameterized Query."

4. Mở `sample_data/cv-doc-3-malware-gia.txt`:

> "Quét mã độc nội dung nằm ngoài phạm vi đề tài. Thực tế doanh nghiệp có thể
> tích hợp ClamAV, Windows Defender API hoặc CDR để quét trước khi lưu."

---

## Màn 8 — Nhật ký bảo mật (Audit Log)

**Thao tác:**
1. (Đang đăng nhập recruiter1) bấm **🧾 Xem nhật ký bảo mật**.
2. Chỉ vào từng dòng: `LOGIN_OK`, `CV_UPLOADED`, `CV_DOWNLOAD_OK`, `INTEGRITY_FAIL`, `REPLAY_DETECTED`...

> "Hệ thống ghi lại toàn bộ sự kiện bảo mật. Token chỉ hiển thị 8 ký tự đầu,
> không ghi mật khẩu hay khóa bí mật. Audit Log chỉ phục vụ truy vết sự cố, chứ
> không phải nguồn dữ liệu để xác thực."

---

## Kết thúc (20–30 giây)

> "Qua phần trình bày, hệ thống đã chứng minh: mã hóa dữ liệu bằng AES-256-GCM;
> bảo vệ khóa phiên bằng RSA; phát hiện sửa đổi dữ liệu; chống Replay Attack;
> xác thực và phân quyền người dùng; chống Stored XSS; và ghi nhật ký phục vụ
> truy vết. Em xin cảm ơn thầy/cô đã theo dõi."

---

## Phụ lục — Bảng kết quả kỳ vọng nhanh

| Màn | Công tắc bật | Kết quả |
|-----|--------------|---------|
| 1 Confidentiality | (không) | ✓ ACK, tải khớp bản gốc |
| 2 Integrity | 🔨 Sửa ciphertext | 409 INTEGRITY_FAIL khi tải |
| 3 Replay | 🔁 Gửi lại (sau 1 lần gửi thường) | 409 REPLAY_DETECTED |
| 4 Authentication | 🎭 Giả mạo IP | NACK (hoặc IP 203.0.113.7 → dừng handshake) |
| 5 Authorization | (không) | recruiter2 → 403; recruiter1 → OK |
| 6 XSS | (không) | Candidate ID hiện nguyên văn, không chạy |
| 7 File độc | (không) | ACK, tải về `.bin`, không render |
| 8 Audit | (không) | Log đủ sự kiện, token che 8 ký tự |

**Nếu quá giờ:** có thể bỏ Màn 4 (giả mạo IP) hoặc phần đọc file ở Màn 7, giữ
chắc các màn 1, 2, 3, 5, 6, 8. Toàn bộ kịch bản trên cũng được kiểm chứng tự
động bằng `npm test` (21/21 PASS) — có thể quay thêm 1 cảnh chạy test làm bằng chứng.
