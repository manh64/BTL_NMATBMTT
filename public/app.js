// app.js — Logic phía client cho hệ thống gửi CV an toàn (Đề tài 8)
let selectedFile = null;
let lastRequestId = null;
let lastTimestamp = null;

// Escape HTML cho mọi giá trị do người dùng nhập (candidate_id, job_id...)
// trước khi đưa vào innerHTML — chống stored XSS ở panel nhà tuyển dụng.
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

// ═══════════════════ PHÍA ỨNG VIÊN — Đăng ký / Đăng nhập ═══════════════════
let candSessionToken = null;
let candSessionIp = null;
let candSessionEmail = null;

const candEmailInput = document.getElementById('candEmail');
const candPasswordInput = document.getElementById('candPassword');
const candIpSelect = document.getElementById('candIpSelect');
const candRegisterBtn = document.getElementById('candRegisterBtn');
const candLoginBtn = document.getElementById('candLoginBtn');
const candLogoutBtn = document.getElementById('candLogoutBtn');
const candAuthResult = document.getElementById('candAuthResult');
const candidateIdField = document.getElementById('candidateId');
const sendBlockedNote = document.getElementById('sendBlockedNote');

candRegisterBtn.addEventListener('click', async () => {
  const email = candEmailInput.value.trim();
  const password = candPasswordInput.value;
  const res = await fetch('/api/candidate/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  }).then((x) => x.json());

  candAuthResult.classList.remove('hidden');
  if (res.ok) {
    candAuthResult.innerHTML = `<div class="verdict ack"><span class="big">✓ Đăng ký thành công</span>${esc(res.message)} Giờ hãy bấm "Đăng nhập".</div>`;
  } else {
    candAuthResult.innerHTML = `<div class="verdict nack"><span class="big">✕ ${esc(res.error)}</span>${esc(res.message || '')}</div>`;
  }
});

candLoginBtn.addEventListener('click', async () => {
  const email = candEmailInput.value.trim();
  const password = candPasswordInput.value;
  const ip = candIpSelect.value;

  const res = await fetch('/api/candidate/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-demo-ip': ip },
    body: JSON.stringify({ email, password }),
  }).then((x) => x.json());

  candAuthResult.classList.remove('hidden');
  if (res.ok) {
    candSessionToken = res.token;
    candSessionIp = ip;
    candSessionEmail = res.email;
    candAuthResult.innerHTML = `<div class="verdict ack"><span class="big">✓ Đăng nhập thành công</span>Token: <span class="mono">${esc(res.token.slice(0, 8))}…</span> (ẩn phần còn lại) · Hết hạn: ${new Date(res.expiresAt).toLocaleTimeString()}</div>`;
    candLogoutBtn.classList.remove('hidden');
    candidateIdField.value = res.email;
    sendBlockedNote.classList.add('hidden');
    updateSendBtnState();
  } else {
    candAuthResult.innerHTML = `<div class="verdict nack"><span class="big">✕ ${esc(res.error)}</span>${esc(res.message || '')}</div>`;
  }
});

candLogoutBtn.addEventListener('click', async () => {
  if (!candSessionToken) return;
  await fetch('/api/candidate/logout', {
    method: 'POST',
    headers: { 'x-session-token': candSessionToken, 'x-demo-ip': candSessionIp },
  });
  candSessionToken = null;
  candSessionEmail = null;
  candidateIdField.value = '';
  candLogoutBtn.classList.add('hidden');
  sendBlockedNote.classList.remove('hidden');
  updateSendBtnState();
  candAuthResult.innerHTML = '<div class="callout">Đã đăng xuất — phiên đã bị hủy. Đăng nhập lại để tiếp tục nộp CV.</div>';
});

// ═══════════════════ PHÍA ỨNG VIÊN — Gửi CV ═══════════════════
const drop = document.getElementById('drop');
const fileInput = document.getElementById('fileInput');
const chosen = document.getElementById('chosen');
const sendBtn = document.getElementById('sendBtn');

// Nút gửi CV chỉ bật khi ĐÃ CHỌN FILE **và** ĐÃ ĐĂNG NHẬP — bắt buộc đăng
// nhập mới được nộp CV, đúng theo yêu cầu bổ sung (không chỉ dựa vào IP).
function updateSendBtnState() {
  sendBtn.disabled = !(selectedFile && candSessionToken);
}

drop.addEventListener('click', () => fileInput.click());
drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  if (e.dataTransfer.files.length) setFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener('change', () => { if (fileInput.files.length) setFile(fileInput.files[0]); });

function setFile(f) {
  selectedFile = f;
  chosen.textContent = '✓ Đã chọn: ' + f.name + ' (' + (f.size / 1024).toFixed(1) + ' KB)';
  chosen.classList.remove('hidden');
  updateSendBtnState();
}

sendBtn.addEventListener('click', async () => {
  if (!selectedFile) return;
  if (!candSessionToken) {
    alert('Bạn cần đăng nhập ở mục 0 trước khi nộp CV.');
    return;
  }

  sendBtn.disabled = true;
  sendBtn.innerHTML = '<span class="spinner"></span> Đang xử lý...';

  const replay = document.getElementById('replayChk').checked;
  // Kịch bản replay: cố tình TÁI SỬ DỤNG request_id + timestamp của lần gửi
  // trước để chứng minh hệ thống phát hiện gói tin bị gửi lại.
  const requestId = (replay && lastRequestId) ? lastRequestId : crypto.randomUUID();
  const timestamp = (replay && lastTimestamp) ? lastTimestamp : Date.now();
  lastRequestId = requestId;
  lastTimestamp = timestamp;

  const form = new FormData();
  form.append('cv', selectedFile);
  // Không còn gửi "candidateId" tự nhập — server luôn lấy candidate_id từ
  // tài khoản đã đăng nhập (req.session.username), chống giả mạo danh tính.
  form.append('jobId', document.getElementById('jobId').value);
  form.append('senderIP', document.getElementById('ipSelect').value);
  form.append('tamperAfterStore', document.getElementById('tamperChk').checked);
  form.append('spoofIP', document.getElementById('spoofChk').checked);
  form.append('requestId', requestId);
  form.append('timestamp', String(timestamp));

  try {
    const res = await fetch('/api/cv/upload', {
      method: 'POST',
      headers: { 'x-session-token': candSessionToken, 'x-demo-ip': candSessionIp },
      body: form,
    });
    if (res.status === 401) {
      const err = await res.json();
      alert('Phiên đăng nhập không hợp lệ hoặc đã hết hạn (' + err.error + '). Hãy đăng nhập lại ở mục 0.');
      candSessionToken = null;
      candLogoutBtn.classList.add('hidden');
      sendBlockedNote.classList.remove('hidden');
      updateSendBtnState();
      sendBtn.innerHTML = '🚀 Bắt đầu gửi CV an toàn';
      return;
    }
    renderResult(await res.json());
  } catch (e) {
    alert('Lỗi: ' + e.message);
  }

  sendBtn.disabled = false;
  sendBtn.innerHTML = '🚀 Bắt đầu gửi CV an toàn';
});

function renderResult(res) {
  document.getElementById('result').classList.remove('hidden');

  // Response bị chặn ở bước chống replay (409) KHÔNG có trường handshake —
  // phải kiểm tra trước khi truy cập res.handshake.
  const hs = res.handshake;
  const hsMsg = document.getElementById('hsSenderMsg');
  if (hs) {
    let replyBubble = hs.reply.type === 'Ready!'
      ? '<span class="bubble ready">Ready!</span>'
      : '<span class="bubble reject">Reject</span>';
    hsMsg.innerHTML = `
      <div class="hs-msg"><span class="bubble hello">Hello!</span><span class="arrow">→ kèm IP ${esc(hs.hello.ip)}</span></div>
      <div class="hs-msg"><span class="arrow">←</span>${replyBubble}<span style="color:var(--muted);font-size:12px">${esc(hs.message)}</span></div>`;
  } else {
    hsMsg.innerHTML = '<div class="hs-msg"><span class="bubble reject">Bị chặn</span><span style="color:var(--muted);font-size:12px">Yêu cầu bị từ chối trước bước handshake</span></div>';
  }

  if (res.aborted) {
    document.getElementById('senderSteps').innerHTML =
      `<li><div class="txt"><div class="d">Đã dừng — ${esc(res.message)}</div></div></li>`;
    document.getElementById('receiverChecks').innerHTML = '';
    document.getElementById('verdict').innerHTML =
      `<div class="verdict nack"><span class="big">${res.error ? esc(res.error) : 'DỪNG'}</span>${esc(res.message)}</div>`;
    document.getElementById('packetView').innerHTML = '';
    document.getElementById('transitNote').classList.add('hidden');
    document.getElementById('cvIdArea').innerHTML = '';
    return;
  }

  const stepsEl = document.getElementById('senderSteps');
  stepsEl.innerHTML = '';
  res.senderSteps.forEach((s, i) => {
    setTimeout(() => {
      const li = document.createElement('li');
      li.className = 'done';
      li.innerHTML = `<div class="num">${i + 1}</div><div class="txt"><div class="t">${esc(s.step)}</div><div class="d">${esc(s.detail)}</div></div>`;
      stepsEl.appendChild(li);
    }, i * 220);
  });

  const packetDelay = res.senderSteps.length * 220 + 200;
  setTimeout(() => {
    document.getElementById('packetIcon').classList.add('active');
    const p = res.packet;
    document.getElementById('packetView').innerHTML = `
      <div class="pk-title">📦 Gói tin (JSON)</div>
      <div class="kv"><span class="key">"metadata"</span>: <span class="val">cv_id=${esc(p.metadata.cv_id.slice(0, 8))}…, candidate_id=${esc(p.metadata.candidate_id)}, job_id=${esc(p.metadata.job_id)}, upload_time=${esc(p.metadata.upload_time)}, expire_time=${esc(p.metadata.expire_time)}, nonce=${esc(p.metadata.nonce)}</span></div>
      <div class="kv"><span class="key">"encryptedKey"</span>: <span class="val">"${esc(p.encryptedKey)}"</span> <span style="color:var(--muted)">(RSA-OAEP)</span></div>
      <div class="kv"><span class="key">"iv"</span>: <span class="val">"${esc(p.iv)}"</span></div>
      <div class="kv"><span class="key">"cipher"</span>: <span class="val">"${esc(p.cipher)}"</span> <span style="color:var(--muted)">(${esc(p.cipherFullLength)} byte)</span></div>
      <div class="kv"><span class="key">"authTag"</span>: <span class="val hash">"${esc(p.authTag)}"</span> <span style="color:var(--muted)">(GCM, 16 byte)</span></div>
      <div class="kv"><span class="key">"hash"</span>: <span class="val hash">"${esc(p.hash)}"</span> <span style="color:var(--muted)">(SHA-256 bản rõ, đối chiếu chéo)</span></div>
      <div class="kv"><span class="key">"cipherSha512"</span>: <span class="val hash">"${esc(p.cipherSha512)}"</span> <span style="color:var(--muted)">(SHA-512 của iv‖cipher‖authTag — so sánh lại TRƯỚC khi giải mã lúc tải)</span></div>
      <div class="kv"><span class="key">"sig"</span>: <span class="val sig">"${esc(p.sig)}"</span> <span style="color:var(--muted)">(RSA/SHA-512)</span></div>`;

    const tn = document.getElementById('transitNote');
    if (res.tampered) {
      tn.textContent = '⚠ Đã mô phỏng kẻ tấn công sửa 1 byte ciphertext TRONG storage/ (sau khi lưu). CV vẫn "đến nơi" bình thường lúc gửi — hãy sang phần Nhà tuyển dụng và thử TẢI CV này (cv_id bên dưới) để xem hệ thống phát hiện lúc giải mã (409 INTEGRITY_FAIL).';
      tn.classList.remove('hidden');
    } else {
      tn.classList.add('hidden');
    }
  }, packetDelay);

  const checkDelay = packetDelay + 400;
  setTimeout(() => {
    const checksEl = document.getElementById('receiverChecks');
    checksEl.innerHTML = '';
    res.receiverChecks.forEach((chk, i) => {
      setTimeout(() => {
        const div = document.createElement('div');
        div.className = 'check ' + (chk.ok ? 'ok' : 'fail');
        div.innerHTML = `<div class="mark">${chk.ok ? '✓' : '✕'}</div><div class="info"><div class="n">${esc(chk.name)}</div><div class="d">${esc(chk.detail)}</div></div>`;
        checksEl.appendChild(div);
      }, i * 300);
    });

    const verdictDelay = res.receiverChecks.length * 300 + 300;
    setTimeout(() => {
      const v = document.getElementById('verdict');
      if (res.accepted) {
        v.innerHTML = `<div class="verdict ack"><span class="big">✓ ACK</span>${esc(res.resultMessage)}</div>`;
        document.getElementById('cvIdArea').innerHTML =
          `<div class="callout">CV đã lưu trữ (mã hóa) với <b>cv_id</b> = <span class="mono">${esc(res.cvId)}</span>. Đăng nhập nhà tuyển dụng bên dưới rồi bấm "Xem danh sách CV" để tải.</div>`;
      } else {
        v.innerHTML = `<div class="verdict nack"><span class="big">✕ NACK</span>${esc(res.resultMessage)}<br><span style="font-size:12px;color:var(--muted)">Lý do: ${esc(res.response.reason)}</span></div>`;
        document.getElementById('cvIdArea').innerHTML = '';
      }
    }, verdictDelay);
  }, checkDelay);

  setTimeout(() => document.getElementById('result').scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);
}

// ═══════════════════ PHÍA NHÀ TUYỂN DỤNG ═══════════════════
let sessionToken = null;
let sessionIp = null;

const loginBtn = document.getElementById('loginBtn');
const logoutBtn = document.getElementById('logoutBtn');
const loginResult = document.getElementById('loginResult');
const recruiterPanel = document.getElementById('recruiterPanel');

loginBtn.addEventListener('click', async () => {
  const username = document.getElementById('recUsername').value;
  const password = document.getElementById('recPassword').value;
  const ip = document.getElementById('recIpSelect').value;

  const res = await fetch('/api/recruiter/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-demo-ip': ip },
    body: JSON.stringify({ username, password }),
  }).then((x) => x.json());

  loginResult.classList.remove('hidden');
  if (res.ok) {
    sessionToken = res.token;
    sessionIp = ip;
    document.getElementById('recIpUse').value = ip;
    loginResult.innerHTML = `<div class="verdict ack"><span class="big">✓ Đăng nhập thành công</span>Token: <span class="mono">${res.token.slice(0, 8)}…</span> (ẩn phần còn lại) · Quyền job_id: <span class="mono">${res.allowedJobIds === '*' ? 'TẤT CẢ' : res.allowedJobIds.join(', ')}</span> · Hết hạn: ${new Date(res.expiresAt).toLocaleTimeString()}</div>`;
    recruiterPanel.classList.remove('hidden');
    logoutBtn.classList.remove('hidden');
  } else {
    loginResult.innerHTML = `<div class="verdict nack"><span class="big">✕ ${res.error}</span>${res.message || ''}</div>`;
  }
});

logoutBtn.addEventListener('click', async () => {
  if (!sessionToken) return;
  await fetch('/api/recruiter/logout', {
    method: 'POST',
    headers: { 'x-session-token': sessionToken, 'x-demo-ip': sessionIp },
  });
  sessionToken = null;
  recruiterPanel.classList.add('hidden');
  logoutBtn.classList.add('hidden');
  loginResult.innerHTML = '<div class="callout">Đã đăng xuất — phiên đã bị hủy.</div>';
});

document.getElementById('listBtn').addEventListener('click', async () => {
  const ipUse = document.getElementById('recIpUse').value;
  const res = await fetch('/api/cv/list', {
    headers: { 'x-session-token': sessionToken, 'x-demo-ip': ipUse },
  }).then((x) => x.json());

  const area = document.getElementById('cvListArea');
  if (!res.ok) {
    area.innerHTML = `<div class="verdict nack"><span class="big">✕ ${res.error}</span>Không lấy được danh sách (kiểm tra token/IP).</div>`;
    return;
  }
  if (res.cvs.length === 0) {
    area.innerHTML = '<div class="callout">Chưa có CV nào được nộp.</div>';
    return;
  }
  area.innerHTML = res.cvs.map((cv) => `
    <div class="check ${cv.expired ? 'fail' : (cv.accessible ? 'ok' : 'fail')}">
      <div class="mark">${cv.expired ? '⏱' : (cv.accessible ? '📄' : '🔒')}</div>
      <div class="info" style="flex:1">
        <div class="n">${esc(cv.job_id)} · ${esc(cv.candidate_id)}</div>
        <div class="d">cv_id=${esc(cv.cv_id)} · nộp lúc ${new Date(cv.upload_time).toLocaleString()} · hết hạn ${new Date(cv.expire_time).toLocaleString()} ${cv.expired ? '(ĐÃ HẾT HẠN)' : ''} ${!cv.accessible ? '(NGOÀI QUYỀN CỦA BẠN)' : ''}</div>
      </div>
      <button class="btn-ghost" onclick="downloadCV('${esc(cv.cv_id)}')">⬇ Tải</button>
    </div>`).join('');
});

window.downloadCV = async function downloadCV(cvId) {
  const ipUse = document.getElementById('recIpUse').value;
  const res = await fetch('/api/cv/download/' + cvId, {
    headers: { 'x-session-token': sessionToken, 'x-demo-ip': ipUse },
  });
  if (res.ok) {
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = cvId + '.bin'; a.click();
    URL.revokeObjectURL(url);
  } else {
    const err = await res.json();
    const layer = err.detectedAt === 'sha512_precheck' ? '\n(Phát hiện bởi: so sánh SHA-512 — TRƯỚC khi thử giải mã)'
      : err.detectedAt === 'gcm_auth_tag' ? '\n(Phát hiện bởi: auth tag AES-GCM — trong lúc giải mã)' : '';
    alert('Tải thất bại — HTTP ' + res.status + ': ' + err.error + (err.message ? '\n' + err.message : '') + layer);
  }
};

document.getElementById('logBtn').addEventListener('click', async () => {
  const ipUse = document.getElementById('recIpUse').value;
  const res = await fetch('/api/security-log', {
    headers: { 'x-session-token': sessionToken, 'x-demo-ip': ipUse },
  }).then((x) => x.json());

  const area = document.getElementById('logArea');
  if (!res.ok) {
    area.innerHTML = `<div class="verdict nack"><span class="big">✕ ${esc(res.error)}</span></div>`;
    return;
  }
  if (res.table.length === 0) {
    area.innerHTML = '<div class="callout">Chưa có sự kiện nào được ghi log.</div>';
    return;
  }
  const rows = res.table.map((r) => `
    <tr>
      <td class="time">${esc(new Date(r.time).toLocaleString())}</td>
      <td class="activity"><div class="ev">${esc(r.activity)}</div>${r.detail ? `<div class="detail">${esc(r.detail)}</div>` : ''}</td>
      <td>${esc(r.user)}</td>
      <td class="ip">${esc(r.ip)}</td>
      <td><span class="badge ${esc(r.resultLevel)}">${esc(r.result)}</span></td>
    </tr>`).join('');
  area.innerHTML = `
    <div class="log-toolbar">
      <div class="section-title" style="margin:0">🧾 Nhật ký bảo mật</div>
      <div class="count">${res.table.length} sự kiện gần nhất</div>
    </div>
    <div class="log-table-wrap">
      <table class="log-table">
        <thead><tr><th>Ngày giờ</th><th>Hoạt động</th><th>User</th><th>IP</th><th>Kết quả</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
});
