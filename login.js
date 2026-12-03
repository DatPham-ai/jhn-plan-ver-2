const form = document.getElementById('unlock-form');
const passwordInput = document.getElementById('password');
const unlockButton = document.getElementById('unlock-button');
const toggleButton = document.getElementById('toggle-password');
const status = document.getElementById('status');

const decodeBase64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

toggleButton.addEventListener('click', () => {
  const visible = passwordInput.type === 'text';
  passwordInput.type = visible ? 'password' : 'text';
  toggleButton.setAttribute('aria-label', visible ? 'Hiện mật khẩu' : 'Ẩn mật khẩu');
  toggleButton.setAttribute('aria-pressed', String(!visible));
  passwordInput.focus();
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  status.textContent = '';
  status.removeAttribute('data-kind');

  const password = passwordInput.value;
  if (!password) {
    status.textContent = 'Nhập mật khẩu để tiếp tục.';
    passwordInput.focus();
    return;
  }
  if (!window.crypto?.subtle) {
    status.textContent = 'Trình duyệt này không hỗ trợ mở kế hoạch. Hãy dùng trình duyệt hiện đại qua HTTPS.';
    return;
  }

  unlockButton.disabled = true;
  unlockButton.firstChild.textContent = 'Đang mở kế hoạch ';
  status.dataset.kind = 'info';
  status.textContent = 'Đang kiểm tra mật khẩu…';

  try {
    const response = await fetch('./plan.enc.json', { cache: 'no-store' });
    if (!response.ok) throw new Error('download-failed');
    const payload = await response.json();
    if (payload.version !== 1 || payload.kdf !== 'PBKDF2-SHA256' || payload.cipher !== 'AES-256-GCM') throw new Error('invalid-payload');
    // `iterations` den tu tep tai ve. Khong chan thi mot tep bi sua co the dat
    // so vong rat lon (treo trinh duyet) hoac rat nho (ha suc manh KDF).
    if (!Number.isInteger(payload.iterations) || payload.iterations < 200_000 || payload.iterations > 2_000_000) {
      throw new Error('invalid-payload');
    }
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: decodeBase64(payload.salt), iterations: payload.iterations, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: decodeBase64(payload.iv), tagLength: 128 },
      key,
      decodeBase64(payload.data)
    );
    const html = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    passwordInput.value = '';
    document.open();
    document.write(html);
    document.close();
  } catch (error) {
    status.removeAttribute('data-kind');
    status.textContent = error.message === 'download-failed'
      ? 'Không tải được kế hoạch. Hãy kiểm tra kết nối và thử lại.'
      : 'Mật khẩu không đúng hoặc dữ liệu kế hoạch không hợp lệ.';
    passwordInput.focus();
    passwordInput.select();
  } finally {
    unlockButton.disabled = false;
    unlockButton.firstChild.textContent = 'Xem kế hoạch ';
  }
});
