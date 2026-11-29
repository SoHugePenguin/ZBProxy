'use strict';

const form = document.getElementById('login-form');
const card = document.querySelector('.auth-card');
const usernameInput = document.getElementById('username');
const passwordInput = document.getElementById('password');
const rememberInput = document.getElementById('remember');
const togglePassword = document.getElementById('toggle-password');
const togglePasswordIcon = document.getElementById('toggle-password-icon');
const submitButton = document.getElementById('login-submit');
const submitLabel = submitButton.querySelector('.submit-label');
const banner = document.getElementById('login-banner');
const connectionState = document.getElementById('connection-state');
const connectionText = document.getElementById('connection-text');

let submitting = false;

function showBanner(message, type = 'error') {
  banner.textContent = message;
  banner.className = `banner ${type === 'info' ? 'is-info' : 'is-error'}`;
  banner.hidden = !message;
}

function shakeCard() {
  card.classList.remove('is-shaking');
  void card.offsetWidth;
  card.classList.add('is-shaking');
}

function setSubmitting(active) {
  submitting = active;
  submitButton.disabled = active;
  submitButton.classList.toggle('is-loading', active);
  submitLabel.textContent = active ? '正在验证…' : '进入控制台';
}

function initConnectionIndicator() {
  const isHTTPS = window.location.protocol === 'https:';
  const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
  if (isHTTPS) {
    connectionState.classList.add('is-secure');
    connectionText.textContent = 'HTTPS 加密连接';
  } else if (isLocal) {
    connectionText.textContent = '本机管理访问';
  } else {
    connectionText.textContent = '建议使用 HTTPS';
  }
}

function initNoticeFromQuery() {
  const params = new URLSearchParams(window.location.search);
  if (params.get('expired') === '1') {
    showBanner('登录状态已失效，请重新登录。', 'info');
  } else if (params.get('logged_out') === '1') {
    showBanner('您已安全退出登录。', 'info');
  }
  if (params.has('expired') || params.has('logged_out')) {
    window.history.replaceState(null, '', '/login');
  }
}

togglePassword.addEventListener('click', () => {
  const reveal = passwordInput.type === 'password';
  passwordInput.type = reveal ? 'text' : 'password';
  togglePassword.setAttribute('aria-pressed', String(reveal));
  togglePassword.setAttribute('aria-label', reveal ? '隐藏密码' : '显示密码');
  const use = togglePasswordIcon.querySelector('use');
  if (use) {
    use.setAttribute('href', `/icons.svg#${reveal ? 'eye-off' : 'eye'}`);
  }
  passwordInput.focus();
});

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (submitting) return;

  const username = usernameInput.value.trim();
  const password = passwordInput.value;
  if (!username) {
    showBanner('请输入管理用户名。', 'error');
    usernameInput.focus();
    shakeCard();
    return;
  }
  if (!password) {
    showBanner('请输入管理密码。', 'error');
    passwordInput.focus();
    shakeCard();
    return;
  }

  showBanner('');
  setSubmitting(true);

  try {
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ZBProxy-Admin': '1'
      },
      body: JSON.stringify({
        username,
        password,
        remember: rememberInput.checked
      })
    });

    let data = {};
    try {
      data = await response.json();
    } catch {
      data = {};
    }

    if (!response.ok) {
      throw new Error(data.error || (response.status === 429 ? '登录尝试过于频繁，请稍后再试。' : '用户名或密码错误。'));
    }

    window.location.replace('/');
  } catch (error) {
    showBanner(error.message || '网络异常，无法连接到服务器。', 'error');
    shakeCard();
    passwordInput.select();
    setSubmitting(false);
  }
});

initConnectionIndicator();
initNoticeFromQuery();
