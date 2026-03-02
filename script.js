/**
 * Vault — Şifre Yöneticisi
 * Veri: MongoDB (API üzerinden). Şifreler tarayıcıda AES-GCM ile şifrelenir.
 * Arayüz: Lucide ikonlar, toast, arama, tema.
 */
(function () {
  'use strict';

  const API_BASE = (typeof window !== 'undefined'
    ? window.location.origin.replace(/\/$/, '')
    : 'http://localhost:3000');
  const SALT_LENGTH = 16;
  const IV_LENGTH = 12;
  const PBKDF2_ITERATIONS = 100000;
  const KEY_LENGTH = 256;

  let data = { passwords: [] };
  let currentUser = null;
  let currentKey = null;
  let authToken = null;
  let userProfile = null;

  const $ = (id) => document.getElementById(id);
  const screenWelcome = $('screenWelcome');
  const screenAuth = $('screenAuth');
  const screenDashboard = $('screenDashboard');
  const formLogin = $('formLogin');
  const formRegister = $('formRegister');
  const formPassword = $('formPassword');
  const passwordList = $('passwordList');
  const emptyState = $('emptyState');
  const passwordFormPanel = $('passwordFormPanel');
  const formPanelTitle = $('formPanelTitle');
  const passwordId = $('passwordId');
  const inputWebsite = $('inputWebsite');
  const inputUsername = $('inputUsername');
  const inputPassword = $('inputPassword');
  const strengthFill = $('strengthFill');
  const strengthLabel = $('strengthLabel');
  const searchInput = $('searchPasswords');

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToArrayBuffer(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  async function deriveKey(password, salt) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      encoder.encode(password),
      'PBKDF2',
      false,
      ['deriveBits', 'deriveKey']
    );
    const saltBuffer = typeof salt === 'string' ? base64ToArrayBuffer(salt) : salt;
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBuffer,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: KEY_LENGTH },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encrypt(plainText, key) {
    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      encoder.encode(plainText)
    );
    const combined = new Uint8Array(iv.length + new Uint8Array(encrypted).length);
    combined.set(iv, 0);
    combined.set(new Uint8Array(encrypted), iv.length);
    return arrayBufferToBase64(combined.buffer);
  }

  async function decrypt(cipherBase64, key) {
    const combined = new Uint8Array(base64ToArrayBuffer(cipherBase64));
    const iv = combined.slice(0, IV_LENGTH);
    const cipher = combined.slice(IV_LENGTH);
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      cipher
    );
    return new TextDecoder().decode(decrypted);
  }

  async function api(path, options = {}) {
    const url = API_BASE + path;
    const headers = { 'Content-Type': 'application/json', ...options.headers };
    if (authToken) headers['Authorization'] = 'Bearer ' + authToken;
    const res = await fetch(url, { ...options, headers });
    const body = res.headers.get('content-type')?.includes('json') ? await res.json().catch(() => ({})) : {};
    if (!res.ok) throw new Error(body.error || res.statusText || 'İstek başarısız');
    return body;
  }

  function showToast(message, type = 'info') {
    const el = $('toast');
    el.textContent = message;
    el.className = 'toast ' + type;
    el.classList.remove('hidden');
    setTimeout(() => {
      el.classList.add('hidden');
    }, 3500);
  }

  function showLoading(show) {
    let overlay = document.getElementById('loadingOverlay');
    if (show) {
      if (!overlay) {
        overlay = document.createElement('div');
        overlay.id = 'loadingOverlay';
        overlay.className = 'loading-overlay';
        overlay.innerHTML = '<div class="loading-spinner"></div>';
        document.body.appendChild(overlay);
      }
      overlay.classList.remove('hidden');
    } else if (overlay) {
      overlay.classList.add('hidden');
    }
  }

  function showScreen(name) {
    screenWelcome.classList.add('hidden');
    screenAuth.classList.add('hidden');
    screenDashboard.classList.add('hidden');
    if (name === 'welcome') screenWelcome.classList.remove('hidden');
    else if (name === 'auth') screenAuth.classList.remove('hidden');
    else if (name === 'dashboard') screenDashboard.classList.remove('hidden');
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  function setAuthHint(message, isError) {
    const hint = $('authHint');
    hint.textContent = message;
    hint.className = 'auth-hint' + (isError ? ' error' : ' success');
  }

  async function register(username, password, passwordConfirm, email) {
    if (password !== passwordConfirm) {
      setAuthHint('Şifreler eşleşmiyor.', true);
      return;
    }
    showLoading(true);
    try {
      await api('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim(), password, email: (email && email.trim()) || undefined })
      });
      setAuthHint('Kayıt başarılı. Giriş yapabilirsiniz.', false);
      formRegister.reset();
      document.querySelector('.auth-tab[data-tab="login"]').click();
    } catch (err) {
      setAuthHint(err.message || 'Kayıt başarısız.', true);
    } finally {
      showLoading(false);
    }
  }

  async function login(username, password) {
    showLoading(true);
    try {
      const res = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim(), password })
      });
      authToken = res.token;
      currentUser = { id: res.user.id, username: res.user.username };
      currentKey = await deriveKey(password, res.user.salt);
      setAuthHint('', false);
      showScreen('dashboard');
      await loadPasswords();
      await fetchProfile();
      updateHeaderProfile();
      showToast('Hoş geldin, ' + currentUser.username, 'success');
    } catch (err) {
      setAuthHint(err.message || 'Giriş başarısız.', true);
    } finally {
      showLoading(false);
    }
  }

  function logout() {
    currentUser = null;
    currentKey = null;
    authToken = null;
    userProfile = null;
    data.passwords = [];
    showScreen('auth');
    formLogin.reset();
    setAuthHint('', false);
    updateHeaderProfile();
    showToast('Çıkış yapıldı', 'info');
  }

  async function fetchProfile() {
    if (!authToken) return;
    try {
      userProfile = await api('/api/user/profile');
    } catch (err) {
      userProfile = null;
    }
  }

  function updateHeaderProfile() {
    const wrap = $('headerAvatarWrap');
    const img = $('headerAvatarImg');
    const fallback = $('headerAvatarFallback');
    const navProfile = $('navProfile');
    if (!currentUser) {
      if (wrap) wrap.classList.add('hidden');
      if (navProfile) navProfile.classList.add('hidden');
      document.querySelectorAll('.nav-fav-btn').forEach(btn => btn.classList.add('hidden'));
      return;
    }
    if (wrap) wrap.classList.remove('hidden');
    if (navProfile) navProfile.classList.remove('hidden');
    if (userProfile && userProfile.avatarUrl) {
      if (img) { img.src = userProfile.avatarUrl; img.alt = currentUser.username; }
      if (wrap) wrap.classList.add('has-img');
    } else {
      if (img) img.removeAttribute('src');
      if (wrap) wrap.classList.remove('has-img');
    }
    updateStarButtons();
    renderDashboardFavorites();
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  function updateStarButtons() {
    document.querySelectorAll('.nav-fav-btn').forEach(btn => {
      if (!currentUser) {
        btn.classList.add('hidden');
        return;
      }
      btn.classList.remove('hidden');
      const tool = btn.dataset.tool;
      const isFav = userProfile && userProfile.favorites && userProfile.favorites.includes(tool);
      btn.classList.toggle('active', !!isFav);
      btn.title = isFav ? 'Favorilerden kaldır' : 'Favorilere ekle';
    });
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  function renderDashboardFavorites() {
    const container = $('dashboardFavorites');
    const list = $('dashboardFavoritesList');
    if (!container || !list) return;
    if (!currentUser || !userProfile || !userProfile.favorites || userProfile.favorites.length === 0) {
      container.classList.add('hidden');
      list.innerHTML = '';
      return;
    }
    container.classList.remove('hidden');
    list.innerHTML = userProfile.favorites.map(tool => {
      const label = TOOL_LABELS[tool] || tool;
      return '<div class="dashboard-fav-item" data-tool="' + tool + '"><span class="fav-label">' + escapeHtml(label) + '</span><button type="button" class="fav-remove" title="Favorilerden kaldır" aria-label="Kaldır"><i data-lucide="x"></i></button></div>';
    }).join('');
    list.querySelectorAll('.dashboard-fav-item').forEach(el => {
      const tool = el.dataset.tool;
      el.querySelector('.fav-label').addEventListener('click', () => showAppSection(tool));
      el.querySelector('.fav-remove').addEventListener('click', (e) => {
        e.stopPropagation();
        toggleFavorite(tool).then(() => renderDashboardFavorites());
      });
    });
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  async function toggleFavorite(tool) {
    if (!currentUser || !authToken) {
      showToast('Favoriler için giriş yapın', 'info');
      return;
    }
    const favorites = (userProfile && userProfile.favorites) || [];
    const isFav = favorites.includes(tool);
    try {
      if (isFav) {
        const res = await api('/api/user/favorites/' + encodeURIComponent(tool), { method: 'DELETE' });
        userProfile = userProfile || {};
        userProfile.favorites = res.favorites || [];
      } else {
        const res = await api('/api/user/favorites', { method: 'POST', body: JSON.stringify({ tool }) });
        userProfile = userProfile || {};
        userProfile.favorites = res.favorites || [];
      }
      updateStarButtons();
      showToast(isFav ? 'Favorilerden kaldırıldı' : 'Favorilere eklendi', 'success');
    } catch (err) {
      showToast(err.message || 'İşlem başarısız', 'error');
    }
  }

  async function loadPasswords() {
    try {
      const list = await api('/api/passwords');
      data.passwords = list;
      renderPasswordList();
    } catch (err) {
      showToast(err.message || 'Şifreler yüklenemedi', 'error');
    }
  }

  function getPasswordStrength(pwd) {
    if (!pwd || !pwd.length) return { level: 0, label: '' };
    let score = 0;
    if (pwd.length >= 8) score++;
    if (pwd.length >= 12) score++;
    if (/[a-z]/.test(pwd) && /[A-Z]/.test(pwd)) score++;
    if (/\d/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;
    const labels = ['', 'Zayıf', 'Orta', 'İyi', 'Güçlü'];
    return { level: score, label: labels[score] };
  }

  function updateStrengthUI(pwd) {
    const { level, label } = getPasswordStrength(pwd);
    strengthFill.className = 'strength-fill';
    if (level >= 1) strengthFill.classList.add(level === 1 ? 'weak' : level === 2 ? 'fair' : level === 3 ? 'good' : 'strong');
    strengthFill.style.width = (level / 4) * 100 + '%';
    strengthLabel.textContent = label ? 'Şifre gücü: ' + label : 'Şifre gücü';
  }

  function generateStrongPassword() {
    const length = 16;
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const digits = '0123456789';
    const symbols = '!@#$%&*';
    const all = lower + upper + digits + symbols;
    let pwd = '';
    pwd += lower[Math.floor(Math.random() * lower.length)];
    pwd += upper[Math.floor(Math.random() * upper.length)];
    pwd += digits[Math.floor(Math.random() * digits.length)];
    pwd += symbols[Math.floor(Math.random() * symbols.length)];
    for (let i = pwd.length; i < length; i++) pwd += all[Math.floor(Math.random() * all.length)];
    pwd = pwd.split('').sort(() => Math.random() - 0.5).join('');
    inputPassword.value = pwd;
    inputPassword.type = 'password';
    updateStrengthUI(pwd);
    refreshTogglePasswordIcon();
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  const searchQuery = () => (searchInput && searchInput.value.trim().toLowerCase()) || '';

  async function addPassword(website, username, password) {
    showLoading(true);
    try {
      const entry = {
        website: await encrypt(website, currentKey),
        username: await encrypt(username, currentKey),
        password: await encrypt(password, currentKey)
      };
      const created = await api('/api/passwords', {
        method: 'POST',
        body: JSON.stringify(entry)
      });
      data.passwords.unshift(created);
      renderPasswordList();
      closePasswordForm();
      showToast('Şifre eklendi', 'success');
    } catch (err) {
      showToast(err.message || 'Eklenemedi', 'error');
    } finally {
      showLoading(false);
    }
  }

  async function updatePassword(id, website, username, password) {
    showLoading(true);
    try {
      const payload = {
        website: await encrypt(website, currentKey),
        username: await encrypt(username, currentKey),
        password: await encrypt(password, currentKey)
      };
      await api('/api/passwords/' + id, {
        method: 'PUT',
        body: JSON.stringify(payload)
      });
      const idx = data.passwords.findIndex(p => p.id === id);
      if (idx >= 0) {
        data.passwords[idx] = { ...data.passwords[idx], ...payload };
      }
      renderPasswordList();
      closePasswordForm();
      showToast('Şifre güncellendi', 'success');
    } catch (err) {
      showToast(err.message || 'Güncellenemedi', 'error');
    } finally {
      showLoading(false);
    }
  }

  async function deletePassword(id) {
    if (!confirm('Bu şifreyi silmek istediğinize emin misiniz?')) return;
    showLoading(true);
    try {
      await api('/api/passwords/' + id, { method: 'DELETE' });
      data.passwords = data.passwords.filter(p => p.id !== id);
      renderPasswordList();
      showToast('Şifre silindi', 'info');
    } catch (err) {
      showToast(err.message || 'Silinemedi', 'error');
    } finally {
      showLoading(false);
    }
  }

  async function copyPassword(id) {
    const entry = data.passwords.find(p => p.id === id);
    if (!entry) return;
    try {
      const plain = await decrypt(entry.password, currentKey);
      await navigator.clipboard.writeText(plain);
      showToast('Şifre kopyalandı', 'success');
      const btn = document.querySelector(`[data-copy-id="${id}"]`);
      if (btn) {
        const icon = btn.querySelector('[data-lucide]');
        const orig = icon ? icon.getAttribute('data-lucide') : null;
        if (icon) {
          icon.setAttribute('data-lucide', 'check');
          if (typeof lucide !== 'undefined') lucide.createIcons();
        }
        setTimeout(() => {
          if (icon && orig) {
            icon.setAttribute('data-lucide', orig);
            if (typeof lucide !== 'undefined') lucide.createIcons();
          }
        }, 2000);
      }
    } catch {
      showToast('Kopyalama başarısız', 'error');
    }
  }

  async function renderPasswordList() {
    const query = searchQuery();
    const mine = data.passwords;
    const filtered = query
      ? await (async () => {
          const decrypted = [];
          for (const entry of mine) {
            try {
              const website = await decrypt(entry.website, currentKey);
              const username = await decrypt(entry.username, currentKey);
              if (
                website.toLowerCase().includes(query) ||
                username.toLowerCase().includes(query)
              ) {
                decrypted.push({ ...entry, _website: website, _username: username });
              }
            } catch {
              decrypted.push({ ...entry, _website: '', _username: '' });
            }
          }
          return decrypted;
        })()
      : await (async () => {
          const decrypted = [];
          for (const entry of mine) {
            try {
              const website = await decrypt(entry.website, currentKey);
              const username = await decrypt(entry.username, currentKey);
              decrypted.push({ ...entry, _website: website, _username: username });
            } catch {
              decrypted.push({ ...entry, _website: '', _username: '' });
            }
          }
          return decrypted;
        })();

    passwordList.innerHTML = '';
    if (filtered.length === 0) {
      emptyState.classList.remove('hidden');
      if (typeof lucide !== 'undefined') lucide.createIcons();
      return;
    }
    emptyState.classList.add('hidden');
    for (const entry of filtered) {
      const website = entry._website || '';
      const username = entry._username || '';
      const item = document.createElement('div');
      item.className = 'password-item';
      item.innerHTML = `
        <div class="password-item-info">
          <div class="password-item-website">${escapeHtml(website)}</div>
          <div class="password-item-username">${escapeHtml(username)}</div>
        </div>
        <div class="password-item-actions">
          <button type="button" class="btn btn-ghost btn-icon btn-copy" data-copy-id="${entry.id}" title="Şifreyi kopyala">
            <i data-lucide="copy" class="btn-icon-svg"></i>
          </button>
          <button type="button" class="btn btn-ghost btn-icon" data-edit-id="${entry.id}" title="Düzenle">
            <i data-lucide="pencil" class="btn-icon-svg"></i>
          </button>
          <button type="button" class="btn btn-ghost btn-icon btn-delete" data-delete-id="${entry.id}" title="Sil">
            <i data-lucide="trash-2" class="btn-icon-svg"></i>
          </button>
        </div>
      `;
      item.querySelector('[data-copy-id]').addEventListener('click', () => copyPassword(entry.id));
      item.querySelector('[data-edit-id]').addEventListener('click', () => openEditForm(entry.id));
      item.querySelector('[data-delete-id]').addEventListener('click', () => deletePassword(entry.id));
      passwordList.appendChild(item);
    }
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  async function openEditForm(id) {
    const entry = data.passwords.find(p => p.id === id);
    if (!entry) return;
    formPanelTitle.innerHTML = '<i data-lucide="pencil" class="panel-title-icon"></i> Şifre Düzenle';
    passwordId.value = id;
    inputWebsite.value = await decrypt(entry.website, currentKey);
    inputUsername.value = await decrypt(entry.username, currentKey);
    inputPassword.value = await decrypt(entry.password, currentKey);
    updateStrengthUI(inputPassword.value);
    passwordFormPanel.classList.remove('hidden');
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  function openAddForm() {
    formPanelTitle.innerHTML = '<i data-lucide="plus" class="panel-title-icon"></i> Yeni Şifre';
    passwordId.value = '';
    formPassword.reset();
    strengthFill.className = 'strength-fill';
    strengthFill.style.width = '0%';
    strengthLabel.textContent = 'Şifre gücü';
    passwordFormPanel.classList.remove('hidden');
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  function closePasswordForm() {
    passwordFormPanel.classList.add('hidden');
    formPassword.reset();
  }

  function refreshTogglePasswordIcon() {
    const icon = document.getElementById('iconTogglePassword');
    if (!icon) return;
    icon.setAttribute('data-lucide', inputPassword.type === 'password' ? 'eye' : 'eye-off');
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  function initTheme() {
    const theme = localStorage.getItem('vault-theme') || 'dark';
    document.documentElement.setAttribute('data-theme', theme);
    const icon = $('themeIcon');
    if (icon) {
      icon.setAttribute('data-lucide', theme === 'dark' ? 'moon' : 'sun');
      if (typeof lucide !== 'undefined') lucide.createIcons();
    }
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('vault-theme', next);
    const icon = $('themeIcon');
    if (icon) {
      icon.setAttribute('data-lucide', next === 'dark' ? 'moon' : 'sun');
      if (typeof lucide !== 'undefined') lucide.createIcons();
    }
    showToast(next === 'dark' ? 'Karanlık tema' : 'Aydınlık tema', 'info');
  }

  async function exportData() {
    if (!currentUser || !currentKey || data.passwords.length === 0) {
      showToast('Dışa aktarılacak şifre yok', 'info');
      return;
    }
    try {
      const out = { users: [{ id: currentUser.id, username: currentUser.username }], passwords: [] };
      for (const p of data.passwords) {
        if (p.userId !== currentUser.id) continue;
        out.passwords.push({
          id: p.id,
          userId: p.userId,
          website: p.website,
          username: p.username,
          password: p.password,
          createdAt: p.createdAt
        });
      }
      const blob = new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'vault-export-' + new Date().toISOString().slice(0, 10) + '.json';
      a.click();
      URL.revokeObjectURL(a.href);
      showToast('Dışa aktarma indirildi', 'success');
    } catch (err) {
      showToast(err.message || 'Dışa aktarma başarısız', 'error');
    }
  }

  formLogin.addEventListener('submit', async (e) => {
    e.preventDefault();
    await login($('loginUsername').value, $('loginPassword').value);
  });

  formRegister.addEventListener('submit', async (e) => {
    e.preventDefault();
    await register($('regUsername').value, $('regPassword').value, $('regPasswordConfirm').value, $('regEmail') && $('regEmail').value);
  });

  formPassword.addEventListener('submit', async (e) => {
    e.preventDefault();
    const website = inputWebsite.value.trim();
    const username = inputUsername.value.trim();
    const password = inputPassword.value;
    if (!website || !username || !password) return;
    if (passwordId.value) {
      await updatePassword(passwordId.value, website, username, password);
    } else {
      await addPassword(website, username, password);
    }
  });

  document.querySelectorAll('.auth-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.auth-tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      formLogin.classList.toggle('hidden', tab.dataset.tab !== 'login');
      formRegister.classList.toggle('hidden', tab.dataset.tab !== 'register');
      setAuthHint('', false);
    });
  });

  inputPassword.addEventListener('input', () => updateStrengthUI(inputPassword.value));

  $('btnTogglePassword').addEventListener('click', () => {
    inputPassword.type = inputPassword.type === 'password' ? 'text' : 'password';
    refreshTogglePasswordIcon();
  });

  $('btnGeneratePassword').addEventListener('click', generateStrongPassword);
  $('btnCancelPassword').addEventListener('click', closePasswordForm);
  $('btnAddPassword').addEventListener('click', openAddForm);
  $('btnLogout').addEventListener('click', logout);
  $('btnGoToAuth').addEventListener('click', () => showScreen('auth'));
  $('btnExport').addEventListener('click', exportData);
  $('btnTheme').addEventListener('click', toggleTheme);

  if (searchInput) {
    searchInput.addEventListener('input', () => renderPasswordList());
  }

  // ----- Navbar: çok amaçlı bölüm geçişi -----
  const sections = ['vault', 'compressor', 'minitools', 'converter', 'filesim', 'calculator', 'tempmail', 'fakedata', 'linkshortener', 'systeminfo', 'qr', 'profile'];
  const sectionEls = {};
  const navEls = {};
  sections.forEach(s => {
    sectionEls[s] = $('section' + s.charAt(0).toUpperCase() + s.slice(1));
    navEls[s] = $('nav' + s.charAt(0).toUpperCase() + s.slice(1));
  });
  const btnExport = $('btnExport');

  const TOOL_LABELS = { vault: 'Şifreler', compressor: 'Fotoğraf', minitools: 'Mini Araçlar', converter: 'Dönüştürücü', filesim: 'Dosya Sim', calculator: 'Hesap', tempmail: 'Geçici Mail', fakedata: 'Fake Data', linkshortener: 'Link Kısalt', systeminfo: 'System Info', qr: 'QR Kod' };

  function showAppSection(section) {
    sections.forEach(s => {
      if (sectionEls[s]) sectionEls[s].classList.toggle('hidden', s !== section);
      if (navEls[s]) navEls[s].classList.toggle('active', s === section);
    });
    if (btnExport) btnExport.style.display = section === 'vault' ? '' : 'none';
    if (section !== 'profile' && currentUser && authToken) {
      api('/api/user/tool-stats', { method: 'POST', body: JSON.stringify({ tool: section }) }).catch(() => {});
    }
    if (section === 'profile' && currentUser) loadProfileIntoPage();
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  sections.forEach(s => {
    if (navEls[s]) navEls[s].addEventListener('click', (e) => { e.preventDefault(); showAppSection(s); });
  });

  document.querySelector('.navbar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-fav-btn');
    if (!btn || btn.classList.contains('hidden')) return;
    e.preventDefault();
    e.stopPropagation();
    toggleFavorite(btn.dataset.tool);
  });

  // ----- Fotoğraf boyut düşürücü -----
  const compressorInput = $('compressorInput');
  const compressorDropZone = $('compressorDropZone');
  const compressorOptions = $('compressorOptions');
  const compressorMaxWidth = $('compressorMaxWidth');
  const compressorMaxHeight = $('compressorMaxHeight');
  const compressorQuality = $('compressorQuality');
  const compressorQualityValue = $('compressorQualityValue');
  const compressorFormat = $('compressorFormat');
  const compressorPreview = $('compressorPreview');
  const compressorStats = $('compressorStats');
  const btnCompressorDownload = $('btnCompressorDownload');

  let compressorImage = null;
  let compressorBlob = null;
  let compressorOriginalSize = 0;
  const MAX_FILE_MB = 20;

  function formatBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function drawCompressed() {
    if (!compressorImage || !compressorPreview) return;
    const maxW = compressorMaxWidth && compressorMaxWidth.value ? parseInt(compressorMaxWidth.value, 10) : compressorImage.naturalWidth;
    const maxH = compressorMaxHeight && compressorMaxHeight.value ? parseInt(compressorMaxHeight.value, 10) : compressorImage.naturalHeight;
    let w = compressorImage.naturalWidth;
    let h = compressorImage.naturalHeight;
    if (maxW > 0 && w > maxW) {
      h = (h * maxW) / w;
      w = maxW;
    }
    if (maxH > 0 && h > maxH) {
      w = (w * maxH) / h;
      h = maxH;
    }
    w = Math.round(w);
    h = Math.round(h);
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(compressorImage, 0, 0, w, h);
    const mime = compressorFormat && compressorFormat.value ? compressorFormat.value : 'image/jpeg';
    const quality = compressorQuality && compressorQuality.value ? parseFloat(compressorQuality.value) : 0.85;
    return new Promise((resolve) => {
      canvas.toBlob(
        (blob) => {
          compressorBlob = blob;
          if (compressorPreview && blob) {
            const prev = compressorPreview._oldUrl;
            compressorPreview._oldUrl = URL.createObjectURL(blob);
            compressorPreview.src = compressorPreview._oldUrl;
            if (prev) URL.revokeObjectURL(prev);
          }
          if (compressorStats && blob) {
            const pct = compressorOriginalSize ? ((1 - blob.size / compressorOriginalSize) * 100).toFixed(0) : 0;
            compressorStats.innerHTML = 'Orijinal: <strong>' + formatBytes(compressorOriginalSize) + '</strong> → Yeni: <strong>' + formatBytes(blob.size) + '</strong>' + (compressorOriginalSize ? ' (' + pct + '% küçüldü)' : '');
          }
          resolve(blob);
        },
        mime,
        mime === 'image/png' ? undefined : quality
      );
    });
  }

  function handleCompressorFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      showToast('Lütfen bir resim dosyası seçin (PNG, JPEG, WebP)', 'error');
      return;
    }
    if (file.size > MAX_FILE_MB * 1024 * 1024) {
      showToast('Dosya en fazla ' + MAX_FILE_MB + ' MB olabilir', 'error');
      return;
    }
    compressorOriginalSize = file.size;
    const img = new Image();
    img.onload = () => {
      compressorImage = img;
      if (compressorMaxWidth) compressorMaxWidth.placeholder = img.naturalWidth;
      if (compressorMaxHeight) compressorMaxHeight.placeholder = img.naturalHeight;
      if (compressorOptions) compressorOptions.classList.remove('hidden');
      drawCompressed().then(() => {
        if (typeof lucide !== 'undefined') lucide.createIcons();
      });
    };
    img.onerror = () => showToast('Resim yüklenemedi', 'error');
    img.src = URL.createObjectURL(file);
  }

  if (compressorDropZone && compressorInput) {
    compressorDropZone.addEventListener('click', () => compressorInput.click());
    compressorDropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      compressorDropZone.classList.add('dragover');
    });
    compressorDropZone.addEventListener('dragleave', () => compressorDropZone.classList.remove('dragover'));
    compressorDropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      compressorDropZone.classList.remove('dragover');
      const file = e.dataTransfer && e.dataTransfer.files[0];
      if (file) handleCompressorFile(file);
    });
    compressorInput.addEventListener('change', () => {
      const file = compressorInput.files[0];
      if (file) handleCompressorFile(file);
      compressorInput.value = '';
    });
  }

  function onCompressorOptionChange() {
    if (compressorImage) drawCompressed();
  }

  if (compressorQuality) {
    compressorQuality.addEventListener('input', () => {
      if (compressorQualityValue) compressorQualityValue.textContent = compressorQuality.value;
      onCompressorOptionChange();
    });
  }
  if (compressorMaxWidth) compressorMaxWidth.addEventListener('input', onCompressorOptionChange);
  if (compressorMaxHeight) compressorMaxHeight.addEventListener('input', onCompressorOptionChange);
  if (compressorFormat) compressorFormat.addEventListener('change', onCompressorOptionChange);

  if (btnCompressorDownload) {
    btnCompressorDownload.addEventListener('click', () => {
      if (!compressorBlob) {
        showToast('Önce bir fotoğraf yükleyin', 'info');
        return;
      }
      const ext = compressorFormat && compressorFormat.value === 'image/png' ? 'png' : compressorFormat && compressorFormat.value === 'image/webp' ? 'webp' : 'jpg';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(compressorBlob);
      a.download = 'foto-kucultulmus.' + ext;
      a.click();
      URL.revokeObjectURL(a.href);
      showToast('İndirme başladı', 'success');
    });
  }

  // ----- Mini Araçlar -----
  const toolCaseInput = $('toolCaseInput');
  ['toolCaseUpper', 'toolCaseLower', 'toolCaseTitle', 'toolCaseCopy'].forEach(id => {
    const btn = $(id);
    if (!btn) return;
    btn.addEventListener('click', () => {
      let t = (toolCaseInput && toolCaseInput.value) || '';
      if (id === 'toolCaseUpper') t = t.toUpperCase();
      else if (id === 'toolCaseLower') t = t.toLowerCase();
      else if (id === 'toolCaseTitle') t = t.replace(/\b\w/g, c => c.toUpperCase());
      else if (id === 'toolCaseCopy') {
        navigator.clipboard.writeText((toolCaseInput && toolCaseInput.value) || '').then(() => showToast('Kopyalandı', 'success'));
        return;
      }
      if (toolCaseInput) toolCaseInput.value = t;
    });
  });

  document.querySelectorAll('.minitool-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.minitool-tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.minitool-pane').forEach(p => p.classList.add('hidden'));
      tab.classList.add('active');
      const pane = $('pane' + tab.dataset.tool.charAt(0).toUpperCase() + tab.dataset.tool.slice(1));
      if (pane) pane.classList.remove('hidden');
    });
  });

  const EMOJI_LIST = '😀😃😄😁😅😂🤣😊😇🙂😉😍🥰😘😗😙😋😛😜🤪😝🤑🤗🤭🤫🤔😐😑😶😏😣😥😮🤐😯😪😫🥱😴🤤😷🤒🤕🤢🤮🤧🥵🥶🥴😵🤯🤠🥳🥸😎🤓🧐😕😟🙁☹️😮😯😲😳🥺😦😧😨😰😥😢😭😱😖😣😞😓😩😫🥱';
  const toolEmojiResult = $('toolEmojiResult');
  const toolEmojiGrid = $('toolEmojiGrid');
  if ($('toolEmojiRandom')) $('toolEmojiRandom').addEventListener('click', () => {
    const em = EMOJI_LIST[Math.floor(Math.random() * EMOJI_LIST.length)];
    if (toolEmojiResult) toolEmojiResult.textContent = em;
    navigator.clipboard.writeText(em).then(() => showToast('Emoji kopyalandı', 'success'));
  });
  if (toolEmojiGrid) {
    EMOJI_LIST.split('').forEach(e => {
      const span = document.createElement('span');
      span.textContent = e;
      span.title = 'Kopyala';
      span.addEventListener('click', () => { navigator.clipboard.writeText(e).then(() => showToast('Kopyalandı', 'success')); });
      toolEmojiGrid.appendChild(span);
    });
  }

  const toolJsonInput = $('toolJsonInput');
  const toolJsonOutput = $('toolJsonOutput');
  function runJsonFormat(pretty) {
    try {
      const parsed = JSON.parse((toolJsonInput && toolJsonInput.value) || '{}');
      const out = pretty ? JSON.stringify(parsed, null, 2) : JSON.stringify(parsed);
      if (toolJsonOutput) toolJsonOutput.textContent = out;
    } catch (err) {
      if (toolJsonOutput) toolJsonOutput.textContent = 'Hata: ' + err.message;
    }
  }
  if ($('toolJsonFormat')) $('toolJsonFormat').addEventListener('click', () => runJsonFormat(true));
  if ($('toolJsonMinify')) $('toolJsonMinify').addEventListener('click', () => runJsonFormat(false));
  if ($('toolJsonCopy')) $('toolJsonCopy').addEventListener('click', () => {
    const t = toolJsonOutput && toolJsonOutput.textContent;
    if (t && !t.startsWith('Hata:')) navigator.clipboard.writeText(t).then(() => showToast('Kopyalandı', 'success'));
  });

  const toolUuidList = $('toolUuidList');
  if ($('toolUuidGenerate')) $('toolUuidGenerate').addEventListener('click', () => {
    const u = crypto.randomUUID();
    const div = document.createElement('div');
    div.textContent = u;
    div.addEventListener('click', () => { navigator.clipboard.writeText(u).then(() => showToast('Kopyalandı', 'success')); });
    if (toolUuidList) toolUuidList.appendChild(div);
  });
  if ($('toolUuidCopyAll')) $('toolUuidCopyAll').addEventListener('click', () => {
    const texts = Array.from(toolUuidList ? toolUuidList.querySelectorAll('div') : []).map(d => d.textContent);
    if (texts.length) navigator.clipboard.writeText(texts.join('\n')).then(() => showToast('Tümü kopyalandı', 'success'));
  });

  const toolBase64Input = $('toolBase64Input');
  const toolBase64Output = $('toolBase64Output');
  document.querySelectorAll('.base64-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.base64-tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
    });
  });
  if ($('toolBase64Run')) $('toolBase64Run').addEventListener('click', () => {
    const mode = document.querySelector('.base64-tab.active');
    const enc = mode && mode.dataset.mode === 'encode';
    const raw = (toolBase64Input && toolBase64Input.value) || '';
    try {
      if (enc) {
        if (toolBase64Output) toolBase64Output.textContent = btoa(unescape(encodeURIComponent(raw)));
      } else {
        if (toolBase64Output) toolBase64Output.textContent = decodeURIComponent(escape(atob(raw)));
      }
    } catch (err) {
      if (toolBase64Output) toolBase64Output.textContent = 'Hata: ' + err.message;
    }
  });

  // ----- Dönüştürücü -----
  function imageToBlob(file, outMime, quality) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        const c = document.createElement('canvas');
        c.width = img.naturalWidth;
        c.height = img.naturalHeight;
        c.getContext('2d').drawImage(img, 0, 0);
        c.toBlob(b => (b ? resolve(b) : reject(new Error('Blob hatası'))), outMime, quality);
      };
      img.onerror = () => reject(new Error('Resim yüklenemedi'));
      img.src = URL.createObjectURL(file);
    });
  }
  const convPngJpg = $('convPngJpg');
  const btnConvPngJpg = $('btnConvPngJpg');
  if (convPngJpg) convPngJpg.addEventListener('change', () => { btnConvPngJpg.classList.toggle('hidden', !convPngJpg.files.length); });
  if (btnConvPngJpg) btnConvPngJpg.addEventListener('click', async () => {
    if (!convPngJpg || !convPngJpg.files[0]) return;
    try {
      const blob = await imageToBlob(convPngJpg.files[0], 'image/jpeg', 0.9);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = (convPngJpg.files[0].name || 'image').replace(/\.\w+$/, '') + '.jpg';
      a.click();
      URL.revokeObjectURL(a.href);
      showToast('İndirildi', 'success');
    } catch (e) { showToast(e.message || 'Hata', 'error'); }
  });
  const convJpgWebp = $('convJpgWebp');
  const btnConvJpgWebp = $('btnConvJpgWebp');
  if (convJpgWebp) convJpgWebp.addEventListener('change', () => { btnConvJpgWebp.classList.toggle('hidden', !convJpgWebp.files.length); });
  if (btnConvJpgWebp) btnConvJpgWebp.addEventListener('click', async () => {
    if (!convJpgWebp || !convJpgWebp.files[0]) return;
    try {
      const blob = await imageToBlob(convJpgWebp.files[0], 'image/webp', 0.9);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = (convJpgWebp.files[0].name || 'image').replace(/\.\w+$/, '') + '.webp';
      a.click();
      URL.revokeObjectURL(a.href);
      showToast('İndirildi', 'success');
    } catch (e) { showToast(e.message || 'Hata', 'error'); }
  });

  async function pdfToImages(file) {
    if (typeof pdfjsLib === 'undefined') throw new Error('PDF.js yüklenmedi');
    const data = await file.arrayBuffer();
    const pdf = await pdfjsLib.getDocument({ data }).promise;
    const numPages = pdf.numPages;
    const canvases = [];
    for (let i = 1; i <= numPages; i++) {
      const page = await pdf.getPage(i);
      const viewport = page.getViewport({ scale: 2 });
      const canvas = document.createElement('canvas');
      canvas.width = viewport.width;
      canvas.height = viewport.height;
      await page.render({ canvasContext: canvas.getContext('2d'), viewport }).promise;
      canvases.push(canvas);
    }
    return canvases;
  }
  async function pdfToText(file) {
    if (typeof pdfjsLib === 'undefined') throw new Error('PDF.js yüklenmedi');
    const data = await file.arrayBuffer();
    const pdf = await pdfjsLib.getDocument({ data }).promise;
    let text = '';
    for (let i = 1; i <= pdf.numPages; i++) {
      const page = await pdf.getPage(i);
      const content = await page.getTextContent();
      text += content.items.map(it => it.str).join(' ') + '\n';
    }
    return text;
  }
  const convPdfJpg = $('convPdfJpg');
  const btnConvPdfJpg = $('btnConvPdfJpg');
  if (convPdfJpg) convPdfJpg.addEventListener('change', () => { btnConvPdfJpg.classList.toggle('hidden', !convPdfJpg.files.length); });
  if (btnConvPdfJpg) btnConvPdfJpg.addEventListener('click', async () => {
    if (!convPdfJpg || !convPdfJpg.files[0]) return;
    try {
      showToast('Dönüştürülüyor...', 'info');
      const canvases = await pdfToImages(convPdfJpg.files[0]);
      for (let i = 0; i < canvases.length; i++) {
        const blob = await new Promise(r => canvases[i].toBlob(b => r(b), 'image/jpeg', 0.9));
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = (convPdfJpg.files[0].name || 'pdf').replace(/\.\w+$/, '') + '-sayfa' + (i + 1) + '.jpg';
        a.click();
        URL.revokeObjectURL(a.href);
      }
      showToast('İndirildi', 'success');
    } catch (e) { showToast(e.message || 'Hata', 'error'); }
  });
  const convPdfTxt = $('convPdfTxt');
  const btnConvPdfTxt = $('btnConvPdfTxt');
  if (convPdfTxt) convPdfTxt.addEventListener('change', () => { btnConvPdfTxt.classList.toggle('hidden', !convPdfTxt.files.length); });
  if (btnConvPdfTxt) btnConvPdfTxt.addEventListener('click', async () => {
    if (!convPdfTxt || !convPdfTxt.files[0]) return;
    try {
      showToast('Metin çıkarılıyor...', 'info');
      const text = await pdfToText(convPdfTxt.files[0]);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      a.download = (convPdfTxt.files[0].name || 'pdf').replace(/\.\w+$/, '') + '.txt';
      a.click();
      URL.revokeObjectURL(a.href);
      showToast('İndirildi', 'success');
    } catch (e) { showToast(e.message || 'Hata', 'error'); }
  });

  // ----- Dosya Simülasyonu -----
  let filesimData = { root: [] };
  const filesimNewName = $('filesimNewName');
  const filesimType = $('filesimType');
  const filesimFolder = $('filesimFolder');
  const filesimTree = $('filesimTree');

  function filesimGetFolder(id) {
    if (!id) return filesimData.root;
    const find = (arr) => {
      for (const item of arr) {
        if (item.id === id) return item.children || [];
        if (item.type === 'folder' && item.children) { const c = find(item.children); if (c) return c; }
      }
      return null;
    };
    return find(filesimData.root) || filesimData.root;
  }
  function filesimRenderTree(arr, parentId) {
    if (!filesimTree) return;
    filesimTree.innerHTML = '';
    const render = (items, parent) => {
      items.forEach(item => {
        const div = document.createElement('div');
        div.className = 'filesim-item' + (item.type === 'folder' ? ' folder' : '');
        div.innerHTML = '<span class="icon"><i data-lucide="' + (item.type === 'folder' ? 'folder' : 'file') + '" width="18" height="18"></i></span><span class="name">' + (item.name || '') + '</span><button type="button" class="btn btn-ghost btn-del">Sil</button>';
        div.querySelector('.btn-del').addEventListener('click', () => {
          const par = filesimGetFolder(parentId);
          const idx = par.findIndex(x => x.id === item.id);
          if (idx >= 0) par.splice(idx, 1);
          filesimRender();
        });
        parent.appendChild(div);
        if (item.type === 'folder' && item.children && item.children.length) {
          const wrap = document.createElement('div');
          wrap.className = 'filesim-children';
          render(item.children, wrap);
          parent.appendChild(wrap);
        }
      });
    };
    render(arr, filesimTree);
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }
  function filesimRender() {
    filesimRenderTree(filesimData.root, null);
    if (filesimFolder) {
      const opts = filesimFolder.innerHTML;
      filesimFolder.innerHTML = '<option value="">Kök</option>';
      const addOpt = (items, prefix) => {
        items.filter(i => i.type === 'folder').forEach(i => {
          const opt = document.createElement('option');
          opt.value = i.id;
          opt.textContent = prefix + i.name;
          filesimFolder.appendChild(opt);
          if (i.children && i.children.length) addOpt(i.children, prefix + i.name + ' / ');
        });
      };
      addOpt(filesimData.root, '');
    }
  }
  if ($('filesimAdd')) $('filesimAdd').addEventListener('click', () => {
    const name = (filesimNewName && filesimNewName.value.trim()) || '';
    if (!name) { showToast('Ad girin', 'info'); return; }
    const type = (filesimType && filesimType.value) || 'file';
    const parentId = (filesimFolder && filesimFolder.value) || '';
    const parent = filesimGetFolder(parentId);
    parent.push({ id: crypto.randomUUID(), name, type, children: type === 'folder' ? [] : undefined });
    if (filesimNewName) filesimNewName.value = '';
    filesimRender();
    showToast(type === 'folder' ? 'Klasör eklendi' : 'Dosya eklendi', 'success');
  });
  filesimRender();

  // ----- Hesap Makinesi Pro -----
  let calcCurrent = '0';
  let calcPrev = null;
  let calcOp = null;
  let calcHistory = [];
  const calcDisplay = $('calcDisplay');
  const calcHistoryList = $('calcHistoryList');

  function calcUpdateDisplay() {
    if (calcDisplay) calcDisplay.textContent = calcCurrent;
  }
  function calcCompute() {
    const a = parseFloat(calcPrev);
    const b = parseFloat(calcCurrent);
    if (isNaN(a) || isNaN(b)) return;
    let r = 0;
    if (calcOp === '+') r = a + b;
    else if (calcOp === '-') r = a - b;
    else if (calcOp === '*') r = a * b;
    else if (calcOp === '/') r = b === 0 ? 0 : a / b;
    else if (calcOp === '%') r = a % b;
    const expr = calcPrev + ' ' + calcOp + ' ' + calcCurrent + ' = ' + r;
    calcHistory.unshift(expr);
    if (calcHistoryList) {
      const li = document.createElement('li');
      li.textContent = expr;
      calcHistoryList.insertBefore(li, calcHistoryList.firstChild);
    }
    calcCurrent = String(r);
    calcPrev = null;
    calcOp = null;
  }
  document.querySelectorAll('.calc-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const num = btn.dataset.num;
      const op = btn.dataset.op;
      if (num !== undefined) {
        if (num === '.' && calcCurrent.includes('.')) return;
        if (calcCurrent === '0' && num !== '.') calcCurrent = num;
        else calcCurrent += num;
      } else if (op === 'C') {
        calcCurrent = '0';
        calcPrev = null;
        calcOp = null;
      } else if (op === '±') {
        calcCurrent = String(-parseFloat(calcCurrent));
      } else if (op === '=') {
        if (calcPrev != null && calcOp) calcCompute();
      } else {
        if (calcPrev != null && calcOp) calcCompute();
        else calcPrev = calcCurrent;
        calcOp = op;
        calcCurrent = '0';
      }
      calcUpdateDisplay();
    });
  });
  if ($('calcClearHistory')) $('calcClearHistory').addEventListener('click', () => {
    calcHistory = [];
    if (calcHistoryList) calcHistoryList.innerHTML = '';
    showToast('Geçmiş temizlendi', 'info');
  });

  // ----- Geçici Mail (1secmail — backend proxy) -----
  let tempmailLogin = null;
  let tempmailDomain = null;
  let tempmailAutoInterval = null;
  const TEMPMAIL_REFRESH_MS = 5000;

  const tempmailAddress = $('tempmailAddress');
  const tempmailList = $('tempmailList');
  const tempmailPlaceholder = $('tempmailPlaceholder');
  const tempmailDetail = $('tempmailDetail');
  const tempmailDetailSubject = $('tempmailDetailSubject');
  const tempmailDetailMeta = $('tempmailDetailMeta');
  const tempmailDetailBody = $('tempmailDetailBody');

  async function tempmailProxy(path, query) {
    const url = query ? API_BASE + path + '?' + new URLSearchParams(query).toString() : API_BASE + path;
    let res;
    try {
      res = await fetch(url);
    } catch (e) {
      throw new Error('Sunucuya ulaşılamadı. Backend çalışıyor mu? (server klasöründe: npm start)');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 404) throw new Error('API bulunamadı. Backend\'i başlattınız mı?');
      throw new Error(data.error || res.statusText || 'İstek başarısız');
    }
    return data;
  }

  async function tempmailNew() {
    try {
      const data = await tempmailProxy('/api/tempmail/new');
      tempmailLogin = data.login || null;
      tempmailDomain = data.domain || null;
      if (tempmailAddress) tempmailAddress.textContent = data.address || '—';
      tempmailRenderInbox([]);
      tempmailHideDetail();
      tempmailStartAutoRefresh();
      showToast('Yeni adres oluşturuldu', 'success');
    } catch (e) {
      showToast(e.message || 'Adres alınamadı', 'error');
      console.error('Tempmail hatası:', e);
    }
  }

  async function tempmailFetchInbox() {
    if (!tempmailLogin || !tempmailDomain) return [];
    return tempmailProxy('/api/tempmail/inbox', { login: tempmailLogin, domain: tempmailDomain });
  }

  async function tempmailFetchMessage(id) {
    if (!tempmailLogin || !tempmailDomain || !id) throw new Error('Eksik parametre');
    return tempmailProxy('/api/tempmail/messages/' + id, { login: tempmailLogin, domain: tempmailDomain });
  }

  function tempmailRenderInbox(list) {
    if (!tempmailList || !tempmailPlaceholder) return;
    if (!list || list.length === 0) {
      tempmailPlaceholder.classList.remove('hidden');
      tempmailList.classList.add('hidden');
      tempmailList.innerHTML = '';
      return;
    }
    tempmailPlaceholder.classList.add('hidden');
    tempmailList.classList.remove('hidden');
    tempmailList.innerHTML = list.map(msg => {
      const from = (msg.from || '').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      const subject = escapeHtml(msg.subject || '(Konu yok)');
      const date = msg.date ? new Date(msg.date).toLocaleString('tr-TR') : '';
      return '<div class="tempmail-row" data-id="' + escapeHtml(String(msg.id)) + '" role="button" tabindex="0"><span class="tempmail-row-from">' + from + '</span><span class="tempmail-row-subject">' + subject + '</span><span class="tempmail-row-date">' + escapeHtml(date) + '</span></div>';
    }).join('');
    tempmailList.querySelectorAll('.tempmail-row').forEach(row => {
      row.addEventListener('click', () => tempmailShowMessage(row.dataset.id));
      row.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tempmailShowMessage(row.dataset.id); } });
    });
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  async function tempmailShowMessage(id) {
    try {
      const msg = await tempmailFetchMessage(id);
      if (tempmailDetailSubject) tempmailDetailSubject.textContent = msg.subject || '(Konu yok)';
      if (tempmailDetailMeta) {
        tempmailDetailMeta.innerHTML = 'Gönderen: ' + escapeHtml(msg.from || '') + '<br>Tarih: ' + (msg.date ? new Date(msg.date).toLocaleString('tr-TR') : '');
      }
      if (tempmailDetailBody) {
        const body = msg.textBody || (msg.body || '').replace(/<[^>]*>/g, ' ').trim() || '(İçerik yok)';
        tempmailDetailBody.textContent = body;
      }
      tempmailDetail.classList.remove('hidden');
      if (typeof lucide !== 'undefined') lucide.createIcons();
    } catch (e) {
      showToast(e.message || 'Mesaj açılamadı', 'error');
    }
  }

  function tempmailHideDetail() {
    if (tempmailDetail) tempmailDetail.classList.add('hidden');
  }

  async function tempmailRefresh() {
    if (!tempmailLogin || !tempmailDomain) {
      showToast('Önce rastgele adres oluşturun', 'info');
      return;
    }
    try {
      const list = await tempmailFetchInbox();
      tempmailRenderInbox(list);
      showToast('Gelen kutusu güncellendi', 'success');
    } catch (e) {
      showToast(e.message || 'Yenileme başarısız', 'error');
    }
  }

  function tempmailStartAutoRefresh() {
    tempmailStopAutoRefresh();
    const sectionTempmail = $('sectionTempmail');
    const checkbox = $('tempmailAutoRefresh');
    if (!checkbox || !checkbox.checked || !tempmailLogin || !tempmailDomain) return;
    tempmailAutoInterval = setInterval(() => {
      if (!sectionTempmail || sectionTempmail.classList.contains('hidden')) return;
      if (!checkbox.checked) { tempmailStopAutoRefresh(); return; }
      tempmailFetchInbox().then(tempmailRenderInbox).catch(() => {});
    }, TEMPMAIL_REFRESH_MS);
  }

  function tempmailStopAutoRefresh() {
    if (tempmailAutoInterval) {
      clearInterval(tempmailAutoInterval);
      tempmailAutoInterval = null;
    }
  }

  if ($('tempmailNew')) $('tempmailNew').addEventListener('click', tempmailNew);
  if ($('tempmailRefresh')) $('tempmailRefresh').addEventListener('click', tempmailRefresh);
  if ($('tempmailCopy')) $('tempmailCopy').addEventListener('click', () => {
    const addr = tempmailAddress && tempmailAddress.textContent;
    if (addr && addr !== '—') navigator.clipboard.writeText(addr).then(() => showToast('Adres kopyalandı', 'success'));
  });
  if ($('tempmailAutoRefresh')) $('tempmailAutoRefresh').addEventListener('change', () => {
    if ($('tempmailAutoRefresh').checked && tempmailLogin && tempmailDomain) tempmailStartAutoRefresh();
    else tempmailStopAutoRefresh();
  });
  if ($('tempmailDetailClose')) $('tempmailDetailClose').addEventListener('click', tempmailHideDetail);

  (function tempmailOnSectionShow() {
    const sectionTempmail = $('sectionTempmail');
    if (!sectionTempmail) return;
    const observer = new MutationObserver(() => {
      if (!sectionTempmail.classList.contains('hidden') && tempmailLogin && tempmailDomain && $('tempmailAutoRefresh') && $('tempmailAutoRefresh').checked) {
        tempmailStartAutoRefresh();
      } else if (sectionTempmail.classList.contains('hidden')) {
        tempmailStopAutoRefresh();
      }
    });
    observer.observe(sectionTempmail, { attributes: true, attributeFilter: ['class'] });
  })();

  // ----- Profil: avatar tıklanınca profile git -----
  if ($('headerAvatarWrap')) $('headerAvatarWrap').addEventListener('click', (e) => {
    e.preventDefault();
    if (currentUser) showAppSection('profile');
  });

  // ----- Profil sayfası -----
  async function loadProfileIntoPage() {
    await fetchProfile();
    if (!userProfile) return;
    const profileUsername = $('profileUsername');
    const profileEmail = $('profileEmail');
    const profileUsernameInput = $('profileUsernameInput');
    const profileEmailInput = $('profileEmailInput');
    const profileAvatarImg = $('profileAvatarImg');
    if (profileUsername) profileUsername.textContent = userProfile.username;
    if (profileEmail) profileEmail.textContent = userProfile.email || 'E-posta eklenmemiş';
    if (profileUsernameInput) profileUsernameInput.value = userProfile.username;
    if (profileEmailInput) profileEmailInput.value = userProfile.email || '';
    if (profileAvatarImg) {
      profileAvatarImg.src = userProfile.avatarUrl || '';
      profileAvatarImg.style.display = userProfile.avatarUrl ? 'block' : 'none';
    }
    const grid = $('profileStatsGrid');
    const totalEl = $('profileStatsTotal');
    if (grid && userProfile.toolStats) {
      let total = 0;
      grid.innerHTML = Object.entries(userProfile.toolStats).map(([key, val]) => {
        total += val;
        return '<div class="profile-stat-item"><div class="label">' + (TOOL_LABELS[key] || key) + '</div><div class="value">' + val + '</div></div>';
      }).join('');
      if (totalEl) totalEl.textContent = total;
    }
    if (typeof lucide !== 'undefined') lucide.createIcons();
  }

  if ($('profileAvatarInput')) $('profileAvatarInput').addEventListener('change', async (e) => {
    const file = e.target && e.target.files[0];
    if (!file || !authToken) return;
    const fd = new FormData();
    fd.append('avatar', file);
    showLoading(true);
    try {
      const res = await fetch(API_BASE + '/api/user/avatar', {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + authToken },
        body: fd
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Yükleme başarısız');
      userProfile = userProfile || {};
      userProfile.avatarUrl = data.avatarUrl;
      updateHeaderProfile();
      const profileAvatarImg = $('profileAvatarImg');
      if (profileAvatarImg) { profileAvatarImg.src = data.avatarUrl; profileAvatarImg.style.display = 'block'; }
      showToast('Profil fotoğrafı güncellendi', 'success');
    } catch (err) {
      showToast(err.message || 'Yükleme başarısız', 'error');
    } finally {
      showLoading(false);
      e.target.value = '';
    }
  });

  if ($('profileSave')) $('profileSave').addEventListener('click', async () => {
    const username = ($('profileUsernameInput') && $('profileUsernameInput').value.trim()) || '';
    const email = ($('profileEmailInput') && $('profileEmailInput').value) || '';
    if (!username) { showToast('Kullanıcı adı gerekli', 'info'); return; }
    showLoading(true);
    try {
      userProfile = await api('/api/user/profile', {
        method: 'PUT',
        body: JSON.stringify({ username, email })
      });
      if (currentUser) currentUser.username = userProfile.username;
      if ($('profileUsername')) $('profileUsername').textContent = userProfile.username;
      if ($('profileEmail')) $('profileEmail').textContent = userProfile.email || 'E-posta eklenmemiş';
      updateHeaderProfile();
      showToast('Profil kaydedildi', 'success');
    } catch (err) {
      showToast(err.message || 'Kayıt başarısız', 'error');
    } finally {
      showLoading(false);
    }
  });

  if ($('profilePasswordSave')) $('profilePasswordSave').addEventListener('click', async () => {
    const current = ($('profileCurrentPassword') && $('profileCurrentPassword').value) || '';
    const newPwd = ($('profileNewPassword') && $('profileNewPassword').value) || '';
    const confirmPwd = ($('profileNewPasswordConfirm') && $('profileNewPasswordConfirm').value) || '';
    if (!current || !newPwd) { showToast('Mevcut ve yeni şifre girin', 'info'); return; }
    if (newPwd.length < 6) { showToast('Yeni şifre en az 6 karakter olmalı', 'error'); return; }
    if (newPwd !== confirmPwd) { showToast('Yeni şifreler eşleşmiyor', 'error'); return; }
    showLoading(true);
    try {
      await api('/api/user/password', {
        method: 'PUT',
        body: JSON.stringify({ currentPassword: current, newPassword: newPwd })
      });
      $('profileCurrentPassword').value = '';
      $('profileNewPassword').value = '';
      $('profileNewPasswordConfirm').value = '';
      showToast('Şifre güncellendi', 'success');
    } catch (err) {
      showToast(err.message || 'Güncelleme başarısız', 'error');
    } finally {
      showLoading(false);
    }
  });

  // ----- Link Shortener: hash redirect (sayfa yüklenince) -----
  function handleShortLinkRedirect() {
    const hash = window.location.hash;
    if (!hash || !hash.startsWith('#L-')) return;
    const id = hash.slice(3);
    try {
      const raw = localStorage.getItem('vault_links');
      const list = raw ? JSON.parse(raw) : [];
      const item = list.find(l => l.id === id);
      if (item) {
        item.clicks = (item.clicks || 0) + 1;
        localStorage.setItem('vault_links', JSON.stringify(list));
        window.location.replace(item.url);
      }
    } catch (e) {}
  }
  handleShortLinkRedirect();

  // ----- Fake Data Generator -----
  const FAKE_NAMES = ['Ahmet', 'Mehmet', 'Ayşe', 'Fatma', 'Zeynep', 'Elif', 'Mustafa', 'Emre', 'Selin', 'Deniz', 'Can', 'Ece', 'Burak', 'Ömer', 'Defne'];
  const FAKE_SURNAMES = ['Yılmaz', 'Kaya', 'Demir', 'Çelik', 'Şahin', 'Aydın', 'Öztürk', 'Arslan', 'Doğan', 'Koç', 'Özdemir', 'Kılıç', 'Aslan', 'Çetin', 'Polat'];
  const FAKE_STREETS = ['Atatürk Cad.', 'Cumhuriyet Sok.', 'İstiklal Cad.', 'Bahçe Sok.', 'Güneş Yolu', 'Çiçek Sok.', 'Barış Mah.'];
  const FAKE_CITIES = ['İstanbul', 'Ankara', 'İzmir', 'Bursa', 'Antalya', 'Adana', 'Konya', 'Gaziantep'];
  const FAKE_DOMAINS = ['gmail.com', 'hotmail.com', 'outlook.com', 'yahoo.com', 'example.com'];
  const fakedataOutput = $('fakedataOutput');

  function fakeName() {
    return FAKE_NAMES[Math.floor(Math.random() * FAKE_NAMES.length)] + ' ' + FAKE_SURNAMES[Math.floor(Math.random() * FAKE_SURNAMES.length)];
  }
  function fakeAddress() {
    return FAKE_STREETS[Math.floor(Math.random() * FAKE_STREETS.length)] + ' No:' + (Math.floor(Math.random() * 150) + 1) + ', ' + FAKE_CITIES[Math.floor(Math.random() * FAKE_CITIES.length)];
  }
  function fakeEmail() {
    const name = (FAKE_NAMES[Math.floor(Math.random() * FAKE_NAMES.length)] + '.' + FAKE_SURNAMES[Math.floor(Math.random() * FAKE_SURNAMES.length)]).toLowerCase().replace(/ı/g, 'i').replace(/ğ/g, 'g').replace(/ü/g, 'u').replace(/ş/g, 's').replace(/ö/g, 'o').replace(/ç/g, 'c');
    return name + (Math.floor(Math.random() * 999) + 1) + '@' + FAKE_DOMAINS[Math.floor(Math.random() * FAKE_DOMAINS.length)];
  }
  function fakeUser() {
    const u = 'user' + Math.random().toString(36).slice(2, 10);
    return { username: u, name: fakeName(), email: fakeEmail() };
  }

  let lastFakeData = '';
  function setFakeOutput(text) {
    lastFakeData = text;
    if (fakedataOutput) fakedataOutput.textContent = text;
  }
  if ($('fakeName')) $('fakeName').addEventListener('click', () => setFakeOutput(fakeName()));
  if ($('fakeAddress')) $('fakeAddress').addEventListener('click', () => setFakeOutput(fakeAddress()));
  if ($('fakeEmail')) $('fakeEmail').addEventListener('click', () => setFakeOutput(fakeEmail()));
  if ($('fakeUser')) $('fakeUser').addEventListener('click', () => {
    const u = fakeUser();
    setFakeOutput('Kullanıcı: ' + u.username + '\nİsim: ' + u.name + '\nE-posta: ' + u.email);
  });
  if ($('fakeAll')) $('fakeAll').addEventListener('click', () => {
    setFakeOutput('İsim: ' + fakeName() + '\nAdres: ' + fakeAddress() + '\nE-posta: ' + fakeEmail() + '\nKullanıcı: user' + Math.random().toString(36).slice(2, 10));
  });
  if ($('fakeCopy')) $('fakeCopy').addEventListener('click', () => {
    if (lastFakeData) navigator.clipboard.writeText(lastFakeData).then(() => showToast('Kopyalandı', 'success'));
  });

  // ----- Link Shortener -----
  const LINK_STORAGE_KEY = 'vault_links';
  const linkLongUrl = $('linkLongUrl');
  const linkResult = $('linkResult');
  const linkShortCode = $('linkShortCode');
  const linkClicks = $('linkClicks');
  const linkList = $('linkList');

  function getStoredLinks() {
    try {
      return JSON.parse(localStorage.getItem(LINK_STORAGE_KEY) || '[]');
    } catch { return []; }
  }
  function saveLinks(list) {
    localStorage.setItem(LINK_STORAGE_KEY, JSON.stringify(list));
  }
  function renderLinkList() {
    if (!linkList) return;
    const list = getStoredLinks();
    linkList.innerHTML = '';
    list.forEach(item => {
      const shortUrl = window.location.href.split('#')[0] + '#L-' + item.id;
      const div = document.createElement('div');
      div.className = 'linkshortener-item';
      div.innerHTML = '<span class="link-long">' + (item.url.length > 50 ? item.url.slice(0, 50) + '…' : item.url) + '</span><span class="link-short">' + shortUrl + '</span><span class="link-clicks">' + (item.clicks || 0) + ' tıklanma</span><button type="button" class="btn btn-ghost btn-del link-del">Sil</button>';
      div.querySelector('.link-del').addEventListener('click', () => {
        const arr = getStoredLinks().filter(l => l.id !== item.id);
        saveLinks(arr);
        renderLinkList();
      });
      linkList.appendChild(div);
    });
  }
  let currentShortId = null;
  if ($('linkShorten')) $('linkShorten').addEventListener('click', () => {
    const url = (linkLongUrl && linkLongUrl.value.trim()) || '';
    if (!url) { showToast('URL girin', 'info'); return; }
    const list = getStoredLinks();
    const id = Math.random().toString(36).slice(2, 10);
    list.unshift({ id, url, clicks: 0 });
    saveLinks(list);
    currentShortId = id;
    const shortUrl = window.location.href.split('#')[0] + '#L-' + id;
    if (linkShortCode) linkShortCode.textContent = shortUrl;
    if (linkClicks) linkClicks.textContent = '0';
    if (linkResult) linkResult.classList.remove('hidden');
    renderLinkList();
    showToast('Kısa link oluşturuldu', 'success');
    if (typeof lucide !== 'undefined') lucide.createIcons();
  });
  if ($('linkCopyShort')) $('linkCopyShort').addEventListener('click', () => {
    const code = linkShortCode && linkShortCode.textContent;
    if (code) navigator.clipboard.writeText(code).then(() => showToast('Kopyalandı', 'success'));
  });
  renderLinkList();

  // ----- System Info -----
  const systemInfoGrid = $('systemInfoGrid');
  async function refreshSystemInfo() {
    if (!systemInfoGrid) return;
    const ua = navigator.userAgent;
    const items = [
      { label: 'Tarayıcı', value: (navigator.userAgentData && navigator.userAgentData.brands ? navigator.userAgentData.brands.map(b => b.brand).join(' ') : null) || (ua.slice(0, 100) + (ua.length > 100 ? '…' : '')) },
      { label: 'Dil', value: navigator.language },
      { label: 'Platform', value: navigator.platform },
      { label: 'Çerez', value: navigator.cookieEnabled ? 'Açık' : 'Kapalı' },
      { label: 'Çevrimiçi', value: navigator.onLine ? 'Evet' : 'Hayır' },
      { label: 'Ekran', value: screen.width + ' × ' + screen.height },
      { label: 'Pencere', value: window.innerWidth + ' × ' + window.innerHeight },
      { label: 'Renk derinliği', value: screen.colorDepth + ' bit' },
      { label: 'Cihaz belleği (tahmini)', value: navigator.deviceMemory ? navigator.deviceMemory + ' GB' : '—' },
      { label: 'Çekirdek sayısı', value: navigator.hardwareConcurrency || '—' },
    ];
    try {
      const ipRes = await fetch('https://api.ipify.org?format=json');
      const ipData = await ipRes.json();
      items.push({ label: 'Genel IP', value: ipData.ip || '—' });
    } catch {
      items.push({ label: 'Genel IP', value: 'Alınamadı' });
    }
    systemInfoGrid.innerHTML = items.map(i => '<div class="systeminfo-item"><span class="systeminfo-label">' + i.label + '</span><span class="systeminfo-value">' + (i.value || '—') + '</span></div>').join('');
  }
  if ($('systemInfoRefresh')) $('systemInfoRefresh').addEventListener('click', () => refreshSystemInfo());
  refreshSystemInfo();

  // ----- QR Generator -----
  const qrInput = $('qrInput');
  const qrSize = $('qrSize');
  const qrPreview = $('qrPreview');
  const qrImage = $('qrImage');
  if ($('qrGenerate')) $('qrGenerate').addEventListener('click', () => {
    const text = (qrInput && qrInput.value.trim()) || '';
    if (!text) { showToast('Metin veya URL girin', 'info'); return; }
    const size = (qrSize && qrSize.value) || 200;
    const url = 'https://api.qrserver.com/v1/create-qr-code/?size=' + size + 'x' + size + '&data=' + encodeURIComponent(text);
    if (qrImage) qrImage.src = url;
    if (qrImage) qrImage.dataset.downloadUrl = url;
    if (qrPreview) qrPreview.classList.remove('hidden');
    if (typeof lucide !== 'undefined') lucide.createIcons();
  });
  if ($('qrDownload')) $('qrDownload').addEventListener('click', () => {
    const img = qrImage;
    if (!img || !img.src) return;
    const a = document.createElement('a');
    a.href = img.src;
    a.download = 'qr-code.png';
    a.click();
    showToast('İndirildi', 'success');
  });

  initTheme();
  showScreen('welcome');
  showAppSection('vault');
  if (typeof lucide !== 'undefined') lucide.createIcons();
})();
