'use strict';

(() => {
  const STORAGE_KEY = 'zbproxy-theme';
  const root = document.documentElement;
  const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function readStored() {
    try {
      const value = window.localStorage.getItem(STORAGE_KEY);
      return value === 'dark' || value === 'light' ? value : null;
    } catch {
      return null;
    }
  }

  function resolveInitial() {
    return readStored() || (media && media.matches ? 'dark' : 'light');
  }

  function syncControls(theme) {
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
      const active = button.dataset.themeChoice === theme;
      button.setAttribute('aria-pressed', String(active));
    });
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', theme);
  }

  function apply(theme, persist = false) {
    const next = theme === 'dark' ? 'dark' : 'light';
    root.dataset.theme = next;
    if (persist) {
      try { window.localStorage.setItem(STORAGE_KEY, next); } catch {}
    }
    syncControls(next);
    document.dispatchEvent(new CustomEvent('zbproxy-theme-change', { detail: next }));
    return next;
  }

  const initial = apply(resolveInitial(), false);

  function bindControls() {
    syncControls(root.dataset.theme || initial);
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
      button.addEventListener('click', () => {
        apply(button.dataset.themeChoice, true);
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindControls, { once: true });
  } else {
    bindControls();
  }

  window.addEventListener('storage', event => {
    if (event.key === STORAGE_KEY && (event.newValue === 'dark' || event.newValue === 'light')) {
      apply(event.newValue, false);
    }
  });

  if (media && typeof media.addEventListener === 'function') {
    media.addEventListener('change', event => {
      if (!readStored()) {
        apply(event.matches ? 'dark' : 'light', false);
      }
    });
  }

  window.ZBTheme = {
    get: () => root.dataset.theme || initial,
    set: theme => apply(theme, true),
    toggle: () => apply(root.dataset.theme === 'dark' ? 'light' : 'dark', true)
  };
})();
