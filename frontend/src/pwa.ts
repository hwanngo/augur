import { registerSW } from 'virtual:pwa-register';
import i18n from './i18n';

/**
 * Register the service worker and surface a prompt-to-update banner.
 * We never auto-reload (skipWaiting:false) — a silent swap mid-investigation
 * could drop an analyst's in-progress state. Imported only from main.tsx so the
 * virtual module never reaches the test graph.
 */
export function setupPWA(): void {
  if (typeof window === 'undefined' || !('serviceWorker' in navigator)) return;
  const updateSW = registerSW({
    onNeedRefresh() {
      showUpdateBanner(() => void updateSW(true));
    },
    onOfflineReady() {
      // App shell cached; live SOC data still requires a network connection.
    },
  });
}

function showUpdateBanner(onReload: () => void): void {
  if (document.getElementById('pwa-update-banner')) return;
  const t = (k: string) => i18n.t(`common.${k}`);

  const bar = document.createElement('div');
  bar.id = 'pwa-update-banner';
  bar.setAttribute('role', 'status');
  bar.style.cssText =
    'position:fixed;left:50%;bottom:20px;transform:translateX(-50%);z-index:1000;' +
    'display:flex;align-items:center;gap:12px;padding:10px 14px;border-radius:10px;' +
    'font:500 13px ui-sans-serif,system-ui,sans-serif;background:#161b22;color:#e6edf3;' +
    'border:1px solid #30363d;box-shadow:0 8px 24px rgba(0,0,0,.45)';

  const msg = document.createElement('span');
  msg.textContent = t('updateAvailable');

  const reload = document.createElement('button');
  reload.textContent = t('reload');
  reload.style.cssText =
    'cursor:pointer;padding:5px 12px;border-radius:8px;border:0;background:#3fb950;color:#0d1117;font-weight:600';
  reload.onclick = onReload;

  const later = document.createElement('button');
  later.textContent = t('later');
  later.style.cssText =
    'cursor:pointer;padding:5px 10px;border-radius:8px;border:1px solid #30363d;background:transparent;color:#8b949e';
  later.onclick = () => bar.remove();

  bar.append(msg, reload, later);
  document.body.appendChild(bar);
}
