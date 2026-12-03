'use strict';
let networkState, networkView = 'outbounds', savingNetwork = false, testingAll = false;
const runningProbes = new Set(), probeResults = new Map();
const clone = value => JSON.parse(JSON.stringify(value));
const routePlayers = item => item.Players?.length ? item.Players : item.Kind === 'name' && item.Value ? [item.Value] : [];
const routeLabel = item => item.Kind === 'uuid' ? item.Value : routePlayers(item).join('、');
const icon = name => { const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.classList.add('icon'); svg.setAttribute('aria-hidden', 'true'); const use = document.createElementNS(svg.namespaceURI, 'use'); use.setAttribute('href', `/icons.svg#${name}`); svg.append(use); return svg; };
function action(name, title, callback, danger = false) { const b = document.createElement('button'); b.type = 'button'; b.className = `icon-button${danger ? ' danger' : ''}`; b.title = title; b.setAttribute('aria-label', title); b.append(icon(name)); b.addEventListener('click', callback); return b; }
function cell(text, className = '') { const td = document.createElement('td'); td.textContent = text; td.className = className; return td; }
function hostPort(address, port) { return `${address.includes(':') ? `[${address}]` : address}:${port}`; }
function splitAddress(value) { const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(value || ''); return match ? [match[1] || match[2], match[3]] : ['', '']; }
function parseProxyLine(raw) {
  let text = (raw || '').trim();
  if (!text) return null;
  let type = '', hasScheme = false;
  const scheme = /^(socks5|socks4a|socks4|socks|http|https):\/\/(.+)$/i.exec(text);
  if (scheme) {
    hasScheme = true;
    const proto = scheme[1].toLowerCase();
    type = proto === 'socks' ? 'socks5' : proto === 'https' ? 'http' : proto;
    text = scheme[2].replace(/\/.*$/, '');
  }
  const decodePart = value => { if (!hasScheme) return value; try { return decodeURIComponent(value); } catch { return value; } };
  const validPort = value => /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 65535;
  const parseHostPort = input => {
    const match = /^(?:\[([^\]]+)\]|([^:\s]+)):(\d+)$/.exec(input.trim());
    if (!match || !validPort(match[3])) return null;
    const host = (match[1] || match[2]).trim();
    return host ? {host, port: Number(match[3])} : null;
  };
  const at = text.lastIndexOf('@');
  if (at >= 0) {
    const hp = parseHostPort(text.slice(at + 1));
    if (!hp) return {error: '代理地址或端口无效（端口需为 1–65535）'};
    const creds = text.slice(0, at), colon = creds.indexOf(':');
    const username = decodePart(colon < 0 ? creds : creds.slice(0, colon));
    const password = colon < 0 ? '' : decodePart(creds.slice(colon + 1));
    return {type, host: hp.host, port: hp.port, username, password};
  }
  const normalized = text.includes(':') ? text : text.replace(/：/g, ':');
  if (normalized.startsWith('[')) {
    const match = /^\[([^\]]+)\]:(\d+)(?::(.*))?$/.exec(normalized);
    if (!match || !validPort(match[2])) return {error: 'IPv6 代理格式无效，示例：[2001:db8::1]:5775:用户名:密码'};
    if (match[3] === undefined) return {type, host: match[1].trim(), port: Number(match[2]), username: '', password: ''};
    const sep = match[3].indexOf(':');
    if (sep < 0) return {error: '格式不完整：需要 IP:端口 或 IP:端口:用户名:密码'};
    return {type, host: match[1].trim(), port: Number(match[2]), username: match[3].slice(0, sep), password: match[3].slice(sep + 1)};
  }
  const first = normalized.indexOf(':');
  if (first < 0) return {error: '请使用 IP:端口:用户名:密码 格式（例如 82.108.66.136:5775:user:pass）'};
  const host = normalized.slice(0, first).trim(), rest = normalized.slice(first + 1);
  if (!host || /\s/.test(host)) return {error: '代理地址格式无效'};
  const second = rest.indexOf(':');
  if (second < 0) {
    const portStr = rest.trim();
    if (!validPort(portStr)) return {error: '代理端口无效（需为 1–65535）'};
    return {type, host, port: Number(portStr), username: '', password: ''};
  }
  const portStr = rest.slice(0, second).trim();
  if (!validPort(portStr)) return {error: '代理端口无效（需为 1–65535）'};
  const auth = rest.slice(second + 1), third = auth.indexOf(':');
  if (third < 0) return {error: '格式不完整：需要 IP:端口 或 IP:端口:用户名:密码'};
  return {type, host, port: Number(portStr), username: auth.slice(0, third), password: auth.slice(third + 1)};
}
function escapeRegex(value) { return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
function generateBatchOutboundNames(prefixRaw, parsedItems, existingNames) {
  const taken = new Set(existingNames);
  taken.add('RESET');
  taken.add('REJECT');
  const prefix = (prefixRaw || '').trim();
  const names = [];
  if (prefix) {
    const trailing = /^(.*?)(\d+)$/.exec(prefix);
    let base = prefix, nextNum = 1, pad = 2;
    if (trailing) {
      base = trailing[1];
      nextNum = Number(trailing[2]);
      pad = Math.max(trailing[2].length, 2);
    } else {
      const matcher = new RegExp(`^${escapeRegex(prefix)}(\\d+)$`);
      let maxNum = 0;
      for (const name of existingNames) {
        const m = matcher.exec(name);
        if (m) {
          const n = Number(m[1]);
          if (n > maxNum) maxNum = n;
          if (m[1].length > pad) pad = m[1].length;
        }
      }
      nextNum = maxNum + 1;
    }
    for (let i = 0; i < parsedItems.length; i++) {
      let candidate;
      do {
        const suffix = String(nextNum++).padStart(pad, '0');
        candidate = `${base.slice(0, Math.max(1, 128 - suffix.length))}${suffix}`;
      } while (taken.has(candidate));
      taken.add(candidate);
      names.push(candidate);
    }
    return names;
  }
  for (const parsed of parsedItems) {
    const base = hostPort(parsed.host, parsed.port).slice(0, 120);
    let candidate = base, n = 2;
    while (taken.has(candidate)) {
      candidate = `${base}-${n++}`;
    }
    taken.add(candidate);
    names.push(candidate);
  }
  return names;
}
const proxyName = value => ({'':'直连', direct:'直连', socks:'SOCKS5', socks5:'SOCKS5', socks4:'SOCKS4', socks4a:'SOCKS4a', http:'HTTP CONNECT'})[value || ''] || value;
function setView(view) {
  networkView = view;
  document.querySelectorAll('[data-view]').forEach(b => { if (b.dataset.view === view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
  $('whitelist-panel').hidden = !['players','whitelist'].includes(view); $('network-panel').hidden = ['players','whitelist','monitor'].includes(view); $('monitor-panel').hidden = view !== 'monitor';
  if (['players','whitelist'].includes(view)) showPlayerView(view); else if (view !== 'monitor') renderNetwork();
  document.dispatchEvent(new CustomEvent('network-view-changed', {detail:view}));
}
async function loadNetwork() {
  $('network-load-error').hidden = true;
  try { const next = await api('/api/network'); if (networkState && networkState.revision !== next.revision) { probeResults.clear(); renderProbes(); } networkState = next; renderNetwork(); }
  catch (error) { $('network-load-error').textContent = error.message; $('network-load-error').hidden = false; $('network-summary').textContent = '读取失败'; }
}
function renderNetwork() {
  const labels = {outbounds:['出口线路','添加出口'], services:['入口端口','添加入口'], routes:['玩家分流','添加规则']};
  if (networkState) {
    $('outbound-count').textContent = networkState.outbounds.length;
    $('revision-label').textContent = `配置版本 ${networkState.revision}`;
  }
  if (['players','whitelist','monitor'].includes(networkView)) return;
  $('network-title').textContent = labels[networkView][0]; $('network-add-label').textContent = labels[networkView][1];
  $('probe-all').hidden = $('probe-mode-label').hidden = networkView !== 'outbounds';
  $('random-bind').hidden = networkView !== 'routes';
  $('network-add').disabled = !networkState || savingNetwork; $('probe-all').disabled = !networkState || testingAll; $('random-bind').disabled = !networkState || savingNetwork;
  if (!networkState) return;
  const heads = {outbounds:['名称','目标服务器','代理','认证','最近测试','操作'], services:['名称','监听地址','默认出口','传输','操作'], routes:['玩家','匹配方式','入口','指定出口','状态','操作']};
  const tr = document.createElement('tr'); for (const h of heads[networkView]) { const th = document.createElement('th'); th.textContent = h; tr.append(th); } $('network-head').replaceChildren(tr);
  const items = networkView === 'routes' ? networkState.player_routes : networkState[networkView];
  const fragment = document.createDocumentFragment();
  items.forEach((item, index) => {
    const row = document.createElement('tr');
    if (networkView === 'outbounds') {
      const p = item.ProxyOptions || {}, result = probeResults.get(item.Name);
      row.append(cell(item.Name, 'strong'), cell(hostPort(item.TargetAddress || '', item.TargetPort), 'mono'), cell(`${proxyName(p.Type)}${p.Address ? ` · ${p.Address}` : ''}`), cell(p.Username || '无'), cell(runningProbes.has(item.Name) ? '测试中…' : result ? result.AverageLabel : '未测试'));
    } else if (networkView === 'services') row.append(cell(item.Name, 'strong'), cell(hostPort(item.Bind || '0.0.0.0', item.Listen), 'mono'), cell(item.DefaultOutbound || '沿用原有路由'), cell(item.Encryption?.Enabled ? 'Trojan / TLS' : 'TCP'));
    else row.append(cell(routeLabel(item), item.Kind === 'uuid' ? 'mono uuid' : 'strong'), cell(item.Kind === 'uuid' ? 'UUID' : '玩家名'), cell(item.Service || '全部入口'), cell(item.Outbound), cell(item.Enabled ? '已启用' : '已停用', item.Enabled ? 'success-text' : 'muted'));
    const actions = document.createElement('td'); actions.className = 'row-actions';
    if (networkView === 'outbounds') { const b = action('activity', `测试 ${item.Name}`, () => probe(item.Name)); b.disabled = runningProbes.has(item.Name); actions.append(b); }
    const edit = action('pencil', `编辑 ${item.Name || routeLabel(item)}`, () => openEditor(networkView, index)); edit.disabled = savingNetwork;
    const remove = action('trash', `删除 ${item.Name || routeLabel(item)}`, () => removeNetworkItem(networkView, index), true); remove.disabled = savingNetwork;
    actions.append(edit, remove); row.append(actions); [...row.children].forEach((td, i) => { td.dataset.label = heads[networkView][i]; }); fragment.append(row);
  });
  if (!items.length) { const row = document.createElement('tr'); const td = cell(`暂无${labels[networkView][0]}`, 'empty'); td.colSpan = heads[networkView].length; row.append(td); fragment.append(row); }
  $('network-rows').replaceChildren(fragment); $('network-summary').textContent = `共 ${items.length} ${networkView === 'routes' ? '条规则' : '个' + (networkView === 'services' ? '入口' : '出口')}`;
}
async function saveNetwork(next, successMessage = '配置已保存并生效。') {
  if (savingNetwork) throw new Error('配置正在保存，请稍候');
  savingNetwork = true; renderNetwork();
  try { networkState = await api('/api/network', 'PUT', next); probeResults.clear(); renderProbes(); notice(successMessage); renderNetwork(); }
  finally { savingNetwork = false; renderNetwork(); }
}
async function removeNetworkItem(kind, index) {
  const key = kind === 'routes' ? 'player_routes' : kind, item = networkState[key][index];
  if (!await confirmAction('删除配置', `确定删除 ${item.Name || routeLabel(item)}？`, '删除')) return;
  const next = clone(networkState); next[key].splice(index, 1);
  try { await saveNetwork(next); } catch (error) { notice(error.message, true); }
}
function field(parent, label, id, type = 'text', value = '', options = {}) {
  const wrap = document.createElement('div'); wrap.className = 'form-field';
  const title = document.createElement('label'); title.htmlFor = id; title.textContent = label;
  const input = document.createElement(type === 'select' ? 'select' : type === 'textarea' ? 'textarea' : 'input'); input.id = id; input.name = id;
  if (input.tagName === 'INPUT') input.type = type;
  if (type === 'select') for (const [v, text] of options.choices || []) { const option = document.createElement('option'); option.value = v; option.textContent = text; input.append(option); }
  if (type === 'checkbox') { input.checked = !!value; wrap.classList.add('check-field'); } else input.value = value ?? '';
  for (const key of ['required','min','max','maxlength','placeholder','autocomplete','pattern']) if (options[key] !== undefined) input.setAttribute(key, options[key]);
  if (type === 'checkbox') wrap.append(input, title); else wrap.append(title, input);
  parent.append(wrap); return input;
}
function group(parent, title) { const section = document.createElement('fieldset'); const legend = document.createElement('legend'); legend.textContent = title; section.append(legend); parent.append(section); return section; }
async function openEditor(kind, index = -1) {
  if (!networkState || savingNetwork) return;
  let routePicker;
  if (kind === 'routes') {
    try { const fresh = await api('/api/network'); const changed = fresh.revision !== networkState.revision; networkState = fresh; renderNetwork(); if (changed && index >= 0) { notice('配置已变化，请重新选择要编辑的规则。'); return; } } catch (error) { notice(error.message, true); return; }
  }
  const key = kind === 'routes' ? 'player_routes' : kind, original = index < 0 ? null : networkState[key][index];
  $('editor-title').textContent = `${original ? '编辑' : '添加'}${kind === 'outbounds' ? '出口' : kind === 'services' ? '入口' : '分流规则'}`;
  $('editor-save-label').textContent = '保存并生效';
  $('editor-save').disabled = false;
  const parent = $('editor-fields'); parent.replaceChildren(); $('editor-error').hidden = true;
  const newestOutbounds = [...networkState.outbounds].reverse();
  const choices = newestOutbounds.map(out => [out.Name, out.Name]).concat([['RESET','拒绝连接 (RESET)'],['REJECT','拒绝连接 (REJECT)']]);
  let batchOutbounds = null;
  if (kind === 'outbounds') {
    const item = original || {TargetAddress:'mc.hypixel.net', TargetPort:25565}, p = item.ProxyOptions || {};
    const defaultProxyType = original ? (p.Type || 'direct') : 'socks5';
    const nameInput = field(parent, '出口名称', 'f-name', 'text', item.Name, {required:true, maxlength:128});
    const nameLabel = nameInput.previousElementSibling;
    nameInput.readOnly = !!original;
    const target = group(parent, '目标服务器'); field(target, '服务器地址', 'f-target', 'text', item.TargetAddress, {required:true}); field(target, '端口', 'f-port', 'number', item.TargetPort, {required:true,min:1,max:65535});
    const proxyType = field(parent, '连接方式', 'f-proxy-type', 'select', defaultProxyType, {choices:[['socks5','SOCKS5'],['direct','直连'],['http','HTTP CONNECT'],['socks4','SOCKS4'],['socks4a','SOCKS4a']].concat(p.Type === 'socks' ? [['socks','SOCKS5（原配置）']] : [])});
    const proxy = group(parent, '上游代理'), [host, port] = splitAddress(p.Address);
    const quickWrap = document.createElement('div'); quickWrap.className = 'form-field proxy-quick-wrap';
    const quickLabel = document.createElement('label'); quickLabel.htmlFor = 'f-proxy-quick';
    quickLabel.textContent = original ? '单行快捷导入（自动识别）' : '快捷粘贴导入（支持单行或多行批量添加）';
    const quickInput = document.createElement(original ? 'input' : 'textarea');
    quickInput.id = 'f-proxy-quick';
    if (original) {
      quickInput.type = 'text';
      quickInput.placeholder = '粘贴 82.108.66.136:5775:用户名:密码，自动拆分填入下方';
    } else {
      quickInput.rows = 3;
      quickInput.placeholder = '支持一次粘贴多行，每行创建一个出口：\n82.108.66.136:5775:用户名:密码\n136.0.118.193:6565:用户名:密码';
    }
    quickInput.autocomplete = 'off'; quickInput.spellcheck = false;
    const defaultHint = original
      ? '支持 IP:端口:用户名:密码、IP:端口 或 socks5:// 链接，也可直接粘贴到代理地址框'
      : '单行自动填入下方；多行自动进入批量模式（出口名称可填前缀自动续编，或留空按 IP:端口 命名）';
    const quickStatus = document.createElement('div'); quickStatus.id = 'f-proxy-quick-status'; quickStatus.className = 'proxy-quick-status'; quickStatus.setAttribute('role', 'status'); quickStatus.setAttribute('aria-live', 'polite'); quickStatus.textContent = defaultHint;
    const batchPreview = document.createElement('div'); batchPreview.id = 'f-proxy-batch-preview'; batchPreview.className = 'proxy-batch-preview'; batchPreview.hidden = true;
    quickWrap.append(quickLabel, quickInput, quickStatus, batchPreview); proxy.append(quickWrap);
    const hostInput = field(proxy, '代理地址', 'f-proxy-host', 'text', host, {placeholder:'例如 82.108.66.136'});
    const portInput = field(proxy, '代理端口', 'f-proxy-port', 'number', port, {min:1,max:65535,placeholder:'5775'});
    const authRow = document.createElement('div'); authRow.className = 'form-row-even';
    const userInput = field(authRow, '用户名', 'f-user', 'text', p.Username, {autocomplete:'off'});
    const hasSavedPassword = !!(original && networkState.proxy_passwords?.[item.Name]);
    const passInput = field(authRow, hasSavedPassword ? '密码（已设置，留空保留）' : '密码', 'f-password', 'password', '', {autocomplete:'new-password'});
    proxy.append(authRow);
    field(proxy, '网络', 'f-network', 'select', p.Network || 'tcp', {choices:[['tcp','自动'],['tcp4','IPv4'],['tcp6','IPv6']]});
    const clearPass = field(proxy, '清除已保存密码', 'f-clear-password', 'checkbox', false);
    if (!hasSavedPassword) clearPass.closest('.form-field').hidden = true;
    const singleProxyNodes = [hostInput.closest('.form-field'), portInput.closest('.form-field'), authRow];
    const existingNames = networkState.outbounds.map(out => out.Name);
    const update = () => {
      const isDirect = proxyType.value === 'direct';
      proxy.hidden = isDirect;
      const inBatch = !original && !isDirect && batchOutbounds !== null;
      singleProxyNodes.forEach(node => { node.hidden = inBatch; });
      hostInput.required = portInput.required = !isDirect && !inBatch;
      nameInput.required = !inBatch;
      if (!original) {
        nameLabel.textContent = inBatch ? '出口名称前缀（可选，留空按 IP:端口 自动命名）' : '出口名称';
        nameInput.placeholder = inBatch ? '例如 静态机房代理 或 20261203原生ip-01（自动续编）' : '';
      }
      if (inBatch) {
        const hasErrors = batchOutbounds.errors.length > 0;
        $('editor-save-label').textContent = hasErrors ? '请修正格式错误的行' : `批量添加 ${batchOutbounds.items.length} 个出口`;
        $('editor-save').disabled = hasErrors || !batchOutbounds.items.length;
      } else {
        $('editor-save-label').textContent = '保存并生效';
        $('editor-save').disabled = false;
      }
    };
    const renderBatchPreview = () => {
      if (!batchOutbounds || proxyType.value === 'direct') {
        batchPreview.hidden = true;
        batchPreview.replaceChildren();
        return;
      }
      batchPreview.hidden = false;
      batchPreview.replaceChildren();
      if (batchOutbounds.errors.length) {
        quickStatus.className = 'proxy-quick-status is-error';
        quickStatus.textContent = `发现 ${batchOutbounds.errors.length} 行格式有误，修正后即可批量添加（已识别 ${batchOutbounds.items.length} 条有效代理）`;
        for (const err of batchOutbounds.errors.slice(0, 8)) {
          const row = document.createElement('div');
          row.className = 'proxy-batch-row is-error';
          row.textContent = `第 ${err.lineNo} 行：${err.error}`;
          batchPreview.append(row);
        }
        if (batchOutbounds.errors.length > 8) {
          const more = document.createElement('div');
          more.className = 'proxy-batch-row is-error';
          more.textContent = `… 另有 ${batchOutbounds.errors.length - 8} 行格式错误`;
          batchPreview.append(more);
        }
        return;
      }
      const names = generateBatchOutboundNames(nameInput.value, batchOutbounds.items, existingNames);
      batchOutbounds.names = names;
      quickStatus.className = 'proxy-quick-status is-ok';
      quickStatus.textContent = `✓ 已识别 ${batchOutbounds.items.length} 条代理，将一次性创建 ${batchOutbounds.items.length} 个出口`;
      const showCount = Math.min(batchOutbounds.items.length, 20);
      for (let i = 0; i < showCount; i++) {
        const parsed = batchOutbounds.items[i];
        const row = document.createElement('div');
        row.className = 'proxy-batch-row';
        const badge = document.createElement('span'); badge.className = 'proxy-batch-name'; badge.textContent = names[i];
        const detail = document.createElement('span'); detail.className = 'proxy-batch-detail';
        const proto = proxyName(parsed.type || proxyType.value);
        detail.textContent = `${proto} · ${hostPort(parsed.host, parsed.port)}${parsed.username ? ` · ${parsed.username}` : ''}`;
        row.append(badge, detail);
        batchPreview.append(row);
      }
      if (batchOutbounds.items.length > showCount) {
        const more = document.createElement('div');
        more.className = 'proxy-batch-row is-muted';
        more.textContent = `… 共 ${batchOutbounds.items.length} 个出口（末尾：${names[names.length - 1]}）`;
        batchPreview.append(more);
      }
    };
    const flashFilled = inputs => inputs.forEach(el => { el.classList.remove('autofilled'); void el.offsetWidth; el.classList.add('autofilled'); });
    const applyProxyInput = (raw, fromHost = false) => {
      const rawLines = (raw || '').split(/\r?\n/);
      const nonEmpty = [];
      rawLines.forEach((line, i) => { const trimmed = line.trim(); if (trimmed) nonEmpty.push({lineNo: i + 1, text: trimmed}); });
      if (!nonEmpty.length) {
        batchOutbounds = null;
        quickStatus.className = 'proxy-quick-status';
        quickStatus.textContent = defaultHint;
        renderBatchPreview();
        update();
        return false;
      }
      if (!original && nonEmpty.length > 1) {
        const items = [], errors = [];
        for (const entry of nonEmpty) {
          const parsed = parseProxyLine(entry.text);
          if (!parsed || parsed.error) errors.push({lineNo: entry.lineNo, error: parsed?.error || '格式无效'});
          else items.push(parsed);
        }
        batchOutbounds = {items, errors, names: []};
        if (proxyType.value === 'direct') proxyType.value = 'socks5';
        renderBatchPreview();
        update();
        return errors.length === 0;
      }
      batchOutbounds = null;
      renderBatchPreview();
      const parsed = parseProxyLine(nonEmpty[0].text);
      if (!parsed || parsed.error) {
        update();
        if (!fromHost) {
          quickStatus.className = 'proxy-quick-status is-error';
          quickStatus.textContent = parsed?.error || '无法识别格式，请使用 IP:端口:用户名:密码';
        }
        return false;
      }
      if (parsed.type) proxyType.value = parsed.type;
      else if (proxyType.value === 'direct') proxyType.value = 'socks5';
      update();
      hostInput.value = parsed.host;
      portInput.value = String(parsed.port);
      userInput.value = parsed.username;
      passInput.value = parsed.password;
      if (parsed.password) clearPass.checked = false;
      const filled = [hostInput, portInput];
      if (parsed.username) filled.push(userInput);
      if (parsed.password) filled.push(passInput);
      flashFilled(filled);
      const authSummary = parsed.username || parsed.password
        ? ` · 用户名 ${parsed.username || '空'} · 密码已填入（${parsed.password.length} 位）`
        : '（无认证信息）';
      quickStatus.className = 'proxy-quick-status is-ok';
      quickStatus.textContent = `✓ 已自动填入 ${hostPort(parsed.host, parsed.port)}${authSummary}`;
      return true;
    };
    quickInput.addEventListener('input', () => applyProxyInput(quickInput.value, false));
    nameInput.addEventListener('input', () => { if (batchOutbounds) renderBatchPreview(); });
    if (original) {
      quickInput.addEventListener('paste', event => {
        const pasted = event.clipboardData?.getData('text') || '';
        if (!pasted.trim()) return;
        event.preventDefault();
        const firstLine = pasted.trim().split(/\r?\n/)[0].trim();
        quickInput.value = firstLine;
        applyProxyInput(firstLine, false);
      });
    }
    hostInput.addEventListener('paste', event => {
      const rawPasted = event.clipboardData?.getData('text') || '';
      const lines = rawPasted.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      if (!lines.length) return;
      if (!original && lines.length > 1) {
        event.preventDefault();
        quickInput.value = lines.join('\n');
        applyProxyInput(quickInput.value, true);
        return;
      }
      const firstLine = lines[0];
      if (!firstLine.includes(':') && !firstLine.includes('：') && !firstLine.includes('@')) return;
      const parsed = parseProxyLine(firstLine);
      if (parsed && !parsed.error) {
        event.preventDefault();
        quickInput.value = firstLine;
        applyProxyInput(firstLine, true);
      }
    });
    proxyType.addEventListener('change', () => { update(); renderBatchPreview(); });
    update();
    const mc = group(parent, 'Minecraft'); field(mc, 'MOTD 描述', 'f-motd', 'text', item.Minecraft?.MotdDescription || ''); field(mc, '握手服务器名', 'f-rewrite', 'text', item.Minecraft?.RewrittenHostname || '', {placeholder:'默认使用目标服务器地址'});
  } else if (kind === 'services') {
    const item = original || {Bind:'0.0.0.0',Listen:25565}, enc = item.Encryption || {};
    field(parent, '入口名称', 'f-name', 'text', item.Name, {required:true,maxlength:128}); $('f-name').readOnly = !!original;
    const listen = group(parent, '监听'); field(listen, '监听 IP', 'f-bind', 'text', item.Bind || '0.0.0.0', {required:true}); field(listen, '端口', 'f-port', 'number', item.Listen, {required:true,min:1,max:65535});
    field(parent, '默认出口', 'f-default', 'select', original ? (item.DefaultOutbound || '') : choices[0]?.[0], {choices:[['','沿用原有路由'],...choices]});
    const encrypted = field(parent, '启用 Trojan / TLS', 'f-encrypted', 'checkbox', enc.Enabled);
    const tls = group(parent, 'TLS 配置'); field(tls, '证书文件', 'f-cert', 'text', enc.CertFile); field(tls, '私钥文件', 'f-key', 'text', enc.KeyFile); field(tls, networkState.encryption_passwords?.[item.Name] ? '连接密码（已设置，留空保留）' : '连接密码', 'f-tls-password', 'password', '', {autocomplete:'new-password'});
    const update = () => { tls.hidden = !encrypted.checked; $('f-cert').required = $('f-key').required = encrypted.checked; }; encrypted.addEventListener('change', update); update();
  } else {
    const item = original || {Enabled:true,Kind:'name',Service:''};
    if (item.Kind === 'uuid') {
      field(parent, 'UUID（旧规则）', 'f-value', 'text', item.Value, {required:true,autocomplete:'off'});
    } else {
      const label = document.createElement('h2'); label.textContent = '选择玩家'; parent.append(label);
      const hint = document.createElement('p'); hint.className = 'field-help'; hint.textContent = '可选玩家按最近收录优先排列，已分配玩家排在最后。同一玩家只能加入一条分流规则。'; parent.append(hint);
      const assigned = new Map();
      networkState.player_routes.forEach((rule, i) => { if (i !== index) for (const name of routePlayers(rule)) assigned.set(name.toLowerCase(), `已分配：${rule.Outbound}${rule.Enabled ? '' : '（停用）'}`); });
      const picker = document.createElement('div'); parent.append(picker);
      routePicker = createPlayerPicker(picker, {selected:routePlayers(item),assigned,prioritize:'route',excludeRoute:index});
    }
    const usedByOutbound = new Map();
    networkState.player_routes.forEach((rule, i) => {
      if (i === index) return;
      const count = rule.Kind === 'uuid' ? 1 : routePlayers(rule).length;
      usedByOutbound.set(rule.Outbound, (usedByOutbound.get(rule.Outbound) || 0) + count);
    });
    const routeOutboundChoices = newestOutbounds.map(out => {
      const used = usedByOutbound.get(out.Name) || 0;
      return [out.Name, used ? `${out.Name}（已绑 ${used} 人）` : out.Name];
    }).concat([['RESET','拒绝连接 (RESET)'],['REJECT','拒绝连接 (REJECT)']]);
    const preferredOutbound = original ? item.Outbound : (newestOutbounds.find(out => !usedByOutbound.has(out.Name))?.Name || choices[0]?.[0]);
    field(parent, '入口', 'f-service', 'select', item.Service, {choices:[['','全部入口'],...networkState.services.map(inbound => [inbound.Name,`${inbound.Name} · ${inbound.Listen}`])]});
    field(parent, '指定出口', 'f-outbound', 'select', preferredOutbound, {choices:routeOutboundChoices,required:true}); field(parent, '启用规则', 'f-enabled', 'checkbox', item.Enabled);
  }
  $('editor-form').onsubmit = async event => {
    event.preventDefault(); if (savingNetwork) return;
    const next = clone(networkState), value = id => $(id).value.trim();
    let item = original ? clone(original) : {};
    let successMessage = '配置已保存并生效。';
    if (kind === 'outbounds' && !original && value('f-proxy-type') !== 'direct' && batchOutbounds !== null) {
      if (batchOutbounds.errors.length || !batchOutbounds.items.length) {
        $('editor-error').textContent = '请先修正格式错误的代理行。';
        $('editor-error').hidden = false;
        return;
      }
      const names = generateBatchOutboundNames(value('f-name'), batchOutbounds.items, next.outbounds.map(out => out.Name));
      const targetAddress = value('f-target'), targetPort = Number(value('f-port'));
      const baseType = value('f-proxy-type'), network = value('f-network');
      const mcConfig = {OnlineCount:{Max:20,Online:-1,EnableMaxLimit:false}, MotdDescription:value('f-motd'), EnableHostnameRewrite:true, RewrittenHostname:value('f-rewrite')};
      batchOutbounds.items.forEach((parsed, i) => {
        next.outbounds.push({
          Name: names[i],
          TargetAddress: targetAddress,
          TargetPort: targetPort,
          ProxyOptions: {
            Type: parsed.type || baseType,
            Network: network,
            Address: hostPort(parsed.host, parsed.port),
            Username: parsed.username,
            Password: parsed.password
          },
          Minecraft: clone(mcConfig)
        });
      });
      const previewNames = names.length <= 3 ? names.join('、') : `${names[0]} … ${names[names.length - 1]}`;
      successMessage = `已批量添加 ${names.length} 个出口（${previewNames}），配置已生效。`;
    } else if (kind === 'outbounds') {
      item.Name = value('f-name'); item.TargetAddress = value('f-target'); item.TargetPort = Number(value('f-port'));
      item.ProxyOptions = {Type:value('f-proxy-type'), Network:value('f-network'), Address: value('f-proxy-type') === 'direct' ? '' : hostPort(value('f-proxy-host'),value('f-proxy-port')), Username:value('f-proxy-type') === 'direct' ? '' : value('f-user'), Password:$('f-password').value};
      if ($('f-clear-password').checked) next.clear_proxy_passwords = [item.Name];
      item.Minecraft = {...(item.Minecraft || {OnlineCount:{Max:20,Online:-1,EnableMaxLimit:false}}), MotdDescription:value('f-motd'), EnableHostnameRewrite:true, RewrittenHostname:value('f-rewrite')};
      if (index < 0) next[key].push(item); else next[key][index] = item;
    } else if (kind === 'services') {
      item.Name = value('f-name'); item.Bind = value('f-bind'); item.Listen = Number(value('f-port')); item.DefaultOutbound = value('f-default');
      if (original?.Encryption || $('f-encrypted').checked || value('f-cert') || value('f-key') || $('f-tls-password').value) item.Encryption = {Enabled:$('f-encrypted').checked,CertFile:value('f-cert'),KeyFile:value('f-key'),Password:$('f-tls-password').value};
      if (index < 0) next[key].push(item); else next[key][index] = item;
    } else {
      const players = routePicker?.values();
      if (players && !players.length) { $('editor-error').textContent = '请至少选择一位已收录玩家。'; $('editor-error').hidden = false; return; }
      item = {Kind:players ? 'name' : 'uuid', ...(players ? {Players:players} : {Value:value('f-value')}), Service:value('f-service'),Outbound:value('f-outbound'),Enabled:$('f-enabled').checked};
      if (index < 0) next[key].push(item); else next[key][index] = item;
    }
    $('editor-save').disabled = true; $('editor-cancel').disabled = $('editor-close').disabled = true; $('editor-error').hidden = true;
    try { await saveNetwork(next, successMessage); $('editor-dialog').close(); }
    catch (error) { $('editor-error').textContent = error.message; $('editor-error').hidden = false; }
    finally { $('editor-save').disabled = $('editor-cancel').disabled = $('editor-close').disabled = false; }
  };
  $('editor-dialog').showModal();
}
function renderProbes() {
  $('probe-results').hidden = probeResults.size === 0; const fragment = document.createDocumentFragment();
  for (const result of probeResults.values()) {
    const row = document.createElement('tr');
    row.append(cell(result.name), cell(result.mode === 'tcp' ? 'TCP' : 'Minecraft Ping'), cell(`${result.successful} / ${result.samples.length}`, result.successful ? 'success-text' : 'danger-text'), cell(result.AverageLabel), cell(result.samples.map(s => s.error || `${(result.mode === 'tcp' ? s.connect_ms : s.ping_ms).toFixed(1)} ms`).join(' · '), 'probe-detail'), cell(new Date(result.tested_at).toLocaleTimeString())); fragment.append(row);
  }
  $('probe-rows').replaceChildren(fragment);
}
async function probe(name, mode = $('probe-mode').value) {
  if (runningProbes.has(name)) return;
  const revision = networkState.revision;
  runningProbes.add(name); renderNetwork(); $('network-status').textContent = `正在测试 ${name}…`;
  try { const result = await api('/api/probe','POST',{name,mode}); if (networkState.revision !== revision) { notice('测试期间配置已变化，请重新测试。'); return; } result.AverageLabel = result.average_ms == null ? '失败' : `${result.average_ms.toFixed(1)} ms`; probeResults.set(name,result); renderProbes(); }
  catch (error) { notice(`${name}：${error.message}`,true); }
  finally { runningProbes.delete(name); $('network-status').textContent = runningProbes.size ? '线路测试中…' : '测试完成'; renderNetwork(); }
}
async function openRandomBindDialog() {
  if (!networkState || savingNetwork) return;
  let preview;
  try {
    const [fresh, data] = await Promise.all([api('/api/network'), api('/api/routes/random-bind')]);
    networkState = fresh;
    renderNetwork();
    preview = data;
  } catch (error) {
    notice(error.message, true);
    return;
  }
  $('editor-title').textContent = '随机一对一绑定';
  const parent = $('editor-fields'); parent.replaceChildren(); $('editor-error').hidden = true;

  const intro = document.createElement('p');
  intro.className = 'field-help';
  intro.textContent = '将尚未绑定分流的已收录玩家，随机一对一分配给未被任何规则使用的空闲出口（一个出口绑定一位玩家）。';
  parent.append(intro);

  const summary = document.createElement('dl');
  summary.className = 'random-summary';
  const makeStat = (label, value) => {
    const box = document.createElement('div'), dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = label; dd.textContent = value; box.append(dt, dd); summary.append(box); return dd;
  };
  const statPlayers = makeStat('待绑定玩家', `${preview.unbound_players.length} 位`);
  const statOutbounds = makeStat('已选空闲出口', '0 个');
  const statPairs = makeStat('预计新增绑定', '0 组');
  parent.append(summary);

  const serviceSelect = field(parent, '适用入口', 'f-random-service', 'select', '', {
    choices: [['', '全部入口'], ...networkState.services.map(inbound => [inbound.Name, `${inbound.Name} · ${inbound.Listen}`])]
  });

  const playersBox = document.createElement('div');
  playersBox.className = 'random-section';
  const playersHead = document.createElement('div');
  playersHead.className = 'random-section-head';
  const playersTitle = document.createElement('span');
  playersTitle.textContent = `未绑定收录玩家（${preview.unbound_players.length}）`;
  playersHead.append(playersTitle);
  playersBox.append(playersHead);
  if (preview.unbound_players.length) {
    const chips = document.createElement('div');
    chips.className = 'random-player-chips';
    const visible = preview.unbound_players.slice(0, 24);
    for (const name of visible) {
      const tag = document.createElement('span');
      tag.className = 'random-player-chip';
      tag.textContent = name;
      chips.append(tag);
    }
    if (preview.unbound_players.length > visible.length) {
      const more = document.createElement('span');
      more.className = 'random-player-chip is-muted';
      more.textContent = `+${preview.unbound_players.length - visible.length} 位`;
      chips.append(more);
    }
    playersBox.append(chips);
  } else {
    const emptyNote = document.createElement('p');
    emptyNote.className = 'field-help';
    emptyNote.textContent = '所有已收录玩家均已分配分流出口，可先到“玩家收录”添加新玩家。';
    playersBox.append(emptyNote);
  }
  parent.append(playersBox);

  const selectedOutbounds = new Set(preview.unused_outbounds.filter(o => o.recommended).map(o => o.name));
  const outBox = document.createElement('div');
  outBox.className = 'random-section';
  const outHead = document.createElement('div');
  outHead.className = 'random-section-head';
  const outTitle = document.createElement('span');
  outTitle.textContent = `可用空闲出口（${preview.unused_outbounds.length}）`;
  const outTools = document.createElement('div');
  outTools.className = 'random-tools';
  const selectRec = document.createElement('button');
  selectRec.type = 'button'; selectRec.className = 'button secondary compact'; selectRec.textContent = '仅选代理出口';
  const selectAll = document.createElement('button');
  selectAll.type = 'button'; selectAll.className = 'button secondary compact'; selectAll.textContent = '全选空闲';
  outTools.append(selectRec, selectAll);
  outHead.append(outTitle, outTools);
  outBox.append(outHead);

  const outList = document.createElement('div');
  outList.className = 'picker-list random-outbound-list';
  const syncRandomState = () => {
    const pairs = Math.min(preview.unbound_players.length, selectedOutbounds.size);
    statPlayers.textContent = `${preview.unbound_players.length} 位`;
    statOutbounds.textContent = `${selectedOutbounds.size} 个`;
    statPairs.textContent = `${pairs} 组`;
    $('editor-save-label').textContent = pairs ? `立即随机绑定（${pairs} 组）` : '暂无可绑定项';
    $('editor-save').disabled = pairs === 0 || savingNetwork;
    outList.querySelectorAll('input[type="checkbox"]').forEach(cb => { cb.checked = selectedOutbounds.has(cb.value); });
  };

  if (preview.unused_outbounds.length) {
    for (const item of preview.unused_outbounds) {
      const label = document.createElement('label');
      label.className = 'picker-option random-outbound-option';
      const cb = document.createElement('input');
      cb.type = 'checkbox'; cb.value = item.name; cb.checked = selectedOutbounds.has(item.name);
      cb.addEventListener('change', () => {
        if (cb.checked) selectedOutbounds.add(item.name); else selectedOutbounds.delete(item.name);
        syncRandomState();
      });
      const nameSpan = document.createElement('span');
      nameSpan.className = 'random-outbound-name';
      nameSpan.textContent = item.name;
      label.append(cb, nameSpan);
      const tags = [];
      if (item.is_default) tags.push('入口默认');
      tags.push(proxyName(item.proxy_type));
      const meta = document.createElement('small');
      meta.textContent = `${tags.join(' · ')}${item.proxy_address ? ` · ${item.proxy_address}` : ''}`;
      label.append(meta);
      outList.append(label);
    }
  } else {
    outList.textContent = '当前没有空闲的分流出口，请先在“出口线路”中添加新出口。';
    selectRec.disabled = selectAll.disabled = true;
  }
  selectRec.addEventListener('click', () => {
    selectedOutbounds.clear();
    preview.unused_outbounds.filter(o => o.recommended).forEach(o => selectedOutbounds.add(o.name));
    syncRandomState();
  });
  selectAll.addEventListener('click', () => {
    preview.unused_outbounds.forEach(o => selectedOutbounds.add(o.name));
    syncRandomState();
  });
  outBox.append(outList);
  parent.append(outBox);
  syncRandomState();

  $('editor-form').onsubmit = async event => {
    event.preventDefault();
    if (savingNetwork || !selectedOutbounds.size || !preview.unbound_players.length) return;
    savingNetwork = true;
    $('editor-save').disabled = true; $('editor-cancel').disabled = $('editor-close').disabled = true; $('editor-error').hidden = true;
    try {
      const result = await api('/api/routes/random-bind', 'POST', {
        revision: preview.revision,
        service: serviceSelect.value,
        outbounds: [...selectedOutbounds]
      });
      networkState = result.state;
      probeResults.clear(); renderProbes(); renderNetwork();
      $('editor-dialog').close();
      const pairsPreview = result.bindings.slice(0, 4).map(b => `${b.player} → ${b.outbound}`).join('、');
      const more = result.bindings.length > 4 ? ` 等 ${result.bindings.length} 组` : '';
      const leftover = result.remaining_players > 0
        ? `（另有 ${result.remaining_players} 位玩家暂无空闲出口）`
        : result.remaining_outbounds > 0
          ? `（剩余 ${result.remaining_outbounds} 个空闲出口）`
          : '';
      notice(`已完成随机绑定：新增 ${result.bindings.length} 条一对一规则（${pairsPreview}${more}）${leftover}`);
    } catch (error) {
      $('editor-error').textContent = error.message; $('editor-error').hidden = false;
    } finally {
      savingNetwork = false;
      $('editor-cancel').disabled = $('editor-close').disabled = false;
      syncRandomState();
      renderNetwork();
    }
  };
  $('editor-dialog').showModal();
}
$('network-add').addEventListener('click', () => openEditor(networkView));
$('random-bind').addEventListener('click', openRandomBindDialog);
document.querySelectorAll('[data-view]').forEach(b => b.addEventListener('click', () => setView(b.dataset.view)));
$('editor-close').addEventListener('click', () => $('editor-dialog').close()); $('editor-cancel').addEventListener('click', () => $('editor-dialog').close());
$('editor-dialog').addEventListener('cancel', event => { if (savingNetwork) event.preventDefault(); });
$('refresh').addEventListener('click', () => { if (!['players','whitelist','monitor'].includes(networkView)) loadNetwork(); });
$('probe-all').addEventListener('click', async () => { if (!networkState || testingAll) return; testingAll = true; renderNetwork(); const names = networkState.outbounds.map(out => out.Name), mode = $('probe-mode').value; try { for (const name of names) await probe(name, mode); } finally { testingAll = false; renderNetwork(); } });
$('clear-results').addEventListener('click', () => { probeResults.clear(); renderProbes(); renderNetwork(); });
loadNetwork();
