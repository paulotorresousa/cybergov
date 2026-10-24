const $ = (id) => document.getElementById(id);
const viewCopy = {
  overview: ['Centro de Governança', 'Disponibilidade, desempenho e segurança em uma única visão.'],
  services: ['Monitoramento de ativos', 'Serviços verificados externamente e servidores acompanhados por agente.'],
  assets: ['Gestão de ativos', 'Cadastre ou remova ativos sem editar a configuração do Prometheus.'],
  vulnerabilities: ['Vulnerabilidades', 'Riscos técnicos traduzidos em correções e prioridades de negócio.'],
  infrastructure: ['Infraestrutura', 'Recursos coletados diretamente dos servidores cadastrados.'],
  security: ['Segurança', 'Estado dos agentes, vulnerabilidades e eventos por ativo.']
};

function openView(viewName) {
  const selected = viewCopy[viewName] ? viewName : 'overview';
  document.querySelectorAll('.view').forEach(view => view.classList.toggle('active', view.id === selected));
  document.querySelectorAll('nav [data-view]').forEach(link => link.classList.toggle('active', link.dataset.view === selected));
  $('page-title').textContent = viewCopy[selected][0];
  $('page-subtitle').textContent = viewCopy[selected][1];
  history.replaceState(null, '', `#${selected}`);
}

document.querySelectorAll('nav [data-view]').forEach(link => {
  link.addEventListener('click', event => {
    event.preventDefault();
    openView(link.dataset.view);
  });
});

function tone(element, status) {
  element.classList.remove('good', 'warn', 'bad');
  element.classList.add(status);
}

function commandTone(id, status) {
  const card = $(id).closest('article');
  card.classList.remove('good-state', 'warn-state', 'bad-state');
  card.classList.add(status);
}

function serviceCard(service, compact = false) {
  const latency = Math.max(0, Number(service.latency_ms) || 0);
  const latencyWidth = Math.min(100, latency / 5);
  const latencyState = latency < 300 ? 'healthy' : latency < 500 ? 'warning' : 'critical';
  return `<div class="service ${compact ? 'compact' : ''}">
    <div class="service-indicator ${service.available ? 'available' : 'unavailable'}"></div>
    <div class="service-name"><strong>${escapeHtml(service.name)}</strong><small>${escapeHtml(service.target)}</small><small>Fonte: verificação ${escapeHtml((service.asset_type || 'serviço').toUpperCase())}</small></div>
    <div class="service-status"><span class="state ${service.available ? 'up' : 'down'}">${service.available ? 'DISPONÍVEL' : 'INDISPONÍVEL'}</span><small>${escapeHtml(service.criticality || 'medium').toUpperCase()}</small></div>
    <div class="latency-visual ${latencyState}"><div><span>Tempo de resposta</span><strong>${latency.toFixed(1)} ms</strong></div><div class="latency-track"><i style="width:${latencyWidth.toFixed(1)}%"></i></div></div>
  </div>`;
}

function render(data) {
  const allHealthy = data.services_total > 0 && data.services_available === data.services_total;
  $('health').textContent = allHealthy ? 'Serviços disponíveis' : 'Revisar serviços';
  $('health-detail').textContent = `${data.services_available} de ${data.services_total} serviços disponíveis`;
  tone($('health'), allHealthy ? 'good' : 'bad');

  $('availability').textContent = `${Number(data.availability_percent).toFixed(1)}%`;
  tone($('availability'), data.availability_percent >= 99.5 ? 'good' : data.availability_percent >= 90 ? 'warn' : 'bad');
  $('latency').textContent = `${Number(data.average_latency_ms).toFixed(1)} ms`;
  tone($('latency'), data.average_latency_ms < 300 ? 'good' : data.average_latency_ms < 500 ? 'warn' : 'bad');
  $('alerts').textContent = data.active_alerts;
  $('alert-detail').textContent = data.active_alerts ? 'Requer investigação' : 'Nenhum alerta disparado';
  tone($('alerts'), data.active_alerts ? 'bad' : 'good');

  $('global-services').textContent = `${data.services_available}/${data.services_total}`;
  $('global-services-detail').textContent = data.services_total ? `${Number(data.availability_percent).toFixed(1)}% de disponibilidade` : 'Nenhum serviço cadastrado';
  commandTone('global-services', data.services_total === 0 ? 'warn-state' : allHealthy ? 'good-state' : 'bad-state');
  $('global-alerts').textContent = data.active_alerts;
  $('global-alerts-detail').textContent = data.active_alerts ? 'Investigação necessária' : 'Nenhum alerta disparado';
  commandTone('global-alerts', data.active_alerts ? 'bad-state' : 'good-state');

  const servicesMarkup = data.services.map(service => serviceCard(service)).join('') || '<p class="empty">Nenhum serviço encontrado.</p>';
  $('service-list').innerHTML = servicesMarkup;
  $('overview-service-list').innerHTML = data.services.slice(0, 4).map(service => serviceCard(service, true)).join('') || '<p class="empty">Nenhum serviço cadastrado para verificação externa.</p>';

  $('executive-action').textContent = data.active_alerts
    ? 'Investigar os alertas ativos e validar os serviços afetados.'
    : data.services_available < data.services_total
      ? 'Restaurar o serviço indisponível e registrar a ocorrência.'
      : 'Nenhuma ação crítica. Manter o acompanhamento contínuo.';
  $('updated').textContent = `Painel consultado às ${new Date(data.collected_at * 1000).toLocaleTimeString('pt-BR')}`;
  $('error').hidden = true;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[character]));
}

function resourceValue(value) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.max(0, Math.min(100, number)) : 0;
}

function resourceTone(value) {
  return value >= 85 ? 'critical' : value >= 70 ? 'warning' : 'healthy';
}

function resourceCard(label, rawValue, detail) {
  const value = resourceValue(rawValue);
  const status = resourceTone(value);
  return `<div class="resource-card ${status}">
    <div class="resource-heading"><span>${escapeHtml(label)}</span><strong>${value.toFixed(1)}%</strong></div>
    <div class="resource-track" role="progressbar" aria-label="${escapeHtml(label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${value.toFixed(1)}"><i style="width:${value.toFixed(1)}%"></i></div>
    <small>${escapeHtml(detail)}</small>
  </div>`;
}

const profileNames = {basic:'Disponibilidade',server:'Servidor protegido',network:'Firewall monitorado'};
const agentStates = {
  online: ['Agente conectado', 'Dados recebidos nos últimos 60 segundos.'],
  offline: ['Sem comunicação recente', 'Confira o serviço do agente e a conexão com o CyberGov.'],
  pending: ['Aguardando primeiro envio', 'Execute o instalador em Instalar proteção.'],
  not_connected: ['Proteção não instalada', 'Use Instalar proteção para iniciar infraestrutura e segurança.']
};
const stateLabel = asset => (agentStates[asset.agent_state] || ['Estado desconhecido'])[0];
const profileDescriptions = {
  basic: 'Disponibilidade e latência do destino cadastrado, sem necessidade de agente.',
  server: 'CPU, memória, disco, inventário, estado do agente, vulnerabilidades e eventos. Requer o instalador CyberGov.',
  network: 'Eventos de firewall, autenticação e rede enviados ao Wazuh por Syslog. Não instala agente no equipamento.'
};

let snmpAssets = [];

async function loadAssets() {
  try {
    const response = await fetch('/api/assets', {cache: 'no-store'});
    const assets = await response.json();
    snmpAssets = assets.filter(asset => asset.snmp_enabled);
    const selectedSnmpAsset = $('snmp-asset').value;
    $('snmp-asset').innerHTML = snmpAssets.map(asset => `<option value="${escapeHtml(asset.id)}">${escapeHtml(asset.name)}</option>`).join('');
    if (snmpAssets.some(asset => asset.id === selectedSnmpAsset)) $('snmp-asset').value = selectedSnmpAsset;
    const selectedSecurityAsset = $('security-asset').value;
    const protectedAssets = assets.filter(asset => ['agent', 'syslog'].includes(asset.monitor_profile));
    $('security-asset').innerHTML = protectedAssets.map(asset => `<option value="${escapeHtml(asset.id)}">${escapeHtml(asset.name)}</option>`).join('');
    if (protectedAssets.some(asset => asset.id === selectedSecurityAsset)) $('security-asset').value = selectedSecurityAsset;
    $('asset-count').textContent = `${assets.length} ativo${assets.length === 1 ? '' : 's'}`;
    $('asset-list').innerHTML = assets.map(asset => `
      <div class="asset-item">
        <div><strong>${escapeHtml(asset.name)}</strong><small>${escapeHtml(asset.target)}</small><small>Responsável: ${escapeHtml(asset.owner)}</small><div class="coverage"><span>${asset.monitor_profile === 'agent' ? 'Agentes CyberGov + Wazuh' : asset.monitor_profile === 'syslog' ? 'Eventos via Syslog / Wazuh' : 'Verificação externa cadastrada'}</span>${asset.monitor_profile === 'agent' ? `<span>${escapeHtml(stateLabel(asset))}</span>` : ''}${asset.snmp_enabled ? '<span>SNMP habilitado</span>' : ''}<span>Segurança: ${asset.security_state === 'linked' ? 'vinculada' : 'não conectada'}</span></div></div>
        <div class="asset-actions"><span class="profile-chip">${profileNames[asset.protection_profile] || asset.protection_profile}</span>${['network','iot','server'].includes(asset.asset_type) ? `<button type="button" class="toggle-snmp" data-id="${asset.id}" data-enabled="${asset.snmp_enabled}">${asset.snmp_enabled ? 'Desativar SNMP' : 'Ativar SNMP'}</button>` : ''}${asset.monitor_profile === 'agent' ? `<button type="button" class="connect-agent" data-id="${asset.id}">Instalar proteção</button><button type="button" class="revoke-agent" data-id="${asset.id}">Revogar telemetria</button>` : ''}<button type="button" class="delete-asset" data-id="${asset.id}">Remover</button></div>
      </div>`).join('') || '<p class="empty">Nenhum ativo cadastrado.</p>';
    $('external-count').textContent = assets.filter(asset => ['http', 'tcp'].includes(asset.monitor_profile)).length;
    $('agent-online-count').textContent = assets.filter(asset => asset.monitor_profile === 'agent' && asset.agent_state === 'online').length;
    $('protected-count').textContent = protectedAssets.filter(asset => asset.security_state === 'linked').length;
    const serverAssets = assets.filter(asset => asset.monitor_profile === 'agent');
    const onlineAgents = serverAssets.filter(asset => asset.agent_state === 'online').length;
    const linkedProtection = protectedAssets.filter(asset => asset.security_state === 'linked').length;
    $('global-agents').textContent = `${onlineAgents}/${serverAssets.length}`;
    $('global-agents-detail').textContent = serverAssets.length ? `${serverAssets.length - onlineAgents} sem comunicação recente` : 'Nenhum servidor com agente';
    commandTone('global-agents', serverAssets.length === 0 ? 'warn-state' : onlineAgents === serverAssets.length ? 'good-state' : 'warn-state');
    $('global-protection').textContent = `${linkedProtection}/${protectedAssets.length}`;
    $('global-protection-detail').textContent = protectedAssets.length ? `${protectedAssets.length - linkedProtection} aguardando vínculo` : 'Nenhum servidor cadastrado';
    commandTone('global-protection', protectedAssets.length === 0 ? 'warn-state' : linkedProtection === protectedAssets.length ? 'good-state' : 'warn-state');
    $('server-status-list').innerHTML = assets.filter(asset => asset.monitor_profile === 'agent').map(asset => {
      const state = agentStates[asset.agent_state] || ['Estado desconhecido', 'Atualize o painel.'];
      const lastSeen = asset.agent_last_seen ? new Date(asset.agent_last_seen).toLocaleString('pt-BR') : 'Nenhum dado recebido';
      return `<div class="asset-item"><div><strong>${escapeHtml(asset.name)}</strong><small>${escapeHtml(asset.target)}</small><small>${escapeHtml(state[1])}</small><small>Último contato: ${escapeHtml(lastSeen)}</small></div><span class="state ${asset.agent_state === 'online' ? 'up' : 'down'}">${escapeHtml(state[0])}</span></div>`;
    }).join('') || '<p class="empty">Nenhum servidor cadastrado para coleta interna. Cadastre um na aba Ativos e conecte o agente.</p>';
    $('agent-hosts').innerHTML = assets.filter(asset => asset.monitor_profile === 'agent' || asset.agent_snapshot).map(asset => {
      if (!asset.agent_snapshot) return `<article class="server-card no-data"><div class="server-header"><div><span class="server-kicker">SERVIDOR CADASTRADO</span><h3>${escapeHtml(asset.name)}</h3><p>${escapeHtml(asset.target)}</p></div><span class="state down">${escapeHtml(stateLabel(asset))}</span></div><div class="server-empty"><strong>Aguardando a primeira telemetria</strong><span>Instale ou verifique o agente CyberGov para receber CPU, memória, disco e inventário.</span></div></article>`;
      const metrics = asset.agent_snapshot.metrics;
      const inventory = asset.agent_snapshot.inventory || {};
      const lastSeen = asset.agent_last_seen ? new Date(asset.agent_last_seen).toLocaleString('pt-BR') : 'Não informado';
      const online = asset.agent_state === 'online';
      return `<article class="server-card ${online ? '' : 'historical'}">
        <div class="server-header">
          <div><span class="server-kicker">${escapeHtml(inventory.hostname || asset.target)}</span><h3>${escapeHtml(asset.name)}</h3><p>${escapeHtml(inventory.os || 'Sistema não informado')} · ${escapeHtml(inventory.architecture || 'Arquitetura não informada')}</p></div>
          <span class="state ${online ? 'up' : 'down'}">${escapeHtml(stateLabel(asset))}</span>
        </div>
        ${online ? '' : '<div class="history-warning">Leitura histórica — o agente não está se comunicando agora.</div>'}
        <div class="server-resources">
          ${resourceCard('CPU', metrics.cpu_percent, 'Utilização no último heartbeat')}
          ${resourceCard('Memória', metrics.memory_percent, 'Memória física utilizada')}
          ${resourceCard('Disco raiz', metrics.disk_percent, 'Ocupação do sistema de arquivos /')}
        </div>
        <div class="server-footer"><span><b>Fonte</b> Agente CyberGov</span><span><b>Último heartbeat</b> ${escapeHtml(lastSeen)}</span><span><b>Kernel</b> ${escapeHtml(inventory.kernel || 'Não informado')}</span><span><b>Agente</b> ${escapeHtml(asset.agent_snapshot.agent_version || 'Não informado')}</span></div>
      </article>`;
    }).join('') || '<p class="empty">Nenhum agente enviou telemetria. Conecte um na aba Ativos.</p>';
    document.querySelectorAll('.delete-asset').forEach(button => button.addEventListener('click', () => removeAsset(button.dataset.id)));
    document.querySelectorAll('.connect-agent').forEach(button => button.addEventListener('click', () => connectAgent(button.dataset.id)));
    document.querySelectorAll('.revoke-agent').forEach(button => button.addEventListener('click', () => revokeAgent(button.dataset.id)));
    document.querySelectorAll('.toggle-snmp').forEach(button => button.addEventListener('click', () => toggleSnmp(button.dataset.id, button.dataset.enabled !== 'true')));
    if (snmpAssets.length) loadSnmpMetrics();
  } catch (_) {
    $('asset-list').innerHTML = '<p class="empty">Não foi possível carregar o inventário.</p>';
    $('server-status-list').innerHTML = '<p class="empty">Não foi possível consultar os agentes. Estado atual desconhecido.</p>';
    $('agent-hosts').innerHTML = '<p class="empty">Não foi possível atualizar os recursos dos servidores.</p>';
    $('global-agents').textContent = '—';
    $('global-agents-detail').textContent = 'Inventário indisponível';
    $('global-protection').textContent = '—';
    $('global-protection-detail').textContent = 'Inventário indisponível';
    commandTone('global-agents', 'bad-state');
    commandTone('global-protection', 'bad-state');
  }
}

async function toggleSnmp(assetId, enabled) {
  const token = adminToken();
  if (!token) { $('asset-message').textContent = 'Informe o token administrativo.'; return; }
  const response = await fetch(`/api/assets/${assetId}/snmp`, {method:'POST', headers:{'Content-Type':'application/json','X-Admin-Token':token}, body:JSON.stringify({enabled})});
  const result = await response.json();
  $('asset-message').textContent = result.message;
  $('asset-message').className = `form-message ${response.ok ? 'good' : 'bad'}`;
  if (response.ok) loadAssets();
}

function lineChart(series, label, color, formatter = formatRate) {
  const points = Array.isArray(series) ? series : [];
  if (!points.length) return `<div class="chart-empty">Sem amostras de ${escapeHtml(label)} no período.</div>`;
  const values = points.map(point => Number(point[1])).filter(Number.isFinite);
  const max = Math.max(...values, 1);
  const width = 720, height = 190, pad = 14;
  const path = points.map((point, index) => {
    const x = pad + index * (width - pad * 2) / Math.max(points.length - 1, 1);
    const y = height - pad - (Number(point[1]) / max) * (height - pad * 2);
    return `${index ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  return `<div class="native-chart"><div><strong>${escapeHtml(label)}</strong><span>Pico ${escapeHtml(formatter(max))}</span></div><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHtml(label)}"><path class="chart-grid" d="M14 48H706M14 95H706M14 142H706"/><path class="chart-line" style="stroke:${color}" d="${path}"/></svg></div>`;
}

function formatRate(value) {
  const number = Number(value) || 0;
  if (number >= 1e9) return `${(number / 1e9).toFixed(1)} Gb/s`;
  if (number >= 1e6) return `${(number / 1e6).toFixed(1)} Mb/s`;
  if (number >= 1e3) return `${(number / 1e3).toFixed(1)} kb/s`;
  return `${number.toFixed(1)} b/s`;
}

function formatUptime(seconds) {
  if (seconds === null || seconds === undefined) return 'Sem dados';
  const days = Math.floor(Number(seconds) / 86400);
  const hours = Math.floor((Number(seconds) % 86400) / 3600);
  return `${days}d ${hours}h`;
}

async function loadSnmpMetrics() {
  const assetId = $('snmp-asset').value;
  if (!assetId) { $('snmp-dashboard').innerHTML = '<p class="empty">Nenhum ativo com SNMP habilitado.</p>'; return; }
  $('snmp-dashboard').innerHTML = '<p class="empty">Consultando telemetria SNMP...</p>';
  try {
    const response = await fetch(`/api/assets/${assetId}/snmp?period=${encodeURIComponent($('snmp-period').value)}`, {cache:'no-store'});
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || 'SNMP indisponível');
    const state = data.available === null ? 'Desconhecido' : data.available ? 'Disponível' : 'Indisponível';
    $('snmp-dashboard').innerHTML = `<div class="snmp-summary"><div><span>Estado</span><strong class="${data.available === true ? 'good' : data.available === false ? 'bad' : 'warn'}">${state}</strong></div><div><span>Uptime</span><strong>${formatUptime(data.uptime_seconds)}</strong></div><div><span>Interfaces ativas</span><strong>${data.interfaces_up ?? '—'}</strong></div><div><span>Interfaces inativas</span><strong>${data.interfaces_down ?? '—'}</strong></div></div><div class="chart-grid-native">${lineChart(data.series.in_bps, 'Tráfego recebido', '#54e6a5')}${lineChart(data.series.out_bps, 'Tráfego enviado', '#67a8ff')}${lineChart(data.series.errors_per_second, 'Erros por segundo', '#ff667d', value => `${Number(value).toFixed(2)} erro(s)/s`)}</div><p class="chart-source">Fonte: ${escapeHtml(data.source)} · última consulta ${new Date(data.collected_at * 1000).toLocaleString('pt-BR')}</p>`;
  } catch (error) {
    $('snmp-dashboard').innerHTML = `<p class="empty">${escapeHtml(error.message)} O estado permanece desconhecido.</p>`;
  }
}

async function removeAsset(assetId) {
  const token = $('admin-token').value || localStorage.getItem('cybergov_admin_token') || '';
  if (!token) { $('asset-message').textContent = 'Informe o token administrativo.'; return; }
  if (!confirm('Remover este ativo do monitoramento?')) return;
  const response = await fetch(`/api/assets/${assetId}`, {method:'DELETE', headers:{'X-Admin-Token':token}});
  const result = await response.json();
  $('asset-message').textContent = result.message;
  $('asset-message').className = `form-message ${response.ok ? 'good' : 'bad'}`;
  if (response.ok) loadAssets();
}

function adminToken() { return $('admin-token').value || localStorage.getItem('cybergov_admin_token') || ''; }

async function connectAgent(assetId) {
  if (!adminToken()) { $('asset-message').textContent = 'Informe o token administrativo.'; return; }
  if (!confirm('Gerar um código temporário para instalar a proteção neste servidor?')) return;
  try {
    const response = await fetch(`/api/assets/${assetId}/enrollment`, {method:'POST',headers:{'X-Admin-Token':adminToken()}});
    const result = await response.json();
    if (!response.ok) { $('asset-message').textContent = result.message; return; }
    $('enrollment-id').value = result.asset_id;
    $('enrollment-token').value = result.token;
    $('enrollment-token').type = 'password';
    const origin = location.origin;
    const insecure = location.protocol === 'http:' ? ' --allow-insecure-http' : '';
    $('enrollment-commands').textContent = `curl -fS '${origin}/agent/cybergov_agent.py' -o cybergov_agent.py\nsudo python3 cybergov_agent.py enroll --server '${origin}' --asset-id '${result.asset_id}'${insecure}`;
    $('agent-dialog').showModal();
    loadAssets();
  } catch (_) { $('asset-message').textContent = 'Falha ao gerar a credencial.'; }
}

async function revokeAgent(assetId) {
  if (!adminToken() || !confirm('Revogar a credencial e interromper a ingestão deste agente?')) return;
  const response = await fetch(`/api/assets/${assetId}/agent-token`, {method:'DELETE',headers:{'X-Admin-Token':adminToken()}});
  const result = await response.json();
  $('asset-message').textContent = result.message;
  loadAssets();
}

$('close-agent-dialog').addEventListener('click', () => $('agent-dialog').close());
$('toggle-agent-token').addEventListener('click', () => { $('enrollment-token').type = $('enrollment-token').type === 'password' ? 'text' : 'password'; });
$('agent-dialog').addEventListener('close', () => { $('enrollment-token').value = ''; });

$('monitor-profile').addEventListener('change', event => {
  $('asset-target').placeholder = event.target.value === 'agent' ? '192.168.1.50 ou servidor-academico' : event.target.value === 'syslog' ? '192.168.1.1 (IP do pfSense)' : event.target.value === 'tcp' ? '192.168.1.50:22' : 'https://servidor.exemplo/health';
  updateSnmpOption();
});

function updateSnmpOption() {
  const supported = ['agent', 'syslog'].includes($('monitor-profile').value);
  $('snmp-option').hidden = !supported;
  if (!supported) $('snmp-option').querySelector('input').checked = false;
}
$('snmp-refresh').addEventListener('click', loadSnmpMetrics);
$('snmp-asset').addEventListener('change', loadSnmpMetrics);
$('snmp-period').addEventListener('change', loadSnmpMetrics);

$('protection-profile').addEventListener('change', event => {
  $('profile-description').textContent = profileDescriptions[event.target.value];
});

$('asset-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = new FormData(event.target);
  const token = $('admin-token').value;
  localStorage.setItem('cybergov_admin_token', token);
  const payload = Object.fromEntries(form.entries());
  const response = await fetch('/api/assets', {method:'POST', headers:{'Content-Type':'application/json','X-Admin-Token':token}, body:JSON.stringify(payload)});
  const result = await response.json();
  $('asset-message').textContent = result.message;
  $('asset-message').className = `form-message ${response.ok ? 'good' : 'bad'}`;
  if (response.ok) { event.target.reset(); $('admin-token').value = token; updateSnmpOption(); loadAssets(); }
});

async function refresh() {
  try {
    const response = await fetch('/api/dashboard/summary', {cache: 'no-store'});
    if (!response.ok) throw new Error('telemetry unavailable');
    render(await response.json());
  } catch (_) {
    $('error').hidden = false;
    $('global-services').textContent = '—';
    $('global-services-detail').textContent = 'Telemetria indisponível';
    $('global-alerts').textContent = '—';
    $('global-alerts-detail').textContent = 'Estado desconhecido';
    commandTone('global-services', 'bad-state');
    commandTone('global-alerts', 'bad-state');
  }
}

openView(location.hash.slice(1));
const severityNames = {Critical:'Crítica', High:'Alta', Medium:'Média', Low:'Baixa', Unknown:'Não informada'};
const severityOrder = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
const severityGuidance = {
  Critical:'Prioridade imediata', High:'Prioridade alta', Medium:'Planejar correção',
  Low:'Acompanhar', Unknown:'Classificar'
};
function canonicalSeverity(value) {
  const normalized = String(value || '').trim().toLowerCase();
  return ({critical:'Critical', high:'High', medium:'Medium', low:'Low'})[normalized] || 'Unknown';
}
function renderFinding(finding, owner) {
  const severity = canonicalSeverity(finding.severity);
  return `<article class="finding-card severity-${severity.toLowerCase()}"><div class="finding-heading"><div><span class="severity-pill">${escapeHtml(severityNames[severity])}</span><strong>${escapeHtml(finding.cve)}</strong></div><span class="finding-package">${escapeHtml(finding.package)}</span></div><p class="finding-description">${escapeHtml(finding.description || 'Descrição não informada pela fonte.')}</p><div class="finding-facts"><span><b>Versão instalada</b>${escapeHtml(finding.version)}</span><span><b>Estado</b>${escapeHtml(finding.status)}</span><span><b>Detectada em</b>${escapeHtml(finding.detected_at || 'Não informada')}</span><span><b>Responsável</b>${escapeHtml(owner)}</span></div><div class="finding-action"><b>Próxima ação</b><span>${escapeHtml(finding.recommendation)}</span></div>${finding.reference ? `<small class="finding-reference">Referência: ${escapeHtml(finding.reference)}</small>` : ''}</article>`;
}
function renderSeverityDashboard(item) {
  const grouped = Object.fromEntries(severityOrder.map(severity => [severity, []]));
  item.vulnerabilities.forEach(finding => grouped[canonicalSeverity(finding.severity)].push(finding));
  const receivedCounts = item.severity_counts || {};
  const counts = Object.fromEntries(severityOrder.map(severity => [severity,
    Number(receivedCounts[severity] ?? grouped[severity].length)]));
  const completeLabel = item.severity_counts_complete === false ? 'nos itens exibidos' : 'no índice completo';
  const overview = severityOrder.map(severity => `<button type="button" class="severity-card severity-${severity.toLowerCase()}" data-severity-target="severity-group-${severity.toLowerCase()}"><span>${escapeHtml(severityNames[severity])}</span><strong>${counts[severity]}</strong><small>${escapeHtml(severityGuidance[severity])}</small></button>`).join('');
  const groups = severityOrder.filter(severity => counts[severity] > 0 || grouped[severity].length > 0).map(severity => {
    const visible = grouped[severity].length;
    const hiddenMessage = counts[severity] > visible ? `<p class="category-note">${counts[severity] - visible} achado(s) desta categoria não aparecem no recorte de até 100 itens.</p>` : '';
    const cards = grouped[severity].map(finding => renderFinding(finding, item.owner)).join('');
    return `<details id="severity-group-${severity.toLowerCase()}" class="severity-group severity-${severity.toLowerCase()}" ${severity === 'Critical' || severity === 'High' ? 'open' : ''}><summary><span><i></i>${escapeHtml(severityNames[severity])}<small>${escapeHtml(severityGuidance[severity])}</small></span><strong>${counts[severity]} total · ${visible} exibida(s)</strong></summary><div class="severity-findings">${cards || '<p class="empty">Nenhum item desta categoria entrou no recorte detalhado.</p>'}${hiddenMessage}</div></details>`;
  }).join('');
  return `<section class="severity-dashboard"><div class="severity-dashboard-title"><div><span>PRIORIZAÇÃO</span><h3>Vulnerabilidades por criticidade</h3></div><small>Totais ${escapeHtml(completeLabel)}</small></div><div class="severity-overview">${overview}</div><div class="severity-groups">${groups || '<p class="empty">Nenhum achado retornado. Confirme inventário, suporte ao sistema e detecção habilitada antes de interpretar esse resultado.</p>'}</div></section>`;
}
const securityReasonMessages = {
  dns_failed: 'A API não conseguiu localizar a engine de segurança na rede interna.',
  connection_refused: 'A engine foi localizada, mas recusou a conexão.',
  connection_timeout: 'A engine não respondeu dentro do tempo esperado.',
  authentication_failed: 'A engine recusou as credenciais técnicas configuradas.',
  tls_verification_failed: 'O certificado apresentado pela engine não pôde ser validado.',
  missing_index: 'A engine está conectada, mas ainda não criou os índices de resultados.',
  service_starting_or_unavailable: 'A engine ainda está iniciando ou está temporariamente indisponível.',
  unexpected_http_status: 'A engine respondeu de forma inesperada à consulta.'
};
const eventCategoryNames = {
  authentication_failure:'Falhas de login', authentication_success:'Logins aceitos',
  firewall:'Eventos de firewall', intrusion:'Possíveis intrusões',
  configuration:'Configuração e política', other:'Outros eventos'
};
function renderEventDashboard(item) {
  const summary = item.event_summary || {categories:{}, top_sources:[], total:(item.alerts || []).length};
  const cards = Object.entries(eventCategoryNames).map(([category, label]) =>
    `<article class="event-metric event-${category}"><span>${escapeHtml(label)}</span><strong>${Number(summary.categories?.[category] || 0)}</strong><small>nas últimas 24 horas</small></article>`).join('');
  const sources = (summary.top_sources || []).map(source => `<li><span>${escapeHtml(source.ip)}</span><strong>${Number(source.count)} evento(s)</strong></li>`).join('');
  const alerts = (item.alerts || []).map(alert => `<article class="security-event event-${escapeHtml(alert.category || 'other')}"><div class="event-level">Nível ${escapeHtml(alert.level ?? '—')}</div><div><strong>${escapeHtml(alert.description)}</strong><small>${escapeHtml(eventCategoryNames[alert.category] || 'Outro evento')} · ${escapeHtml(alert.timestamp || 'Horário não informado')}</small><small>${alert.source_ip ? `Origem: ${escapeHtml(alert.source_ip)}` : 'Origem não decodificada'}${alert.user ? ` · Usuário: ${escapeHtml(alert.user)}` : ''}${alert.action ? ` · Ação: ${escapeHtml(alert.action)}` : ''}</small></div></article>`).join('');
  return `<section class="event-dashboard"><div class="severity-dashboard-title"><div><span>ATIVIDADE DE SEGURANÇA</span><h3>Eventos e autenticação</h3></div><small>Últimas 24 horas · ${Number(item.events_total ?? summary.total ?? 0)} no índice</small></div><div class="event-overview">${cards}</div><div class="event-details"><div><h4>Origens mais frequentes</h4><ol class="event-sources">${sources || '<li><span>Nenhuma origem decodificada</span></li>'}</ol></div><div><h4>Eventos recentes</h4><div class="event-list">${alerts || '<p class="empty">Nenhum evento retornado. Confirme se a fonte está enviando dados antes de interpretar como ausência de atividade.</p>'}</div></div></div></section>`;
}
async function querySecurity() {
  $('security-results').innerHTML = '<p class="empty">Consultando a fonte de segurança...</p>';
  $('vulnerability-total').textContent = '—';
  $('critical-risks').textContent = '—';
  $('security-query').disabled = true;
  const selected = $('security-asset').value;
  try {
    const response = await fetch(`/api/security/assets?asset_id=${encodeURIComponent(selected)}`, {headers:{'X-Admin-Token':adminToken()}, cache:'no-store'});
    const result = await response.json();
    if (selected !== $('security-asset').value) return;
    if (!response.ok) throw new Error(result.message || 'Consulta indisponível.');
    const item = result.assets.find(asset => asset.asset_id === selected);
    if (!item) throw new Error('Selecione um ativo cadastrado.');
    $('security-message').textContent = !result.configured ? 'A engine ainda não está configurada no servidor CyberGov.' : item.notice || 'Este ativo ainda não foi vinculado a um agente de segurança.';
    if (item.state !== 'queried') {
      const agent = item.security_agent || {};
      const agentStatusNames = {active:'conectado', disconnected:'desconectado', pending:'aguardando conexão', never_connected:'nunca conectado'};
      const agentStatus = agentStatusNames[agent.status] || agent.status || 'desconhecido';
      const reasonMessage = item.reason ? securityReasonMessages[item.reason] || 'A fonte de segurança não concluiu a consulta.' : '';
      const detail = item.reason ? `${escapeHtml(reasonMessage)} Código técnico: ${escapeHtml(item.reason)}.` : '';
      const sourceState = item.security_mode === 'syslog'
        ? `<div class="asset-item"><div><strong>Fonte Syslog: ${escapeHtml(item.target)}</strong><small>O pfSense deve enviar logs remotos para o Wazuh Manager.</small></div></div>`
        : `<div class="asset-item"><div><strong>Agente oficial: ${escapeHtml(agentStatus)}</strong><small>ID: ${escapeHtml(agent.id || item.security_agent_id || 'não informado')} · último contato: ${escapeHtml(agent.last_keepalive ? new Date(agent.last_keepalive).toLocaleString('pt-BR') : 'ainda não recebido')}</small></div></div>`;
      $('security-results').innerHTML = `${sourceState}<p class="empty">Nenhum resultado disponível nesta consulta. ${detail}</p>`;
      return;
    }
    const hasVulnerabilities = item.vulnerability_coverage !== false;
    $('vulnerability-total').textContent = hasVulnerabilities ? Number(item.vulnerabilities_total) : 'N/A';
    const criticalTotal = hasVulnerabilities ? (item.severity_counts?.Critical ?? item.vulnerabilities.filter(finding => canonicalSeverity(finding.severity) === 'Critical').length) : 'N/A';
    $('critical-risks').textContent = criticalTotal;
    $('last-security-query').textContent = new Date(item.queried_at * 1000).toLocaleTimeString('pt-BR', {hour:'2-digit', minute:'2-digit'});
    const agent = item.security_agent || {};
    const agentStatusNames = {active:'conectado', disconnected:'desconectado', pending:'aguardando conexão', never_connected:'nunca conectado'};
    const agentStatus = agentStatusNames[agent.status] || agent.status || 'desconhecido';
    const lastKeepalive = agent.last_keepalive ? new Date(agent.last_keepalive).toLocaleString('pt-BR') : 'ainda não recebido';
    if (item.security_mode === 'syslog') {
      $('security-message').textContent = `${item.name} · fonte Syslog ${item.target} · consulta: ${new Date(item.queried_at * 1000).toLocaleString('pt-BR')} · ${item.notice}`;
      $('security-results').innerHTML = `<div class="asset-item"><div><strong>pfSense / equipamento de rede</strong><small>Origem correlacionada: ${escapeHtml(item.target)} · coleta sem agente</small></div><span class="state up">SYSLOG</span></div>${renderEventDashboard(item)}`;
    } else {
      $('security-message').textContent = `${item.name} · agente Wazuh: ${agentStatus} · último contato: ${lastKeepalive} · consulta: ${new Date(item.queried_at * 1000).toLocaleString('pt-BR')} · ${item.notice}`;
      $('security-results').innerHTML = `<div class="asset-item"><div><strong>Agente oficial: ${escapeHtml(agentStatus)}</strong><small>ID: ${escapeHtml(agent.id || item.security_agent_id)} · versão: ${escapeHtml(agent.version || 'não informada')} · sistema: ${escapeHtml(agent.os || 'não informado')}</small><small>Último contato: ${escapeHtml(lastKeepalive)}</small></div></div><div class="findings-summary"><strong>${Number(item.vulnerabilities_total)} achados no índice</strong><span>${item.truncated ? 'Detalhes limitados aos 100 primeiros; os totais por categoria consideram o índice completo.' : 'Todos os achados estão incluídos na lista detalhada.'}</span></div>${renderSeverityDashboard(item)}${renderEventDashboard(item)}`;
    }
    document.querySelectorAll('[data-severity-target]').forEach(button => button.addEventListener('click', () => {
      const group = document.getElementById(button.dataset.severityTarget);
      if (!group) return;
      group.open = true;
      group.scrollIntoView({behavior:'smooth', block:'start'});
    }));
  } catch (error) {
    $('security-message').textContent = error.message || 'Consulta indisponível.';
    $('security-results').innerHTML = '<p class="empty">Estado de segurança desconhecido. Não interpretar como zero riscos.</p>';
  } finally { $('security-query').disabled = false; }
}
$('security-query').addEventListener('click', querySecurity);
$('security-asset').addEventListener('change', () => {
  $('security-message').textContent = 'Novo ativo selecionado. Consulte os resultados antes de editar o vínculo.';
  $('security-results').innerHTML = '<p class="empty">Este ativo ainda não foi consultado nesta tela.</p>';
});
$('admin-token').value = localStorage.getItem('cybergov_admin_token') || '';
loadAssets();
refresh();
setInterval(refresh, 15000);
setInterval(loadAssets, 15000);
