const $ = id => document.getElementById(id);
const viewCopy = {
  dashboards: ['Dashboards', 'Métricas operacionais organizadas por tipo de ativo.'],
  vulnerabilities: ['Vulnerabilidades', 'Priorize os riscos de um ativo por vez.'],
  'risk-center': ['Central de Riscos', 'Visão consolidada dos ativos que mais precisam de atenção.'],
  incidents: ['Incidentes', 'Sinais de segurança e operação correlacionados em casos persistentes.'],
  events: ['Eventos', 'Registros de integridade, autenticação, firewall e sistema por ativo.'],
  'attack-surface': ['Superfície de Ataque', 'Ativos conhecidos, exposição e lacunas de cobertura.'],
  automation: ['Automação', 'Respostas padronizadas, controladas e aprovadas por pessoas.'],
  'data-sources': ['Fontes de Dados', 'Telemetria de rede, endpoints, serviços e segurança em um só lugar.'],
  configuration: ['Configuração', 'Inventário, fontes de coleta e integração de novos ativos.']
};
let assetsCache = [];
let snmpAssets = [];
let protectedAssets = [];
let summaryCache = null;
let selectedServerId = null;
let selectedServiceId = null;
let historyAssetLoaded = null;
let riskCenterCache = null;
let incidentExportData = null;
let incidentCache = [];
let identityConnectors = [];
let selectedIdentityConnectorId = null;
let identityUsers = [];
let identitySecureTransport = false;
let identityIncidentContext = null;
let firewallConnectors = [];
let selectedFirewallConnectorId = null;
let firewallSecureTransport = false;
let firewallIncidentContext = null;
let notificationChannels = [];
let customTriggers = [];
let triggerCatalog = [];
let applicationStarted = false;
let authState = {authenticated:false, username:'', csrfToken:'', idleSeconds:3600};
let idleTimer = null;
let lastActivityReport = 0;
let activityReportPending = false;
const nativeFetch = window.fetch.bind(window);

function sameOriginRequest(input) {
  try {
    const value = typeof input === 'string' ? input : input.url;
    return new URL(value, location.href).origin === location.origin;
  } catch (_) { return false; }
}
window.fetch = async (input, options={}) => {
  const method = String(options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  if (sameOriginRequest(input) && !['GET','HEAD','OPTIONS'].includes(method) && authState.csrfToken) {
    headers.set('X-CSRF-Token', authState.csrfToken);
  }
  const response = await nativeFetch(input, {...options, headers, credentials:'same-origin'});
  const target = typeof input === 'string' ? input : input.url;
  if (response.status === 401 && !String(target).includes('/api/auth/')) {
    showLogin('Sua sessão expirou. Entre novamente para continuar.');
  }
  return response;
};

function showLogin(message='') {
  authState = {authenticated:false, username:'', csrfToken:'', idleSeconds:3600};
  if (idleTimer) clearTimeout(idleTimer);
  const reason = message === 'Sessão encerrada com segurança.' ? 'logout' : message.includes('inatividade') ? 'idle' : 'expired';
  location.replace(`/login?reason=${reason}`);
}
function armIdleTimer() {
  if (idleTimer) clearTimeout(idleTimer);
  if (!authState.authenticated) return;
  idleTimer = setTimeout(() => showLogin('Sessão encerrada após uma hora de inatividade.'), authState.idleSeconds * 1000);
}
async function reportUserActivity() {
  if (!authState.authenticated) return;
  armIdleTimer();
  const now = Date.now();
  if (activityReportPending || now - lastActivityReport < 60000) return;
  activityReportPending = true;
  try {
    const response = await nativeFetch('/api/auth/activity', {
      method:'POST', credentials:'same-origin', cache:'no-store',
      headers:{'X-CSRF-Token':authState.csrfToken}
    });
    if (response.status === 401) showLogin('Sessão encerrada por inatividade.');
    else if (response.ok) lastActivityReport = now;
  } catch (_) {
    // A próxima chamada autenticada confirmará o estado da sessão.
  } finally { activityReportPending = false; }
}
['pointerdown','pointermove','keydown','scroll','touchstart'].forEach(eventName =>
  document.addEventListener(eventName, reportUserActivity, {passive:true})
);
function activateApplication(data) {
  authState = {authenticated:true, username:data.username || 'admin', csrfToken:data.csrf_token || '', idleSeconds:Number(data.idle_timeout_seconds)||3600};
  lastActivityReport = Date.now();
  armIdleTimer();
  $('signed-user-name').textContent = authState.username;
  document.body.classList.remove('auth-pending');
  if (!applicationStarted) initializeApplication();
}
async function bootstrapAuthentication() {
  try {
    const response = await nativeFetch('/api/auth/session', {credentials:'same-origin', cache:'no-store'});
    const data = await apiJson(response);
    if (response.ok && data.authenticated) { activateApplication(data); return; }
  } catch (_) {}
  location.replace('/login');
}

function openView(name) {
  if(name==='criticalities') name='incidents';
  const selected = viewCopy[name] ? name : 'dashboards';
  document.querySelectorAll('.view').forEach(view => view.classList.toggle('active', view.id === selected));
  document.querySelectorAll('nav [data-view]').forEach(link => link.classList.toggle('active', link.dataset.view === selected));
  $('page-title').textContent = viewCopy[selected][0];
  $('page-subtitle').textContent = viewCopy[selected][1];
  history.replaceState(null, '', '#' + selected);
  if(selected==='incidents')setTimeout(loadIncidents,0);
  if(selected==='events')setTimeout(loadSecurityEvents,0);
  if(selected==='automation')setTimeout(()=>{loadFirewallConnectors();loadIdentityConnectors();loadTriggerWorkspace();},0);
}
const mobileMenuQuery = window.matchMedia('(max-width: 980px)');
function setMobileMenu(open) {
  const expanded = Boolean(open) && mobileMenuQuery.matches;
  document.body.classList.toggle('mobile-menu-open', expanded);
  $('mobile-menu-toggle').setAttribute('aria-expanded', String(expanded));
  $('mobile-menu-icon').textContent = expanded ? '×' : '☰';
  $('mobile-menu-label').textContent = expanded ? 'Fechar' : 'Menu';
  $('mobile-menu-backdrop').hidden = !expanded;
}
function closeMobileMenu(restoreFocus = false) {
  const wasOpen = document.body.classList.contains('mobile-menu-open');
  setMobileMenu(false);
  if (restoreFocus && wasOpen) $('mobile-menu-toggle').focus();
}
$('mobile-menu-toggle').addEventListener('click', () => setMobileMenu(!document.body.classList.contains('mobile-menu-open')));
$('mobile-menu-backdrop').addEventListener('click', () => closeMobileMenu(true));
document.addEventListener('keydown', event => { if (event.key === 'Escape') closeMobileMenu(true); });
if (mobileMenuQuery.addEventListener) mobileMenuQuery.addEventListener('change', () => closeMobileMenu());
document.querySelectorAll('nav [data-view]').forEach(link => link.addEventListener('click', event => { event.preventDefault(); openView(link.dataset.view); closeMobileMenu(); }));
document.querySelectorAll('[data-open-view]').forEach(link => link.addEventListener('click', event => { event.preventDefault(); openView(link.dataset.openView); }));
document.querySelectorAll('[data-dashboard-tab]').forEach(button => button.addEventListener('click', () => {
  document.querySelectorAll('[data-dashboard-tab]').forEach(item => item.classList.toggle('active', item === button));
  document.querySelectorAll('[data-dashboard-pane]').forEach(pane => pane.classList.toggle('active', pane.dataset.dashboardPane === button.dataset.dashboardTab));
}));

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>'"]/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[character]));
}
function tone(element, status) { element.classList.remove('good','warn','bad'); element.classList.add(status); }
function commandTone(id, status) {
  const card = $(id).closest('article');
  card.classList.remove('good-state','warn-state','bad-state');
  card.classList.add(status);
}
function authenticatedSession() { return authState.authenticated; }
async function apiJson(response){
  const body=await response.text();
  try{return body?JSON.parse(body):{};}catch(_){
    throw new Error(response.status>=500?'A API ou o proxy encontrou um erro. Atualize os serviços e tente novamente.':'A API retornou uma resposta inválida.');
  }
}

function serviceCard(service) {
  const latency = Math.max(0, Number(service.latency_ms) || 0);
  const latencyWidth = Math.min(100, latency / 5);
  const latencyState = latency < 300 ? 'healthy' : latency < 500 ? 'warning' : 'critical';
  return `<div class="service"><div class="service-indicator ${service.available ? 'available' : 'unavailable'}"></div><div class="service-name"><strong>${escapeHtml(service.name)}</strong><small>${escapeHtml(service.target)}</small><small>Fonte: verificação ${escapeHtml((service.asset_type || 'serviço').toUpperCase())}</small></div><div class="service-status"><span class="state ${service.available ? 'up' : 'down'}">${service.available ? 'DISPONÍVEL' : 'INDISPONÍVEL'}</span><small>${escapeHtml(service.criticality || 'medium').toUpperCase()}</small></div><div class="latency-visual ${latencyState}"><div><span>Tempo de resposta</span><strong>${latency.toFixed(1)} ms</strong></div><div class="latency-track"><i style="width:${latencyWidth.toFixed(1)}%"></i></div></div></div>`;
}
const operationalSeverityNames={critical:'Crítico',warning:'Atenção',info:'Informativo',unknown:'Não informada'};
function renderOperationalAlerts(data){
  const panel=$('global-alerts-panel'),toggle=$('global-alerts-toggle'),alerts=Array.isArray(data.active_alert_details)?data.active_alert_details:[];
  if(!alerts.length){panel.hidden=true;toggle.hidden=true;toggle.setAttribute('aria-expanded','false');toggle.textContent='Ver detalhes';$('global-alerts-list').innerHTML='';return;}
  toggle.hidden=false;
  panel.hidden=toggle.getAttribute('aria-expanded')!=='true';
  $('global-alerts-list').innerHTML=alerts.map(item=>{
    const severity=operationalSeverityNames[item.severity]||operationalSeverityNames.unknown;
    const activeDate=item.active_at?new Date(item.active_at):null;
    const activeText=activeDate&&!Number.isNaN(activeDate.getTime())?`Ativo desde ${activeDate.toLocaleString('pt-BR')}`:'Horário inicial não informado';
    return `<article class="operational-alert alert-${escapeHtml(item.severity||'unknown')}"><div class="operational-alert-title"><span>${escapeHtml(severity)}</span><strong>${escapeHtml(item.title||item.name||'Alerta operacional')}</strong></div><p>${escapeHtml(item.description||item.summary||'O Prometheus sinalizou uma condição que requer investigação.')}</p><div class="operational-alert-meta"><span><b>Alvo</b>${escapeHtml(item.target||'Não identificado')}</span><span><b>Regra</b>${escapeHtml(item.name||'Não informada')}</span><span><b>Início</b>${escapeHtml(activeText)}</span></div></article>`;
  }).join('')+(data.active_alerts_truncated?'<p class="alert-truncated">Existem outros alertas ativos fora deste recorte.</p>':'');
}
function toggleOperationalAlerts(){
  const toggle=$('global-alerts-toggle'),panel=$('global-alerts-panel'),open=toggle.getAttribute('aria-expanded')!=='true';
  toggle.setAttribute('aria-expanded',String(open));toggle.textContent=open?'Ocultar detalhes':'Ver detalhes';panel.hidden=!open;
  if(open)panel.scrollIntoView({behavior:'smooth',block:'nearest'});
}
function renderSummary(data) {
  summaryCache = data;
  const allHealthy = data.services_total > 0 && data.services_available === data.services_total;
  const selectedService = data.services.find(service => service.asset_id === selectedServiceId);
  $('health').textContent = selectedService ? (selectedService.available ? 'Disponível' : 'Indisponível') : '—';
  $('health-detail').textContent = selectedService ? selectedService.name : 'Selecione um serviço';
  tone($('health'), selectedService ? (selectedService.available ? 'good' : 'bad') : 'warn');
  $('availability').textContent = selectedService ? '—' : `${Number(data.availability_percent).toFixed(1)}%`;
  $('availability-detail').textContent = selectedService ? 'Consultando histórico do ativo' : 'Contexto da operação';
  tone($('availability'), selectedService ? 'warn' : data.availability_percent >= 99.5 ? 'good' : data.availability_percent >= 90 ? 'warn' : 'bad');
  const selectedLatency = selectedService ? Number(selectedService.latency_ms) : null;
  $('latency').textContent = selectedLatency === null ? '—' : `${selectedLatency.toFixed(1)} ms`;
  $('latency-detail').textContent = selectedService ? 'Última verificação externa' : 'Selecione um serviço';
  tone($('latency'), selectedLatency === null ? 'warn' : selectedLatency < 300 ? 'good' : selectedLatency < 500 ? 'warn' : 'bad');
  const firstAlert=Array.isArray(data.active_alert_details)?data.active_alert_details[0]:null;
  $('alerts').textContent = data.active_alerts;
  $('alert-detail').textContent = firstAlert ? firstAlert.summary : data.active_alerts ? 'Consulte os detalhes operacionais' : 'Nenhum alerta disparado';
  tone($('alerts'), data.active_alerts ? 'bad' : 'good');
  $('global-services').textContent = `${data.services_available}/${data.services_total}`;
  $('global-services-detail').textContent = data.services_total ? `${Number(data.availability_percent).toFixed(1)}% de disponibilidade` : 'Nenhum serviço cadastrado';
  commandTone('global-services', data.services_total === 0 ? 'warn-state' : allHealthy ? 'good-state' : 'bad-state');
  $('global-alerts').textContent = data.active_alerts;
  $('global-alerts-detail').textContent = firstAlert ? `${firstAlert.title} · ${firstAlert.target}` : data.active_alerts ? 'Consulte os detalhes abaixo' : 'Nenhum alerta disparado';
  commandTone('global-alerts', data.active_alerts ? 'bad-state' : 'good-state');
  renderOperationalAlerts(data);
  $('service-list').innerHTML = selectedService ? serviceCard(selectedService) : '<p class="empty">Selecione um serviço na lista para abrir seu dashboard.</p>';
  renderServiceCatalog();
  $('updated').textContent = `Painel consultado às ${new Date(data.collected_at * 1000).toLocaleTimeString('pt-BR')}`;
  $('error').hidden = true;
}

function observableValue(value,suffix='',digits=1){const number=finiteNumber(value);return number===null?'—':`${number.toFixed(digits)}${suffix}`;}
function serviceObservationState(status){return status==='source_unavailable'?'<div class="source-empty"><strong>Fonte temporariamente indisponível</strong><p>O estado permanece desconhecido; isso não representa disponibilidade nem ausência de erros.</p></div>':status==='no_data'?'<div class="source-empty"><strong>Aguardando amostras</strong><p>O Prometheus ainda não possui dados suficientes para este período.</p></div>':'';}
function renderServiceObservability(data){
  const external=data.external||{},application=data.application||{},availability=finiteNumber(external.availability_percent),latency=finiteNumber(external.latency_ms);
  $('health').textContent=external.available===true?'Disponível':external.available===false?'Indisponível':'Desconhecido';
  $('health-detail').textContent=data.asset?.name||'Serviço selecionado';
  tone($('health'),external.available===true?'good':external.available===false?'bad':'warn');
  $('availability').textContent=availability===null?'—':`${availability.toFixed(2)}%`;
  $('availability-detail').textContent=availability===null?'Sem histórico no período':`${external.successful_samples} sucesso(s) · ${external.failed_samples} falha(s)`;
  tone($('availability'),availability===null?'warn':availability>=99.5?'good':availability>=90?'warn':'bad');
  $('latency').textContent=latency===null?'—':`${latency.toFixed(1)} ms`;
  $('latency-detail').textContent=external.average_latency_ms==null?'Sem média no período':`Média ${Number(external.average_latency_ms).toFixed(1)} ms · pico ${Number(external.peak_latency_ms).toFixed(1)} ms`;
  tone($('latency'),latency===null?'warn':latency<300?'good':latency<500?'warn':'bad');
  const protocol=[external.http_status_code!=null?`HTTP ${Math.round(external.http_status_code)}`:data.asset?.monitor_profile==='tcp'?'Conexão TCP':'',external.tls_days_remaining!=null?`TLS válido por ${Number(external.tls_days_remaining).toFixed(1)} dias`:data.asset?.target?.startsWith('https://')?'Certificado sem amostra':''].filter(Boolean).join(' · ');
  const changed=external.last_state_change_at?new Date(external.last_state_change_at*1000).toLocaleString('pt-BR'):'Nenhuma mudança observada';
  const externalBody=serviceObservationState(external.status)||`<div class="service-observation-kpis"><div><span>Disponibilidade</span><strong>${observableValue(external.availability_percent,'%',2)}</strong><small>${external.successful_samples} sucesso(s) / ${external.failed_samples} falha(s)</small></div><div><span>Latência média</span><strong>${observableValue(external.average_latency_ms,' ms')}</strong><small>Atual ${observableValue(external.latency_ms,' ms')}</small></div><div><span>Pico de latência</span><strong>${observableValue(external.peak_latency_ms,' ms')}</strong><small>${external.outage_count} indisponibilidade(s)</small></div><div><span>Protocolo</span><strong>${escapeHtml(protocol||'Sem amostra')}</strong><small>Última mudança: ${escapeHtml(changed)}</small></div></div><div class="chart-grid-native service-observation-charts">${lineChart(external.availability_series,'Disponibilidade externa','#54e6a5',value=>`${(Number(value)*100).toFixed(0)}%`)}${lineChart(external.latency_series,'Latência externa','#67a8ff',value=>`${Number(value).toFixed(1)} ms`)}</div><p class="chart-source">Fonte: ${escapeHtml(external.source)} · última amostra ${external.collected_at?new Date(external.collected_at*1000).toLocaleString('pt-BR'):'não recebida'}</p>`;
  let applicationBody='<div class="source-empty"><strong>Sem instrumentação interna</strong><p>Este ativo possui a visão externa de disponibilidade e latência. Métricas de rotas são exibidas somente para a API instrumentada.</p></div>';
  if(application.applicable){
    const statusMessage=serviceObservationState(application.status);
    const endpoints=(application.slow_endpoints||[]).map(item=>`<li><code>${escapeHtml(item.endpoint)}</code><strong>${Number(item.p95_latency_ms).toFixed(1)} ms</strong></li>`).join('');
    applicationBody=statusMessage||`<div class="service-observation-kpis application-kpis"><div><span>Requisições/min</span><strong>${observableValue(application.requests_per_minute,'',1)}</strong><small>${application.requests_total==null?'Sem total':`${Math.round(application.requests_total)} no período`}</small></div><div><span>Erros 5xx</span><strong>${application.server_errors==null?'—':Math.round(application.server_errors)}</strong><small>${observableValue(application.error_rate_percent,'%',2)} das requisições recentes</small></div><div><span>Respostas 4xx</span><strong>${application.client_errors==null?'—':Math.round(application.client_errors)}</strong><small>Cliente, autenticação ou permissão</small></div><div><span>Latência p95</span><strong>${observableValue(application.p95_latency_ms,' ms')}</strong><small>95% concluídas abaixo deste valor</small></div><div><span>PostgreSQL</span><strong class="${application.database_available===true?'good':application.database_available===false?'bad':'warn'}">${application.database_available===true?'Disponível':application.database_available===false?'Indisponível':'Sem dados'}</strong><small>Dependência consultada pelo exporter</small></div></div><div class="chart-grid-native service-observation-charts">${lineChart(application.request_rate_series,'Requisições por minuto','#54e6a5',value=>`${Number(value).toFixed(1)} req/min`)}${lineChart(application.error_rate_series,'Taxa de erros 5xx','#ff667d',value=>`${Number(value).toFixed(2)}%`)}${lineChart(application.p95_latency_series,'Latência p95 da API','#f6c85f',value=>`${Number(value).toFixed(1)} ms`)}</div><div class="slow-endpoints"><div><span>ROTAS MAIS LENTAS</span><small>p95 dos últimos cinco minutos</small></div>${endpoints?`<ol>${endpoints}</ol>`:'<p>Sem amostras suficientes por rota.</p>'}</div><p class="chart-source">Fonte: ${escapeHtml(application.source)} · rotas de saúde e coleta foram excluídas.</p>`;
  }
  $('service-observability').innerHTML=`<section class="service-observation-section"><div class="service-observation-title"><div><span>VISÃO EXTERNA</span><h3>Disponibilidade percebida</h3></div><small>Período: ${escapeHtml(data.period)}</small></div>${externalBody}</section><section class="service-observation-section"><div class="service-observation-title"><div><span>APLICAÇÃO E API</span><h3>Comportamento interno</h3></div><small>Sem dados estimados</small></div>${applicationBody}</section>`;
}
async function loadServiceObservability(silent=false){
  if(!selectedServiceId)return;
  if(!silent)$('service-observability').innerHTML='<div class="source-empty"><strong>Consultando métricas</strong><p>Carregando observações externas e internas do ativo.</p></div>';
  try{const period=$('service-observability-period').value,response=await fetch(`/api/assets/${selectedServiceId}/service-observability?period=${encodeURIComponent(period)}`,{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Observabilidade indisponível.');renderServiceObservability(data);}catch(error){$('service-observability').innerHTML=`<div class="source-empty"><strong>Não foi possível consultar o ativo</strong><p>${escapeHtml(error.message)}</p></div>`;}
}
async function refresh() {
  try {
    const response = await fetch('/api/dashboard/summary', {cache:'no-store'});
    if (!response.ok) throw new Error();
    renderSummary(await response.json());
  } catch (_) {
    $('error').hidden = false;
    $('global-services').textContent = '—'; $('global-services-detail').textContent = 'Telemetria indisponível';
    $('global-alerts').textContent = '—'; $('global-alerts-detail').textContent = 'Estado desconhecido';
    $('global-alerts-panel').hidden = true; $('global-alerts-list').innerHTML = ''; $('global-alerts-toggle').hidden = true; $('global-alerts-toggle').setAttribute('aria-expanded','false'); $('global-alerts-toggle').textContent='Ver detalhes';
    commandTone('global-services','bad-state'); commandTone('global-alerts','bad-state');
  }
}

const profileNames = {basic:'Disponibilidade',server:'Servidor protegido',network:'Firewall monitorado'};
const agentStates = {
  online:['Agente conectado','Dados recebidos nos últimos 60 segundos.'],
  offline:['Sem comunicação recente','Confira o serviço do agente e a conexão.'],
  pending:['Aguardando primeiro envio','Execute o instalador em Instalar proteção.'],
  not_connected:['Proteção não instalada','Use Instalar proteção para iniciar a coleta.']
};
const stateLabel = asset => (agentStates[asset.agent_state] || ['Estado desconhecido'])[0];
const profileDescriptions = {
  basic:'Disponibilidade e latência do destino cadastrado, sem necessidade de agente.',
  server:'CPU, memória, disco, inventário, vulnerabilidades, logins e integridade de arquivos. Requer o instalador CyberGov.',
  network:'Eventos de firewall e autenticação por Syslog; métricas do equipamento podem ser coletadas por SNMP.'
};
function resourceValue(value) { const number=Number(value); return Number.isFinite(number) ? Math.max(0,Math.min(100,number)) : 0; }
function resourceTone(value) { return value >= 85 ? 'critical' : value >= 70 ? 'warning' : 'healthy'; }
function resourceCard(label, rawValue, detail) {
  const value=resourceValue(rawValue), status=resourceTone(value);
  return `<div class="resource-card ${status}"><div class="resource-heading"><span>${escapeHtml(label)}</span><strong>${value.toFixed(1)}%</strong></div><div class="resource-track" role="progressbar" aria-label="${escapeHtml(label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${value.toFixed(1)}"><i style="width:${value.toFixed(1)}%"></i></div><small>${escapeHtml(detail)}</small></div>`;
}
function formatBytes(value){const number=Number(value);if(!Number.isFinite(number))return 'Sem dados';const units=['B','KB','MB','GB','TB'];let current=number,index=0;while(current>=1024&&index<units.length-1){current/=1024;index++;}return `${current.toFixed(index?1:0)} ${units[index]}`;}
function agentOperationalDetails(snapshot){
  const metrics=snapshot.metrics||{},partitions=snapshot.partitions||[],services=snapshot.services||[],processes=snapshot.processes||[];
  return `<div class="agent-operational-grid"><div><b>Uptime</b><strong>${metrics.uptime_seconds==null?'Sem dados':`${(Number(metrics.uptime_seconds)/86400).toFixed(1)} dias`}</strong><small>Carga: ${metrics.load_1m==null?'—':Number(metrics.load_1m).toFixed(2)} / ${metrics.load_5m==null?'—':Number(metrics.load_5m).toFixed(2)} / ${metrics.load_15m==null?'—':Number(metrics.load_15m).toFixed(2)}</small></div><div><b>Rede acumulada</b><strong>↓ ${formatBytes(metrics.network_rx_bytes)}</strong><small>↑ ${formatBytes(metrics.network_tx_bytes)} desde o boot</small></div><div><b>Partições</b><strong>${partitions.length||'Sem dados'}</strong><small>${partitions.map(item=>`${escapeHtml(item.mount)} ${Number(item.percent).toFixed(1)}%`).join(' · ')||'Coleta não recebida'}</small></div></div>${services.length||processes.length?`<div class="agent-state-lists"><div><b>Serviços autorizados</b>${services.map(item=>`<span class="state ${item.state==='active'?'up':'down'}">${escapeHtml(item.name)} · ${escapeHtml(item.state)}</span>`).join('')||'<small>Nenhum</small>'}</div><div><b>Processos autorizados</b>${processes.map(item=>`<span class="state ${item.state==='running'?'up':'down'}">${escapeHtml(item.name)} · ${escapeHtml(item.state)}</span>`).join('')||'<small>Nenhum</small>'}</div></div>`:''}`;
}
function fillSelector(id, assets, includeAll=false) {
  const select=$(id), selected=select.value;
  select.innerHTML=(includeAll ? '<option value="all">Todos os ativos</option>' : '') + assets.map(asset => `<option value="${escapeHtml(asset.id)}">${escapeHtml(asset.name)} · ${escapeHtml(asset.asset_type)}</option>`).join('');
  if ([...select.options].some(option => option.value === selected)) select.value=selected;
}
function renderServer(asset) {
  if (!asset.agent_snapshot) return `<article class="server-card no-data"><div class="server-header"><div><span class="server-kicker">SERVIDOR CADASTRADO</span><h3>${escapeHtml(asset.name)}</h3><p>${escapeHtml(asset.target)}</p></div><span class="state down">${escapeHtml(stateLabel(asset))}</span></div><div class="server-empty"><strong>Aguardando a primeira telemetria</strong><span>Verifique o agente para receber CPU, memória, disco e inventário.</span></div></article>`;
  const metrics=asset.agent_snapshot.metrics || {}, inventory=asset.agent_snapshot.inventory || {}, online=asset.agent_state === 'online';
  const lastSeen=asset.agent_last_seen ? new Date(asset.agent_last_seen).toLocaleString('pt-BR') : 'Não informado';
  return `<article class="server-card ${online ? '' : 'historical'}"><div class="server-header"><div><span class="server-kicker">${escapeHtml(inventory.hostname || asset.target)}</span><h3>${escapeHtml(asset.name)}</h3><p>${escapeHtml(inventory.os || 'Sistema não informado')} · ${escapeHtml(inventory.architecture || 'Arquitetura não informada')}</p></div><span class="state ${online ? 'up' : 'down'}">${escapeHtml(stateLabel(asset))}</span></div>${online ? '' : '<div class="history-warning">Leitura histórica — o agente não está se comunicando agora.</div>'}<div class="server-resources">${resourceCard('CPU',metrics.cpu_percent,'Utilização no último heartbeat')}${resourceCard('Memória',metrics.memory_percent,'Memória física utilizada')}${resourceCard('Disco raiz',metrics.disk_percent,'Ocupação do sistema de arquivos /')}</div>${agentOperationalDetails(asset.agent_snapshot)}<div class="server-footer"><span><b>Fonte</b> Agente CyberGov</span><span><b>Último heartbeat</b> ${escapeHtml(lastSeen)}</span><span><b>Kernel</b> ${escapeHtml(inventory.kernel || 'Não informado')}</span><span><b>Agente</b> ${escapeHtml(asset.agent_snapshot.agent_version || 'Não informado')}</span></div></article>`;
}

async function loadServerServiceChecks(){
  if(!selectedServerId)return;
  try{const period=$('service-check-period').value,response=await fetch(`/api/assets/${selectedServerId}/service-checks/metrics?period=${encodeURIComponent(period)}`,{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Verificações indisponíveis.');
    $('server-service-checks').innerHTML=(data.checks||[]).map(item=>serviceCheckCard(item,data.period)).join('')||'<div class="source-empty"><strong>Nenhuma verificação adicional</strong><p>Adicione HTTP, HTTPS ou uma porta TCP para este servidor.</p></div>';
    document.querySelectorAll('[data-toggle-check]').forEach(button=>button.addEventListener('click',()=>updateServiceCheck(button.dataset.toggleCheck,{enabled:button.dataset.enabled!=='true'})));
    document.querySelectorAll('[data-delete-check]').forEach(button=>button.addEventListener('click',()=>deleteServiceCheck(button.dataset.deleteCheck)));
  }catch(error){$('server-service-checks').innerHTML=`<p class="empty">${escapeHtml(error.message)}</p>`;}
}
function serviceCheckCard(item,period){
  const state=item.state==='ok'?'Disponível':item.state==='critical'?'Indisponível':item.state==='disabled'?'Desabilitado':item.state==='source_unavailable'?'Fonte indisponível':'Sem dados';
  const availability=item.availability_percent==null?'—':`${Number(item.availability_percent).toFixed(2)}%`,average=item.average_latency_ms==null?'—':`${Number(item.average_latency_ms).toFixed(1)} ms`,peak=item.peak_latency_ms==null?'—':`${Number(item.peak_latency_ms).toFixed(1)} ms`;
  const protocol=[item.http_status_code!=null?`HTTP ${Math.round(item.http_status_code)}`:'',item.tls_days_remaining!=null?`TLS: ${Number(item.tls_days_remaining).toFixed(1)} dias`:``].filter(Boolean).join(' · ');
  const changed=item.last_state_change_at?new Date(item.last_state_change_at*1000).toLocaleString('pt-BR'):'Nenhuma mudança observada';
  return `<article class="check-card service-observability ${item.state}"><div class="check-card-heading"><div><span>${escapeHtml(item.check_type.toUpperCase())} · ${escapeHtml(period)}</span><h3>${escapeHtml(item.name)}</h3><small>${escapeHtml(item.target)}</small></div><strong>${state}</strong></div><div class="check-health-grid"><div><span>Disponibilidade</span><b>${availability}</b><small>${item.successful_samples} sucesso(s) / ${item.failed_samples} falha(s)</small></div><div><span>Latência atual</span><b>${item.latency_ms==null?'—':`${Number(item.latency_ms).toFixed(1)} ms`}</b><small>Média ${average}</small></div><div><span>Pico</span><b>${peak}</b><small>${item.outage_count} indisponibilidade(s)</small></div></div><p>${protocol||'Conexão TCP: abertura da sessão validada'} · Última mudança: ${escapeHtml(changed)}</p><p>Última amostra: ${item.collected_at?new Date(item.collected_at*1000).toLocaleString('pt-BR'):'sem amostra'} · Fonte: Prometheus / Blackbox</p><div><button type="button" data-toggle-check="${item.id}" data-enabled="${item.enabled}">${item.enabled?'Desabilitar':'Habilitar'}</button><button type="button" data-delete-check="${item.id}">Remover</button></div></article>`;
}
async function loadAgentPolicy(){if(!selectedServerId)return;try{const response=await fetch(`/api/assets/${selectedServerId}/agent-policy`,{cache:'no-store'}),policy=await apiJson(response);if(!response.ok)throw new Error(policy.message);$('agent-policy-summary').innerHTML=`<span>Rede: <b>${policy.collect_network?'ativa':'desativada'}</b></span><span>Partições: <b>${policy.collect_partitions?'ativas':'desativadas'}</b></span><span>Serviços: <b>${(policy.services||[]).map(escapeHtml).join(', ')||'nenhum'}</b></span><span>Processos: <b>${(policy.processes||[]).map(escapeHtml).join(', ')||'nenhum'}</b></span>`;$('agent-policy-dialog').dataset.policy=JSON.stringify(policy);}catch(_){$('agent-policy-summary').innerHTML='<p class="empty">Política indisponível.</p>';}}
async function updateServiceCheck(id,payload){const response=await fetch(`/api/assets/${selectedServerId}/service-checks/${id}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),data=await apiJson(response);if(!response.ok)alert(data.message);loadServerServiceChecks();}
async function deleteServiceCheck(id){if(!confirm('Remover esta verificação?'))return;const response=await fetch(`/api/assets/${selectedServerId}/service-checks/${id}`,{method:'DELETE'}),data=await apiJson(response);if(!response.ok)alert(data.message);loadServerServiceChecks();}

function catalogCard(asset, sector, status, statusClass, description) {
  return `<article class="catalog-card"><button type="button" class="catalog-open" data-sector="${sector}" data-asset-id="${escapeHtml(asset.id || asset.asset_id)}"><span class="catalog-type">${escapeHtml(asset.asset_type || sector)}</span><strong>${escapeHtml(asset.name)}</strong><small>${escapeHtml(asset.target || '')}</small></button><div class="catalog-card-footer"><span>${escapeHtml(description)}</span><span class="state ${statusClass}">${escapeHtml(status)}</span></div></article>`;
}
function bindCatalogCards() {
  document.querySelectorAll('.catalog-open').forEach(button => button.addEventListener('click', () => openAssetDetail(button.dataset.sector, button.dataset.assetId)));
}
function filteredText(asset, query) {
  return [asset.name, asset.target, asset.owner, asset.asset_type, asset.agent_snapshot?.inventory?.os].join(' ').toLowerCase().includes(query.trim().toLowerCase());
}
function renderNetworkCatalog() {
  const query=$('network-search').value, filter=$('network-filter').value;
  const devices=assetsCache.filter(asset=>['network','iot'].includes(asset.asset_type) || asset.snmp_enabled).filter(asset=>filteredText(asset,query)).filter(asset=>filter==='all'||(filter==='enabled'?asset.snmp_enabled:!asset.snmp_enabled));
  $('network-list').innerHTML=devices.map(asset=>catalogCard(asset,'network',asset.snmp_enabled?'SNMP habilitado':'Sem SNMP',asset.snmp_enabled?'up':'down',asset.owner||'Responsável não informado')).join('')||'<div class="source-empty"><strong>Nenhum dispositivo encontrado</strong><p>Ajuste a busca ou o filtro selecionado.</p></div>';
  bindCatalogCards();
}
function renderServerCatalog() {
  const query=$('server-search').value, filter=$('server-filter').value;
  const servers=assetsCache.filter(asset=>asset.monitor_profile==='agent').filter(asset=>filteredText(asset,query)).filter(asset=>filter==='all'||(filter==='offline'?asset.agent_state==='offline':filter==='pending'?['pending','not_connected'].includes(asset.agent_state):asset.agent_state===filter));
  $('server-list').innerHTML=servers.map(asset=>catalogCard(asset,'server',stateLabel(asset),asset.agent_state==='online'?'up':'down',asset.agent_snapshot?.inventory?.os||asset.owner||'Aguardando inventário')).join('')||'<div class="source-empty"><strong>Nenhum servidor encontrado</strong><p>Ajuste a busca ou o filtro selecionado.</p></div>';
  bindCatalogCards();
}
function renderServiceCatalog() {
  if (!summaryCache) return;
  const query=$('service-search').value.trim().toLowerCase(),filter=$('service-filter').value;
  const services=summaryCache.services.filter(service=>[service.name,service.target,service.asset_type].join(' ').toLowerCase().includes(query)).filter(service=>filter==='all'||(filter==='available'?service.available:!service.available));
  $('service-catalog-list').innerHTML=services.map(service=>catalogCard(service,'service',service.available?'Disponível':'Indisponível',service.available?'up':'down',`${Number(service.latency_ms||0).toFixed(1)} ms · ${(service.criticality||'medium').toUpperCase()}`)).join('')||'<div class="source-empty"><strong>Nenhum serviço encontrado</strong><p>Ajuste a busca ou o filtro selecionado.</p></div>';
  bindCatalogCards();
}
function openAssetDetail(sector, assetId) {
  if (sector==='network') {
    const asset=assetsCache.find(item=>item.id===assetId); if(!asset)return;
    $('network-catalog').hidden=true; $('network-detail').hidden=false; $('network-detail-title').textContent=asset.name; $('network-detail-meta').textContent=`${asset.target} · responsável ${asset.owner}`;
    if(asset.snmp_enabled){$('snmp-asset').value=asset.id;loadSnmpMetrics();}else{$('snmp-dashboard').innerHTML='<div class="source-empty"><strong>SNMP não habilitado neste dispositivo</strong><p>Ative a coleta na área Configuração para receber uptime, interfaces, tráfego e erros.</p></div>';}
  } else if (sector==='server') {
    const asset=assetsCache.find(item=>item.id===assetId); if(!asset)return;
    selectedServerId=asset.id; $('server-catalog').hidden=true; $('server-detail').hidden=false; $('agent-hosts').innerHTML=renderServer(asset);
    loadServerServiceChecks(); loadAgentPolicy();
  } else if (sector==='service') {
    selectedServiceId=assetId; $('service-catalog').hidden=true; $('service-detail').hidden=false; $('service-detail-title').textContent=summaryCache?.services.find(item=>item.asset_id===assetId)?.name||'Serviço'; if(summaryCache)renderSummary(summaryCache); loadServiceObservability();
  }
}
function closeAssetDetail(sector) {
  if(sector==='network'){$('network-detail').hidden=true;$('network-catalog').hidden=false;}
  if(sector==='server'){$('server-detail').hidden=true;$('server-catalog').hidden=false;selectedServerId=null;}
  if(sector==='service'){$('service-detail').hidden=true;$('service-catalog').hidden=false;selectedServiceId=null;}
}
function assetIsExposed(asset){
  const target=String(asset.target||'').toLowerCase();
  return ['http','tcp'].includes(asset.monitor_profile)||/^https?:\/\//.test(target)||['web','api'].includes(asset.asset_type);
}
function assetHasSecurity(asset){return asset.security_state==='linked'||['agent','syslog'].includes(asset.monitor_profile);}
function assetIsStale(asset){return asset.monitor_profile==='agent'&&asset.agent_state!=='online';}
function renderAttackSurface(){
  const filter=$('surface-filter').value;
  const classified=assetsCache.map(asset=>({...asset,exposed:assetIsExposed(asset),covered:assetHasSecurity(asset),stale:assetIsStale(asset)}));
  const visible=classified.filter(asset=>filter==='all'||(filter==='internet'&&asset.exposed)||(filter==='uncovered'&&!asset.covered)||(filter==='stale'&&asset.stale));
  $('surface-total').textContent=classified.length;
  $('surface-exposed').textContent=classified.filter(asset=>asset.exposed).length;
  $('surface-uncovered').textContent=classified.filter(asset=>!asset.covered).length;
  $('surface-stale').textContent=classified.filter(asset=>asset.stale).length;
  $('surface-results').innerHTML=visible.map(asset=>`<article class="surface-card ${!asset.covered?'surface-risk':''}"><div class="surface-card-head"><div><span>${escapeHtml((asset.asset_type||'other').toUpperCase())}</span><h3>${escapeHtml(asset.name)}</h3><p>${escapeHtml(asset.target)}</p></div><strong class="${asset.exposed?'exposed':'internal'}">${asset.exposed?'EXPOSIÇÃO POTENCIAL':'INTERNO / NÃO CONFIRMADO'}</strong></div><div class="surface-facts"><span><b>Responsável</b>${escapeHtml(asset.owner)}</span><span><b>Coleta</b>${escapeHtml(asset.monitor_profile||'não definida')}</span><span><b>Segurança</b>${asset.covered?'Cobertura vinculada':'Sem cobertura vinculada'}</span><span><b>Telemetria</b>${asset.stale?'Sem comunicação recente':asset.monitor_profile==='agent'?'Agente online ou pendente':'Coleta sem agente'}</span></div><div class="coverage">${asset.snmp_enabled?'<span>SNMP</span>':''}${asset.monitor_profile==='syslog'?'<span>Syslog</span>':''}${asset.monitor_profile==='agent'?'<span>Agente</span>':''}${asset.exposed?'<span>Revisar exposição</span>':''}</div></article>`).join('')||'<div class="source-empty"><strong>Nenhum ativo neste filtro</strong><p>O inventário atual não contém itens que atendam ao critério selecionado.</p></div>';
}
function renderDataSources(){
  const definitions=[
    {name:'Agente CyberGov + Wazuh',kind:'Endpoints e servidores',match:a=>a.monitor_profile==='agent',data:'CPU, memória, disco, inventário, eventos e vulnerabilidades'},
    {name:'Syslog + Wazuh',kind:'Firewalls e rede',match:a=>a.monitor_profile==='syslog',data:'Autenticação, firewall, configuração e alertas'},
    {name:'SNMP + Prometheus',kind:'Dispositivos de rede',match:a=>a.snmp_enabled,data:'Uptime, interfaces, tráfego e erros'},
    {name:'Blackbox + Prometheus',kind:'Serviços e aplicações',match:a=>['http','tcp'].includes(a.monitor_profile),data:'Disponibilidade e tempo de resposta'}
  ];
  $('source-results').innerHTML=definitions.map(source=>{const matched=assetsCache.filter(source.match),active=matched.length>0;return `<article class="source-card ${active?'connected':'empty-source'}"><div><span>${escapeHtml(source.kind)}</span><h3>${escapeHtml(source.name)}</h3></div><strong>${active?'CONFIGURADA':'SEM ATIVOS'}</strong><p>${escapeHtml(source.data)}</p><small>${matched.length} ativo(s) associado(s). A saúde da fonte é validada nas telas operacionais.</small></article>`;}).join('');
}
async function loadAssets() {
  try {
    const response=await fetch('/api/assets',{cache:'no-store'});
    if (!response.ok) throw new Error();
    assetsCache=await response.json();
    snmpAssets=assetsCache.filter(asset=>asset.snmp_enabled);
    protectedAssets=assetsCache.filter(asset=>['agent','syslog'].includes(asset.monitor_profile));
    fillSelector('snmp-asset',snmpAssets);
    fillSelector('vulnerability-asset',protectedAssets.filter(asset=>asset.monitor_profile==='agent'));
    fillSelector('criticality-asset',assetsCache,true);
    fillSelector('event-asset',protectedAssets);
    if($('vulnerability-asset').value && historyAssetLoaded!==$('vulnerability-asset').value) loadVulnerabilityHistory();
    $('asset-count').textContent=`${assetsCache.length} ativo${assetsCache.length===1?'':'s'}`;
    $('asset-list').innerHTML=assetsCache.map(asset=>`<div class="asset-item"><div><strong>${escapeHtml(asset.name)}</strong><small>${escapeHtml(asset.target)}</small><small>Responsável: ${escapeHtml(asset.owner)}</small><div class="coverage"><span>${asset.monitor_profile==='agent'?'Agentes CyberGov + Wazuh':asset.monitor_profile==='syslog'?'Eventos via Syslog / Wazuh':'Verificação externa'}</span>${asset.snmp_enabled?'<span>SNMP habilitado</span>':''}<span>Segurança: ${asset.security_state==='linked'?'vinculada':'não conectada'}</span></div></div><div class="asset-actions"><span class="profile-chip">${profileNames[asset.protection_profile]||asset.protection_profile}</span><button type="button" class="edit-asset" data-id="${asset.id}">Editar</button>${['network','iot','server'].includes(asset.asset_type)?`<button type="button" class="toggle-snmp" data-id="${asset.id}" data-enabled="${asset.snmp_enabled}">${asset.snmp_enabled?'Desativar SNMP':'Ativar SNMP'}</button>`:''}${asset.monitor_profile==='agent'?`<button type="button" class="connect-agent" data-id="${asset.id}">Instalar proteção</button><button type="button" class="revoke-agent" data-id="${asset.id}">Revogar telemetria</button>`:''}<button type="button" class="delete-asset" data-id="${asset.id}">Remover</button></div></div>`).join('')||'<p class="empty">Nenhum ativo cadastrado.</p>';
    const servers=assetsCache.filter(asset=>asset.monitor_profile==='agent'), online=servers.filter(asset=>asset.agent_state==='online').length;
    const linked=protectedAssets.filter(asset=>asset.security_state==='linked').length;
    $('global-agents').textContent=`${online}/${servers.length}`; $('global-agents-detail').textContent=servers.length?`${servers.length-online} sem comunicação recente`:'Nenhum servidor com agente';
    commandTone('global-agents',servers.length===0?'warn-state':online===servers.length?'good-state':'warn-state');
    $('global-protection').textContent=`${linked}/${protectedAssets.length}`; $('global-protection-detail').textContent=protectedAssets.length?`${protectedAssets.length-linked} aguardando vínculo`:'Nenhum ativo protegido';
    commandTone('global-protection',protectedAssets.length===0?'warn-state':linked===protectedAssets.length?'good-state':'warn-state');
    renderNetworkCatalog();
    renderServerCatalog();
    renderAttackSurface();
    renderDataSources();
    if(selectedServerId){const selected=servers.find(asset=>asset.id===selectedServerId);$('agent-hosts').innerHTML=selected?renderServer(selected):'<p class="empty">O servidor selecionado não está mais disponível.</p>';}
    document.querySelectorAll('.edit-asset').forEach(button=>button.addEventListener('click',()=>openAssetEditor(button.dataset.id)));
    document.querySelectorAll('.delete-asset').forEach(button=>button.addEventListener('click',()=>removeAsset(button.dataset.id)));
    document.querySelectorAll('.connect-agent').forEach(button=>button.addEventListener('click',()=>connectAgent(button.dataset.id)));
    document.querySelectorAll('.revoke-agent').forEach(button=>button.addEventListener('click',()=>revokeAgent(button.dataset.id)));
    document.querySelectorAll('.toggle-snmp').forEach(button=>button.addEventListener('click',()=>toggleSnmp(button.dataset.id,button.dataset.enabled!=='true')));
  } catch (_) {
    $('asset-list').innerHTML='<p class="empty">Não foi possível carregar o inventário.</p>';
    $('server-list').innerHTML='<p class="empty">Não foi possível atualizar os servidores.</p>';
    $('network-list').innerHTML='<p class="empty">Não foi possível atualizar os dispositivos.</p>';
    $('global-agents').textContent='—'; $('global-agents-detail').textContent='Inventário indisponível';
    $('global-protection').textContent='—'; $('global-protection-detail').textContent='Inventário indisponível';
  }
}

function lineChart(series,label,color,formatter=formatRate) {
  const clean=(series||[]).map(point=>[finiteNumber(point?.[0]),finiteNumber(point?.[1])]).filter(point=>point[0]!==null&&point[1]!==null);
  if (clean.length<2) return `<div class="native-chart empty-chart">Sem amostras de ${escapeHtml(label)} no período.</div>`;
  const values=clean.map(point=>point[1]), max=Math.max(...values,1), minTime=clean[0][0], maxTime=clean[clean.length-1][0], range=Math.max(maxTime-minTime,1);
  const path=clean.map((point,index)=>`${index?'L':'M'}${24+((point[0]-minTime)/range)*652},${142-(point[1]/max)*110}`).join(' ');
  return `<div class="native-chart"><div class="chart-heading"><span>${escapeHtml(label)}</span><strong>${escapeHtml(formatter(values[values.length-1]))}</strong></div><svg viewBox="0 0 700 166" role="img" aria-label="${escapeHtml(label)}"><path class="chart-grid" d="M24 32H676M24 87H676M24 142H676"/><path class="chart-line" style="stroke:${color}" d="${path}"/></svg></div>`;
}
function finiteNumber(value) { if(value===null||value===undefined||value==='')return null;const number=Number(value);return Number.isFinite(number)?number:null; }
function formatRate(value) { const n=finiteNumber(value); if(n===null)return 'Sem dados';return n>=1e9?`${(n/1e9).toFixed(1)} Gb/s`:n>=1e6?`${(n/1e6).toFixed(1)} Mb/s`:n>=1e3?`${(n/1e3).toFixed(1)} kb/s`:`${n.toFixed(1)} b/s`; }
function formatUptime(seconds) { const value=finiteNumber(seconds);if(value===null)return 'Sem dados';const days=Math.floor(value/86400),hours=Math.floor((value%86400)/3600);return `${days}d ${hours}h`; }
function formatBytes(value) { const bytes=finiteNumber(value);if(bytes===null)return 'Sem dados';return bytes>=1073741824?`${(bytes/1073741824).toFixed(1)} GiB`:bytes>=1048576?`${(bytes/1048576).toFixed(1)} MiB`:`${(bytes/1024).toFixed(1)} KiB`; }
function formatPercent(value) { const number=finiteNumber(value);return number===null?'Sem dados':`${number.toFixed(1)}%`; }
function snmpResource(label,value,detail){const parsed=finiteNumber(value),known=parsed!==null,number=known?Math.max(0,Math.min(100,parsed)):0,tone=!known?'unknown':number>=85?'critical':number>=70?'warning':'normal';return `<article class="snmp-resource ${tone}"><div><span>${escapeHtml(label)}</span><strong>${known?`${number.toFixed(1)}%`:'Sem dados'}</strong></div><div class="snmp-resource-track"><i style="width:${number}%"></i></div><small>${escapeHtml(detail)}</small></article>`;}
function physicalInterfaces(interfaces){return (interfaces||[]).filter(item=>!/(^lo\d*$|pflog|pfsync|enc\d|bridge|carp|vlan)/i.test(`${item.name} ${item.description}`)).slice(0,2);}
function portStateLabel(state){return ({up:'UP',admin_down:'ADMIN DOWN',link_down:'SEM LINK',unknown:'SEM LEITURA'})[state]||'SEM LEITURA';}
function renderPortBoard(data){
  const real=physicalInterfaces(data.interfaces),roleIps={WAN:data.target,LAN:'IP LAN não mapeado'};
  const realPorts=real.map((item,index)=>({...item,port:index+1,role:index===0?'WAN':'LAN',ip:index===0?roleIps.WAN:roleIps.LAN,simulated:false}));
  const demoStates=Array.from({length:24},(_,index)=>index%7===5?'link_down':index%5===3?'admin_down':'up');
  const ports=[...realPorts,...demoStates.slice(0,24-realPorts.length).map((state,index)=>({port:realPorts.length+index+1,name:`Porta ${realPorts.length+index+1}`,description:'Posição demonstrativa',role:'SIM',ip:'Sem interface física vinculada',state,simulated:true}))];
  const cards=ports.map(port=>`<article class="network-port port-${port.state} ${port.simulated?'simulated':'real'}" title="${escapeHtml(port.description||port.name)}"><div><strong>${String(port.port).padStart(2,'0')}</strong><span>${escapeHtml(port.role)}</span></div><small>${port.simulated?'SIMULADA':escapeHtml(port.name)}</small><em>${portStateLabel(port.state)}</em></article>`).join('');
  const realDetails=realPorts.map(port=>`<article class="real-interface port-${port.state}"><div><span>${escapeHtml(port.role)} · ${escapeHtml(port.name)}</span><strong>${portStateLabel(port.state)}</strong></div><p>${escapeHtml(port.ip)} · ifIndex ${escapeHtml(port.index)}</p><small>Estado administrativo ${port.admin_status??'—'} · estado operacional ${port.oper_status??'—'}</small></article>`).join('')||'<div class="source-empty"><strong>Interfaces físicas não identificadas</strong><p>O SNMP respondeu, mas não entregou duas interfaces físicas classificáveis.</p></div>';
  return `<section class="port-monitor"><div class="port-monitor-title"><div><span>MAPA DE INTERFACES</span><h3>Firewall · modelo visual de 24 portas</h3></div><small>2 posições reais quando disponíveis · demais posições identificadas como simulação</small></div><div class="port-chassis"><div class="port-brand"><strong>CyberGov</strong><span>NETWORK INTERFACE MONITOR</span></div><div class="port-grid">${cards}</div><div class="port-led"><i></i> SNMP ativo</div></div><div class="port-legend"><span><i class="up"></i>UP</span><span><i class="admin"></i>Administrativamente down</span><span><i class="down"></i>Sem link</span><span><i class="unknown"></i>Sem leitura</span><span><b>SIM</b> Posição demonstrativa</span></div><div class="real-interface-grid">${realDetails}</div><p class="port-disclaimer">As portas 01 e 02 usam estados SNMP reais das primeiras interfaces físicas detectadas. Confirme no pfSense se a ordem corresponde a WAN e LAN; as posições marcadas como SIM existem apenas para demonstrar o componente visual.</p></section>`;
}
async function loadSnmpMetrics(silent=false) {
  const id=$('snmp-asset').value;
  if (!id) { $('snmp-dashboard').innerHTML='<p class="empty">Nenhum dispositivo com SNMP habilitado.</p>'; return; }
  if(!silent)$('snmp-dashboard').innerHTML='<p class="empty">Consultando telemetria SNMP...</p>';
  try {
    const response=await fetch(`/api/assets/${id}/snmp?period=${encodeURIComponent($('snmp-period').value)}`,{cache:'no-store'}),data=await response.json();
    if (!response.ok) throw new Error(data.message||'SNMP indisponível');
    const state=data.available===null?'Desconhecido':data.available?'Disponível':'Indisponível';
    $('snmp-dashboard').innerHTML=`<div class="snmp-summary"><div><span>Estado</span><strong class="${data.available===true?'good':data.available===false?'bad':'warn'}">${state}</strong></div><div><span>Uptime</span><strong>${formatUptime(data.uptime_seconds)}</strong></div><div><span>Interfaces UP</span><strong>${data.interfaces_up??'—'}</strong></div><div><span>Interfaces fora de UP</span><strong>${data.interfaces_down??'—'}</strong></div></div><div class="snmp-resource-grid">${snmpResource('CPU',data.cpu_percent,'Utilização média reportada pelo UCD-SNMP')}${snmpResource('Memória RAM',data.memory_percent,`${formatBytes(data.memory_used_bytes)} de ${formatBytes(data.memory_total_bytes)}`)}${snmpResource('Memória interna',data.storage_percent,'Ocupação do armazenamento raiz via Host Resources')}</div>${renderPortBoard(data)}<div class="chart-grid-native">${lineChart(data.series.cpu_percent,'CPU','#f6c85f',formatPercent)}${lineChart(data.series.memory_percent,'Memória RAM','#b889ff',formatPercent)}${lineChart(data.series.storage_percent,'Memória interna','#ff914d',formatPercent)}${lineChart(data.series.in_bps,'Tráfego recebido','#54e6a5')}${lineChart(data.series.out_bps,'Tráfego enviado','#67a8ff')}${lineChart(data.series.errors_per_second,'Erros por segundo','#ff667d',value=>`${Number(value).toFixed(2)} erro(s)/s`)}</div><p class="chart-source">Fonte: ${escapeHtml(data.source)} · consulta ${new Date(data.collected_at*1000).toLocaleString('pt-BR')}</p>`;
  } catch(error) { $('snmp-dashboard').innerHTML=`<p class="empty">${escapeHtml(error.message)} O estado permanece desconhecido.</p>`; }
}

const severityNames={Critical:'Crítica',High:'Alta',Medium:'Média',Low:'Baixa',Unknown:'Não informada'};
const severityOrder=['Critical','High','Medium','Low','Unknown'];
const severityGuidance={Critical:'Prioridade imediata',High:'Prioridade alta',Medium:'Planejar correção',Low:'Acompanhar',Unknown:'Classificar'};
function canonicalSeverity(value) { return ({critical:'Critical',high:'High',medium:'Medium',low:'Low'})[String(value||'').trim().toLowerCase()]||'Unknown'; }
function safeHttpReference(value){try{const parsed=new URL(String(value||''));return ['http:','https:'].includes(parsed.protocol)?parsed.href:'';}catch(_){return '';}}
function securityDate(value){if(!value)return 'Não informada';const parsed=new Date(value);return Number.isNaN(parsed.getTime())?String(value):parsed.toLocaleString('pt-BR');}
function renderFinding(finding,owner) {
  const severity=canonicalSeverity(finding.severity);
  const mitigation=(finding.mitigation_steps||[finding.recommendation]).filter(Boolean),validation=(finding.validation_steps||[]).filter(Boolean);
  const references=(finding.references||[finding.reference]).map(safeHttpReference).filter(Boolean).slice(0,5);
  const cvss=finding.cvss_score==null?'Não informado':`${Number(finding.cvss_score).toFixed(1)}${finding.cvss_version?` · v${finding.cvss_version}`:''}`;
  const links=references.map((reference,index)=>{const host=new URL(reference).hostname;return `<a href="${escapeHtml(reference)}" target="_blank" rel="noopener noreferrer">${escapeHtml(host||`Referência ${index+1}`)}</a>`;}).join('');
  return `<article class="finding-card severity-${severity.toLowerCase()}"><div class="finding-heading"><div><span class="severity-pill">${severityNames[severity]}</span><strong>${escapeHtml(finding.cve)}</strong></div><span class="finding-package">${escapeHtml(finding.package)} · ${escapeHtml(finding.version)}</span></div>${finding.under_evaluation?'<p class="finding-evaluation">A fonte ainda está avaliando este registro. Confirme a aplicabilidade antes de alterar o ativo.</p>':''}<div class="finding-description"><b>Descrição técnica</b><p>${escapeHtml(finding.description||'A fonte não forneceu uma descrição técnica para esta CVE.')}</p></div><div class="finding-facts"><span><b>Versão instalada</b>${escapeHtml(finding.version)}</span><span><b>Condição vulnerável</b>${escapeHtml(finding.condition||'Não informada')}</span><span><b>CVSS</b>${escapeHtml(cvss)}</span><span><b>Estado</b>${escapeHtml(finding.status)}</span><span><b>Detectada em</b>${escapeHtml(securityDate(finding.detected_at))}</span><span><b>Fonte</b>${escapeHtml(finding.intelligence_source||'Wazuh CTI')}</span><span><b>Responsável</b>${escapeHtml(owner)}</span></div><div class="finding-action"><b>Mitigação · ${escapeHtml(finding.mitigation_priority||severityGuidance[severity])}</b><span>${escapeHtml(finding.recommendation)}</span></div><details class="finding-remediation"><summary>Ver plano de mitigação e validação</summary><div class="remediation-columns"><section><h4>Passos sugeridos</h4><ol>${mitigation.map(step=>`<li>${escapeHtml(step)}</li>`).join('')}</ol></section><section><h4>Como validar a correção</h4><ol>${validation.map(step=>`<li>${escapeHtml(step)}</li>`).join('')||'<li>Consultar novamente o inventário do ativo após a atualização.</li>'}</ol></section></div></details>${links?`<div class="finding-references"><b>Referências externas</b>${links}</div>`:'<p class="finding-reference">A fonte não forneceu uma referência externa validável.</p>'}</article>`;
}
function renderSeverityDashboard(item) {
  const grouped=Object.fromEntries(severityOrder.map(s=>[s,[]]));
  (item.vulnerabilities||[]).forEach(f=>grouped[canonicalSeverity(f.severity)].push(f));
  const counts=Object.fromEntries(severityOrder.map(s=>[s,Number(item.severity_counts?.[s]??grouped[s].length)]));
  const overview=severityOrder.map(s=>`<button type="button" class="severity-card severity-${s.toLowerCase()}" data-severity-target="severity-group-${s.toLowerCase()}"><span>${severityNames[s]}</span><strong>${counts[s]}</strong><small>${severityGuidance[s]}</small></button>`).join('');
  const groups=severityOrder.filter(s=>counts[s]>0||grouped[s].length).map(s=>{const key=s.toLowerCase(),totalLabel=counts[s]===1?'1 vulnerabilidade':`${counts[s]} vulnerabilidades`;return `<details id="severity-group-${key}" class="severity-group severity-${key}" ${s==='Critical'||s==='High'?'open':''}><summary><span><i></i>${severityNames[s]}<small>${severityGuidance[s]}</small></span><strong id="severity-count-${key}">${totalLabel}</strong></summary><div id="severity-findings-${key}" class="severity-findings">${grouped[s].map(f=>renderFinding(f,item.owner)).join('')||'<p class="empty">Nenhum detalhe recente desta categoria.</p>'}</div>${counts[s]?`<div class="vulnerability-page-controls"><div><strong>Resultados</strong><small id="severity-page-status-${key}">Prévia dos registros mais recentes</small></div><button type="button" class="vulnerability-page-button" data-vulnerability-page="${s}" data-after="" data-loaded="0">Ver todas</button></div>`:''}</details>`;}).join('');
  return `<section class="severity-dashboard"><div class="severity-dashboard-title"><div><span>PRIORIZAÇÃO</span><h3>Vulnerabilidades por criticidade</h3></div><small>Ativo: ${escapeHtml(item.name)}</small></div><div class="severity-overview">${overview}</div><div class="severity-groups">${groups||'<p class="empty">Nenhum achado retornado. Confirme a cobertura antes de interpretar como ausência de risco.</p>'}</div></section>`;
}
const securityReasonMessages={dns_failed:'A API não conseguiu localizar a engine.',connection_refused:'A engine recusou a conexão.',connection_timeout:'A engine não respondeu no tempo esperado.',authentication_failed:'A engine recusou as credenciais técnicas.',tls_verification_failed:'O certificado da engine não pôde ser validado.',missing_index:'A engine ainda não criou os índices.',service_starting_or_unavailable:'A engine está iniciando ou indisponível.',unexpected_http_status:'A engine respondeu de forma inesperada.'};
const eventCategoryNames={authentication_failure:'Falha de autenticação',authentication_success:'Autenticação aceita',firewall:'Evento de firewall',file_integrity:'Integridade de arquivos',privilege:'Privilégio ou conta',service:'Serviço do sistema',intrusion:'Possível intrusão',configuration:'Configuração e política',other:'Outro evento'};
function renderSecurityEvent(item){
  const facts=[item.file_path?`arquivo ${item.file_path}`:'',item.change_type?`alteração ${item.change_type}`:'',item.source_ip?`origem ${item.source_ip}`:'',item.destination_ip?`destino ${item.destination_ip}`:'',item.user?`usuário ${item.user}`:'',item.process?`processo ${item.process}`:'',item.action?`ação ${item.action}`:''].filter(Boolean);
  const when=item.timestamp?new Date(item.timestamp).toLocaleString('pt-BR'):'Horário não informado';
  return `<article class="security-event event-${escapeHtml(item.category||'other')}"><span class="event-level">Nível ${escapeHtml(item.level??'—')}</span><div><strong>${escapeHtml(eventCategoryNames[item.category]||eventCategoryNames.other)} · ${escapeHtml(item.description||'Evento sem descrição')}</strong><small>${escapeHtml(when)} · regra ${escapeHtml(item.rule_id||'não informada')}</small>${facts.length?`<small>${facts.map(escapeHtml).join(' · ')}</small>`:''}</div></article>`;
}
function renderSecurityEvents(data){
  const category=$('event-category').value,alerts=(data.alerts||[]).filter(item=>category==='all'||item.category===category),summary=data.event_summary?.categories||{};
  $('event-total').textContent=Number(data.events_total||0);$('event-file-changes').textContent=Number(summary.file_integrity||0);$('event-auth-failures').textContent=Number(summary.authentication_failure||0);$('event-firewall').textContent=Number(summary.firewall||0);
  $('event-message').textContent=`${data.name} · ${data.events_total} evento(s) no índice · fonte: ${data.source} · consulta ${new Date(data.queried_at*1000).toLocaleString('pt-BR')}`;
  $('event-results').innerHTML=`<div class="event-details"><div><h4>Resumo por categoria</h4><ul class="event-sources">${Object.entries(summary).filter(([,count])=>count).map(([key,count])=>`<li><span>${escapeHtml(eventCategoryNames[key]||eventCategoryNames.other)}</span><strong>${Number(count)}</strong></li>`).join('')||'<li><span>Nenhum evento no recorte retornado</span><strong>0</strong></li>'}</ul></div><div><h4>Linha do tempo · ${alerts.length} exibido(s)${data.events_truncated?' · resultado limitado':''}</h4><div class="event-list">${alerts.map(renderSecurityEvent).join('')||'<div class="source-empty"><strong>Nenhum evento nesta categoria</strong><p>Isso não comprova ausência de atividade. Verifique agente, Syslog e período selecionado.</p></div>'}</div></div></div>`;
}
async function loadSecurityEvents(){
  const id=$('event-asset').value;if(!id){$('event-message').textContent='Nenhum ativo com fonte de segurança vinculada.';return;}if(!authenticatedSession()){$('event-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}
  $('event-query').disabled=true;$('event-results').innerHTML='<p class="empty">Consultando o Wazuh Indexer...</p>';
  try{const response=await fetch(`/api/security/assets/${encodeURIComponent(id)}/events?period=${encodeURIComponent($('event-period').value)}`,{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Eventos indisponíveis.');renderSecurityEvents(data);}catch(error){$('event-message').textContent=error.message;$('event-results').innerHTML='<div class="source-empty"><strong>Fonte de eventos indisponível</strong><p>O estado permanece desconhecido; não interprete como ausência de eventos.</p></div>';}finally{$('event-query').disabled=false;}
}
async function fetchSecurityAsset(assetId, recordSnapshot=false) {
  const record=recordSnapshot?'&record_snapshot=1':'';
  const response=await fetch(`/api/security/assets?asset_id=${encodeURIComponent(assetId)}${record}`,{cache:'no-store'}),result=await response.json();
  if (!response.ok) throw new Error(result.message||'Consulta indisponível.');
  const item=result.assets.find(asset=>asset.asset_id===assetId);
  if (!item) throw new Error('Ativo não encontrado.');
  return item;
}
function unavailableSecurity(item) {
  const reason=item.reason ? (securityReasonMessages[item.reason]||'A fonte não concluiu a consulta.')+` Código técnico: ${item.reason}.` : item.notice||'Fonte ainda não consultada.';
  return `<div class="source-empty"><strong>Dados de segurança indisponíveis</strong><p>${escapeHtml(reason)}</p><span>Este estado não representa zero riscos.</span></div>`;
}
async function loadVulnerabilityPage(button) {
  const assetId=$('vulnerability-asset').value,severity=button.dataset.vulnerabilityPage,after=button.dataset.after||'',key=severity.toLowerCase();
  const container=$(`severity-findings-${key}`),status=$(`severity-page-status-${key}`);
  if(!assetId||!container||!status)return;
  button.disabled=true;status.textContent=after?'Carregando a próxima página...':'Carregando a lista completa desta categoria...';
  try {
    const query=new URLSearchParams({severity,size:'25'});if(after)query.set('after',after);
    const response=await fetch(`/api/security/assets/${encodeURIComponent(assetId)}/vulnerabilities?${query}`,{cache:'no-store'}),data=await apiJson(response);
    if(!response.ok)throw new Error(data.message||'Não foi possível carregar as vulnerabilidades.');
    const cards=(data.vulnerabilities||[]).map(finding=>renderFinding(finding,data.owner)).join('');
    if(!after)container.innerHTML=cards||'<p class="empty">Nenhuma CVE retornada para esta categoria.</p>';else container.insertAdjacentHTML('beforeend',cards);
    const loaded=Number(button.dataset.loaded||0)+(data.vulnerabilities||[]).length;
    button.dataset.loaded=String(loaded);button.dataset.after=data.next_after||'';
    status.textContent=`Exibindo ${loaded} de ${Number(data.total||0)}`;
    if(data.has_more){button.textContent='Carregar mais';button.disabled=false;}else{button.textContent='Todas exibidas';button.disabled=true;button.classList.add('complete');}
  } catch(error) { status.textContent=error.message;button.disabled=false; }
}
function bindSeverityLinks() {
  document.querySelectorAll('[data-severity-target]').forEach(button=>button.addEventListener('click',()=>{const group=$(button.dataset.severityTarget);if(group){group.open=true;group.scrollIntoView({behavior:'smooth',block:'start'});}}));
  document.querySelectorAll('[data-vulnerability-page]').forEach(button=>button.addEventListener('click',()=>loadVulnerabilityPage(button)));
}

function vulnerabilityHistoryChart(points) {
  if (points.length < 2) return '<div class="source-empty history-waiting"><strong>Primeiro snapshot registrado</strong><p>Uma nova consulta concluída permitirá comparar aumento, redução ou estabilidade.</p></div>';
  const values=points.map(point=>Number(point.total)||0),max=Math.max(...values,1),minTime=new Date(points[0].captured_at).getTime(),maxTime=new Date(points[points.length-1].captured_at).getTime(),range=Math.max(maxTime-minTime,1);
  const path=points.map((point,index)=>`${index?'L':'M'}${30+((new Date(point.captured_at).getTime()-minTime)/range)*640},${150-(Number(point.total||0)/max)*112}`).join(' ');
  const dots=points.map(point=>`<circle cx="${30+((new Date(point.captured_at).getTime()-minTime)/range)*640}" cy="${150-(Number(point.total||0)/max)*112}" r="4"><title>${new Date(point.captured_at).toLocaleString('pt-BR')}: ${point.total}</title></circle>`).join('');
  return `<div class="history-chart"><div class="chart-heading"><span>Total de vulnerabilidades</span><strong>${values[values.length-1]}</strong></div><svg viewBox="0 0 700 180" role="img" aria-label="Evolução do total de vulnerabilidades"><path class="chart-grid" d="M30 38H670M30 94H670M30 150H670"/><path class="history-line" d="${path}"/>${dots}</svg><div class="history-axis"><span>${new Date(points[0].captured_at).toLocaleDateString('pt-BR')}</span><span>${new Date(points[points.length-1].captured_at).toLocaleDateString('pt-BR')}</span></div></div>`;
}
function renderVulnerabilityHistory(data) {
  const points=data.points||[];
  if(!points.length) return '<div class="source-empty"><strong>Nenhum snapshot neste período</strong><p>A primeira consulta concluída do ativo criará o ponto inicial da evolução.</p></div>';
  const latest=points[points.length-1],previous=points.length>1?points[points.length-2]:null,delta=previous?latest.total-previous.total:null;
  const direction=delta===null?'initial':delta>0?'worse':delta<0?'better':'stable';
  const trendText=delta===null?'Ponto inicial':delta>0?`+${delta} desde a consulta anterior`:delta<0?`${delta} desde a consulta anterior`:'Sem alteração desde a consulta anterior';
  const severity=[['Críticas',latest.critical,'critical'],['Altas',latest.high,'high'],['Médias',latest.medium,'medium'],['Baixas',latest.low,'low'],['Não informadas',latest.unknown,'unknown']];
  return `<div class="history-summary"><article class="trend-card ${direction}"><span>Tendência</span><strong>${escapeHtml(trendText)}</strong><small>${points.length} consulta(s) persistida(s) no período</small></article><article><span>Atual</span><strong>${latest.total}</strong><small>${new Date(latest.captured_at).toLocaleString('pt-BR')}</small></article><article><span>Anterior</span><strong>${previous?previous.total:'—'}</strong><small>${previous?new Date(previous.captured_at).toLocaleString('pt-BR'):'Aguardando próxima consulta'}</small></article></div>${vulnerabilityHistoryChart(points)}<div class="history-severity">${severity.map(([label,value,kind])=>`<div class="history-severity-item severity-${kind}"><span>${label}</span><strong>${value}</strong></div>`).join('')}</div><p class="chart-source">Fonte: ${escapeHtml(data.source)}. Somente consultas concluídas são registradas.</p>`;
}
async function loadVulnerabilityHistory(assetId=$('vulnerability-asset').value) {
  if(!assetId){$('vulnerability-history').innerHTML='<div class="empty-state"><strong>Nenhum ativo selecionado</strong><span>Escolha um servidor protegido para visualizar a evolução.</span></div>';return;}
  $('vulnerability-history').innerHTML='<p class="empty">Carregando histórico persistido...</p>';
  historyAssetLoaded=assetId;
  try{
    const period=$('vulnerability-history-period').value,response=await fetch(`/api/security/assets/${encodeURIComponent(assetId)}/vulnerability-history?period=${encodeURIComponent(period)}`,{cache:'no-store'}),data=await response.json();
    if(!response.ok)throw new Error(data.message||'Histórico indisponível.');
    if(assetId!==$('vulnerability-asset').value)return;
    $('vulnerability-history').innerHTML=renderVulnerabilityHistory(data);
  }catch(error){$('vulnerability-history').innerHTML=`<div class="source-empty"><strong>Histórico indisponível</strong><p>${escapeHtml(error.message)} O estado anterior permanece desconhecido.</p></div>`;}
}

const riskLevelNames={critical:'Crítico',high:'Alto',medium:'Médio',low:'Baixo',unassessed:'Não avaliado',not_covered:'Sem cobertura'};
function riskRankingChart(assets) {
  const assessed=assets.filter(asset=>asset.assessed),max=Math.max(...assessed.map(asset=>Number(asset.score)||0),1);
  if(!assessed.length)return '<div class="source-empty"><strong>Sem ativos avaliados neste filtro</strong><p>Realize uma consulta de vulnerabilidades para criar o primeiro snapshot.</p></div>';
  return `<div class="risk-ranking">${assessed.slice(0,12).map((asset,index)=>`<button type="button" class="risk-rank-row risk-${asset.risk_level}" data-risk-asset="${escapeHtml(asset.asset_id)}"><span class="rank-position">${index+1}</span><span class="rank-name"><strong>${escapeHtml(asset.name)}</strong><small>${asset.total} vulnerabilidade(s) · ${asset.critical} crítica(s)</small></span><span class="rank-bar"><i style="width:${Math.max(3,(Number(asset.score)/max)*100).toFixed(1)}%"></i></span><strong class="rank-score">${Number(asset.score).toFixed(1)}</strong></button>`).join('')}</div>`;
}
function riskDonut(levels) {
  const keys=['critical','high','medium','low','unassessed','not_covered'],colors=['#ff4d6d','#ff914d','#f6c85f','#54e6a5','#657b95','#34485f'],total=keys.reduce((sum,key)=>sum+Number(levels[key]||0),0);
  let cursor=0; const stops=keys.map((key,index)=>{const start=cursor;cursor+=total?Number(levels[key]||0)/total*100:0;return `${colors[index]} ${start.toFixed(1)}% ${cursor.toFixed(1)}%`;}).join(',');
  return `<div class="risk-donut-wrap"><div class="risk-donut" style="background:conic-gradient(${total?stops:'#23364d 0 100%'})"><div><strong>${total}</strong><span>ativos</span></div></div><ol class="risk-legend">${keys.map((key,index)=>`<li><i style="background:${colors[index]}"></i><span>${riskLevelNames[key]}</span><strong>${Number(levels[key]||0)}</strong></li>`).join('')}</ol></div>`;
}
function severityDistribution(totals) {
  const items=[['Críticas','critical','#ff4d6d'],['Altas','high','#ff914d'],['Médias','medium','#f6c85f'],['Baixas','low','#54e6a5'],['Não informadas','unknown','#7890aa']],max=Math.max(...items.map(([,key])=>Number(totals[key]||0)),1);
  return `<div class="severity-bars">${items.map(([label,key,color])=>`<div><span>${label}</span><div class="severity-bar"><i style="width:${(Number(totals[key]||0)/max*100).toFixed(1)}%;background:${color}"></i></div><strong>${Number(totals[key]||0)}</strong></div>`).join('')}</div>`;
}
function portfolioTimeline(points) {
  if(!points||points.length<2)return '<div class="source-empty compact-risk-empty"><strong>Evolução geral ainda insuficiente</strong><p>São necessários snapshots consolidados em pelo menos dois dias.</p></div>';
  const values=points.map(point=>Number(point.total)||0),max=Math.max(...values,1),minTime=new Date(points[0].day).getTime(),maxTime=new Date(points[points.length-1].day).getTime(),range=Math.max(maxTime-minTime,1);
  const path=points.map((point,index)=>`${index?'L':'M'}${30+((new Date(point.day).getTime()-minTime)/range)*640},${150-(Number(point.total||0)/max)*112}`).join(' ');
  return `<div class="portfolio-timeline"><svg viewBox="0 0 700 180" role="img" aria-label="Evolução consolidada de vulnerabilidades"><path class="chart-grid" d="M30 38H670M30 94H670M30 150H670"/><path class="history-line" d="${path}"/></svg><div class="history-axis"><span>${new Date(points[0].day+'T00:00:00').toLocaleDateString('pt-BR')}</span><strong>${values[values.length-1]} vulnerabilidades no último dia consolidado</strong><span>${new Date(points[points.length-1].day+'T00:00:00').toLocaleDateString('pt-BR')}</span></div></div>`;
}
function riskAssetMatrix(assets) {
  if(!assets.length)return '<div class="source-empty"><strong>Nenhum ativo corresponde ao filtro</strong><p>Escolha outro nível de risco.</p></div>';
  return `<div class="risk-matrix">${assets.map(asset=>`<button type="button" class="risk-asset-card risk-${asset.risk_level}" data-risk-asset="${escapeHtml(asset.asset_id)}"><div><span>${escapeHtml(asset.asset_type)}</span><strong>${escapeHtml(asset.name)}</strong><small>${escapeHtml(asset.owner)} · ${escapeHtml(asset.target)}</small></div><span class="risk-level">${riskLevelNames[asset.risk_level]}</span>${asset.assessed?`<div class="risk-asset-numbers"><span><b>${asset.critical}</b>Críticas</span><span><b>${asset.high}</b>Altas</span><span><b>${asset.total}</b>Total</span><span><b>${asset.delta===null?'—':asset.delta>0?'+'+asset.delta:asset.delta}</b>Variação</span></div><div class="risk-card-footer"><span>Score ${Number(asset.score).toFixed(1)}</span><span>${new Date(asset.captured_at).toLocaleString('pt-BR')}</span></div>`:`<div class="unassessed-notice">${asset.coverage_applicable?'Sem snapshot concluído. Prioridade de avaliação pendente.':'O perfil atual deste ativo não fornece inventário de vulnerabilidades.'}</div>`}</button>`).join('')}</div>`;
}
function bindRiskAssets(){document.querySelectorAll('[data-risk-asset]').forEach(button=>button.addEventListener('click',()=>{const id=button.dataset.riskAsset;if([...$('vulnerability-asset').options].some(option=>option.value===id)){$('vulnerability-asset').value=id;openView('vulnerabilities');loadVulnerabilityHistory(id);$('vulnerability-message').textContent='Ativo aberto pela Central de Riscos. Consulte para atualizar o snapshot atual.';}}));}
function renderRiskCenter(data) {
  riskCenterCache=data;
  const filter=$('risk-filter').value,assets=filter==='all'?data.assets:data.assets.filter(asset=>asset.risk_level===filter);
  const worsening=data.assets.filter(asset=>asset.trend==='increased').length;
  $('risk-critical-assets').textContent=Number(data.risk_levels.critical||0);
  $('risk-coverage').textContent=data.coverage.eligible?`${Math.round(data.coverage.assessed/data.coverage.eligible*100)}%`:'—';
  $('risk-total-vulnerabilities').textContent=Number(data.totals.total||0);
  $('risk-worsening').textContent=worsening;
  $('risk-content').innerHTML=`<div class="risk-visual-grid"><article class="panel risk-ranking-panel"><div class="panel-title"><div><p class="eyebrow">PRIORIDADE</p><h2>Ativos que mais precisam de atenção</h2></div><span class="source-badge">Score ponderado</span></div>${riskRankingChart(assets)}</article><article class="panel"><div class="panel-title"><div><p class="eyebrow">EXPOSIÇÃO</p><h2>Níveis de risco</h2></div></div>${riskDonut(data.risk_levels)}</article><article class="panel"><div class="panel-title"><div><p class="eyebrow">COMPOSIÇÃO</p><h2>Vulnerabilidades por severidade</h2></div></div>${severityDistribution(data.totals)}</article><article class="panel risk-timeline-panel"><div class="panel-title"><div><p class="eyebrow">TENDÊNCIA DE 30 DIAS</p><h2>Evolução consolidada</h2></div></div>${portfolioTimeline(data.timeline)}</article></div><article class="panel"><div class="panel-title"><div><p class="eyebrow">MAPA DE ATENÇÃO</p><h2>Estado atual por ativo</h2></div><span class="source-badge">Clique para investigar</span></div>${riskAssetMatrix(assets)}</article><details class="risk-methodology"><summary>Como a prioridade é calculada?</summary><p>${escapeHtml(data.methodology.formula)}. O score ordena a fila, mas não substitui a análise do impacto, da explorabilidade e do contexto do ativo.</p></details>`;
  bindRiskAssets();
  $('risk-message').textContent=`${data.coverage.assessed} de ${data.coverage.eligible} ativo(s) avaliados · fonte: ${data.source} · atualizado às ${new Date(data.generated_at*1000).toLocaleTimeString('pt-BR')}.`;
}
async function loadRiskCenter(){
  if(!authenticatedSession()){$('risk-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}
  $('risk-refresh').disabled=true;$('risk-content').innerHTML='<p class="empty">Consolidando os últimos snapshots...</p>';
  try{const response=await fetch('/api/security/risk-center',{cache:'no-store'}),data=await response.json();if(!response.ok)throw new Error(data.message||'Central indisponível.');renderRiskCenter(data);}catch(error){$('risk-message').textContent=error.message;$('risk-content').innerHTML='<div class="source-empty"><strong>Central de Riscos indisponível</strong><p>Não foi possível consolidar os snapshots. O risco permanece desconhecido.</p></div>';}finally{$('risk-refresh').disabled=false;}
}

async function queryVulnerabilities() {
  const id=$('vulnerability-asset').value;
  if (!id) { $('vulnerability-message').textContent='Nenhum servidor protegido cadastrado.'; return; }
  $('vulnerability-query').disabled=true; $('vulnerability-results').innerHTML='<p class="empty">Consultando vulnerabilidades...</p>'; $('critical-risks').textContent='—'; $('vulnerability-total').textContent='—';
  try {
    const item=await fetchSecurityAsset(id,true);
    if (item.state!=='queried') { $('vulnerability-message').textContent=item.notice||'A fonte não concluiu a consulta.'; $('vulnerability-results').innerHTML=unavailableSecurity(item); return; }
    if (item.vulnerability_coverage===false) { $('vulnerability-message').textContent='Este ativo não possui inventário de vulnerabilidades nesta fonte.'; $('vulnerability-results').innerHTML='<div class="source-empty"><strong>Cobertura não disponível</strong><p>Syslog fornece eventos, mas não inventário de pacotes. Use um agente compatível para avaliar vulnerabilidades.</p></div>'; return; }
    $('vulnerability-total').textContent=Number(item.vulnerabilities_total); $('critical-risks').textContent=Number(item.severity_counts?.Critical||0); $('last-security-query').textContent=new Date(item.queried_at*1000).toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'});
    $('vulnerability-occurrences').textContent=`${Number(item.vulnerability_occurrences_total??item.vulnerabilities_total)} ocorrência(s) em pacote(s) · inventário atual do Wazuh`;
    $('vulnerability-message').textContent=`${item.name} · ${Number(item.vulnerabilities_total)} CVE(s) ativa(s) única(s) · ${Number(item.vulnerability_occurrences_total??item.vulnerabilities_total)} ocorrência(s) · consulta ${new Date(item.queried_at*1000).toLocaleString('pt-BR')}`;
    $('vulnerability-results').innerHTML=renderSeverityDashboard(item); bindSeverityLinks(); await loadVulnerabilityHistory(id);
  } catch(error) { $('vulnerability-message').textContent=error.message; $('vulnerability-results').innerHTML='<div class="source-empty"><strong>Consulta não concluída</strong><p>O estado de risco permanece desconhecido.</p></div>'; }
  finally { $('vulnerability-query').disabled=false; }
}

const incidentLabels={open:'Aberto',acknowledged:'Reconhecido',resolved:'Resolvido'};
const severityLabels={critical:'Crítica',high:'Alta',medium:'Média',low:'Baixa'};
function incidentSignal(signal){
  const facts=[signal.value!==undefined?`${signal.value}${signal.unit||''}`:'',signal.source_ip?`origem ${signal.source_ip}`:'',signal.user?`usuário ${signal.user}`:''].filter(Boolean).join(' · ');
  return `<li class="incident-signal signal-${escapeHtml(signal.domain)}"><div><span>${escapeHtml(signal.source)} · ${escapeHtml(signal.domain)}</span><strong>${escapeHtml(signal.title)}</strong></div><p>${escapeHtml(signal.detail)}</p><small>${escapeHtml(signal.timestamp||'Horário não informado')}${facts?` · ${escapeHtml(facts)}`:''}</small></li>`;
}
function updateIncidentKpis(incidents){
  $('incident-open').textContent=incidents.filter(item=>item.status==='open').length;
  $('incident-critical').textContent=incidents.filter(item=>item.status!=='resolved'&&item.severity==='critical').length;
  $('incident-high').textContent=incidents.filter(item=>item.status!=='resolved'&&item.severity==='high').length;
  $('incident-acknowledged').textContent=incidents.filter(item=>item.status==='acknowledged').length;
}
function renderCriticalities(incidents) {
  updateIncidentKpis(incidents);
  if(!incidents.length)return '<div class="source-empty"><strong>Nenhum incidente neste filtro</strong><p>Isso não comprova ausência de risco. Execute uma correlação para consultar as fontes atuais.</p></div>';
  return `<div class="incident-list">${incidents.map((item,index)=>`<article class="incident-card severity-${item.severity} status-${item.status}"><div class="incident-priority">${escapeHtml(severityLabels[item.severity]||item.severity)}</div><div class="incident-main"><div class="incident-heading"><div><span>#${escapeHtml(item.id.slice(0,8))} · ${escapeHtml(item.asset_name)} · confiança ${escapeHtml(item.confidence)}</span><h3>${escapeHtml(item.title)}</h3></div><span class="incident-status">${escapeHtml(incidentLabels[item.status]||item.status)}</span></div><p>${escapeHtml(item.summary)}</p><div class="incident-facts"><span><b>Responsável</b>${escapeHtml(item.owner)}</span><span><b>Primeiro sinal</b>${escapeHtml(new Date(item.first_seen).toLocaleString('pt-BR'))}</span><span><b>Última atualização</b>${escapeHtml(new Date(item.last_seen).toLocaleString('pt-BR'))}</span><span><b>Ocorrências</b>${Number(item.occurrence_count||1)}</span></div><details class="incident-investigation"><summary>Ver investigação e ${item.signals.length} evidência(s)</summary><div class="incident-action"><b>Hipótese e ação sugerida</b>${escapeHtml(item.recommendation)}</div><ol class="incident-timeline">${item.signals.map(incidentSignal).join('')}</ol><p class="report-disclaimer">A proximidade temporal indica hipótese de investigação, não causalidade confirmada.</p></details><div class="incident-buttons"><button type="button" data-incident-export="${index}">Exportar PDF</button>${item.status!=='acknowledged'?`<button type="button" data-incident-status="acknowledged" data-incident-id="${item.id}">Reconhecer</button>`:''}${item.status!=='resolved'?`<button type="button" data-incident-status="resolved" data-incident-id="${item.id}">Resolver</button>`:`<button type="button" data-incident-status="open" data-incident-id="${item.id}">Reabrir</button>`}<button class="incident-playbook" type="button" data-incident-index="${index}">Preparar resposta</button></div></div></article>`).join('')}</div>`;
}
function bindIncidentActions(){
  document.querySelectorAll('[data-incident-status]').forEach(button=>button.addEventListener('click',()=>updateIncidentStatus(button.dataset.incidentId,button.dataset.incidentStatus)));
  document.querySelectorAll('[data-incident-export]').forEach(button=>button.addEventListener('click',()=>exportIncidentPdf(Number(button.dataset.incidentExport))));
  document.querySelectorAll('.incident-playbook').forEach(button=>button.addEventListener('click',()=>prepareIncidentResponse(Number(button.dataset.incidentIndex))));
}
const diagnosticSourceNames={wazuh:'Wazuh',agent:'Agente CyberGov',blackbox:'Blackbox',snmp:'SNMP',prometheus_alerts:'Alertas Prometheus'};
const diagnosticStateNames={queried:'Consultada',stale:'Sem comunicação recente',no_data:'Sem dados',not_configured:'Não configurada',unavailable:'Indisponível'};
function diagnosticFacts(source){
  const facts=[];
  if(source.events!==undefined)facts.push(`${source.events} evento(s) no índice`);
  if(source.firing!==undefined)facts.push(`${source.firing} alerta(s) em disparo`);
  if(source.age_seconds!==undefined)facts.push(`heartbeat há ${source.age_seconds}s`);
  if(source.available!==undefined&&source.available!==null)facts.push(source.available?'disponível':'indisponível');
  if(source.failed_samples>0)facts.push(`${source.failed_samples} coletas consecutivas com falha`);
  if(source.latency_ms!==undefined&&source.latency_ms!==null)facts.push(`${Number(source.latency_ms).toFixed(1)} ms`);
  const metrics=source.metrics||source;
  [['cpu_percent','CPU'],['memory_percent','RAM'],['disk_percent','Disco'],['storage_percent','Armazenamento']].forEach(([key,label])=>{if(metrics[key]!==undefined&&metrics[key]!==null)facts.push(`${label} ${Number(metrics[key]).toFixed(1)}%`);});
  if(source.interfaces_observed!==undefined)facts.push(`${source.interfaces_observed} interface(s)`);
  if(source.reason)facts.push(`motivo ${source.reason}`);
  return facts.join(' · ')||'A fonte não retornou indicadores adicionais.';
}
function renderCorrelationDiagnostics(diagnostics){
  const container=$('incident-diagnostics');
  if(!diagnostics?.length){container.hidden=true;container.innerHTML='';return;}
  const signalCount=diagnostics.reduce((total,item)=>total+Number(item.signals||0),0),incidentCount=diagnostics.reduce((total,item)=>total+Number(item.incidents||0),0);
  container.hidden=false;
  container.innerHTML=`<article class="panel diagnostic-panel"><div class="panel-title"><div><p class="eyebrow">RESULTADO DA ÚLTIMA CORRELAÇÃO</p><h2>${signalCount} sinal(is) · ${incidentCount} incidente(s)</h2></div><span class="source-badge">Consulta concluída</span></div>${diagnostics.map(item=>`<section class="diagnostic-asset"><div><strong>${escapeHtml(item.asset_name)}</strong><span>${item.incidents?`${item.incidents} incidente(s) formado(s)`:'Sinais insuficientes para formar incidente'}</span></div><div class="diagnostic-sources">${(item.sources||[]).map(source=>`<article class="diagnostic-source state-${escapeHtml(source.state)}"><span>${escapeHtml(diagnosticSourceNames[source.source]||source.source)}</span><strong>${escapeHtml(diagnosticStateNames[source.state]||source.state)}</strong><small>${escapeHtml(diagnosticFacts(source))}</small></article>`).join('')}</div>${item.signal_details?.length?`<details class="diagnostic-signals"><summary>Ver ${item.signal_details.length} sinal(is) observado(s)</summary><ol>${item.signal_details.map(incidentSignal).join('')}</ol></details>`:'<p class="diagnostic-rule">Nenhum limite de incidente foi atingido. Dados normais continuam disponíveis nos Dashboards; esta tela mostra apenas anomalias e eventos correlacionáveis.</p>'}</section>`).join('')}</article>`;
}
async function loadIncidents(){
  if(!authenticatedSession()){$('criticality-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}
  const params=new URLSearchParams({asset_id:$('criticality-asset').value||'all',status:$('incident-status').value||'all'});
  $('incident-refresh').disabled=true;
  try{const response=await fetch(`/api/incidents?${params}`,{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Fila indisponível.');incidentCache=data.incidents||[];$('criticality-results').innerHTML=renderCriticalities(incidentCache);bindIncidentActions();$('criticality-message').textContent=`${incidentCache.length} incidente(s) persistido(s) no filtro atual.`;}catch(error){$('criticality-message').textContent=error.message;$('criticality-results').innerHTML='<div class="source-empty"><strong>Fila indisponível</strong><p>Os incidentes existentes não puderam ser carregados.</p></div>';}finally{$('incident-refresh').disabled=false;}
}
async function queryCriticalities(){
  if(!authenticatedSession()){$('criticality-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}
  $('criticality-query').disabled=true;$('criticality-results').innerHTML='<p class="empty">Consultando Wazuh, agentes, SNMP e Blackbox...</p>';
  try{const response=await fetch('/api/incidents/correlate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({asset_id:$('criticality-asset').value||'all'})}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Correlação indisponível.');renderCorrelationDiagnostics(data.diagnostics);await loadIncidents();$('criticality-message').textContent=data.message;}catch(error){$('criticality-message').textContent=error.message;$('criticality-results').innerHTML='<div class="source-empty"><strong>Correlação não concluída</strong><p>Os incidentes existentes foram preservados. Uma fonte indisponível nunca é interpretada como risco zero.</p></div>';}finally{$('criticality-query').disabled=false;}
}
async function updateIncidentStatus(id,status){
  const response=await fetch(`/api/incidents/${id}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({status})}),data=await apiJson(response);$('criticality-message').textContent=data.message;if(response.ok)loadIncidents();
}
function prepareIncidentResponse(index){
  const incident=incidentCache[index];if(!incident)return;openView('automation');
  identityIncidentContext=incident.id;
  firewallIncidentContext=incident.id;
  $('playbook-message').innerHTML=`<strong>Resposta preparada, ainda não executada.</strong> Incidente #${escapeHtml(incident.id.slice(0,8))}: ${escapeHtml(incident.title)} · ativo ${escapeHtml(incident.asset_name)}. Valide as evidências e configure o conector adequado antes de solicitar aprovação.`;
}
function explainPlaybook(kind){
  const messages={firewall:'Para executar bloqueios reais, o próximo passo é criar um conector autenticado para a API do pfSense, com uma conta técnica de menor privilégio e registro de auditoria.',identity:'Para suspender usuários, conecte um Active Directory ou Samba AD de teste. A conta técnica deve poder apenas localizar e desabilitar usuários, nunca administrar todo o domínio.',endpoint:'Para isolar servidores, precisamos estender o agente CyberGov com uma ação de contenção assinada, reversível e autorizada pelo backend.'};
  $('playbook-message').textContent=messages[kind]||'Playbook ainda não configurado.';
  if(kind==='firewall'){
    $('firewall-workspace').hidden=false;
    loadFirewallConnectors();
    setTimeout(()=>$('firewall-workspace').scrollIntoView({behavior:'smooth',block:'start'}),0);
  }else if(kind==='identity'){
    $('identity-workspace').hidden=false;
    loadIdentityConnectors();
    setTimeout(()=>$('identity-workspace').scrollIntoView({behavior:'smooth',block:'start'}),0);
  }
}

function firewallHeaders(json=false){const headers={};if(json)headers['Content-Type']='application/json';return headers;}
function resetFirewallSourceForm(){
  $('firewall-source-form').reset();$('firewall-source-id').value='';$('firewall-source-name').value='Firewall principal';$('firewall-host').value='';$('firewall-port').value='443';$('firewall-alias-name').value='CyberGov_Blocked';$('firewall-ca-file').value='pfsense-ca.pem';$('firewall-api-key').value='';$('firewall-protected-networks').value='';$('firewall-max-entries').value='500';$('firewall-source-enabled').checked=true;selectedFirewallConnectorId=null;$('firewall-source-select').value='';$('firewall-source-status').textContent='Novo conector';$('firewall-source-status').className='source-badge muted';
}
function fillFirewallSource(connector){
  selectedFirewallConnectorId=connector.id;$('firewall-source-id').value=connector.id;$('firewall-source-select').value=connector.id;$('firewall-source-name').value=connector.name;$('firewall-provider').value=connector.provider;$('firewall-host').value=connector.host;$('firewall-port').value=connector.port;$('firewall-alias-name').value=connector.alias_name;$('firewall-ca-file').value=connector.ca_file;$('firewall-api-key').value='';$('firewall-protected-networks').value=(connector.protected_networks||[]).join(', ');$('firewall-max-entries').value=connector.max_entries;$('firewall-source-enabled').checked=connector.enabled;const labels={ready:'API e alias validados',failed:'Falha no último teste',untested:'Teste pendente'};$('firewall-source-status').textContent=labels[connector.verification_status]||'Não testado';$('firewall-source-status').className=`source-badge ${connector.verification_status==='ready'?'':'muted'}`;
}
function renderFirewallConnectorState(){
  const ready=firewallConnectors.filter(item=>item.enabled&&item.verification_status==='ready'),state=$('firewall-playbook-state');state.className=`playbook-state ${ready.length?'ready':'pending'}`;state.textContent=ready.length?'Pronto para ação':'Conector pendente';$('firewall-playbook-detail').textContent=ready.length?`${ready.length} conector(es) validado(s).`:'Nenhum conector pfSense validado.';
}
async function loadFirewallConnectors(){
  if(!authenticatedSession())return;
  try{const response=await fetch('/api/firewall/connectors',{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Conectores de firewall indisponíveis.');firewallConnectors=data.connectors||[];firewallSecureTransport=Boolean(data.secure_transport);const previous=selectedFirewallConnectorId,select=$('firewall-source-select');select.innerHTML='<option value="">Novo conector</option>'+firewallConnectors.map(item=>`<option value="${escapeHtml(item.id)}">${escapeHtml(item.name)} · ${escapeHtml(item.host)}</option>`).join('');selectedFirewallConnectorId=firewallConnectors.some(item=>item.id===previous)?previous:(firewallConnectors[0]?.id||null);if(selectedFirewallConnectorId){select.value=selectedFirewallConnectorId;fillFirewallSource(firewallConnectors.find(item=>item.id===selectedFirewallConnectorId));}else resetFirewallSourceForm();const warning=$('firewall-secure-transport');warning.className=`identity-warning ${data.https_transport?'secure':''}`;warning.textContent=data.https_transport?'Conexão HTTPS: a chave pode ser enviada e ações de firewall estão liberadas.':data.secure_transport?'ATENÇÃO: exceção insegura de testes ativa; use somente em rede isolada.':'Painel em HTTP: não envie a chave da API. Configure HTTPS antes de conectar o firewall.';$('firewall-api-key').disabled=!firewallSecureTransport;renderFirewallConnectorState();if(selectedFirewallConnectorId)await Promise.all([loadFirewallBlocked(),loadFirewallAudit()]);}catch(error){$('firewall-source-message').textContent=error.message;}
}
async function saveFirewallSource(event){
  event.preventDefault();const id=$('firewall-source-id').value,split=value=>value.split(',').map(item=>item.trim()).filter(Boolean),payload={name:$('firewall-source-name').value,provider:$('firewall-provider').value,host:$('firewall-host').value,port:Number($('firewall-port').value),alias_name:$('firewall-alias-name').value,ca_file:$('firewall-ca-file').value,protected_networks:split($('firewall-protected-networks').value),max_entries:Number($('firewall-max-entries').value),enabled:$('firewall-source-enabled').checked};if(!$('firewall-api-key').disabled&&$('firewall-api-key').value)payload.api_key=$('firewall-api-key').value;const response=await fetch(id?`/api/firewall/connectors/${id}`:'/api/firewall/connectors',{method:id?'PUT':'POST',headers:firewallHeaders(true),body:JSON.stringify(payload)}),data=await apiJson(response);$('firewall-source-message').textContent=data.message||'Não foi possível salvar o conector.';$('firewall-source-message').className=`form-message ${response.ok?'good':'bad'}`;$('firewall-api-key').value='';if(response.ok){selectedFirewallConnectorId=id||data.id;await loadFirewallConnectors();}
}
async function testFirewallSource(){
  if(!selectedFirewallConnectorId){$('firewall-source-message').textContent='Salve o conector antes de testar.';return;}$('test-firewall-source').disabled=true;try{const response=await fetch(`/api/firewall/connectors/${selectedFirewallConnectorId}/test`,{method:'POST'}),data=await apiJson(response);$('firewall-source-message').textContent=data.message||'Teste não concluído.';$('firewall-source-message').className=`form-message ${response.ok?'good':'bad'}`;await loadFirewallConnectors();}finally{$('test-firewall-source').disabled=false;}
}
async function selectFirewallSource(id){if(!id){resetFirewallSourceForm();return;}const connector=firewallConnectors.find(item=>item.id===id);if(!connector)return;fillFirewallSource(connector);await Promise.all([loadFirewallBlocked(),loadFirewallAudit()]);}
async function loadFirewallBlocked(){
  if(!selectedFirewallConnectorId)return;try{const response=await fetch(`/api/firewall/connectors/${selectedFirewallConnectorId}/blocked`,{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Alias indisponível.');$('firewall-blocked-message').textContent=`${data.total} endereço(s) em ${data.alias_name}.`;$('firewall-blocked-results').innerHTML=data.addresses.length?data.addresses.map(item=>`<article class="identity-user-card disabled"><div><strong>${escapeHtml(item.address)}</strong><small>${escapeHtml(item.detail||'Entrada externa ao CyberGov')}</small></div><button type="button" data-firewall-unblock="${escapeHtml(item.address)}" ${item.managed?'':'disabled'}>${item.managed?'Preparar liberação':'Somente leitura'}</button></article>`).join(''):'<div class="empty-state"><strong>Nenhum endereço bloqueado</strong><span>O alias está vazio neste momento.</span></div>';document.querySelectorAll('[data-firewall-unblock]:not([disabled])').forEach(button=>button.addEventListener('click',()=>{$('firewall-target-ip').value=button.dataset.firewallUnblock;$('firewall-action-kind').value='unblock';$('firewall-action-confirmation').value='';$('firewall-action-reason').focus();}));}catch(error){$('firewall-blocked-message').textContent=error.message;$('firewall-blocked-results').innerHTML='';}
}
async function executeFirewallAction(event){
  event.preventDefault();if(!selectedFirewallConnectorId){$('firewall-action-message').textContent='Selecione e valide um conector.';return;}const payload={target_ip:$('firewall-target-ip').value.trim(),action:$('firewall-action-kind').value,reason:$('firewall-action-reason').value,incident_id:$('firewall-action-incident').value||firewallIncidentContext||null,confirmation:$('firewall-action-confirmation').value.trim()};$('execute-firewall-action').disabled=true;try{const response=await fetch(`/api/firewall/connectors/${selectedFirewallConnectorId}/actions`,{method:'POST',headers:firewallHeaders(true),body:JSON.stringify(payload)}),data=await apiJson(response);$('firewall-action-message').textContent=data.message||'Ação não concluída.';$('firewall-action-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok){$('firewall-action-confirmation').value='';await Promise.all([loadFirewallBlocked(),loadFirewallAudit()]);}}finally{$('execute-firewall-action').disabled=false;}
}
async function loadFirewallAudit(){
  if(!authenticatedSession())return;const query=selectedFirewallConnectorId?`?connector_id=${encodeURIComponent(selectedFirewallConnectorId)}`:'';try{const response=await fetch(`/api/firewall/actions${query}`,{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Auditoria indisponível.');const labels={block:'bloquear',unblock:'liberar'};$('firewall-audit-message').textContent=data.actions.length?`${data.actions.length} ação(ões) mais recente(s).`:'Nenhuma contenção registrada.';$('firewall-audit-results').innerHTML=data.actions.map(item=>`<article class="identity-audit-row status-${escapeHtml(item.status)}"><time>${escapeHtml(new Date(item.created_at).toLocaleString('pt-BR'))}</time><div><strong>${escapeHtml(item.target_ip)} · ${escapeHtml(labels[item.action]||item.action)}</strong><small>${escapeHtml(item.reason)} · ${escapeHtml(item.actor)}</small></div><span>${escapeHtml(item.status)}</span><small>#${escapeHtml(item.correlation_id.slice(0,8))}</small></article>`).join('');}catch(error){$('firewall-audit-message').textContent=error.message;}
}

const identityProtectionLabels={protected_account:'Conta protegida pela política',connector_account:'Conta técnica do conector',privileged_group:'Membro de grupo administrativo'};
function identityHeaders(json=false){const headers={};if(json)headers['Content-Type']='application/json';return headers;}
function resetIdentitySourceForm(){
  const form=$('identity-source-form');form.reset();$('identity-source-id').value='';$('identity-source-name').value='AD CyberGov';$('identity-provider-type').value='active_directory';$('identity-host').value='';$('identity-port').value='636';$('identity-domain').value='';$('identity-base-dn').value='';$('identity-bind-user').value='';$('identity-bind-password').value='';$('identity-ca-file').value='ad-ca.pem';$('identity-certificate-name').value='';$('identity-source-enabled').checked=true;selectedIdentityConnectorId=null;$('identity-source-select').value='';$('identity-source-status').textContent='Nova fonte';$('identity-source-status').className='source-badge muted';$('identity-user-results').innerHTML='<div class="empty-state"><strong>Fonte ainda não salva</strong><span>Salve e teste a conexão LDAPS antes de pesquisar usuários.</span></div>';
}
function fillIdentitySource(connector){
  selectedIdentityConnectorId=connector.id;$('identity-source-id').value=connector.id;$('identity-source-select').value=connector.id;$('identity-source-name').value=connector.name;$('identity-provider-type').value=connector.provider;$('identity-host').value=connector.host;$('identity-port').value=connector.port;$('identity-domain').value=connector.domain;$('identity-base-dn').value=connector.base_dn;$('identity-bind-user').value=connector.bind_username;$('identity-bind-password').value='';$('identity-ca-file').value=connector.ca_file;$('identity-certificate-name').value=connector.certificate_name;$('identity-source-enabled').checked=connector.enabled;
  const labels={ready:'LDAPS validado',failed:'Falha no último teste',untested:'Teste pendente'};$('identity-source-status').textContent=labels[connector.verification_status]||'Não testado';$('identity-source-status').className=`source-badge ${connector.verification_status==='ready'?'':'muted'}`;
}
function renderIdentityConnectorState(){
  const ready=identityConnectors.filter(item=>item.enabled&&item.verification_status==='ready'),current=identityConnectors.find(item=>item.id===selectedIdentityConnectorId),state=$('identity-playbook-state');
  state.className=`playbook-state ${ready.length?'ready':'pending'}`;state.textContent=ready.length?'Pronto para ação':'Conector pendente';$('identity-playbook-detail').textContent=ready.length?`${ready.length} fonte(s) LDAPS validada(s).`:'Nenhuma fonte LDAPS validada.';
  if(current)fillIdentitySource(current);
}
async function loadIdentityConnectors(){
  if(!authenticatedSession()){$('identity-source-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}
  try{
    const response=await fetch('/api/identity/connectors',{headers:identityHeaders(),cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Fontes de identidade indisponíveis.');identityConnectors=data.connectors||[];identitySecureTransport=Boolean(data.secure_transport);
    const select=$('identity-source-select'),previous=selectedIdentityConnectorId;select.innerHTML='<option value="">Nova fonte</option>'+identityConnectors.map(item=>`<option value="${escapeHtml(item.id)}">${escapeHtml(item.name)} · ${escapeHtml(item.domain)}</option>`).join('');selectedIdentityConnectorId=identityConnectors.some(item=>item.id===previous)?previous:(identityConnectors[0]?.id||null);if(selectedIdentityConnectorId)select.value=selectedIdentityConnectorId;
    const transport=$('identity-secure-transport');transport.className=`identity-warning ${data.https_transport?'secure':''}`;transport.textContent=data.https_transport?'Conexão HTTPS: a senha pode ser enviada e ações de conta estão liberadas.':data.insecure_override?'ATENÇÃO: a exceção insegura de testes está ativa. Senha, token e ações trafegam sem proteção HTTPS.':data.bootstrap_credential_available?'Painel em HTTP: a credencial inicial será obtida do arquivo de segredo protegido. Ações reais permanecem bloqueadas até usar HTTPS.':'Painel em HTTP: não envie a senha do AD. Configure HTTPS; credenciais técnicas não devem ser colocadas no .env.';$('identity-bind-password').disabled=!identitySecureTransport;
    if(selectedIdentityConnectorId)fillIdentitySource(identityConnectors.find(item=>item.id===selectedIdentityConnectorId));else resetIdentitySourceForm();renderIdentityConnectorState();if(selectedIdentityConnectorId)await Promise.all([loadIdentityPolicy(),loadIdentityAudit()]);
  }catch(error){$('identity-source-message').textContent=error.message;}
}
async function saveIdentitySource(event){
  event.preventDefault();if(!authenticatedSession()){$('identity-source-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}
  const id=$('identity-source-id').value,payload={name:$('identity-source-name').value,provider:$('identity-provider-type').value,host:$('identity-host').value,port:Number($('identity-port').value),domain:$('identity-domain').value,base_dn:$('identity-base-dn').value,bind_username:$('identity-bind-user').value,ca_file:$('identity-ca-file').value,certificate_name:$('identity-certificate-name').value,enabled:$('identity-source-enabled').checked};if(!$('identity-bind-password').disabled&&$('identity-bind-password').value)payload.password=$('identity-bind-password').value;
  const response=await fetch(id?`/api/identity/connectors/${id}`:'/api/identity/connectors',{method:id?'PUT':'POST',headers:identityHeaders(true),body:JSON.stringify(payload)}),data=await apiJson(response);$('identity-source-message').textContent=data.message||'Não foi possível salvar a fonte.';$('identity-source-message').className=`form-message ${response.ok?'good':'bad'}`;$('identity-bind-password').value='';if(response.ok){selectedIdentityConnectorId=id||data.id;await loadIdentityConnectors();}
}
async function testIdentitySource(){
  if(!selectedIdentityConnectorId){$('identity-source-message').textContent='Salve a fonte antes de testar.';return;}$('test-identity-source').disabled=true;
  try{const response=await fetch(`/api/identity/connectors/${selectedIdentityConnectorId}/test`,{method:'POST',headers:identityHeaders()}),data=await apiJson(response);$('identity-source-message').textContent=data.message;$('identity-source-message').className=`form-message ${response.ok?'good':'bad'}`;await loadIdentityConnectors();}finally{$('test-identity-source').disabled=false;}
}
async function selectIdentitySource(id){
  if(!id){resetIdentitySourceForm();return;}const connector=identityConnectors.find(item=>item.id===id);if(!connector)return;fillIdentitySource(connector);$('identity-user-results').innerHTML='<div class="empty-state"><strong>Pesquise uma conta nesta fonte</strong><span>Ações só aparecem depois da leitura do estado atual no diretório.</span></div>';await Promise.all([loadIdentityPolicy(),loadIdentityAudit()]);
}
function renderIdentityUsers(users){
  identityUsers=users;if(!users.length){$('identity-user-results').innerHTML='<div class="empty-state"><strong>Nenhuma conta encontrada</strong><span>Revise o termo e a base de pesquisa da fonte selecionada.</span></div>';return;}
  $('identity-user-results').innerHTML=users.map((user,index)=>{const accountState=user.enabled?'Conta habilitada no diretório':'Conta suspensa no diretório',lockState=user.locked?'Login bloqueado por tentativas':'Login liberado';return `<article class="identity-user-card ${user.protected?'protected':user.enabled?'':'disabled'} ${user.locked?'locked':''}"><div><strong>${escapeHtml(user.display_name||user.username)}</strong><span>${escapeHtml(user.username)}${user.user_principal_name?` · ${escapeHtml(user.user_principal_name)}`:''}</span><small>${user.protected?escapeHtml(identityProtectionLabels[user.protection_reason]||'Conta protegida'):`${accountState} · ${lockState}`}</small></div><div class="identity-user-actions"><button type="button" data-identity-user-index="${index}" data-identity-action="${user.enabled?'disable':'enable'}" class="${user.enabled?'danger':''}" ${user.protected?'disabled':''}>${user.enabled?'Suspender conta':'Reativar conta'}</button><button type="button" data-identity-user-index="${index}" data-identity-action="unlock" class="unlock" ${!user.locked||user.protected?'disabled':''}>${user.locked?'Desbloquear login':'Login liberado'}</button></div></article>`;}).join('');
  document.querySelectorAll('[data-identity-user-index]').forEach(button=>button.addEventListener('click',()=>openIdentityActionDialog(identityUsers[Number(button.dataset.identityUserIndex)],button.dataset.identityAction)));
}
async function searchIdentityUsers(event){
  event.preventDefault();if(!selectedIdentityConnectorId){$('identity-user-message').textContent='Selecione uma fonte salva.';return;}const query=$('identity-user-search').value.trim();$('identity-user-search-button').disabled=true;$('identity-user-message').textContent='Consultando o diretório em tempo real...';
  try{const response=await fetch(`/api/identity/connectors/${selectedIdentityConnectorId}/users?q=${encodeURIComponent(query)}`,{headers:identityHeaders(),cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Pesquisa indisponível.');renderIdentityUsers(data.users||[]);$('identity-user-message').textContent=`${data.total} conta(s) encontrada(s) em ${data.source}.`;}catch(error){$('identity-user-message').textContent=error.message;}finally{$('identity-user-search-button').disabled=false;}
}
function openIdentityActionDialog(user,action){
  const titles={disable:'Suspender conta no diretório',enable:'Reativar conta no diretório',unlock:'Desbloquear login no diretório'};$('identity-action-dialog').dataset.username=user.username;$('identity-action-user-id').value=user.id;$('identity-action-kind').value=action;$('identity-action-title').textContent=titles[action]||'Confirmar ação de identidade';$('identity-action-summary').textContent=`Fonte: ${identityConnectors.find(item=>item.id===selectedIdentityConnectorId)?.name||'—'} · Usuário: ${user.username} · Conta: ${user.enabled?'habilitada':'suspensa'} · Login: ${user.locked?'bloqueado por tentativas':'liberado'}.`;$('identity-action-disclaimer').textContent=action==='unlock'?'Desbloquear limpa o bloqueio causado por tentativas de login. A senha não é alterada e uma conta suspensa continua suspensa.':'Suspender impede novos logins, mas não garante o encerramento imediato de sessões ou tickets já emitidos. Reativar só é permitido para contas suspensas anteriormente pelo CyberGov.';$('identity-action-reason').value='';$('identity-action-incident').value=identityIncidentContext||'';$('identity-action-confirmation').value='';$('identity-action-message').textContent='';$('identity-action-dialog').showModal();
}
async function executeIdentityAction(event){
  event.preventDefault();const dialog=$('identity-action-dialog'),payload={user_id:$('identity-action-user-id').value,action:$('identity-action-kind').value,reason:$('identity-action-reason').value,incident_id:$('identity-action-incident').value||null,confirmation:$('identity-action-confirmation').value};$('confirm-identity-action').disabled=true;
  try{const response=await fetch(`/api/identity/connectors/${selectedIdentityConnectorId}/users/action`,{method:'POST',headers:identityHeaders(true),body:JSON.stringify(payload)}),data=await apiJson(response);$('identity-action-message').textContent=data.message||'Ação não concluída.';$('identity-action-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok){setTimeout(()=>dialog.close(),500);await searchIdentityUsers(new Event('submit'));await loadIdentityAudit();}}finally{$('confirm-identity-action').disabled=false;}
}
function updateIdentityPolicyConfirmation(){const real=$('identity-automation-mode').value==='automatic'&&!$('identity-dry-run').checked;$('identity-policy-confirmation-field').hidden=!real;if(!real)$('identity-policy-confirmation').value='';}
async function loadIdentityPolicy(){
  if(!selectedIdentityConnectorId)return;try{const response=await fetch(`/api/identity/connectors/${selectedIdentityConnectorId}/policy`,{headers:identityHeaders(),cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message);$('identity-automation-mode').value=data.mode;$('identity-failure-threshold').value=data.failure_threshold;$('identity-window-minutes').value=data.window_minutes;$('identity-minimum-severity').value=data.minimum_rule_level;$('identity-cooldown-minutes').value=data.cooldown_minutes;$('identity-max-actions-hour').value=data.max_actions_per_hour;$('identity-trusted-agents').value=(data.trusted_agent_names||[]).join(', ');$('identity-protected-accounts').value=(data.protected_accounts||[]).join(', ');$('identity-require-confirmed-incident').checked=data.require_success_after_failures;$('identity-dry-run').checked=data.dry_run;updateIdentityPolicyConfirmation();const worker=data.worker||{};$('identity-worker-status').textContent=worker.status==='ok'?'Worker ativo':worker.status==='failed'?'Worker com falha':'Worker aguardando';$('identity-worker-status').className=`source-badge ${worker.status==='ok'?'':'muted'}`;const state=$('identity-playbook-state');if(data.mode==='automatic'){state.textContent=data.dry_run?'Automação simulada':'Automação ativa';state.className='playbook-state ready';$('identity-playbook-detail').textContent=data.dry_run?'Detecção contínua sem alterar contas.':'Suspensão automática explicitamente habilitada.';}}catch(error){$('identity-policy-message').textContent=error.message;}
}
async function saveIdentityPolicy(event){
  event.preventDefault();if(!selectedIdentityConnectorId){$('identity-policy-message').textContent='Selecione uma fonte.';return;}const split=value=>value.split(',').map(item=>item.trim()).filter(Boolean),payload={mode:$('identity-automation-mode').value,failure_threshold:Number($('identity-failure-threshold').value),window_minutes:Number($('identity-window-minutes').value),minimum_rule_level:Number($('identity-minimum-severity').value),cooldown_minutes:Number($('identity-cooldown-minutes').value),max_actions_per_hour:Number($('identity-max-actions-hour').value),trusted_agent_names:split($('identity-trusted-agents').value),protected_accounts:split($('identity-protected-accounts').value),require_success_after_failures:$('identity-require-confirmed-incident').checked,dry_run:$('identity-dry-run').checked,confirmation:$('identity-policy-confirmation').value};const response=await fetch(`/api/identity/connectors/${selectedIdentityConnectorId}/policy`,{method:'PUT',headers:identityHeaders(true),body:JSON.stringify(payload)}),data=await apiJson(response);$('identity-policy-message').textContent=data.message||'Política não salva.';$('identity-policy-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok)await loadIdentityPolicy();
}
async function loadIdentityAudit(){
  if(!authenticatedSession())return;const query=selectedIdentityConnectorId?`?connector_id=${encodeURIComponent(selectedIdentityConnectorId)}`:'';try{const response=await fetch(`/api/identity/actions${query}`,{headers:identityHeaders(),cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message);const actions=data.actions||[],labels={disable:'suspender',enable:'reativar',unlock:'desbloquear login'};$('identity-audit-message').textContent=actions.length?`${actions.length} ação(ões) mais recente(s).`:'Nenhuma ação registrada nesta fonte.';$('identity-audit-results').innerHTML=actions.map(item=>`<article class="identity-audit-row status-${escapeHtml(item.status)}"><time>${escapeHtml(new Date(item.created_at).toLocaleString('pt-BR'))}</time><div><strong>${escapeHtml(item.username)} · ${escapeHtml(labels[item.action]||item.action)}</strong><small>${escapeHtml(item.reason)} · ${escapeHtml(item.origin)} · ${escapeHtml(item.actor)}</small></div><span>${escapeHtml(item.status)}</span><small>#${escapeHtml(item.correlation_id.slice(0,8))}</small></article>`).join('');}catch(error){$('identity-audit-message').textContent=error.message;}
}
function pdfWinAnsi(value) {
  const special={0x20ac:128,0x201a:130,0x201e:132,0x2026:133,0x2020:134,0x2021:135,0x2018:145,0x2019:146,0x201c:147,0x201d:148,0x2022:149,0x2013:150,0x2014:151,0x2122:153};
  let output='';
  for(const character of String(value)){const code=character.codePointAt(0);output+=String.fromCharCode(code<=255?code:(special[code]??63));}
  return output;
}
function pdfEscape(value){return pdfWinAnsi(value).replace(/\\/g,'\\\\').replace(/\(/g,'\\(').replace(/\)/g,'\\)').replace(/[\r\n]/g,' ');}
function wrapPdfText(value,limit=92){
  const words=String(value||'').replace(/\s+/g,' ').trim().split(' '),lines=[];let line='';
  words.forEach(word=>{if(!line)line=word;else if((line+' '+word).length<=limit)line+=' '+word;else{lines.push(line);line=word;}});if(line)lines.push(line);return lines.length?lines:[''];
}
function incidentPdfLines(item){
  const lines=[];const add=(text,options={})=>lines.push({text,...options});const paragraph=(label,text)=>{add(label,{bold:true,gapBefore:5});wrapPdfText(text).forEach(line=>add(line));};
  add(`INCIDENTE #${item.id.slice(0,8).toUpperCase()}`,{size:17,bold:true,gapAfter:5});
  add(item.title,{size:12,bold:true});add(`Ativo: ${item.asset_name}  |  Tipo: ${item.asset_type}  |  Destino: ${item.target}`);add(`Responsável: ${item.owner}  |  Estado: ${incidentLabels[item.status]||item.status}`);add(`Severidade: ${severityLabels[item.severity]||item.severity}  |  Confiança: ${item.confidence}  |  Gerado em: ${new Date().toLocaleString('pt-BR')}`,{gapAfter:8});
  wrapPdfText('Aviso: a correlação indica uma hipótese de investigação. Confirme a relação nas fontes originais antes de responder ao incidente.').forEach(line=>add(line,{italic:true}));
  paragraph('Resumo',item.summary);paragraph('Próximos passos',item.recommendation);
  add('Linha do tempo e evidências',{size:12,bold:true,gapBefore:12});
  item.signals.forEach((signal,index)=>{add(`${index+1}. ${signal.title} · ${signal.source}`,{bold:true,gapBefore:7});wrapPdfText(`${signal.timestamp||'Horário não informado'} · ${signal.detail}`,88).forEach(line=>add(line,{indent:10}));});
  add('Fim do relatório · CyberGov Security Operations',{gapBefore:14,bold:true});return lines;
}
function buildIncidentPdfDocument(item){
  const lines=incidentPdfLines(item),pages=[];let page=[],y=748;
  for(const line of lines){const size=line.size||10,leading=size+4,gapBefore=line.gapBefore||0,gapAfter=line.gapAfter||0;if(y-gapBefore-leading<58){pages.push(page);page=[];y=748;}y-=gapBefore;page.push({...line,y});y-=leading+gapAfter;}if(page.length)pages.push(page);
  const objects=[];objects[1]='<< /Type /Catalog /Pages 2 0 R >>';
  const kids=pages.map((_,index)=>`${5+index*2} 0 R`).join(' ');objects[2]=`<< /Type /Pages /Count ${pages.length} /Kids [${kids}] >>`;objects[3]='<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';objects[4]='<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>';
  pages.forEach((entries,index)=>{const pageId=5+index*2,contentId=pageId+1;const commands=['0.05 0.10 0.17 rg 0 782 595 60 re f','0.20 0.78 0.62 rg 0 778 595 4 re f'];if(index===0)commands.push(`BT /F2 9 Tf 0.92 0.97 1 rg 40 812 Td (${pdfEscape('CYBERGOV · SECURITY OPERATIONS')}) Tj ET`);else commands.push(`BT /F2 9 Tf 0.92 0.97 1 rg 40 812 Td (${pdfEscape(`CYBERGOV · continuação ${index+1}`)}) Tj ET`);entries.forEach(entry=>{const font=entry.bold?'F2':'F1',color=entry.italic?'0.35 0.40 0.47':'0.08 0.12 0.18',x=44+(entry.indent||0);commands.push(`BT /${font} ${entry.size||10} Tf ${color} rg 1 0 0 1 ${x} ${entry.y} Tm (${pdfEscape(entry.text)}) Tj ET`);});commands.push(`BT /F1 8 Tf 0.42 0.47 0.54 rg 1 0 0 1 500 28 Tm (${index+1}/${pages.length}) Tj ET`);const stream=commands.join('\n');objects[pageId]=`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>`;objects[contentId]=`<< /Length ${pdfWinAnsi(stream).length} >>\nstream\n${stream}\nendstream`;});
  let pdf='%PDF-1.4\n%âãÏÓ\n',offsets=[0];for(let id=1;id<objects.length;id++){offsets[id]=pdfWinAnsi(pdf).length;pdf+=`${id} 0 obj\n${objects[id]}\nendobj\n`;}const xref=pdfWinAnsi(pdf).length;pdf+=`xref\n0 ${objects.length}\n0000000000 65535 f \n`;for(let id=1;id<objects.length;id++)pdf+=`${String(offsets[id]).padStart(10,'0')} 00000 n \n`;pdf+=`trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return new Uint8Array([...pdfWinAnsi(pdf)].map(character=>character.charCodeAt(0)));
}
function exportIncidentPdf(index){
  const item=incidentCache[index];if(!item)return;incidentExportData=item;const bytes=buildIncidentPdfDocument(item),blob=new Blob([bytes],{type:'application/pdf'}),url=URL.createObjectURL(blob),link=document.createElement('a');
  link.href=url;link.download=`cybergov-incidente-${item.id.slice(0,8)}.pdf`;document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}

const triggerFallbackCatalog={authentication_failures:{label:'Falhas de login',unit:'tentativas'},service_failures:{label:'Falhas de disponibilidade',unit:'falhas'},latency_ms:{label:'Latência',unit:'ms'},cpu_percent:{label:'Uso de CPU',unit:'%'},memory_percent:{label:'Uso de memória',unit:'%'},disk_percent:{label:'Uso de disco',unit:'%'},agent_offline_minutes:{label:'Agente sem comunicação',unit:'minutos'}};
function triggerDefinition(key){return triggerCatalog.find(item=>item.key===key)||{key,...(triggerFallbackCatalog[key]||{label:key,unit:''})};}
function triggerDate(value){return value?new Date(value).toLocaleString('pt-BR'):'Ainda não executada';}
function triggerNumber(value){const number=Number(value);return Number.isInteger(number)?String(number):number.toFixed(1);}
function triggerAssetType(value){return ({server:'Servidor',network:'Rede',web:'Serviço web',api:'API',database:'Banco de dados',iot:'Dispositivo IoT',other:'Outro'})[value]||value;}
function resetNotificationChannelForm(){
  $('notification-channel-form').reset();$('notification-channel-id').value='';$('notification-channel-select').value='';$('notification-smtp-port').value='587';$('notification-security').value='starttls';$('notification-enabled').checked=true;$('notification-channel-message').textContent='';$('delete-notification-channel').disabled=true;$('test-notification-channel').disabled=true;
}
function selectNotificationChannel(id){
  const item=notificationChannels.find(channel=>channel.id===id);if(!item){resetNotificationChannelForm();return;}
  $('notification-channel-id').value=item.id;$('notification-channel-select').value=item.id;$('notification-channel-name').value=item.name;$('notification-recipient').value=item.recipient_email;$('notification-sender').value=item.sender_email;$('notification-smtp-host').value=item.smtp_host;$('notification-smtp-port').value=item.smtp_port;$('notification-security').value=item.security;$('notification-smtp-user').value=item.smtp_username||'';$('notification-smtp-password').value='';$('notification-enabled').checked=item.enabled;$('delete-notification-channel').disabled=false;$('test-notification-channel').disabled=false;
  $('notification-channel-message').textContent=item.verification_status==='ready'?'E-mail testado e pronto para uso.':item.verification_status==='failed'?'O último teste falhou. Revise os dados e teste novamente.':'Envie um teste antes de criar uma regra.';$('notification-channel-message').className=`form-message ${item.verification_status==='ready'?'good':item.verification_status==='failed'?'bad':''}`;
}
function renderNotificationChannelOptions(){
  $('notification-channel-select').innerHTML='<option value="">Nova configuração</option>'+notificationChannels.map(item=>`<option value="${item.id}">${escapeHtml(item.name)} · ${escapeHtml(item.recipient_email)}</option>`).join('');
  const ready=notificationChannels.filter(item=>item.enabled&&item.verification_status==='ready');$('trigger-channel').innerHTML='<option value="">Selecione o e-mail</option>'+ready.map(item=>`<option value="${item.id}">${escapeHtml(item.name)} · ${escapeHtml(item.recipient_email)}</option>`).join('');
}
async function loadNotificationChannels(){
  const response=await fetch('/api/notification-channels',{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Não foi possível consultar os e-mails.');notificationChannels=data.channels||[];renderNotificationChannelOptions();const warning=$('notification-transport-warning');warning.textContent=data.secure_transport?'A conexão está protegida. A senha será criptografada e nunca voltará para esta tela.':data.secret_transport_allowed?'Exceção temporária de transporte ativa: use somente em rede isolada. A senha permanece criptografada no banco.':'Para cadastrar uma senha SMTP, acesse o CyberGov por HTTPS.';warning.className=`identity-warning ${data.secure_transport?'secure':''}`;
}
async function saveNotificationChannel(event){
  event.preventDefault();const id=$('notification-channel-id').value,payload={name:$('notification-channel-name').value,recipient_email:$('notification-recipient').value,sender_email:$('notification-sender').value,smtp_host:$('notification-smtp-host').value,smtp_port:Number($('notification-smtp-port').value),security:$('notification-security').value,smtp_username:$('notification-smtp-user').value,password:$('notification-smtp-password').value,enabled:$('notification-enabled').checked};
  const response=await fetch(id?`/api/notification-channels/${id}`:'/api/notification-channels',{method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),data=await apiJson(response);$('notification-channel-message').textContent=data.message||'Não foi possível salvar o e-mail.';$('notification-channel-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok){await loadNotificationChannels();selectNotificationChannel(data.channel.id);}
}
async function testNotificationChannel(){
  const id=$('notification-channel-id').value;if(!id){$('notification-channel-message').textContent='Salve a configuração antes de enviar o teste.';return;}$('test-notification-channel').disabled=true;$('notification-channel-message').textContent='Enviando e-mail de teste...';try{const response=await fetch(`/api/notification-channels/${id}/test`,{method:'POST'}),data=await apiJson(response);$('notification-channel-message').textContent=data.message;$('notification-channel-message').className=`form-message ${response.ok?'good':'bad'}`;await loadNotificationChannels();selectNotificationChannel(id);}finally{$('test-notification-channel').disabled=false;}
}
async function deleteNotificationChannel(){
  const id=$('notification-channel-id').value;if(!id||!confirm('Remover esta configuração de e-mail?'))return;const response=await fetch(`/api/notification-channels/${id}`,{method:'DELETE'}),data=await apiJson(response);$('notification-channel-message').textContent=data.message;$('notification-channel-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok){await loadNotificationChannels();resetNotificationChannelForm();}
}
function updateTriggerCondition(){const definition=triggerDefinition($('trigger-condition').value);$('trigger-unit').textContent=definition.unit||'eventos';const input=$('trigger-threshold');input.min=definition.minimum||1;input.max=definition.maximum||1000;if(Number(input.value)>Number(input.max))input.value=input.max;}
function resetTriggerForm(){
  $('trigger-form').reset();$('trigger-id').value='';$('trigger-condition').value='authentication_failures';$('trigger-threshold').value='5';$('trigger-window').value='10';$('trigger-cooldown').value='60';$('trigger-severity').value='high';$('trigger-enabled').checked=true;$('trigger-message').textContent='';updateTriggerCondition();
}
function editTrigger(id){
  const item=customTriggers.find(rule=>rule.id===id);if(!item)return;$('trigger-id').value=item.id;$('trigger-name').value=item.name;$('trigger-asset').value=item.asset_id;$('trigger-condition').value=item.condition_type;$('trigger-threshold').value=item.threshold;$('trigger-window').value=String(item.window_minutes);$('trigger-channel').value=item.channel_id;$('trigger-cooldown').value=String(item.cooldown_minutes);$('trigger-severity').value=item.severity;$('trigger-enabled').checked=item.enabled;updateTriggerCondition();$('trigger-form').scrollIntoView({behavior:'smooth',block:'center'});
}
function renderTriggers(data){
  customTriggers=data.triggers||[];triggerCatalog=data.conditions||[];const worker=data.worker||{};$('trigger-worker-status').textContent=worker.status==='ok'?'Avaliação ativa':worker.status==='failed'?'Avaliação com falha':'Aguardando primeira avaliação';$('trigger-worker-status').className=`source-badge ${worker.status==='ok'?'':'muted'}`;$('trigger-list').innerHTML=customTriggers.length?customTriggers.map(item=>`<article class="trigger-card severity-${escapeHtml(item.severity)} ${item.enabled?'':'disabled'}"><div><span>${escapeHtml(item.condition_label)}</span><strong>${escapeHtml(item.name)}</strong><small>${escapeHtml(item.asset_name)} · ${triggerNumber(item.threshold)} ${escapeHtml(item.unit)} em ${Number(item.window_minutes)} min</small><small>Enviar para ${escapeHtml(item.recipient_email)} · repetir após ${Number(item.cooldown_minutes)} min</small></div><div class="trigger-card-state"><b>${item.enabled?'Ativa':'Pausada'}</b><small>Última avaliação: ${escapeHtml(triggerDate(item.last_evaluated_at))}</small>${item.last_error?`<small class="bad">Fonte indisponível na última avaliação</small>`:''}</div><div class="trigger-card-actions"><button type="button" data-edit-trigger="${item.id}">Editar</button><button type="button" data-delete-trigger="${item.id}" class="danger-button">Remover</button></div></article>`).join(''):'<div class="empty-state"><strong>Nenhuma regra criada</strong><span>Configure um e-mail e crie a primeira regra.</span></div>';document.querySelectorAll('[data-edit-trigger]').forEach(button=>button.addEventListener('click',()=>editTrigger(button.dataset.editTrigger)));document.querySelectorAll('[data-delete-trigger]').forEach(button=>button.addEventListener('click',()=>deleteTrigger(button.dataset.deleteTrigger)));
}
async function loadTriggers(){const response=await fetch('/api/triggers',{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Não foi possível consultar as regras.');renderTriggers(data);updateTriggerCondition();}
async function saveTrigger(event){
  event.preventDefault();const id=$('trigger-id').value,payload={name:$('trigger-name').value,asset_id:$('trigger-asset').value,condition_type:$('trigger-condition').value,threshold:Number($('trigger-threshold').value),window_minutes:Number($('trigger-window').value),channel_id:$('trigger-channel').value,cooldown_minutes:Number($('trigger-cooldown').value),severity:$('trigger-severity').value,enabled:$('trigger-enabled').checked};const response=await fetch(id?`/api/triggers/${id}`:'/api/triggers',{method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),data=await apiJson(response);$('trigger-message').textContent=data.message||'Não foi possível salvar a regra.';$('trigger-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok){await loadTriggers();resetTriggerForm();$('trigger-message').textContent=data.message;$('trigger-message').className='form-message good';}
}
async function deleteTrigger(id){if(!confirm('Remover esta regra de alerta?'))return;const response=await fetch(`/api/triggers/${id}`,{method:'DELETE'}),data=await apiJson(response);$('trigger-message').textContent=data.message;$('trigger-message').className=`form-message ${response.ok?'good':'bad'}`;if(response.ok)await loadTriggers();}
async function loadTriggerHistory(){
  const response=await fetch('/api/trigger-firings',{cache:'no-store'}),data=await apiJson(response);if(!response.ok)throw new Error(data.message||'Histórico indisponível.');const status={sent:'E-mail enviado',failed:'Falha no envio',pending:'Envio em andamento'};$('trigger-history').innerHTML=(data.firings||[]).length?data.firings.map(item=>`<article class="trigger-history-row status-${escapeHtml(item.status)}"><div><strong>${escapeHtml(item.trigger_name)}</strong><small>${escapeHtml(item.asset_name)} · ${escapeHtml(triggerDate(item.created_at))}</small></div><span>${escapeHtml(status[item.status]||item.status)}</span><small>Valor observado: ${Number(item.observed_value).toFixed(1)} · limite ${Number(item.threshold).toFixed(1)}</small></article>`).join(''):'<p class="empty">Nenhuma notificação enviada.</p>';
}
async function loadTriggerWorkspace(){
  try{if(!assetsCache.length)await loadAssets();$('trigger-asset').innerHTML='<option value="">Selecione o ativo</option>'+assetsCache.map(asset=>`<option value="${asset.id}">${escapeHtml(asset.name)} · ${escapeHtml(triggerAssetType(asset.asset_type))}</option>`).join('');await loadNotificationChannels();await Promise.all([loadTriggers(),loadTriggerHistory()]);}catch(error){$('trigger-message').textContent=error.message;$('trigger-message').className='form-message bad';}
}

async function toggleSnmp(assetId,enabled) {
  if (!authenticatedSession()) { $('asset-message').textContent='Sua sessão não está ativa. Entre novamente.'; return; }
  const response=await fetch(`/api/assets/${assetId}/snmp`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled})}),result=await response.json();
  $('asset-message').textContent=result.message; $('asset-message').className=`form-message ${response.ok?'good':'bad'}`; if(response.ok) loadAssets();
}
function openAssetEditor(assetId) {
  const asset=assetsCache.find(item=>item.id===assetId);
  if(!asset)return;
  $('edit-asset-id').value=asset.id;
  $('edit-asset-name').value=asset.name;
  $('edit-asset-owner').value=asset.owner;
  $('edit-asset-message').textContent='';
  $('edit-asset-message').className='form-message';
  $('edit-asset-dialog').showModal();
  $('edit-asset-name').focus();
}
async function updateAsset(event) {
  event.preventDefault();
  if(!authenticatedSession()){$('edit-asset-message').textContent='Sua sessão não está ativa. Entre novamente.';$('edit-asset-message').className='form-message bad';return;}
  const assetId=$('edit-asset-id').value,payload={name:$('edit-asset-name').value,owner:$('edit-asset-owner').value};
  const submit=event.submitter||event.target.querySelector('[type="submit"]');submit.disabled=true;
  try{
    const response=await fetch(`/api/assets/${assetId}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),result=await response.json();
    $('edit-asset-message').textContent=result.message;$('edit-asset-message').className=`form-message ${response.ok?'good':'bad'}`;
    if(response.ok){await loadAssets();$('asset-message').textContent=result.message;$('asset-message').className='form-message good';$('edit-asset-dialog').close();}
  }catch(_){$('edit-asset-message').textContent='Não foi possível salvar a alteração. Tente novamente.';$('edit-asset-message').className='form-message bad';}
  finally{submit.disabled=false;}
}
async function removeAsset(assetId) {
  if (!authenticatedSession()) { $('asset-message').textContent='Sua sessão não está ativa. Entre novamente.'; return; }
  if (!confirm('Remover este ativo do monitoramento?')) return;
  const response=await fetch(`/api/assets/${assetId}`,{method:'DELETE'}),result=await response.json();
  $('asset-message').textContent=result.message; $('asset-message').className=`form-message ${response.ok?'good':'bad'}`; if(response.ok) loadAssets();
}
async function connectAgent(assetId) {
  if (!authenticatedSession()) { $('asset-message').textContent='Sua sessão não está ativa. Entre novamente.'; return; }
  if (!confirm('Gerar um código temporário para instalar a proteção neste servidor?')) return;
  const response=await fetch(`/api/assets/${assetId}/enrollment`,{method:'POST'}),result=await response.json();
  if (!response.ok) { $('asset-message').textContent=result.message; return; }
  $('enrollment-id').value=result.asset_id; $('enrollment-token').value=result.token; $('enrollment-token').type='password';
  const insecure=location.protocol==='http:'?' --allow-insecure-http':'';
  $('enrollment-commands').textContent=`curl -fS '${location.origin}/agent/cybergov_agent.py' -o cybergov_agent.py\nsudo python3 cybergov_agent.py enroll --server '${location.origin}' --asset-id '${result.asset_id}'${insecure}`;
  $('agent-dialog').showModal(); loadAssets();
}
async function revokeAgent(assetId) {
  if (!authenticatedSession()||!confirm('Revogar a credencial e interromper a ingestão deste agente?')) return;
  await fetch(`/api/assets/${assetId}/agent-token`,{method:'DELETE'}); loadAssets();
}

$('vulnerability-query').addEventListener('click',queryVulnerabilities);
$('global-alerts-toggle').addEventListener('click',toggleOperationalAlerts);
$('event-query').addEventListener('click',loadSecurityEvents);
$('event-category').addEventListener('change',loadSecurityEvents);
$('event-period').addEventListener('change',loadSecurityEvents);
$('event-asset').addEventListener('change',loadSecurityEvents);
$('vulnerability-history-period').addEventListener('change',()=>loadVulnerabilityHistory());
$('vulnerability-asset').addEventListener('change',()=>{
  $('vulnerability-total').textContent='—'; $('critical-risks').textContent='—'; $('last-security-query').textContent='—';
  $('vulnerability-message').textContent='Novo ativo selecionado. Consulte para obter o estado atual e registrar um snapshot.';
  $('vulnerability-results').innerHTML='<div class="empty-state"><strong>Consulta atual pendente</strong><span>O histórico pode ser visualizado sem criar um novo snapshot.</span></div>';
  loadVulnerabilityHistory();
});
$('criticality-query').addEventListener('click',queryCriticalities);
$('incident-refresh').addEventListener('click',loadIncidents);
$('incident-status').addEventListener('change',loadIncidents);
$('criticality-asset').addEventListener('change',loadIncidents);
$('risk-refresh').addEventListener('click',loadRiskCenter);
$('risk-filter').addEventListener('change',()=>{if(riskCenterCache)renderRiskCenter(riskCenterCache);});
document.querySelector('[data-view="risk-center"]').addEventListener('click',()=>{if(!riskCenterCache)setTimeout(loadRiskCenter,0);});
$('surface-refresh').addEventListener('click',()=>{renderAttackSurface();loadAssets();});
$('surface-filter').addEventListener('change',renderAttackSurface);
document.querySelectorAll('[data-playbook]').forEach(button=>button.addEventListener('click',()=>explainPlaybook(button.dataset.playbook)));
$('firewall-source-form').addEventListener('submit',saveFirewallSource);
$('firewall-source-select').addEventListener('change',event=>selectFirewallSource(event.target.value));
$('new-firewall-source').addEventListener('click',resetFirewallSourceForm);
$('test-firewall-source').addEventListener('click',testFirewallSource);
$('firewall-action-form').addEventListener('submit',executeFirewallAction);
$('firewall-blocked-refresh').addEventListener('click',loadFirewallBlocked);
$('firewall-audit-refresh').addEventListener('click',loadFirewallAudit);
$('notification-channel-form').addEventListener('submit',saveNotificationChannel);
$('notification-channel-select').addEventListener('change',event=>selectNotificationChannel(event.target.value));
$('new-notification-channel').addEventListener('click',resetNotificationChannelForm);
$('test-notification-channel').addEventListener('click',testNotificationChannel);
$('delete-notification-channel').addEventListener('click',deleteNotificationChannel);
$('trigger-form').addEventListener('submit',saveTrigger);
$('trigger-condition').addEventListener('change',updateTriggerCondition);
$('new-trigger').addEventListener('click',resetTriggerForm);
$('refresh-triggers').addEventListener('click',loadTriggers);
$('refresh-trigger-history').addEventListener('click',loadTriggerHistory);
$('identity-source-form').addEventListener('submit',saveIdentitySource);
$('identity-source-select').addEventListener('change',event=>selectIdentitySource(event.target.value));
$('new-identity-source').addEventListener('click',resetIdentitySourceForm);
$('test-identity-source').addEventListener('click',testIdentitySource);
$('identity-user-search-form').addEventListener('submit',searchIdentityUsers);
$('identity-policy-form').addEventListener('submit',saveIdentityPolicy);
$('identity-automation-mode').addEventListener('change',updateIdentityPolicyConfirmation);
$('identity-dry-run').addEventListener('change',updateIdentityPolicyConfirmation);
$('identity-audit-refresh').addEventListener('click',loadIdentityAudit);
$('identity-action-form').addEventListener('submit',executeIdentityAction);
$('cancel-identity-action').addEventListener('click',()=>$('identity-action-dialog').close());
$('network-search').addEventListener('input',renderNetworkCatalog); $('network-filter').addEventListener('change',renderNetworkCatalog);
$('server-search').addEventListener('input',renderServerCatalog); $('server-filter').addEventListener('change',renderServerCatalog);
$('service-search').addEventListener('input',renderServiceCatalog); $('service-filter').addEventListener('change',renderServiceCatalog);
$('service-observability-refresh').addEventListener('click',()=>loadServiceObservability()); $('service-observability-period').addEventListener('change',()=>loadServiceObservability());
document.querySelectorAll('[data-back-catalog]').forEach(button=>button.addEventListener('click',()=>closeAssetDetail(button.dataset.backCatalog)));
$('snmp-refresh').addEventListener('click',loadSnmpMetrics); $('snmp-asset').addEventListener('change',loadSnmpMetrics); $('snmp-period').addEventListener('change',loadSnmpMetrics);
$('close-agent-dialog').addEventListener('click',()=>$('agent-dialog').close()); $('toggle-agent-token').addEventListener('click',()=>{$('enrollment-token').type=$('enrollment-token').type==='password'?'text':'password';}); $('agent-dialog').addEventListener('close',()=>{$('enrollment-token').value='';});
$('edit-asset-form').addEventListener('submit',updateAsset); $('cancel-edit-asset').addEventListener('click',()=>$('edit-asset-dialog').close());
function selectedServiceCheckAsset(){return assetsCache.find(asset=>asset.id===selectedServerId);}
function serviceCheckHost(){const raw=String(selectedServiceCheckAsset()?.target||'').trim();return raw.includes(':')&&!raw.startsWith('[')?`[${raw}]`:raw;}
function serviceCheckTarget(){
  if($('service-check-custom-toggle').checked)return $('service-check-custom-target').value.trim();
  const host=serviceCheckHost(),type=$('service-check-type').value;
  if(type==='tcp')return host&&$('service-check-port').value?`${host}:${$('service-check-port').value}`:'';
  const scheme=$('service-check-scheme').value,port=$('service-check-http-port').value,pathValue=$('service-check-path').value.trim()||'/',path=pathValue.startsWith('/')?pathValue:`/${pathValue}`,defaultPort=(scheme==='http'&&port==='80')||(scheme==='https'&&port==='443');
  return host?`${scheme}://${host}${port&&!defaultPort?`:${port}`:''}${path}`:'';
}
function updateServiceCheckForm(){
  const custom=$('service-check-custom-toggle').checked,http=$('service-check-type').value==='http',asset=selectedServiceCheckAsset();
  $('service-check-base').textContent=asset?.target||'Endereço não disponível';
  $('service-check-tcp-fields').hidden=custom||http;
  $('service-check-http-fields').hidden=custom||!http;
  $('service-check-custom-field').hidden=!custom;
  $('service-check-preview').textContent=serviceCheckTarget()||'Preencha os campos da verificação';
}
function resetServiceCheckForm(){const form=$('service-check-form');form.reset();form.elements.enabled.checked=true;$('service-check-type').value='tcp';$('service-check-port').value='22';$('service-check-scheme').value='http';$('service-check-http-port').value='80';$('service-check-path').value='/';$('service-check-custom-toggle').checked=false;$('service-check-custom-target').value='';updateServiceCheckForm();}
$('add-service-check').addEventListener('click',()=>{if(!selectedServerId)return;$('service-check-message').textContent='';resetServiceCheckForm();$('service-check-dialog').showModal();});
$('cancel-service-check').addEventListener('click',()=>$('service-check-dialog').close());
$('service-check-period').addEventListener('change',loadServerServiceChecks);
$('service-check-type').addEventListener('change',updateServiceCheckForm);
$('service-check-scheme').addEventListener('change',()=>{$('service-check-http-port').value=$('service-check-scheme').value==='https'?'443':'80';updateServiceCheckForm();});
['service-check-port','service-check-http-port','service-check-path','service-check-custom-target'].forEach(id=>$(id).addEventListener('input',updateServiceCheckForm));
$('service-check-custom-toggle').addEventListener('change',updateServiceCheckForm);
$('service-check-form').addEventListener('submit',async event=>{event.preventDefault();if(!authenticatedSession()){$('service-check-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}const form=new FormData(event.target),target=serviceCheckTarget(),payload={name:String(form.get('name')||'').trim(),check_type:$('service-check-type').value,target,enabled:form.has('enabled')};if(!target){$('service-check-message').textContent='Informe a porta ou o destino da verificação.';return;}const response=await fetch(`/api/assets/${selectedServerId}/service-checks`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),data=await apiJson(response);$('service-check-message').textContent=response.ok?'Verificação adicionada.':data.message;if(response.ok){resetServiceCheckForm();$('service-check-dialog').close();loadServerServiceChecks();}});
$('edit-agent-policy').addEventListener('click',()=>{if(!selectedServerId)return;let policy={collect_network:true,collect_partitions:true,services:[],processes:[]};try{policy=JSON.parse($('agent-policy-dialog').dataset.policy||'{}');}catch(_){}const form=$('agent-policy-form');form.elements.collect_network.checked=policy.collect_network!==false;form.elements.collect_partitions.checked=policy.collect_partitions!==false;form.elements.services.value=(policy.services||[]).join(', ');form.elements.processes.value=(policy.processes||[]).join(', ');$('agent-policy-message').textContent='';$('agent-policy-dialog').showModal();});
$('cancel-agent-policy').addEventListener('click',()=>$('agent-policy-dialog').close());
$('agent-policy-form').addEventListener('submit',async event=>{event.preventDefault();if(!authenticatedSession()){$('agent-policy-message').textContent='Sua sessão não está ativa. Entre novamente.';return;}const form=event.target,split=value=>value.split(',').map(item=>item.trim()).filter(Boolean),payload={collect_network:form.elements.collect_network.checked,collect_partitions:form.elements.collect_partitions.checked,services:split(form.elements.services.value),processes:split(form.elements.processes.value)};const response=await fetch(`/api/assets/${selectedServerId}/agent-policy`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),data=await apiJson(response);$('agent-policy-message').textContent=data.message||'Política inválida.';if(response.ok){$('agent-policy-dialog').close();loadAgentPolicy();}});
$('monitor-profile').addEventListener('change',event=>{ $('asset-target').placeholder=event.target.value==='agent'?'192.168.1.50 ou servidor-academico':event.target.value==='syslog'?'192.168.1.1 (IP do pfSense)':event.target.value==='tcp'?'192.168.1.50:22':'https://servidor.exemplo/health'; updateSnmpOption(); });
function updateSnmpOption(){const supported=['agent','syslog'].includes($('monitor-profile').value);$('snmp-option').hidden=!supported;if(!supported)$('snmp-option').querySelector('input').checked=false;}
$('protection-profile').addEventListener('change',event=>{$('profile-description').textContent=profileDescriptions[event.target.value];});
$('asset-form').addEventListener('submit',async event=>{
  event.preventDefault(); const form=new FormData(event.target);
  const response=await fetch('/api/assets',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(Object.fromEntries(form.entries()))}),result=await response.json();
  $('asset-message').textContent=result.message; $('asset-message').className=`form-message ${response.ok?'good':'bad'}`;
  if(response.ok){event.target.reset();updateSnmpOption();loadAssets();}
});
$('account-security-button').addEventListener('click',()=>{
  $('password-change-form').reset();$('password-change-message').textContent='';$('account-security-dialog').showModal();
});
$('cancel-password-change').addEventListener('click',()=>$('account-security-dialog').close());
$('password-change-form').addEventListener('submit',async event=>{
  event.preventDefault();const form=new FormData(event.target),button=event.submitter||event.target.querySelector('button[type="submit"]');
  button.disabled=true;$('password-change-message').textContent='Alterando a senha...';
  try{
    const payload={current_password:String(form.get('current_password')||''),new_password:String(form.get('new_password')||''),new_password_confirmation:String(form.get('new_password_confirmation')||'')};
    const response=await fetch('/api/auth/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),data=await apiJson(response);
    $('password-change-message').textContent=data.message||'Não foi possível alterar a senha.';
    if(response.ok){event.target.reset();$('account-security-dialog').close();showLogin(data.message);}
  }catch(_){$('password-change-message').textContent='Não foi possível alcançar o servidor de autenticação.';}finally{button.disabled=false;}
});
$('logout-button').addEventListener('click',async()=>{
  try{await fetch('/api/auth/logout',{method:'POST'});}catch(_){}
  showLogin('Sessão encerrada com segurança.');
});
function initializeApplication(){
  if(applicationStarted)return;applicationStarted=true;
  openView(location.hash.slice(1));updateSnmpOption();loadAssets();refresh();if(location.hash==='#risk-center')loadRiskCenter();
  setInterval(()=>{if(authState.authenticated)refresh();},15000);
  setInterval(()=>{if(authState.authenticated)loadAssets();},15000);
  setInterval(()=>{if(!authState.authenticated)return;if(!$('network-detail').hidden&&$('snmp-asset').value)loadSnmpMetrics(true);if(selectedServerId&&!$('server-detail').hidden)loadServerServiceChecks();if(selectedServiceId&&!$('service-detail').hidden)loadServiceObservability(true);},15000);
}
bootstrapAuthentication();
