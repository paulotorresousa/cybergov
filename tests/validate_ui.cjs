const fs = require('node:fs');
const assert = require('node:assert/strict');
const html = fs.readFileSync('portal/index.html', 'utf8');
const loginHtml = fs.readFileSync('portal/login.html', 'utf8');
const stack = [];
for (const match of html.matchAll(/<\/?(section|details)\b[^>]*>/g)) {
  if (match[0].startsWith('</')) assert.equal(stack.pop(), match[1], 'Estrutura de seções inconsistente');
  else stack.push(match[1]);
}
assert.equal(stack.length, 0, 'Tags sem fechamento');
const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
assert.equal(ids.length, new Set(ids).size, 'IDs duplicados');
const js = fs.readFileSync('portal/app.js', 'utf8');
const loginJs = fs.readFileSync('portal/login.js', 'utf8');
const styles = fs.readFileSync('portal/styles.css', 'utf8') + fs.readFileSync('portal/tabs.css', 'utf8');
const loginStyles = fs.readFileSync('portal/login.css', 'utf8');
const nginx = fs.readFileSync('portal/default.conf', 'utf8');
for (const match of js.matchAll(/\$\('([^']+)'\)/g)) {
  assert(ids.includes(match[1]), `ID ausente: ${match[1]}`);
}
const productCopy = `${html}\n${js}`.toLowerCase();
for (const forbidden of ['laboratório', 'laboratorio', 'demonstração', 'fictício', 'instituto horizonte']) {
  assert(!productCopy.includes(forbidden), `Texto não operacional presente na interface: ${forbidden}`);
}
for (const visualElement of ['server-card', 'server-resources', 'resource-track', 'server-footer']) {
  assert(js.includes(visualElement), `Visualização de infraestrutura ausente: ${visualElement}`);
}
for (const dashboardElement of ['command-bar', 'global-services', 'global-agents', 'global-protection', 'global-alerts', 'global-alerts-toggle', 'global-alerts-panel', 'global-alerts-list', 'workspace-tabs']) {
  assert(html.includes(dashboardElement), `Resumo operacional ausente: ${dashboardElement}`);
}
for (const responsiveMenuElement of ['mobile-menu-toggle', 'mobile-menu-backdrop', 'main-navigation']) {
  assert(html.includes(`id="${responsiveMenuElement}"`), `Navegação responsiva ausente: ${responsiveMenuElement}`);
}
for (const authElement of ['login-form', 'login-username', 'login-password', 'setup-form', 'setup-activation-code', 'setup-password']) {
  assert(loginHtml.includes(`id="${authElement}"`), `Página de login incompleta: ${authElement}`);
}
for (const accountElement of ['account-security-button', 'password-change-form', 'logout-button', 'signed-user-name']) {
  assert(html.includes(`id="${accountElement}"`), `Gestão da sessão ausente: ${accountElement}`);
}
for (const authControl of ['bootstrapAuthentication', 'X-CSRF-Token', 'credentials:\'same-origin\'', 'auth-pending']) {
  assert(`${html}\n${js}\n${styles}`.includes(authControl), `Controle de sessão ausente: ${authControl}`);
}
assert(loginJs.includes("location.replace('/')") && js.includes("location.replace('/login"), 'Login e aplicação não possuem redirecionamento separado.');
assert(!html.includes('id="login-form"'), 'O formulário de login não pode ser sobreposto ao dashboard.');
assert(loginStyles.includes('.auth-shell') && loginStyles.includes('.auth-panel'), 'Página de login não possui layout independente.');
assert(nginx.includes('location = /login') && nginx.includes('auth_request /_auth_session'), 'Nginx não separa login público do dashboard autenticado.');
assert(!html.includes('id="admin-token"'), 'A interface não deve solicitar o token administrativo compartilhado.');
assert(styles.includes('body.mobile-menu-open .sidebar'), 'Menu lateral móvel não possui estado aberto.');
assert(js.includes('setMobileMenu') && js.includes("event.key === 'Escape'"), 'Controles do menu móvel incompletos.');
for (const view of ['dashboards', 'incidents', 'vulnerabilities', 'risk-center', 'attack-surface', 'automation', 'data-sources', 'configuration']) {
  assert(html.includes(`id="${view}"`), `Espaço de trabalho ausente: ${view}`);
}
for (const xsiamCapability of ['surface-results', 'source-results', 'playbook-grid', 'incident-playbook']) {
  assert(`${html}\n${js}`.includes(xsiamCapability), `Capacidade operacional ausente: ${xsiamCapability}`);
}
for (const identityElement of ['identity-workspace', 'identity-source-form', 'identity-user-search-form', 'identity-policy-form', 'identity-audit-results', 'identity-action-dialog']) {
  assert(`${html}\n${js}`.includes(identityElement), `Automação de identidade incompleta: ${identityElement}`);
}
for (const firewallElement of ['firewall-workspace', 'firewall-source-form', 'firewall-action-form', 'firewall-blocked-results', 'firewall-audit-results', 'firewall-protected-networks']) {
  assert(`${html}\n${js}`.includes(firewallElement), `Automação de firewall incompleta: ${firewallElement}`);
}
for (const firewallSafety of ['CyberGov_Blocked', 'Digite novamente o IP para confirmar', 'loadFirewallBlocked', 'firewallSecureTransport']) {
  assert(`${html}\n${js}`.includes(firewallSafety), `Controle de contenção ausente: ${firewallSafety}`);
}
assert(html.includes('identity-action-disclaimer'), 'Aviso contextual da ação de identidade ausente.');
assert(js.includes("data-identity-action=\"unlock\""), 'Ação de desbloqueio de login ausente.');
assert(js.includes("unlock:'desbloquear login'"), 'Auditoria de desbloqueio não identificada.');
for (const triggerElement of ['trigger-workspace', 'notification-channel-form', 'trigger-form', 'trigger-list', 'trigger-history', 'trigger-condition', 'trigger-threshold', 'trigger-channel']) {
  assert(`${html}\n${js}`.includes(triggerElement), `Regras personalizadas incompletas: ${triggerElement}`);
}
for (const triggerSafety of ['STARTTLS', 'notification-smtp-password', 'Enviar teste', 'cooldown', 'loadTriggerWorkspace']) {
  assert(`${html}\n${js}`.includes(triggerSafety), `Controle de notificação ausente: ${triggerSafety}`);
}
for (const identitySafety of ['LDAPS', 'identity-dry-run', 'identity-protected-accounts', 'ATIVAR BLOQUEIO AUTOMATICO', 'administrador autenticado']) {
  assert(`${html}\n${js}`.includes(identitySafety), `Controle de segurança de identidade ausente: ${identitySafety}`);
}
for (const dashboardTab of ['network', 'servers', 'services', 'containers']) {
  assert(html.includes(`data-dashboard-tab="${dashboardTab}"`), `Categoria de dashboard ausente: ${dashboardTab}`);
}
for (const catalogElement of ['network-catalog', 'server-catalog', 'service-catalog', 'network-search', 'server-search', 'service-search']) {
  assert(html.includes(catalogElement), `Catálogo ou filtro de ativo ausente: ${catalogElement}`);
}
for (const detailElement of ['network-detail', 'server-detail', 'service-detail', 'back-to-catalog']) {
  assert(`${html}\n${js}`.includes(detailElement), `Drill-down individual ausente: ${detailElement}`);
}
for (const checkElement of ['service-check-base', 'service-check-port', 'service-check-http-port', 'service-check-path', 'service-check-custom-toggle', 'service-check-period', 'serviceCheckTarget', 'availability_percent', 'outage_count']) {
  assert(`${html}\n${js}`.includes(checkElement), `Cadastro contextual de verificação ausente: ${checkElement}`);
}
for (const observabilityElement of ['service-observability', 'service-observability-period', 'loadServiceObservability', 'request_rate_series', 'p95_latency_series', 'slow-endpoints']) {
  assert(`${html}\n${js}\n${fs.readFileSync('portal/tabs.css', 'utf8')}`.includes(observabilityElement), `Observabilidade de serviço incompleta: ${observabilityElement}`);
}
for (const editElement of ['edit-asset-dialog', 'edit-asset-form', 'edit-asset-name', 'edit-asset-owner', 'openAssetEditor']) {
  assert(`${html}\n${js}`.includes(editElement), `Edição de ativo ausente: ${editElement}`);
}
for (const historyElement of ['vulnerability-history', 'vulnerability-history-period', 'history-chart', 'loadVulnerabilityHistory']) {
  assert(`${html}\n${js}`.includes(historyElement), `Histórico de vulnerabilidades ausente: ${historyElement}`);
}
for (const riskElement of ['risk-content', 'risk-ranking', 'risk-donut', 'severity-bars', 'portfolio-timeline', 'risk-matrix']) {
  assert(`${html}\n${js}`.includes(riskElement), `Central de Riscos incompleta: ${riskElement}`);
}
for (const securityVisual of ['severity-dashboard', 'severity-overview', 'severity-group', 'finding-card', 'vulnerability-page-button', 'loadVulnerabilityPage']) {
  assert(js.includes(securityVisual), `Priorização visual de vulnerabilidades ausente: ${securityVisual}`);
}
for (const investigationVisual of ['criticality-layout', 'incident-card', 'incident-investigation', 'incident-timeline']) {
  assert(`${html}\n${js}`.includes(investigationVisual), `Visualização de investigação ausente: ${investigationVisual}`);
}
for (const exportElement of ['data-incident-export', 'exportIncidentPdf', 'buildIncidentPdfDocument', 'application/pdf']) {
  assert(`${html}\n${js}`.includes(exportElement), `Exportação PDF do incidente ausente: ${exportElement}`);
}
for (const incidentElement of ['incident-status', 'incident-open', 'incident-critical', 'incident-high', 'incident-acknowledged']) {
  assert(html.includes(incidentElement), `Gestão persistente de incidentes ausente: ${incidentElement}`);
}
for (const diagnosticElement of ['incident-diagnostics', 'renderCorrelationDiagnostics', 'diagnostic-source', 'signal_details']) {
  assert(`${html}\n${js}`.includes(diagnosticElement), `Diagnóstico da correlação ausente: ${diagnosticElement}`);
}
assert(!html.includes('data-view="correlation"'), 'Correlação não deve competir com a fila de incidentes.');
assert(html.includes('value="syslog"'), 'Cadastro de pfSense/Syslog ausente.');
assert(html.includes('name="snmp_enabled"'), 'Ativação de SNMP ausente.');
for (const snmpVisual of ['snmp-dashboard', 'snmp-asset', 'snmp-period']) {
  assert(html.includes(snmpVisual), `Painel SNMP ausente: ${snmpVisual}`);
}
for (const chartPrimitive of ['native-chart', 'chart-line', 'loadSnmpMetrics']) {
  assert(js.includes(chartPrimitive), `Gráfico SNMP nativo ausente: ${chartPrimitive}`);
}
for (const networkVisual of ['snmp-resource-grid', 'port-monitor', 'port-grid', 'real-interface', 'admin_down', 'link_down']) {
  assert(`${js}\n${fs.readFileSync('portal/tabs.css', 'utf8')}`.includes(networkVisual), `Visualização avançada de rede ausente: ${networkVisual}`);
}
console.log('Estrutura de seções e IDs da interface conferidos.');
