const fs = require('node:fs');
const assert = require('node:assert/strict');
const html = fs.readFileSync('portal/index.html', 'utf8');
const stack = [];
for (const match of html.matchAll(/<\/?(section|details)\b[^>]*>/g)) {
  if (match[0].startsWith('</')) assert.equal(stack.pop(), match[1], 'Estrutura de seções inconsistente');
  else stack.push(match[1]);
}
assert.equal(stack.length, 0, 'Tags sem fechamento');
const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
assert.equal(ids.length, new Set(ids).size, 'IDs duplicados');
const js = fs.readFileSync('portal/app.js', 'utf8');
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
for (const dashboardElement of ['command-bar', 'global-services', 'global-agents', 'global-protection', 'global-alerts', 'overview-service-list']) {
  assert(html.includes(dashboardElement), `Resumo operacional ausente: ${dashboardElement}`);
}
for (const securityVisual of ['severity-dashboard', 'severity-overview', 'severity-group', 'finding-card']) {
  assert(js.includes(securityVisual), `Priorização visual de vulnerabilidades ausente: ${securityVisual}`);
}
for (const eventVisual of ['event-dashboard', 'event-overview', 'event-sources', 'security-event']) {
  assert(js.includes(eventVisual), `Visualização de eventos de segurança ausente: ${eventVisual}`);
}
assert(html.includes('value="syslog"'), 'Cadastro de pfSense/Syslog ausente.');
assert(html.includes('name="snmp_enabled"'), 'Ativação de SNMP ausente.');
for (const snmpVisual of ['snmp-dashboard', 'snmp-asset', 'snmp-period']) {
  assert(html.includes(snmpVisual), `Painel SNMP ausente: ${snmpVisual}`);
}
for (const chartPrimitive of ['native-chart', 'chart-line', 'loadSnmpMetrics']) {
  assert(js.includes(chartPrimitive), `Gráfico SNMP nativo ausente: ${chartPrimitive}`);
}
console.log('Estrutura de seções e IDs da interface conferidos.');
