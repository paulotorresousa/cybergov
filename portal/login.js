const $ = id => document.getElementById(id);

async function apiJson(response) {
  const body = await response.text();
  try { return body ? JSON.parse(body) : {}; }
  catch (_) { throw new Error('O servidor retornou uma resposta inválida.'); }
}

function showLogin(message = '') {
  $('auth-loading').hidden = true;
  $('setup-form').hidden = true;
  $('login-form').hidden = false;
  $('login-message').textContent = message;
  $('login-transport-warning').hidden = location.protocol === 'https:';
  $('login-password').value = '';
  setTimeout(() => $('login-username').focus(), 0);
}

function showSetup(state) {
  $('auth-loading').hidden = true;
  $('login-form').hidden = true;
  $('setup-form').hidden = false;
  $('setup-transport-warning').hidden = Boolean(state.setup_transport_allowed);
  $('setup-submit').disabled = !state.activation_ready || !state.setup_transport_allowed;
  $('setup-message').className = 'form-message';
  $('setup-message').textContent = !state.activation_ready
    ? 'A instalação ainda não emitiu um código de ativação válido.'
    : !state.setup_transport_allowed
      ? 'A ativação está pronta, mas exige uma conexão HTTPS.'
      : `Código ativo até ${new Date(state.expires_at).toLocaleString('pt-BR')}.`;
  if (state.activation_ready && state.setup_transport_allowed) $('setup-message').classList.add('good');
  setTimeout(() => (state.activation_ready ? $('setup-activation-code') : $('setup-username')).focus(), 0);
}

function enterApplication() {
  location.replace('/');
}

async function initializeAuthentication() {
  try {
    const setupResponse = await fetch('/api/auth/setup/status', {credentials: 'same-origin', cache: 'no-store'});
    const setup = await apiJson(setupResponse);
    if (setupResponse.ok && setup.required) { showSetup(setup); return; }
    const sessionResponse = await fetch('/api/auth/session', {credentials: 'same-origin', cache: 'no-store'});
    const session = await apiJson(sessionResponse);
    if (sessionResponse.ok && session.authenticated) { enterApplication(); return; }
    const reason = new URLSearchParams(location.search).get('reason');
    showLogin(reason === 'idle' ? 'Sessão encerrada após uma hora sem atividade. Entre novamente para continuar.' : reason === 'expired' ? 'Sua sessão expirou. Entre novamente para continuar.' : reason === 'logout' ? 'Sessão encerrada com segurança.' : '');
  } catch (_) {
    showLogin('Não foi possível alcançar o serviço de autenticação.');
  }
}

$('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('login-submit');
  const form = new FormData(event.target);
  button.disabled = true;
  $('login-message').textContent = 'Validando acesso...';
  try {
    const response = await fetch('/api/auth/login', {
      method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username: String(form.get('username') || '').trim(), password: String(form.get('password') || '')}),
    });
    const data = await apiJson(response);
    if (!response.ok) { $('login-message').textContent = data.message || 'Não foi possível entrar.'; return; }
    event.target.reset();
    enterApplication();
  } catch (_) { $('login-message').textContent = 'Não foi possível alcançar o serviço de autenticação.'; }
  finally { button.disabled = false; }
});

$('setup-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('setup-submit');
  const form = new FormData(event.target);
  button.disabled = true;
  $('setup-message').className = 'form-message';
  $('setup-message').textContent = 'Criando a conta protegida...';
  try {
    const response = await fetch('/api/auth/setup', {
      method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        activation_code: String(form.get('activation_code') || '').trim(),
        username: String(form.get('username') || '').trim(),
        password: String(form.get('password') || ''),
        password_confirmation: String(form.get('password_confirmation') || ''),
      }),
    });
    const data = await apiJson(response);
    if (!response.ok) { $('setup-message').textContent = data.message || 'Não foi possível concluir a ativação.'; return; }
    event.target.reset();
    enterApplication();
  } catch (_) { $('setup-message').textContent = 'Não foi possível alcançar o serviço de autenticação.'; }
  finally { button.disabled = false; }
});

initializeAuthentication();
