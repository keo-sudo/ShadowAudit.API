// ShadowAudit - interfaz sencilla. Sin librerias: todo el texto se inserta con textContent (nunca innerHTML).
(function () {
  'use strict';

  var $ = function (s, r) { return (r || document).querySelector(s); };

  function el(tag, attrs) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === 'text') n.textContent = attrs[k];
      else if (k === 'class') n.className = attrs[k];
      else if (attrs[k] !== undefined && attrs[k] !== null) n.setAttribute(k, attrs[k]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return n;
  }

  // ---------- sesion (opcional) ----------
  // El token de acceso dura 15 minutos y se guarda solo en esta pestaña. Con cuenta puedes guardar tu informe;
  // sin cuenta todas las revisiones funcionan igual.
  var token = null, refresh = null, username = '', tokenExp = 0, refreshing = null;
  function store(k, v) { try { v == null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, String(v)); } catch (e) { /* no importa */ } }
  function load(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }

  function setSession(d) {
    token = d.token; refresh = d.refreshToken; username = d.username || username; tokenExp = Date.now() + 14 * 60 * 1000;
    store('sa_token', token); store('sa_exp', tokenExp); store('sa_refresh', refresh); store('sa_user', username);
  }
  function clearSession() {
    token = null; refresh = null; username = ''; tokenExp = 0;
    ['sa_token', 'sa_exp', 'sa_refresh', 'sa_user'].forEach(function (k) { store(k, null); });
  }

  // Una sola renovacion a la vez: si dos llamadas la piden juntas, la API creeria que se reutilizo un token.
  function doRefresh() {
    if (!refresh) return Promise.resolve(false);
    if (refreshing) return refreshing;
    refreshing = (async function () {
      try {
        var res = await fetch('/api/auth/refresh', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ refreshToken: refresh })
        });
        if (!res.ok) return false;
        setSession(await res.json());
        return true;
      } catch (e) { return false; }
      finally { refreshing = null; }
    })();
    return refreshing;
  }

  async function api(path, o, retry) {
    o = o || {};
    var headers = {};
    if (token) headers.Authorization = 'Bearer ' + token;
    var body;
    if (o.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(o.json); }
    if (o.form) body = o.form;
    var res;
    try { res = await fetch(path, { method: o.method || 'GET', headers: headers, body: body }); }
    catch (e) { return { ok: false, status: 0, data: { message: 'No se pudo conectar con el servidor.' } }; }
    if (res.status === 401 && token && retry !== false) {
      if (await doRefresh()) return api(path, o, false);
      clearSession();
    }
    var data = null;
    try { data = await res.json(); } catch (e) { /* sin cuerpo */ }
    return { ok: res.ok, status: res.status, data: data };
  }

  function errText(r) {
    var d = r.data || {};
    if (r.status === 429) return 'Espera unos minutos e inténtalo otra vez.';
    if (d.errors) {
      var all = [];
      Object.keys(d.errors).forEach(function (k) { all = all.concat(d.errors[k]); });
      if (all.length) return all.join(' ');
    }
    if (d.message) return d.message;
    if (d.title) return d.title;
    return 'Algo salió mal (código ' + r.status + ').';
  }

  // ---------- helpers de pantalla ----------
  function riskInfo(risk) {
    var t = String(risk || '').toLowerCase();
    if (t === 'sin_detecciones') return { cls: 'bajo', text: 'sin alertas' };
    if (/alto|high|critic/.test(t)) return { cls: 'alto', text: 'alto' };
    if (/medio|medium|moder/.test(t)) return { cls: 'medio', text: 'medio' };
    if (/bajo|low/.test(t)) return { cls: 'bajo', text: 'bajo' };
    return { cls: '', text: t };
  }
  function badge(risk) {
    var i = riskInfo(risk);
    return el('span', { 'class': 'badge ' + i.cls, text: i.text });
  }
  function head(risk, text) {
    return el('p', null, risk ? el('span', null, 'Riesgo: ', badge(risk), ' ') : null, text ? el('strong', { text: text }) : null);
  }
  function ul(items) { return el.apply(null, ['ul', null].concat(items.map(function (t) { return el('li', { text: String(t) }); }))); }
  function p(text, cls) { return el('p', { 'class': cls || '', text: text }); }
  function safeUrl(u) { return /^https?:\/\//i.test(String(u || '')) ? u : null; }
  function hostOf(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch (e) { return u; } }
function link(url, text) {
    var u = safeUrl(url);
    return u ? el('a', { href: u, target: '_blank', rel: 'noopener noreferrer', text: text || u }) : el('span', { text: text || '' });
  }
  function table(cols, rows) {
    var t = el('table', null, el('thead', null, el.apply(null, ['tr', null].concat(cols.map(function (c) { return el('th', { text: c }); })))));
    var b = el('tbody');
    rows.forEach(function (r) { b.appendChild(el.apply(null, ['tr', null].concat(r.map(function (c) { return el('td', { text: c == null ? '' : String(c) }); })))); });
    t.appendChild(b);
    return el('div', { 'class': 'table-wrap' }, t);
  }
  function finish(d, nodes) {
    if (d && d.finding) {
      if (d.finding.saved) nodes.push(p('Guardado en tu informe.', 'small'));
      else if (d.finding.reason) nodes.push(p(d.finding.reason, 'small'));
    }
    if (d && d.note) nodes.push(p(d.note, 'small'));
    return nodes;
  }

  // ---------- herramientas ----------
  var ARP = 'arp -a', NETSH = 'netsh wlan show interfaces', NETSTAT = 'netstat -an', IOTSCAN = '$ip = Read-Host "IP del aparato"; "Puertos abiertos de $ip"; foreach ($p in 21,23,554,1883,5555,8000,37777) { $c = New-Object Net.Sockets.TcpClient; try { if ($c.ConnectAsync($ip, $p).Wait(500)) { "$p/tcp open" } } catch {}; $c.Close() }';

  var GROUPS = [
    { name: 'Tus cuentas y archivos', desc: 'Revisa si tus datos personales andan sueltos por internet.', tools: [
      {
        id: 'password', label: 'Contraseña', title: '¿Mi contraseña ya se filtró?',
        why: 'La comparamos de forma anónima con filtraciones reales. Nunca se guarda.',
        fields: [{ name: 'password', label: 'Contraseña a revisar', type: 'password' }],
        button: 'Revisar contraseña',
        run: function (v, label) { return api('/api/passwords/check', { method: 'POST', json: { password: v.password, label: label } }); },
        render: function (d) {
          var s = d.strength || {};
          var risk = d.breached === true ? 'alto' : d.breached === null ? null : (s.score <= 2 ? 'medio' : 'bajo');
          var n = [head(risk, d.verdict)];
          if (d.breached === true) n.push(p('Apareció ' + d.timesSeen + ' veces en filtraciones.'));
          if (s.label) n.push(p('Fortaleza: ' + s.label + '.'));
          if (s.issues && s.issues.length) n.push(ul(s.issues));
          if (d.recommendations && d.recommendations.length) { n.push(p('Qué hacer:')); n.push(ul(d.recommendations)); }
          return n;
        }
      },
      {
        id: 'breach', label: 'Correo', card: { title: 'Correo', why: 'Revisa si tu correo se filtró y si un mensaje es una estafa.', benefit: 'Evitas filtraciones y estafas.' }, title: '¿Mi correo se filtró?',
        why: 'Te decimos en qué filtraciones de datos apareció tu correo y qué se expuso.',
        fields: [{ name: 'email', label: 'Tu correo', type: 'email', max: 254, placeholder: 'nombre@correo.com',
          hint: 'Para consultar, tu correo se envía a los servicios XposedOrNot y Abstract API. Nosotros no lo guardamos.' }],
        button: 'Revisar mi correo',
        busy: 'Buscando en las filtraciones…',
        run: function (v, label) { return api('/api/breaches/email', { method: 'POST', json: { email: v.email.trim(), label: label } }); },
        render: function (d) {
          var n = [head(d.risk, d.verdict)];
          (d.breaches || []).forEach(function (b) {
            var box = el('div', { 'class': 'breach' });
            box.appendChild(el('p', { 'class': 'bname' }, el('strong', { text: b.name }), b.year ? ' · ' + b.year : '',
              b.records ? ' · ' + Number(b.records).toLocaleString('es') + ' registros' : ''));
            if (b.dataExposed && b.dataExposed.length) box.appendChild(p('Se expuso: ' + b.dataExposed.join(', ') + '.'));
            if (b.dataExposed && b.dataExposed.indexOf('contraseñas') >= 0) box.appendChild(p('Las contraseñas ' + b.passwordRiskText + '.'));
            if (b.description) box.appendChild(p(b.description, 'small'));
            if (b.reference) box.appendChild(el('p', { 'class': 'small' }, link(b.reference, 'Fuente')));
            n.push(box);
          });
          if (d.count) {
            n.push(p('Qué hacer:'));
            n.push(ul(['Cambia la contraseña de las cuentas donde usaste este correo, sobre todo si repetiste alguna.', 'Usa una contraseña distinta en cada cuenta.', 'Activa la verificación en dos pasos.']));
          }
          if (d.count) n.push(el('p', { 'class': 'small' }, 'Más detalles en ', link('https://haveibeenpwned.com/', 'haveibeenpwned.com'), '.'));
          return n;
        }
      },
      {
        id: 'footprint', label: 'Huella digital', title: '¿Dónde existe mi nombre de usuario?',
        why: 'Busca tu usuario en cientos de sitios para ver tu huella pública. Tarda hasta un minuto.',
        fields: [{ name: 'username', label: 'Tu nombre de usuario', type: 'text', max: 39 }],
        button: 'Buscar mi huella', busy: 'Buscando en cientos de sitios… puede tardar hasta un minuto.',
        run: function (v, label) { return api('/api/footprint/username', { method: 'POST', json: { username: v.username.trim(), label: label } }); },
        render: function (d) {
          var n = [head(d.risk, 'Encontré tu usuario en ' + d.found + ' de ' + d.total + ' sitios revisados.')];
          if (d.found > 0) {
            n.push(p('Revisa que todos sean tuyos. Si alguno no lo es, alguien puede estar usando tu nombre.'));
            n.push(el.apply(null, ['ul', null].concat((d.results || []).map(function (r) {
              return el('li', null, link(r.url, r.site), r.category ? ' (' + r.category + ')' : '');
            }))));
          }
          if (d.unclear) n.push(p(d.unclear + ' sitios no dieron una respuesta clara (bloquean consultas automáticas).', 'small'));
          var seen = (d.results || []).map(function (r) { return hostOf(r.url); });
          var manual = (d.manual || []).filter(function (m) { var h = hostOf(m.url); return seen.indexOf(h) < 0 && !(h === 'x.com' && seen.indexOf('twitter.com') >= 0); });
          if (manual.length) {
            n.push(el.apply(null, ['details', null, el('summary', { text: 'Revisar a mano en otros sitios' }),
              el.apply(null, ['ul', null].concat(manual.map(function (m) { return el('li', null, link(m.url, m.site)); })))]));
          }
          return n;
        }
      },
      {
        id: 'email', label: 'Mensaje sospechoso', title: '¿Este mensaje es phishing?', noMenu: true, anchor: 'phishing',
        intro: 'Phishing es un mensaje falso que se hace pasar por tu banco, una tienda u otra empresa para que entregues tu contraseña o tus datos.',
        why: 'Pega el correo completo y te explicamos si parece una estafa y por qué.',
        fields: [{ name: 'headers', label: 'Pega aquí el correo copiado', type: 'textarea' }],
        how: { steps: ['Abre el correo que te parece sospechoso.', 'Arriba a la derecha del mensaje, toca los tres puntitos (⋮).', 'Elige «Mostrar original».', 'Toca «Copiar al portapapeles».'],
          text: 'Tu correo se analiza aquí mismo, sin enviarlo a ningún otro servicio.' },
        button: 'Analizar mensaje',
        run: function (v, label) { return api('/api/threats/email-headers', { method: 'POST', json: { headers: v.headers, label: label } }); },
        render: function (d) {
          var n = [head(d.risk, d.summary || d.verdict)];
          if (d.findings && d.findings.length) { n.push(p('Por qué:')); n.push(ul(d.findings.map(function (f) { return f.message; }))); }
          if (d.content && d.content.links) n.push(p('El mensaje trae ' + d.content.links + ' enlace' + (d.content.links === 1 ? '' : 's') + (d.content.linkHosts && d.content.linkHosts.length ? ' (' + d.content.linkHosts.join(', ') + ')' : '') + '. No los abras si no esperabas este correo.', 'small'));
          if (d.content && d.content.read === false) n.push(p('No pudimos leer el texto del mensaje; pega el correo completo para una revisión mejor.', 'small'));
          var a = d.authentication || {};
          var det = el('details', null, el('summary', { text: 'Detalles técnicos' }),
            p('SPF: ' + (a.spf || '?') + ' · DKIM: ' + (a.dkim || '?') + ' · DMARC: ' + (a.dmarc || '?')));
          if (d.sender && d.sender.address) det.appendChild(p('Dice ser: ' + (d.sender.name ? d.sender.name + ' ' : '') + '<' + d.sender.address + '>'));
          n.push(det);
          return n;
        }
      },
      {
        id: 'photo', label: 'Foto', title: '¿Mi foto revela dónde estoy?',
        why: 'Las fotos pueden guardar el lugar y el celular con que se tomaron. La foto no se guarda.',
        fields: [{ name: 'file', label: 'Foto (JPG, PNG, HEIC… hasta 10 MB)', type: 'file' }],
        button: 'Revisar foto',
        run: function (v, label) {
          var f = new FormData(); f.append('file', v.file); if (label) f.append('label', label);
          return api('/api/location/exif', { method: 'POST', form: f });
        },
        render: function (d) {
          var n = [head(d.risk, d.hasGps ? 'Esta foto guarda el lugar exacto donde se tomó.' : 'Esta foto no trae ubicación.')];
          if (d.hasGps && d.mapUrl) n.push(el('p', null, 'Ubicación guardada: ', link(d.mapUrl, 'ver en el mapa')));
          if (d.device) n.push(p('Dispositivo: ' + d.device));
          if (d.takenAt) n.push(p('Fecha: ' + d.takenAt));
          var fs = (d.findings || []).filter(function (f) { return d.hasBaseline || f.indexOf('Todavía no hay historial') !== 0; });
          if (fs.length) n.push(ul(fs));
          return n;
        }
      }
    ] },
    { name: 'Tu red y tus dispositivos', desc: 'Pega lo que muestra tu computadora; no instalamos nada.', tools: [
      {
        id: 'wifi', label: 'WiFi', card: { title: 'WiFi', why: 'Revisa si tu WiFi está bien protegido y si tu computadora tiene puertos peligrosos abiertos.', benefit: 'Sabrás si tu red es fácil de vulnerar.' }, title: '¿Mi WiFi está bien protegido?',
        why: 'Revisa el tipo de cifrado de la red a la que estás conectado.',
        fields: [{ name: 'output', label: 'Resultado del comando', type: 'textarea', short: true }],
        how: { steps: ['Presiona Windows + R, escribe cmd y presiona Enter.', 'Copia el comando de abajo.', 'Pégalo en la ventana negra y presiona Enter.', 'Copia lo que aparezca y pégalo en el cuadro de arriba.'], cmd: NETSH },
        button: 'Revisar WiFi',
        run: function (v, label) { return api('/api/network/wifi', { method: 'POST', json: { output: v.output, label: label } }); },
        render: function (d) {
          var r = d.result || {};
          return [head(r.risk, 'Cifrado: ' + r.security), p(r.advice || '')];
        }
      },
      {
        id: 'ports', label: 'Puertos', noMenu: true, anchor: 'puertos', title: '¿Tengo puertos peligrosos abiertos?',
        why: 'Busca puertos que dejan entrar a otros equipos de tu red (escritorio remoto, archivos compartidos…).',
        fields: [{ name: 'output', label: 'Resultado del comando', type: 'textarea', short: true }],
        how: { steps: ['Presiona Windows + R, escribe cmd y presiona Enter.', 'Copia el comando de abajo.', 'Pégalo en la ventana negra y presiona Enter.', 'Copia lo que aparezca y pégalo en el cuadro de arriba.'], cmd: NETSTAT },
        button: 'Revisar puertos',
        run: function (v, label) { return api('/api/network/ports', { method: 'POST', json: { output: v.output, label: label } }); },
        render: function (d) {
          var r = d.result || {};
          var n = [head(r.risk, r.riskyPorts && r.riskyPorts.length ? 'Puertos riesgosos abiertos: ' + r.riskyPorts.join(', ') : 'No hay puertos riesgosos abiertos.')];
          n.push(p(r.advice || ''));
          return n;
        }
      },
      {
        id: 'iot', label: 'Cámaras e IoT', title: '¿Mi cámara u otro aparato tiene puertos inseguros?',
        why: 'Para cámaras, focos y otros aparatos inteligentes que son tuyos.',
        fields: [{ name: 'output', label: 'Resultado del comando', type: 'textarea', short: true }],
        how: { steps: ['Presiona Windows + R, escribe powershell y presiona Enter.', 'Copia el comando de abajo.', 'Pégalo en PowerShell y presiona Enter. Cuando pida la IP, escribe la de tu aparato y presiona Enter.', 'Copia lo que aparezca y pégalo en el cuadro de arriba.'], cmd: IOTSCAN },
        button: 'Revisar aparato',
        run: function (v, label) { return api('/api/iot/ports', { method: 'POST', json: { output: v.output, label: label } }); },
        render: function (d) {
          var f = d.findings || [];
          var n = [head(d.risk, f.length ? 'Encontré puertos inseguros.' : 'No encontré puertos inseguros conocidos.')];
          if (f.length) n.push(ul(f.map(function (x) { return 'Puerto ' + x.port + ': ' + x.name + ' (riesgo ' + x.risk + ')'; })));
          return n;
        }
      }
    ] },
    { name: 'Internet y tu cuenta', desc: 'Consulta direcciones dudosas y revisa quién entró a tu cuenta.', tools: [
      {
        id: 'ip', label: 'IP', title: '¿Esta dirección IP es peligrosa?',
        why: 'Consulta si una IP pública fue reportada por actividad maliciosa (por ejemplo, la que te escribió).',
        fields: [{ name: 'ip', label: 'Dirección IP pública', type: 'text', max: 45, placeholder: 'Ejemplo: 8.8.8.8' }],
        button: 'Consultar IP',
        run: function (v, label) { return api('/api/threats/ip/' + encodeURIComponent(v.ip.trim()) + (label ? '?label=' + encodeURIComponent(label) : '')); },
        render: function (d) {
          var n = [head(d.risk, d.verdict)];
          n.push(p('Reportes en los últimos 90 días: ' + (d.totalReports || 0) + (d.country ? ' · País: ' + d.country : '') + (d.isp ? ' · Proveedor: ' + d.isp : '')));
          if (d.isTor) n.push(p('Es un nodo de la red Tor.'));
          return n;
        }
      },
      {
        id: 'url', label: 'Enlace', title: '¿Este enlace es peligroso?',
        why: 'Lo revisan decenas de antivirus a la vez (VirusTotal). No lo abras: solo pégalo aquí.',
        fields: [{ name: 'url', label: 'Enlace', type: 'text', max: 2048, placeholder: 'https://…' }],
        button: 'Revisar enlace',
        run: function (v, label) { return api('/api/threats/url', { method: 'POST', json: { url: v.url.trim(), label: label } }); },
        render: function (d) {
          if (!d.verdict) return [p(d.message || 'VirusTotal está analizando el enlace. Vuelve a probar en un minuto.')];
          var s = d.stats || {};
          var n = [head(d.risk, d.verdict)];
          n.push(p((s.malicious || 0) + ' de ' + (s.enginesAnalyzed || 0) + ' motores lo marcaron como malicioso.'));
          return n;
        }
      },
      {
        id: 'access', needsAccount: true, label: 'Accesos', title: '¿Alguien entró a mi cuenta de ShadowAudit?',
        why: 'Revisa los ingresos a tu cuenta de ShadowAudit: IPs, dispositivos y países nuevos, e intentos fallidos.',
        fields: [{ name: 'days', label: 'Revisar los últimos…', type: 'select', options: [['7', '7 días'], ['30', '30 días'], ['90', '90 días']], value: '30' }],
        button: 'Revisar accesos',
        run: function (v, label) { return api('/api/access/review', { method: 'POST', json: { days: parseInt(v.days, 10), label: label } }); },
        render: function (d) {
          var devs = d.devices || [];
          var n = [head(d.hasBaseline ? d.risk : null, devs.length + (devs.length === 1 ? ' dispositivo' : ' dispositivos') + ' en los últimos ' + d.days + ' días.')];
          if (!d.hasBaseline) n.push(p('Todavía hay poco historial para comparar. Vuelve a probar en unos días.', 'small'));
          var fmt = function (t) { return new Date(t).toLocaleString('es-PE', { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true }); };
          devs.forEach(function (x) {
            var title = el('strong', { text: x.name });
            var tag = x.current ? el('span', { 'class': 'tag', text: 'este dispositivo' }) : (x.isNew ? el('span', { 'class': 'tag', text: 'nuevo' }) : null);
            n.push(el('div', { 'class': 'dev' },
              el.apply(null, ['p', { 'class': 'devh' }, title].concat(tag ? [' ', tag] : [])),
              el('p', { 'class': 'small', text: 'Ubicación: ' + (x.country || 'No disponible') }),
              el('p', { 'class': 'small', text: 'Primer ingreso: ' + fmt(x.firstUse) }),
              el('p', { 'class': 'small', text: 'Último uso: ' + fmt(x.lastUse) })));
          });
          n.push(p(d.failedLast24h + ' intentos fallidos en las últimas 24 h.', 'small'));
          var fs = (d.findings || []).filter(function (f) { return d.hasBaseline || f.indexOf('Todavía no hay historial') !== 0; });
          if (fs.length) n.push(ul(fs));
          return n;
        }
      }
    ] }
  ];


  // ---------- armado de cada pagina ----------
  var TOOLS = {};
  GROUPS.forEach(function (g) { g.tools.forEach(function (t) { TOOLS[t.id] = t; }); });


  var META = {
    password: ['contrasena.html', 'POST', '/api/passwords/check'],
    breach: ['correo.html', 'POST', '/api/breaches/email'],
    footprint: ['huella.html', 'POST', '/api/footprint/username'],
    email: ['correo.html#phishing', 'POST', '/api/threats/email-headers'],
    photo: ['foto.html', 'POST', '/api/location/exif'],
    wifi: ['red.html', 'POST', '/api/network/wifi'],
    ports: ['red.html#puertos', 'POST', '/api/network/ports'],
    iot: ['camaras.html', 'POST', '/api/iot/ports'],
    ip: ['ip.html', 'GET', '/api/threats/ip/{ip}'],
    url: ['enlace.html', 'POST', '/api/threats/url'],
    access: ['accesos.html', 'POST', '/api/access/review']
  };
  var BENEFIT = {"breach": "Sabrás qué datos tuyos andan filtrados y qué cambiar.", "password": "Sabrás si debes cambiarla ya.", "footprint": "Verás qué tan visible eres y si hay perfiles que no son tuyos.", "email": "Evitas caer en una estafa.", "photo": "Evitas mostrar sin querer dónde vives.", "wifi": "Sabrás si tu red es fácil de vulnerar.", "ports": "Cierras puertas que nadie debería usar.", "iot": "Sabrás si otros podrían ver tu cámara.", "ip": "Sabrás si quien te escribió es sospechoso.", "url": "Evitas abrir enlaces peligrosos.", "access": "Detectas si alguien más entró a tu cuenta."};
  Object.keys(META).forEach(function (k) { TOOLS[k].file = META[k][0]; TOOLS[k].benefit = BENEFIT[k]; TOOLS[k].method = META[k][1]; TOOLS[k].path = META[k][2]; });

  var here = (location.pathname.split('/').pop() || 'index.html');

  // ---------- resultado: una caja debajo de cada formulario ----------
  function showIn(box, nodes) {
    box.hidden = false;
    box.replaceChildren.apply(box, nodes);
    box.scrollIntoView({ block: 'nearest' });
  }

  // ---------- marco de la pagina: menu lateral, ruta ----------
  function sidebar() {
    var side = $('#side');
    if (!side) return;
    var nav = el('nav', { 'aria-label': 'Revisiones' });

    function item(href, text) {
      var a = el('a', { href: href, text: text });
      if (href === here) { a.className = 'on'; a.setAttribute('aria-current', 'page'); }
      return el('li', null, a);
    }
    function group(name, lis) {
      nav.appendChild(el('p', { 'class': name ? 'gl' : 'gl gap', text: name }));
      nav.appendChild(el.apply(null, ['ul', null].concat(lis)));
    }
    GROUPS.forEach(function (g) {
      group(g.name.replace(' y tu cuenta', ''), g.tools.filter(function (t) { return !t.needsAccount && !t.noMenu; }).map(function (t) { return item(t.file, t.label); }));
    });
    var acct = item('cuenta.html', 'Cuenta'); acct.firstChild.classList.add('strong');
    var box = el.apply(null, ['ul', { 'class': 'acct' }].concat(token ? [acct, item('informe.html', 'Mi informe'), item(TOOLS.access.file, 'Accesos')] : [acct]));

    var intro = el('ul', { 'class': 'intro-nav' }, item('empezar.html', 'Acerca de'));
    side.replaceChildren(el('a', { 'class': 'brand', href: 'index.html' }, el('img', { src: 'img/logo.svg', width: 26, height: 26, alt: '' }), el('span', { text: 'ShadowAudit' })), intro, nav, box);

    var btn = $('#menu-btn'), scrim = $('#scrim');
    function setOpen(o) {
      side.classList.toggle('open', o); if (scrim) scrim.classList.toggle('on', o);
      if (btn) btn.setAttribute('aria-expanded', o ? 'true' : 'false');
    }
    if (btn) btn.addEventListener('click', function () { setOpen(!side.classList.contains('open')); });
    if (scrim) scrim.addEventListener('click', function () { setOpen(false); });
    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (side.classList.contains('open')) setOpen(false);
      else if (document.activeElement === document.body) location.href = 'index.html';
    });
  }

  function crumbs(last) {
    var c = $('#crumbs');
    if (!c) return;
    if (here === 'index.html') {
      c.replaceChildren(el('a', { 'class': 'brand', href: 'index.html' }, el('img', { src: 'img/logo.svg', width: 26, height: 26, alt: '' }), el('span', { text: 'ShadowAudit' })));
      return;
    }
    c.replaceChildren(el('a', { href: 'index.html', text: 'Inicio' }), el('span', { 'aria-hidden': 'true', text: '/' }), el('span', { 'class': 'now', text: last || document.title.replace(' - ShadowAudit', '') }));
  }

  // Bloque con un comando y un botón para copiarlo con un solo clic.
  // Bloque de código con un botón discreto (dos hojas) arriba a la derecha que copia todo el texto.
  var SVGNS = 'http://www.w3.org/2000/svg';
  function icon(kind) {
    var svg = document.createElementNS(SVGNS, 'svg');
    ['width', '16', 'height', '16', 'viewBox', '0 0 24 24', 'fill', 'none', 'stroke', 'currentColor', 'stroke-width', '2', 'stroke-linecap', 'round', 'stroke-linejoin', 'round', 'aria-hidden', 'true']
      .forEach(function (v, i, arr) { if (i % 2 === 0) svg.setAttribute(v, arr[i + 1]); });
    function add(tag, attrs) {
      var n = document.createElementNS(SVGNS, tag);
      Object.keys(attrs).forEach(function (k) { n.setAttribute(k, attrs[k]); });
      svg.appendChild(n);
    }
    if (kind === 'ok') add('path', { d: 'M20 6 9 17l-5-5' });
    else { add('rect', { x: '9', y: '9', width: '13', height: '13', rx: '2' }); add('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }); }
    return svg;
  }

  function cmdBox(text) {
    var label = el('span', { 'class': 'copied', text: 'Copiado' });
    var btn = el('button', { type: 'button', 'class': 'copy', title: 'Copiar', 'aria-label': 'Copiar' }, icon('copy'), label);
    var timer = null;
    function done() {
      btn.classList.add('ok');
      btn.replaceChildren(icon('ok'), label);
      btn.setAttribute('aria-label', 'Copiado');
      clearTimeout(timer);
      timer = setTimeout(function () {
        btn.classList.remove('ok');
        btn.replaceChildren(icon('copy'), label);
        btn.setAttribute('aria-label', 'Copiar');
      }, 1800);
    }
    function fallback() {
      var ta = el('textarea', { 'aria-hidden': 'true' });
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { /* sin permiso: el texto sigue seleccionable */ }
      ta.remove();
    }
    btn.addEventListener('click', function () {
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback);
      else fallback();
    });
    return el('div', { 'class': 'cmdbox' }, el('div', { 'class': 'cmdhead' }, btn), el('pre', { 'class': 'cmd', text: text }));
  }

  function gate(text) {
    var next = (location.pathname.split('/').pop() || '').replace(/[^a-z.]/g, '');
    return el('div', { 'class': 'gate' }, p(text), el('p', null, el('a', { href: 'cuenta.html' + (next ? '?next=' + next : ''), text: 'Entrar o crear cuenta (es gratis)' })));
  }

  function buildTool(t, root) {
    var form = el('form', { autocomplete: 'off' });
    var res = el('section', { 'class': 'result', 'aria-live': 'polite', hidden: 'hidden' });
    var inputs = {};
    t.fields.forEach(function (f) {
      var inp;
      if (f.type === 'textarea') inp = el('textarea', { name: f.name, required: 'required', maxlength: 20000, 'class': f.short ? 'short' : null });
      else if (f.type === 'select') {
        inp = el.apply(null, ['select', { name: f.name }].concat(f.options.map(function (o) { return el('option', { value: o[0], text: o[1] }); })));
        inp.value = f.value;
      } else {
        inp = el('input', { name: f.name, type: f.type, required: 'required', maxlength: f.max, placeholder: f.placeholder, accept: f.type === 'file' ? 'image/*' : null, autocomplete: 'off' });
      }
      inputs[f.name] = inp;
      var field = inp;
      if (f.type === 'password') {
        var eye = el('button', { type: 'button', 'class': 'eye', 'aria-pressed': 'false', text: 'Mostrar' });
        eye.addEventListener('click', function () {
          var show = inp.type === 'password';
          inp.type = show ? 'text' : 'password';
          eye.textContent = show ? 'Ocultar' : 'Mostrar';
          eye.setAttribute('aria-pressed', show ? 'true' : 'false');
        });
        field = el('div', { 'class': 'pw' }, inp, eye);
      }
      form.appendChild(el('label', null, el('span', { 'class': 'lab', text: f.label }), field, f.hint ? el('span', { 'class': 'small hint2', text: f.hint }) : null));
    });

    if (t.how) {
      var det = el('details', null, el('summary', { text: '¿Cómo obtengo esto?' }));
      if (t.how.steps) det.appendChild(el.apply(null, ['ol', null].concat(t.how.steps.map(function (x) { return el('li', { text: x }); }))));
      if (t.how.cmd) det.appendChild(cmdBox(t.how.cmd));
      if (t.how.text) det.appendChild(p(t.how.text));
      if (t.how.extra) det.appendChild(el('p', { 'class': 'small' }, t.how.extra[0] + ' ', link(t.how.extra[1], 'Ver script')));
      form.appendChild(det);
    }

    var save = null;
    if (token && !t.needsAccount) {
      save = el('input', { type: 'checkbox', checked: 'checked' });
      form.appendChild(el('label', { 'class': 'check' }, save, 'Guardar el nivel de riesgo en mi informe (no se guarda lo que escribiste)'));
    }
    var btn = el('button', { type: 'submit', 'class': 'primary', text: t.button });
    var msg = el('p', { 'class': 'msg', role: 'status' });
    form.appendChild(btn); form.appendChild(msg);
    root.appendChild(form);
    root.appendChild(res);


    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = {};
      t.fields.forEach(function (f) { v[f.name] = f.type === 'file' ? inputs[f.name].files[0] : inputs[f.name].value; });
      if (t.fields.some(function (f) { return f.type === 'file'; }) && !v.file) { msg.className = 'msg err'; msg.textContent = 'Elige una foto primero.'; return; }
      btn.disabled = true; msg.className = 'msg'; msg.textContent = ''; showIn(res, [p(t.busy || 'Revisando…', 'hint')]);
      var r = await t.run(v, save && save.checked ? t.label : undefined);
      btn.disabled = false;
      if (r.ok && r.data) {
        msg.textContent = '';
        showIn(res, finish(r.data, t.render(r.data)));
        
      } else {
        msg.className = 'msg err'; msg.textContent = errText(r); showIn(res, [p(errText(r), 'err')]);
      }
    });

  }

  function toolPage() {
    var ids = (document.body.dataset.tool || '').split(' ');
    var root = $('#tool');
    var list = ids.map(function (i) { return TOOLS[i]; }).filter(Boolean);
    if (!list.length) { root.appendChild(p('Esta revisión no existe.', 'msg err')); return; }
    var multi = list.length > 1;
    $('#t-title').textContent = multi ? list[0].label : list[0].title;
    $('#t-why').textContent = multi ? '' : list[0].why;
    crumbs(list[0].label);
    list.forEach(function (t, i) {
      var sec = el('section', { 'class': multi ? 'part' : null, id: i > 0 ? t.anchor : null });
      if (multi) { sec.appendChild(el('h2', { text: t.title })); }
      if (t.intro) sec.appendChild(p(t.intro, 'lead'));
      if (multi) sec.appendChild(p(t.why, 'lead'));
      root.appendChild(sec);
      if (t.needsAccount && !token) { sec.appendChild(gate('Esta revisión mira los ingresos a TU cuenta, así que necesita que entres con ella.')); return; }
      buildTool(t, sec);
    });
    if (location.hash) { var h = document.getElementById(location.hash.slice(1)); if (h) h.scrollIntoView(); }
  }

  // ---------- informe (necesita cuenta) ----------
  async function reportPage() {
    var box = $('#report');
    crumbs('Mi informe');
    if (!token) { box.appendChild(gate('Tu informe se guarda en tu cuenta. Entra para verlo.')); return; }
    var r = await api('/api/report');
    var f = await api('/api/findings');
    if (!r.ok) { box.replaceChildren(p(errText(r), 'msg err')); return; }
    var d = r.data;
    var nodes = [
      el('p', null, el('span', { 'class': 'score', text: String(d.score) }), ' / 100  ', badge(d.level)),
      p(d.summary)];
    if (d.recommendations && d.recommendations.length) { nodes.push(p('Qué conviene hacer:')); nodes.push(ul(d.recommendations)); }
    var items = (f.ok && f.data && f.data.items) || [];
    nodes.push(el('h2', { text: 'Hallazgos abiertos' }));
    if (!items.length) nodes.push(p('Todavía no guardaste ninguno. Haz una revisión y marca «Guardar el nivel de riesgo en mi informe».'));
    items.forEach(function (it) {
      var done = el('button', { type: 'button', 'class': 'link', text: 'Ya lo resolví' });
      done.addEventListener('click', async function () { await api('/api/findings/' + it.id + '/resolve', { method: 'POST' }); reportPage(); });
      var del = el('button', { type: 'button', 'class': 'link', text: 'Borrar' });
      del.addEventListener('click', async function () { await api('/api/findings/' + it.id, { method: 'DELETE' }); reportPage(); });
      nodes.push(el('div', { 'class': 'row' }, el('span', null, badge(it.risk), ' ' + it.label), el('span', null, done, del)));
    });
    if (d.note) nodes.push(p(d.note, 'small'));
    box.replaceChildren.apply(box, nodes);
  }

  // ---------- cuenta (opcional) ----------
  function goNext() {
    var n = new URLSearchParams(location.search).get('next');
    location.href = n && /^[a-z]+\.html$/.test(n) ? n : 'index.html';
  }

  function tab(which) {
    var login = which === 'login';
    $('#form-login').hidden = !login; $('#form-register').hidden = login;
    $('#tab-login').classList.toggle('on', login); $('#tab-register').classList.toggle('on', !login);
  }

  async function submitAuth(form, path, bodyOf, onOk) {
    var btn = $('button[type=submit]', form), msg = $('.msg', form);
    btn.disabled = true; msg.className = 'msg'; msg.textContent = 'Un momento…';
    var r = await api(path, { method: 'POST', json: bodyOf(new FormData(form)) });
    btn.disabled = false;
    if (r.ok) { msg.textContent = ''; await onOk(r.data, form); return; }
    if (r.data && r.data.twoFactorRequired) $('#code-row').hidden = false;
    msg.className = 'msg err'; msg.textContent = errText(r);
  }

  function accountPage() {
    crumbs('Cuenta');
    if (token) {
      $('#auth').hidden = true; $('#done').hidden = false;
      $('#done-name').textContent = username ? 'Ya entraste como ' + username + '.' : 'Ya entraste.';
      return;
    }
    if (new URLSearchParams(location.search).get('tab') === 'registro') tab('register');
    $('#tab-login').addEventListener('click', function () { tab('login'); });
    $('#tab-register').addEventListener('click', function () { tab('register'); });

    $('#form-login').addEventListener('submit', function (e) {
      e.preventDefault();
      submitAuth(e.target, '/api/auth/login', function (fd) {
        var code = String(fd.get('code') || '').trim();
        return { email: String(fd.get('email')).trim(), password: fd.get('password'), twoFactorCode: code || null };
      }, function (d, form) { setSession(d); form.reset(); goNext(); });
    });

    $('#form-register').addEventListener('submit', function (e) {
      e.preventDefault();
      var email = '', pass = '';
      submitAuth(e.target, '/api/auth/register', function (fd) {
        email = String(fd.get('email')).trim(); pass = String(fd.get('password'));
        return { username: String(fd.get('username')).trim(), email: email, password: pass };
      }, async function (d, form) {
        var r = await api('/api/auth/login', { method: 'POST', json: { email: email, password: pass } });
        form.reset();
        if (r.ok) { setSession(r.data); goNext(); }
        else { tab('login'); var m = $('#form-login .msg'); m.className = 'msg ok'; m.textContent = 'Cuenta creada. Ya puedes entrar.'; }
      });
    });

    fetch('/api/config').then(function (r) { return r.ok ? r.json() : null; }).then(function (c) {
      if (c && c.registrationOpen === false) { $('#tab-register').hidden = true; $('#closed').hidden = false; tab('login'); }
    }).catch(function () { /* se deja el registro visible */ });
  }

  // ---------- inicio: lista de revisiones ----------
  function homePage() {
    crumbs('Inicio');
    var hero = $('#hero');
    if (hero && window.SA_ART) hero.textContent = window.SA_ART.pc;
  }

  // ---------- empezar: que hace cada revision y para que sirve ----------
  function startPage() {
    crumbs('Acerca de');
    var box = $('#modules');
    GROUPS.forEach(function (g) {
      var lis = g.tools.filter(function (t) { return !t.needsAccount && !t.noMenu; }).map(function (t) {
        var c = t.card || { title: t.title, why: t.why, benefit: t.benefit };
        return el('li', null, el('a', { href: t.file }, el('strong', { text: c.title }), el('span', { text: c.why }), el('em', { text: c.benefit })));
      });
      box.appendChild(el('h3', { text: g.name.replace(' y tu cuenta', '') }));
      box.appendChild(el.apply(null, ['ul', { 'class': 'list' }].concat(lis)));
    });
  }

  // ---------- franja de arriba: menu y cuenta ----------
  function strip() {
    var acc = $('#account');
    if (!acc) return;
    if (token) {
      var out = el('button', { type: 'button', text: 'Salir' });
      out.addEventListener('click', async function () { await api('/api/auth/logout', { method: 'POST' }); clearSession(); location.href = 'index.html'; });
      acc.replaceChildren(el('span', { 'class': 'who', text: username ? 'Hola, ' + username : 'Con cuenta' }), out);
    } else if (document.body.dataset.page !== 'account') {
      acc.replaceChildren(el('a', { href: 'cuenta.html?tab=registro', text: 'Registrarse' }));
    }
  }

  async function init() {
    token = load('sa_token'); refresh = load('sa_refresh'); username = load('sa_user') || ''; tokenExp = parseInt(load('sa_exp') || '0', 10);
    if (token && Date.now() > tokenExp) token = null;
    if (!token && refresh) await doRefresh();
    if (!token) { refresh = null; clearSession(); }

    strip();
    if (document.body.dataset.page !== 'menu') sidebar();
    var page = document.body.dataset.page;
    if (page === 'menu') homePage();
    else if (page === 'start') startPage();
    else if (page === 'tool') toolPage();
    else if (page === 'report') reportPage();
    else if (page === 'account') accountPage();

  }

  init();
})();
