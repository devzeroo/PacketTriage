/* Languages: English (default), Brazilian Portuguese and Spanish. All text goes through tr() or fmt(). */
const I18N = (() => {
  let lang = 'en';
  const LOC = { en: 'en-US', pt: 'pt-BR', es: 'es-ES' };
  const IX = { en: 0, pt: 1, es: 2 };
  const D = {};
  const twice = [];
  const add = (o) => {
    for (const k in o) if (k in D) twice.push(k);
    return Object.assign(D, o);
  };
  const num = (n, o) => n.toLocaleString(LOC[lang], o);
  const fix = (n, d) => num(n, { minimumFractionDigits: d, maximumFractionDigits: d });
  const ms = (s) =>
    s == null
      ? '–'
      : s < 0.001
        ? fix(s * 1e6, 0) + ' µs'
        : s < 1
          ? fix(s * 1000, s < 0.01 ? 1 : 0) + ' ms'
          : s < 120
            ? fix(s, s < 10 ? 2 : 1) + ' s'
            : fix(s / 60, 0) + ' min';
  const size = (b) =>
    b < 1000
      ? num(b) + ' B'
      : b < 1e6
        ? fix(b / 1e3, 1) + ' kB'
        : b < 1e9
          ? fix(b / 1e6, 1) + ' MB'
          : fix(b / 1e9, 2) + ' GB';
  const date = (t) => new Date(t * 1000).toLocaleDateString(LOC[lang]);
  // the hour of the computer of who reads, with its zone, because everything else says UTC
  const time = (t) =>
    new Date(t * 1000).toLocaleString(LOC[lang], {
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      second: '2-digit',
      timeZoneName: 'short',
    });
  // the day in UTC. In English the month is a word: 12/11 is not the same day for everyone
  const day = (t) =>
    new Date(t * 1000).toLocaleDateString(LOC[lang], {
      timeZone: 'UTC',
      day: '2-digit',
      month: lang === 'en' ? 'short' : '2-digit',
      year: 'numeric',
    });
  const iso = (t) => {
    const d = new Date(t * 1000);
    return Number.isFinite(d.getTime()) ? d.toISOString() : '';
  }; // seconds; a damaged file can hold a time that does not exist
  const list = (a, n = 3) => {
    a = [...new Set(a)].map((v) => (v && v.k ? tr(v.k, v.p) : v));
    return a.slice(0, n).join(', ') + (a.length > n ? ' ' + tr('andmore', { n: a.length - n }) : '');
  };
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
  const show = (v, f) =>
    v == null
      ? ''
      : f === 'ms'
        ? ms(v)
        : f === 'size'
          ? size(v)
          : f === 'date'
            ? date(v)
            : Array.isArray(v) || v instanceof Set
              ? list(v)
              : typeof v === 'number'
                ? num(v)
                : v && v.k
                  ? tr(v.k, v.p)
                  : String(v);
  // {x} value · {x:ms} format · {n#one#many} plural · {x?if set:otherwise} condition (can be nested)
  function fmt(t, p = {}, h, code = false) {
    let o = '';
    let i = 0;
    const T = (s) => {
      for (const c of s) if (c === '`') code = !code;
      return h ? esc(s) : s;
    };
    // a value from the capture inside a command, which has a button to copy it. Whoever sent the packets chose the value, so only what a name,
    // an address or a number needs gets in. Anything else becomes the name of the field in capitals. Outside a command, a value cannot open one
    const V = (s) => {
      s = String(s);
      s = code ? (/^[\w.:/][\w.:/%-]*$/.test(s) ? s : k.toUpperCase()) : s.replace(/`/g, "'");
      return h ? '<b>' + esc(s) + '</b>' : s;
    };
    let k = '';
    while (i < t.length) {
      const a = t.indexOf('{', i);
      if (a < 0) {
        o += T(t.slice(i));
        break;
      }
      o += T(t.slice(i, a));
      let d = 1;
      let j = a + 1;
      while (j < t.length && d) {
        if (t[j] === '{') d++;
        else if (t[j] === '}') d--;
        j++;
      }
      const b = t.slice(a + 1, j - 1);
      const m = /^\w+/.exec(b);
      k = m ? m[0] : '';
      const r = b.slice(k.length);
      const v = p[k];
      i = j;
      if (!r) o += V(show(v));
      else if (r[0] === ':') o += V(show(v, r.slice(1)));
      else if (r[0] === '#') {
        const q = r.slice(1).split('#');
        const n = typeof v === 'number' ? v : (v && (v.size ?? v.length)) || 0;
        o += V(num(n)) + ' ' + T(n === 1 ? q[0] : q[1]);
      } else if (r[0] === '?') {
        let c = 0;
        let x = -1;
        for (let q = 1; q < r.length; q++) {
          if (r[q] === '{') c++;
          else if (r[q] === '}') c--;
          else if (r[q] === ':' && !c) x = q;
        }
        const yes = x < 0 ? r.slice(1) : r.slice(1, x);
        const no = x < 0 ? '' : r.slice(x + 1);
        const on = Array.isArray(v) ? v.length : v instanceof Set ? v.size : v;
        o += fmt(on ? yes : no, p, h, code);
      }
    }
    return o;
  }
  const tr = (k, p) => (D[k] ? fmt(D[k][IX[lang]] ?? D[k][0], p) : k);
  const trh = (k, p) => (D[k] ? fmt(D[k][IX[lang]] ?? D[k][0], p, true) : esc(k));
  // catalog: id|name|looks for|title|what appeared|causes|next steps ("|" inside `code` does not split)
  const S = {};
  const split = (l) => {
    const o = [''];
    let c = false;
    for (const x of l) {
      if (x === '`') c = !c;
      if (x === '|' && !c) o.push('');
      else o[o.length - 1] += x;
    }
    return o;
  };
  const load = (lg, txt) => {
    const m = (S[lg] = {});
    for (const l of txt.split('\n')) {
      if (l.trim()) {
        const [id, n, look, t, w, c, x] = split(l);
        m[id] = { n, look, t, w, c: (c || '').split(';;'), x: (x || '').split(';;') };
      }
    }
  };
  const sig = (id) => (S[lang] && S[lang][id]) || (S.en && S.en[id]) || { n: id, look: '', t: id, w: '', c: [], x: [] };
  return {
    add,
    twice,
    tr,
    trh,
    fmt,
    num,
    fix,
    ms,
    size,
    date,
    time,
    day,
    iso,
    list,
    esc,
    load,
    sig,
    S,
    D,
    get lang() {
      return lang;
    },
    set lang(v) {
      if (IX[v] !== undefined) lang = v;
    },
    get locale() {
      return LOC[lang];
    },
  };
})();
const tr = I18N.tr;
I18N.add({
  andmore: ['and {n} more', 'e mais {n}', 'y {n} más'],
  // short reason of each conversation
  'w.synno': ['no answer to the SYN', 'SYN sem resposta', 'SYN sin respuesta'],
  'w.onedir': ['only one direction captured', 'só um sentido capturado', 'solo un sentido capturado'],
  'w.cut': [
    'capture ended before the answer',
    'a captura acabou antes da resposta',
    'la captura terminó antes de la respuesta',
  ],
  'w.refused': ['refused with RST', 'recusada com RST', 'rechazada con RST'],
  'w.rstpend': [
    'dropped while waiting for a reply',
    'derrubada à espera de resposta',
    'cortada a la espera de respuesta',
  ],
  'w.rst': ['closed by the server with RST', 'encerrada pelo servidor com RST', 'cerrada por el servidor con RST'],
  'w.mtu': ['packet larger than the MTU', 'pacote maior que o MTU', 'paquete mayor que la MTU'],
  'w.stuck': ['same data sent {n} times', 'mesmo dado enviado {n} vezes', 'mismo dato enviado {n} veces'],
  'w.idle': ['cut after {t:ms} idle', 'cortada após {t:ms} parada', 'cortada tras {t:ms} inactiva'],
  'w.half': ['handshake not completed', 'handshake incompleto', 'handshake incompleto'],
  'w.ka': ['keep-alive without reply', 'keep-alive sem resposta', 'keep-alive sin respuesta'],
  'w.nores': ['request without reply', 'pedido sem resposta', 'pedido sin respuesta'],
  'w.rstttl': ['RST from another device', 'RST de outro equipamento', 'RST de otro equipo'],
  'w.ooo': ['packets out of order', 'pacotes fora de ordem', 'paquetes fuera de orden'],
  'w.loss': ['{p}% of packets resent', '{p}% de reenvio', '{p}% de reenvío'],
  'w.zero': ['receiver full', 'receptor cheio', 'receptor lleno'],
  'w.slow': ['reply took {t:ms}', 'resposta em {t:ms}', 'respuesta en {t:ms}'],
  'w.rtt': ['latency of {t:ms}', 'latência de {t:ms}', 'latencia de {t:ms}'],
  'w.empty': ['hung up without a reply', 'desligou sem responder', 'colgó sin responder'],
  'w.cuthttp': ['reply cut at {p}%', 'resposta cortada em {p}%', 'respuesta cortada en {p}%'],
  'w.greet': ['{t:ms} with no greeting', '{t:ms} sem saudação', '{t:ms} sin saludo'],
  'w.synre': ['took {t:ms} to open', '{t:ms} para abrir', '{t:ms} para abrir'],
  'w.tlsmute': ['TLS without answer', 'TLS sem resposta', 'TLS sin respuesta'],
  'w.tlsalert': ['TLS alert: {x}', 'alerta TLS: {x}', 'alerta TLS: {x}'],
  'w.tlsreset': ['cut at the TLS greeting', 'cortada na saudação TLS', 'cortada en el saludo TLS'],
  'w.http': ['HTTP {s}', 'HTTP {s}', 'HTTP {s}'],
  'w.dnsno': ['DNS without answer', 'DNS sem resposta', 'DNS sin respuesta'],
  'w.dns': ['DNS {r}', 'DNS {r}', 'DNS {r}'],
  'w.dnsslow': ['DNS took {t:ms}', 'DNS levou {t:ms}', 'DNS tardó {t:ms}'],
  'w.udpno': ['UDP without reply', 'UDP sem resposta', 'UDP sin respuesta'],
  'w.ping': ['{a} of {b} pings lost', '{a} de {b} pings perdidos', '{a} de {b} pings perdidos'],
  'w.arpno': ['nobody answered the ARP', 'ninguém respondeu ao ARP', 'nadie respondió al ARP'],
  'w.dhcpno': ['no DHCP offer', 'sem oferta do DHCP', 'sin oferta de DHCP'],
  'w.macdup': ['IP on more than one MAC', 'IP em mais de um MAC', 'IP en más de una MAC'],
  'w.icmp': ['ICMP: {x}', 'ICMP: {x}', 'ICMP: {x}'],
  'w.app': ['{x}', '{x}', '{x}'],
  'w.nfs': [
    '{n#NFS call#NFS calls} without reply',
    '{n#chamada NFS#chamadas NFS} sem resposta',
    '{n#llamada NFS#llamadas NFS} sin respuesta',
  ],
  'w.quic': ['QUIC did not finish opening', 'QUIC não terminou de abrir', 'QUIC no terminó de abrirse'],
  'w.cert': ['certificate for another name', 'certificado de outro nome', 'certificado de otro nombre'],
  'w.voip': ['voice with loss or jitter', 'voz com perda ou jitter', 'voz con pérdida o jitter'],
  'i.net': ['network unreachable', 'rede inalcançável', 'red inalcanzable'],
  'i.host': ['host unreachable', 'host inalcançável', 'host inalcanzable'],
  'i.proto': ['protocol unreachable', 'protocolo inalcançável', 'protocolo inalcanzable'],
  'i.port': ['port closed', 'porta fechada', 'puerto cerrado'],
  'i.filter': ['blocked by a filter', 'bloqueado por filtro', 'bloqueado por un filtro'],
  'i.frag': ['packet too large', 'pacote grande demais', 'paquete demasiado grande'],
  'i.ttl': ['TTL ran out on the way', 'TTL esgotado no caminho', 'TTL agotado en el camino'],
  'i.redir': ['use another gateway', 'use outro gateway', 'use otro gateway'],
  'i.other': ['unreachable', 'inalcançável', 'inalcanzable'],
  // events per packet
  'e.drop': ['no answer', 'sem resposta', 'sin respuesta'],
  'e.rst': ['RST', 'RST', 'RST'],
  'e.icmp': ['ICMP', 'ICMP', 'ICMP'],
  'e.dnserr': ['DNS error', 'erro DNS', 'error DNS'],
  'e.nxd': ['name does not exist', 'nome não existe', 'el nombre no existe'],
  'e.dhcpnak': ['DHCP denied', 'DHCP negado', 'DHCP denegado'],
  'e.apperr': ['application error', 'erro da aplicação', 'error de aplicación'],
  'e.http4': ['HTTP denied', 'HTTP negado', 'HTTP denegado'],
  'e.alert': ['TLS alert', 'alerta TLS', 'alerta TLS'],
  'e.http5': ['HTTP 5xx', 'HTTP 5xx', 'HTTP 5xx'],
  'e.retx': ['resent', 'reenvio', 'reenvío'],
  'e.synre': ['SYN repeated', 'SYN repetido', 'SYN repetido'],
  'e.zero': ['receiver full', 'receptor cheio', 'receptor lleno'],
  'e.arpdup': ['MAC changed', 'MAC trocou', 'cambió la MAC'],
  'e.slow': ['slow reply', 'resposta lenta', 'respuesta lenta'],
  'e.dupack': ['duplicate ACK', 'ACK duplicado', 'ACK duplicado'],
  'e.ooo': ['out of order', 'fora de ordem', 'fuera de orden'],
  'e.ka': ['keep-alive', 'keep-alive', 'keep-alive'],
  'e.cdup': ['captured twice', 'capturado em dobro', 'capturado dos veces'],
  // how a firewall gave itself away, and why a check fails
  'up.dns': ['the name does not resolve', 'o nome não resolve', 'el nombre no resuelve'],
  'up.net': [
    'the server does not open the connection',
    'o servidor não abre a conexão',
    'el servidor no abre la conexión',
  ],
  'up.tls': [
    'the certificate or TLS is refused',
    'o certificado ou o TLS é recusado',
    'el certificado o el TLS se rechaza',
  ],
  'fw.ha': ['messages of a cluster', 'mensagens de cluster', 'mensajes de clúster'],
  'fw.log': ['format of its log', 'formato do log', 'formato de su log'],
  'fw.neigh': [
    'what it says of itself (LLDP or CDP)',
    'o que ele diz de si (LLDP ou CDP)',
    'lo que dice de sí mismo (LLDP o CDP)',
  ],
  'fw.page': ['block page', 'página de bloqueio', 'página de bloqueo'],
  'fw.tls': ['issuer of the certificates', 'emissor dos certificados', 'emisor de los certificados'],
  'lb.no': ['no answer', 'sem resposta', 'sin respuesta'],
  'lb.rst': ['connection refused', 'conexão recusada', 'conexión rechazada'],
  'lb.icmp': ['blocked by ICMP', 'barrada por ICMP', 'bloqueada por ICMP'],
  'lb.http': ['HTTP error', 'erro HTTP', 'error HTTP'],
  // packet description
  'p.bytes': ['{n} bytes', '{n} bytes', '{n} bytes'],
  'p.query': ['query', 'consulta', 'consulta'],
  'p.answer': ['answer', 'resposta', 'respuesta'],
  'p.whohas': ['who has {ip}?', 'quem tem {ip}?', '¿quién tiene {ip}?'],
  'p.isat': ['{ip} is at {mac}', '{ip} está em {mac}', '{ip} está en {mac}'],
  'p.frag': ['IP fragment', 'fragmento IP', 'fragmento IP'],
  'p.proto': ['IP protocol {n}', 'protocolo IP {n}', 'protocolo IP {n}'],
  'p.l2': ['layer 2 frame', 'quadro de camada 2', 'trama de capa 2'],
  'p.voice': ['voice (RTP)', 'voz (RTP)', 'voz (RTP)'],
  'p.stptc': ['topology change', 'mudança de topologia', 'cambio de topología'],
  none: ['none', 'nenhum', 'ninguno'],
  client: ['the client', 'cliente', 'el cliente'],
  server: ['the server', 'servidor', 'el servidor'],
  // categories
  'c.conn': ['TCP connection', 'Conexão TCP', 'Conexión TCP'],
  'c.perf': ['TCP performance', 'Desempenho TCP', 'Rendimiento TCP'],
  'c.mtu': ['Packet size (MTU)', 'Tamanho de pacote (MTU)', 'Tamaño de paquete (MTU)'],
  'c.web': ['Web and API', 'Web e API', 'Web y API'],
  'c.db': ['Databases', 'Bancos de dados', 'Bases de datos'],
  'c.ident': ['Identity and login', 'Identidade e login', 'Identidad e inicio de sesión'],
  'c.files': ['Files and storage', 'Arquivos e storage', 'Archivos y storage'],
  'c.msg': ['Mail and messaging', 'E-mail e mensageria', 'Correo y mensajería'],
  'c.voip': ['Voice', 'Voz', 'Voz'],
  'c.tls': ['TLS and certificates', 'TLS e certificados', 'TLS y certificados'],
  'c.dns': ['DNS', 'DNS', 'DNS'],
  'c.ip': ['Routing and IP', 'Rota e IP', 'Enrutamiento e IP'],
  'c.lan': ['Local network', 'Rede local', 'Red local'],
  'c.netsvc': ['DHCP and time', 'DHCP e hora', 'DHCP y hora'],
  'c.sec': ['Security and forensics', 'Segurança e perícia', 'Seguridad y peritaje'],
  'c.cloud': ['Cloud and containers', 'Nuvem e contêineres', 'Nube y contenedores'],
  'c.vpn': ['VPN', 'VPN', 'VPN'],
  'c.ot': ['Industrial (OT)', 'Industrial (OT)', 'Industrial (OT)'],
  'c.cap': ['Capture quality', 'Qualidade da captura', 'Calidad de la captura'],
  // traffic needed
  'n.tcp': ['TCP', 'TCP', 'TCP'],
  'n.tcpdata': ['TCP with data', 'TCP com dados', 'TCP con datos'],
  'n.ip': ['IP', 'IP', 'IP'],
  'n.http': ['unencrypted HTTP', 'HTTP sem criptografia', 'HTTP sin cifrar'],
  'n.db': ['database traffic', 'tráfego de banco de dados', 'tráfico de base de datos'],
  'n.smb': ['SMB', 'SMB', 'SMB'],
  'n.ldap': ['LDAP', 'LDAP', 'LDAP'],
  'n.krb': ['Kerberos', 'Kerberos', 'Kerberos'],
  'n.mail': ['SMTP', 'SMTP', 'SMTP'],
  'n.ftp': ['FTP', 'FTP', 'FTP'],
  'n.mbox': ['IMAP or POP3', 'IMAP ou POP3', 'IMAP o POP3'],
  'n.sip': ['SIP', 'SIP', 'SIP'],
  'n.rtp': ['voice (RTP)', 'voz (RTP)', 'voz (RTP)'],
  'n.tls': ['TLS', 'TLS', 'TLS'],
  'n.cert': [
    'a visible certificate (TLS 1.2 or older)',
    'certificado visível (TLS 1.2 ou menor)',
    'un certificado visible (TLS 1.2 o anterior)',
  ],
  'n.dns': ['DNS', 'DNS', 'DNS'],
  'n.ping': ['ping', 'ping', 'ping'],
  'n.udp': ['UDP', 'UDP', 'UDP'],
  'n.arp': ['ARP', 'ARP', 'ARP'],
  'n.l2': ['layer 2 frames', 'quadros de camada 2', 'tramas de capa 2'],
  'n.stp': ['spanning tree', 'spanning tree', 'spanning tree'],
  'n.fhrp': ['VRRP or HSRP', 'VRRP ou HSRP', 'VRRP o HSRP'],
  'n.bgp': ['BGP', 'BGP', 'BGP'],
  'n.ospf': ['OSPF', 'OSPF', 'OSPF'],
  'n.bfd': ['BFD', 'BFD', 'BFD'],
  'n.ra': ['IPv6 router advertisements', 'anúncios de roteador IPv6', 'anuncios de router IPv6'],
  'n.dhcp': ['DHCP', 'DHCP', 'DHCP'],
  'n.ntp': ['NTP', 'NTP', 'NTP'],
  'n.amqp': ['AMQP', 'AMQP', 'AMQP'],
  'n.mqtt': ['MQTT', 'MQTT', 'MQTT'],
  'n.radius': ['RADIUS', 'RADIUS', 'RADIUS'],
  'n.rdp': ['RDP', 'RDP', 'RDP'],
  'n.iscsi': ['iSCSI', 'iSCSI', 'iSCSI'],
  'n.snmp': ['SNMP', 'SNMP', 'SNMP'],
  'n.v6': ['IPv6', 'IPv6', 'IPv6'],
  'n.tun': ['VXLAN or Geneve', 'VXLAN ou Geneve', 'VXLAN o Geneve'],
  'n.grpc': ['gRPC without TLS', 'gRPC sem TLS', 'gRPC sin TLS'],
  'n.h2': ['HTTP/2 without TLS', 'HTTP/2 sem TLS', 'HTTP/2 sin TLS'],
  'n.quic': ['QUIC', 'QUIC', 'QUIC'],
  'n.kafka': ['Kafka without TLS', 'Kafka sem TLS', 'Kafka sin TLS'],
  'n.nfs': ['NFS', 'NFS', 'NFS'],
  'n.nd': ['IPv6 neighbor discovery', 'descoberta de vizinhos IPv6', 'descubrimiento de vecinos IPv6'],
  'n.ike': ['IKE', 'IKE', 'IKE'],
  'n.esp': ['IPsec', 'IPsec', 'IPsec'],
  'n.modbus': ['Modbus', 'Modbus', 'Modbus'],
  'n.dnp3': ['DNP3', 'DNP3', 'DNP3'],
  'n.s7': ['S7comm', 'S7comm', 'S7comm'],
  'n.bacnet': ['BACnet', 'BACnet', 'BACnet'],
  'n.ot': ['industrial protocols', 'protocolos industriais', 'protocolos industriales'],
  'n.eapol': ['802.1X', '802.1X', '802.1X'],
  'n.lacp': ['LACP', 'LACP', 'LACP'],
  'n.igmp': ['IGMP', 'IGMP', 'IGMP'],
  'n.eigrp': ['EIGRP', 'EIGRP', 'EIGRP'],
  'n.dtp': ['DTP', 'DTP', 'DTP'],
  'n.capwap': ['CAPWAP', 'CAPWAP', 'CAPWAP'],
  'n.isis': ['IS-IS', 'IS-IS', 'IS-IS'],
  'n.pn': ['PROFINET', 'PROFINET', 'PROFINET'],
  'n.enip': ['EtherNet/IP', 'EtherNet/IP', 'EtherNet/IP'],
  'n.iec104': ['IEC 104', 'IEC 104', 'IEC 104'],
  'n.opcua': ['OPC UA', 'OPC UA', 'OPC UA'],
  'n.dce': ['DCE/RPC', 'DCE/RPC', 'DCE/RPC'],
  'n.ssh': ['SSH', 'SSH', 'SSH'],
  'n.syslog': ['syslog', 'syslog', 'syslog'],
  'n.tftp': ['TFTP', 'TFTP', 'TFTP'],
  'n.tacacs': ['TACACS+', 'TACACS+', 'TACACS+'],
  'n.rpc': [
    'the port map or the mount service of NFS',
    'o portmap ou o serviço de montagem do NFS',
    'el portmap o el servicio de montaje de NFS',
  ],
  'n.neigh': ['CDP or LLDP', 'CDP ou LLDP', 'CDP o LLDP'],
  'n.ha': ['firewalls in a pair', 'firewalls em par', 'firewalls en pareja'],
  'n.any': ['', '', ''],
  // file quality
  'err.empty': [
    'The file is empty or incomplete.',
    'O arquivo está vazio ou incompleto.',
    'El archivo está vacío o incompleto.',
  ],
  'err.type': [
    'This is not a known capture. Use .pcap, .pcapng, .pcap.gz or the text output of tcpdump.',
    'Esta não é uma captura reconhecida. Use .pcap, .pcapng, .pcap.gz ou a saída em texto do tcpdump.',
    'No es una captura reconocida. Use .pcap, .pcapng, .pcap.gz o la salida en texto de tcpdump.',
  ],
  'err.text': [
    'No tcpdump lines found in this text. Paste the output of “tcpdump -n” or open a .pcap.',
    'Não encontrei linhas do tcpdump neste texto. Cole a saída de “tcpdump -n” ou abra um .pcap.',
    'No hay líneas de tcpdump en este texto. Pegue la salida de “tcpdump -n” o abra un .pcap.',
  ],
  'err.link': [
    'Could not read the packets: link type {l} is not supported yet (Wi-Fi in monitor mode, for example).',
    'Não consegui ler os pacotes: o tipo de enlace {l} ainda não é suportado (Wi-Fi em modo monitor, por exemplo).',
    'No se pudieron leer los paquetes: el tipo de enlace {l} aún no se admite (Wi-Fi en modo monitor, por ejemplo).',
  ],
  'err.none': ['The capture has no packets.', 'A captura não tem pacotes.', 'La captura no tiene paquetes.'],
  'err.other': [
    'Could not read this file. It may be damaged; try opening and saving it again in Wireshark.',
    'Não consegui ler este arquivo. Ele pode estar corrompido; tente reabrir e salvar pelo Wireshark.',
    'No se pudo leer este archivo. Puede estar dañado; intente abrirlo y guardarlo de nuevo en Wireshark.',
  ],
  'note.skip': [
    '{n#packet#packets} in an unknown format.',
    '{n#pacote#pacotes} em formato desconhecido.',
    '{n#paquete#paquetes} en un formato desconocido.',
  ],
  'note.limit': [
    'The capture is larger than this. {n} packets were analyzed in detail and the rest was summarized. See "The rest of the capture" in Traffic, where you can also choose another part.',
    'A captura é maior que isto. {n} pacotes foram analisados em detalhe e o resto foi resumido. Veja "O resto da captura" em Tráfego, onde também dá para escolher outro trecho.',
    'La captura es más grande que esto. {n} paquetes se analizaron en detalle y el resto se resumió. Vea "El resto de la captura" en Tráfico, donde también puede elegir otro tramo.',
  ],
  'note.hole': [
    'Nothing was recorded in {n#stretch#stretches} of the capture, while {f} connections were in use. The longest lasts {g:ms} and starts at {at:ms}. The file does not say if the network stopped or if the capture did.',
    'Nada foi gravado em {n#trecho#trechos} da captura, com {f} conexões em uso. O maior dura {g:ms} e começa em {at:ms}. O arquivo não diz se foi a rede ou a captura que parou.',
    'No se grabó nada en {n#tramo#tramos} de la captura, con {f} conexiones en uso. El más largo dura {g:ms} y empieza en {at:ms}. El archivo no dice si se detuvo la red o la captura.',
  ],
  'note.dmg': [
    'The file is damaged in {n#place#places}. The packets around the damage were lost, and the rest was read.',
    'O arquivo está danificado em {n#ponto#pontos}. Os pacotes em volta do dano se perderam, e o resto foi lido.',
    'El archivo está dañado en {n#punto#puntos}. Los paquetes alrededor del daño se perdieron, y el resto se leyó.',
  ],
  'note.text': [
    'Text from tcpdump has less detail than a .pcap: no TLS names, HTTP or MACs.',
    'O texto do tcpdump traz menos detalhe que um .pcap: sem nomes TLS, HTTP nem MACs.',
    'El texto de tcpdump trae menos detalle que un .pcap: sin nombres TLS, HTTP ni MAC.',
  ],
  'note.nots': [
    'Some packets have no time, so latency is not reliable.',
    'Parte dos pacotes não tem horário, então a latência não é confiável.',
    'Parte de los paquetes no tiene hora, así que la latencia no es fiable.',
  ],
});
/* Como explicar cada família de problema: em palavras simples, termos usados e o diálogo esperado.
   No diálogo, ">" é do cliente e "<" é do servidor. */
const LEARN = {
  noans: {
    t: ['syn', 'fw'],
    e: ['>SYN', '<SYN-ACK', '>ACK'],
    x: [
      'Opening a connection is like a phone call: one side calls, the other picks up. Here the phone rang and nobody picked up. When there is not even a refusal, something on the way usually swallowed the call.',
      'Abrir uma conexão é como uma ligação: um lado chama e o outro atende. Aqui o telefone tocou e ninguém atendeu. Quando não vem nem uma recusa, em geral algo no caminho engoliu a chamada.',
      'Abrir una conexión es como una llamada: un lado llama y el otro atiende. Aquí el teléfono sonó y nadie atendió. Cuando no llega ni un rechazo, normalmente algo en el camino se tragó la llamada.',
    ],
  },
  refused: {
    t: ['syn', 'rst'],
    e: ['>SYN', '<SYN-ACK', '>ACK'],
    x: [
      'The call reached the right address and someone said “there is nobody here with that name”. This is good news for the network: the path works. The problem is at the destination.',
      'A chamada chegou ao endereço certo e alguém disse “aqui não tem ninguém com esse nome”. É boa notícia para a rede: o caminho funciona. O problema está no destino.',
      'La llamada llegó a la dirección correcta y alguien dijo “aquí no hay nadie con ese nombre”. Es buena noticia para la red: el camino funciona. El problema está en el destino.',
    ],
  },
  half: {
    t: ['syn'],
    e: ['>SYN', '<SYN-ACK', '>ACK'],
    x: [
      'A connection needs three steps: call, answer and confirmation. One of them did not happen, so the conversation never became useful.',
      'Uma conexão precisa de três passos: chamada, resposta e confirmação. Um deles não aconteceu, e a conversa nunca chegou a servir.',
      'Una conexión necesita tres pasos: llamada, respuesta y confirmación. Uno no ocurrió, y la conversación nunca llegó a servir.',
    ],
  },
  reset: {
    t: ['rst', 'ttl'],
    e: ['>l.req', '<l.resp'],
    x: [
      'Someone hung up in the middle of the conversation. The question is who: the application itself, or a device on the way speaking in its name.',
      'Alguém desligou no meio da conversa. A pergunta é quem: a própria aplicação, ou um equipamento no caminho falando em nome dela.',
      'Alguien colgó en medio de la conversación. La pregunta es quién: la propia aplicación, o un equipo en el camino hablando en su nombre.',
    ],
  },
  idle: {
    t: ['fw', 'nat'],
    e: ['>l.data', '<ACK'],
    x: [
      'Firewalls keep a list of open conversations and erase those that stay quiet for too long. The two ends do not know it, and when one speaks again nobody listens.',
      'Firewalls mantêm uma lista das conversas abertas e apagam as que ficam quietas demais. As duas pontas não sabem disso, e quando uma volta a falar ninguém escuta.',
      'Los firewalls guardan una lista de conversaciones abiertas y borran las que callan demasiado. Los dos extremos no lo saben, y cuando uno vuelve a hablar nadie escucha.',
    ],
  },
  loss: {
    t: ['retx', 'ack'],
    e: ['<l.data', '>ACK', '<l.data', '>ACK'],
    x: [
      'Every piece of data needs a receipt. When the receipt does not come, the sender sends it again. A few resends are normal; many make everything slow.',
      'Cada pedaço de dado precisa de um recibo. Quando o recibo não vem, o emissor manda de novo. Poucos reenvios são normais; muitos deixam tudo lento.',
      'Cada trozo de datos necesita un recibo. Cuando no llega, el emisor lo envía de nuevo. Pocos reenvíos son normales; muchos lo vuelven todo lento.',
    ],
  },
  zerow: {
    t: ['win'],
    e: ['>l.data', '<ACK'],
    x: [
      'The receiver keeps a box for incoming data. The box filled up because the application does not empty it fast enough, so it asked the sender to wait.',
      'O receptor tem uma caixa para os dados que chegam. A caixa encheu porque a aplicação não esvazia rápido o bastante, e ele pediu para o emissor esperar.',
      'El receptor tiene una caja para los datos que llegan. La caja se llenó porque la aplicación no la vacía lo bastante rápido, y pidió al emisor que esperara.',
    ],
  },
  delay: {
    t: ['rtt'],
    e: ['>SYN', '<SYN-ACK'],
    x: [
      'It is the time of a round trip. It does not break anything, but every question and answer pays that toll, so systems that talk a lot feel it most.',
      'É o tempo de uma ida e volta. Não quebra nada, mas toda pergunta e resposta paga esse pedágio, e sistemas que conversam muito sentem mais.',
      'Es el tiempo de una ida y vuelta. No rompe nada, pero cada pregunta y respuesta paga ese peaje, y los sistemas que conversan mucho lo sienten más.',
    ],
  },
  mtu: {
    t: ['mtu', 'mss', 'icmp'],
    e: ['>l.big', '<ACK'],
    x: [
      'The path has a low bridge: small trucks pass and tall ones do not. That is why the connection opens normally and freezes when real data starts to flow.',
      'O caminho tem uma ponte baixa: caminhão pequeno passa e caminhão alto não. Por isso a conexão abre normalmente e trava quando os dados de verdade começam.',
      'El camino tiene un puente bajo: los camiones pequeños pasan y los altos no. Por eso la conexión abre con normalidad y se congela cuando empiezan los datos de verdad.',
    ],
  },
  slow: {
    t: ['rtt'],
    e: ['>l.req', '<l.resp'],
    x: [
      'The question arrived quickly, and the server spent the time thinking. Improving the network will not help: the time is inside the application or in something it depends on.',
      'A pergunta chegou rápido, e o servidor gastou o tempo pensando. Melhorar a rede não ajuda: o tempo está dentro da aplicação ou em algo de que ela depende.',
      'La pregunta llegó rápido y el servidor gastó el tiempo pensando. Mejorar la red no ayuda: el tiempo está dentro de la aplicación o en algo de lo que depende.',
    ],
  },
  apperr: {
    t: [],
    e: ['>l.req', '<l.ok'],
    x: [
      'The network did its job: the question arrived and an answer came back. The answer, however, is an error message from the application itself.',
      'A rede fez a parte dela: a pergunta chegou e a resposta voltou. Só que a resposta é uma mensagem de erro da própria aplicação.',
      'La red hizo su parte: la pregunta llegó y la respuesta volvió. Pero la respuesta es un mensaje de error de la propia aplicación.',
    ],
  },
  auth: {
    t: [],
    e: ['>l.login', '<l.accepted'],
    x: [
      'The door exists and someone answered, but the key was not accepted. Look at the credential, not at the cable.',
      'A porta existe e alguém atendeu, mas a chave não foi aceita. Olhe para a credencial, não para o cabo.',
      'La puerta existe y alguien atendió, pero la llave no fue aceptada. Mire la credencial, no el cable.',
    ],
  },
  cert: {
    t: ['tls', 'ca', 'sni'],
    e: ['>Client Hello', '<Server Hello', '>l.enc'],
    x: [
      'Before exchanging secrets, both sides show documents and agree on a cipher. One of them did not accept the document or the terms, and the conversation ended there.',
      'Antes de trocar segredos, os dois lados mostram documentos e combinam uma cifra. Um deles não aceitou o documento ou as condições, e a conversa acabou ali.',
      'Antes de intercambiar secretos, los dos lados muestran documentos y acuerdan un cifrado. Uno no aceptó el documento o las condiciones, y la conversación terminó allí.',
    ],
  },
  plain: {
    t: ['tls'],
    e: ['>l.enc', '<l.enc'],
    x: [
      'It is like sending a postcard instead of a sealed letter: anyone who handles it on the way can read it.',
      'É como mandar um cartão-postal em vez de carta fechada: quem encostar nele no caminho consegue ler.',
      'Es como enviar una postal en vez de una carta cerrada: cualquiera que la toque en el camino puede leerla.',
    ],
  },
  dns: {
    t: ['dns', 'nx', 'sf'],
    e: ['>l.query', '<l.addr'],
    x: [
      'DNS is the phone book of the network. Without the number, the program does not even get to call. That is why DNS problems look like “the whole system is down” or a wait of a few seconds.',
      'O DNS é a agenda telefônica da rede. Sem o número, o programa nem chega a ligar. Por isso problema de DNS parece “sistema todo fora do ar” ou uma espera de alguns segundos.',
      'El DNS es la agenda telefónica de la red. Sin el número, el programa ni llega a llamar. Por eso un problema de DNS parece “todo el sistema caído” o una espera de unos segundos.',
    ],
  },
  route: {
    t: ['ttl', 'icmp'],
    e: ['>l.packet', '<l.resp'],
    x: [
      'Each router only knows the next step of the way. If one of them has the wrong sign, the packet gets lost or goes round in circles, even with both ends healthy.',
      'Cada roteador só conhece o próximo passo do caminho. Se um deles tem a placa errada, o pacote se perde ou anda em círculos, mesmo com as duas pontas saudáveis.',
      'Cada router solo conoce el siguiente paso del camino. Si uno tiene la señal equivocada, el paquete se pierde o da vueltas, aunque los dos extremos estén sanos.',
    ],
  },
  blocked: {
    t: ['icmp', 'fw'],
    e: ['>l.packet', '<l.resp'],
    x: [
      'Someone on the way stopped the packet and was kind enough to say so. The device that signs the warning is the one to look at.',
      'Alguém no caminho barrou o pacote e teve a gentileza de avisar. O equipamento que assina o aviso é o que você deve olhar.',
      'Alguien en el camino detuvo el paquete y tuvo la gentileza de avisar. El equipo que firma el aviso es el que hay que mirar.',
    ],
  },
  udp: {
    t: ['udp'],
    e: ['>l.packet', '<l.resp'],
    x: [
      'UDP is a letter without a receipt: if nothing comes back, you cannot know whether it got lost, was refused or was ignored. A capture at the destination settles the question.',
      'UDP é carta sem aviso de recebimento: se nada volta, não dá para saber se ela se perdeu, foi recusada ou ignorada. Uma captura no destino resolve a dúvida.',
      'UDP es una carta sin acuse de recibo: si no vuelve nada, no se sabe si se perdió, fue rechazada o ignorada. Una captura en el destino resuelve la duda.',
    ],
  },
  arp: {
    t: ['arp', 'mac', 'vlan'],
    e: ['>l.whohas', '<l.mine'],
    x: [
      'Inside the local network, machines ask out loud “who has this IP?” and only the owner should answer. Two answers, or none, confuse everyone.',
      'Dentro da rede local, as máquinas perguntam em voz alta “quem tem este IP?” e só o dono deveria responder. Duas respostas, ou nenhuma, confundem todo mundo.',
      'Dentro de la red local, las máquinas preguntan en voz alta “¿quién tiene esta IP?” y solo el dueño debería responder. Dos respuestas, o ninguna, confunden a todos.',
    ],
  },
  l2: {
    t: ['vlan', 'mac'],
    e: [],
    x: [
      'Switches must have only one active path between them. When a cable closes a circle, the same frames go round without stopping, or the network halts for a moment to recalculate.',
      'Os switches devem ter um único caminho ativo entre si. Quando um cabo fecha um círculo, os mesmos quadros giram sem parar, ou a rede para por um instante para recalcular.',
      'Los switches deben tener un único camino activo entre ellos. Cuando un cable cierra un círculo, las mismas tramas giran sin parar, o la red se detiene un instante para recalcular.',
    ],
  },
  dhcp: {
    t: ['dhcp'],
    e: ['>Discover', '<Offer', '>Request', '<ACK'],
    x: [
      'When a machine turns on, it asks for an address. Without a valid answer it stays outside the network, even with the cable connected.',
      'Quando uma máquina liga, ela pede um endereço. Sem uma resposta válida ela fica fora da rede, mesmo com o cabo conectado.',
      'Cuando una máquina se enciende, pide una dirección. Sin una respuesta válida queda fuera de la red, aunque el cable esté conectado.',
    ],
  },
  user: {
    t: [],
    e: [],
    x: [
      'This finding comes from a rule that you wrote. The rule says what matters in your network, and PacketTriage shows where it happened.',
      'Este achado vem de uma regra que você escreveu. A regra diz o que importa na sua rede, e o PacketTriage mostra onde aconteceu.',
      'Este hallazgo viene de una regla que usted escribió. La regla dice lo que importa en su red, y PacketTriage muestra dónde ocurrió.',
    ],
  },
  clock: {
    t: [],
    e: ['>l.time', '<l.timeok'],
    x: [
      'Logins, certificates and tokens have a time limit. If the clocks disagree, valid credentials look expired or not yet valid.',
      'Logins, certificados e tokens têm prazo. Se os relógios discordam, credenciais válidas parecem vencidas ou ainda não válidas.',
      'Los inicios de sesión, certificados y tokens tienen plazo. Si los relojes no coinciden, credenciales válidas parecen vencidas o aún no válidas.',
    ],
  },
  recon: {
    t: ['syn'],
    e: ['>SYN', '<SYN-ACK', '>ACK'],
    x: [
      'It is someone trying every doorknob in the corridor to see which one opens. It can be your own security team doing an inspection, or the first step of an attack.',
      'É alguém testando todas as maçanetas do corredor para ver qual abre. Pode ser a sua equipe de segurança fazendo uma inspeção, ou o primeiro passo de um ataque.',
      'Es alguien probando todos los picaportes del pasillo para ver cuál abre. Puede ser su propio equipo de seguridad haciendo una inspección, o el primer paso de un ataque.',
    ],
  },
  malw: {
    t: ['c2'],
    e: [],
    x: [
      'This is a behaviour, not proof. Legitimate tools can do the same. What decides is finding the process that generated the traffic and asking whether it should exist.',
      'Isto é um comportamento, não uma prova. Ferramentas legítimas podem fazer o mesmo. O que decide é achar o processo que gerou o tráfego e perguntar se ele deveria existir.',
      'Esto es un comportamiento, no una prueba. Herramientas legítimas pueden hacer lo mismo. Lo que decide es hallar el proceso que generó el tráfico y preguntar si debería existir.',
    ],
  },
  voice: {
    t: ['jit', 'nat'],
    e: ['>l.voice', '<l.voice'],
    x: [
      'Voice cannot wait. A lost or late packet is a piece of speech that is never heard, so voice needs priority over the other traffic.',
      'Voz não pode esperar. Um pacote perdido ou atrasado é um pedaço de fala que ninguém ouve, por isso a voz precisa de prioridade sobre o resto.',
      'La voz no puede esperar. Un paquete perdido o tardío es un trozo de habla que nadie oye, por eso la voz necesita prioridad sobre el resto.',
    ],
  },
  capt: {
    t: ['span'],
    e: [],
    x: [
      'This is about how the capture was made, not about the network. It says how much you can trust the rest of the analysis.',
      'Isto é sobre como a captura foi feita, não sobre a rede. Diz o quanto dá para confiar no resto da análise.',
      'Esto trata de cómo se hizo la captura, no de la red. Dice cuánto se puede confiar en el resto del análisis.',
    ],
  },
};
I18N.add({
  'l.req': ['Request', 'Pedido', 'Pedido'],
  'l.resp': ['Reply', 'Resposta', 'Respuesta'],
  'l.data': ['Data', 'Dados', 'Datos'],
  'l.big': ['Full-size packet', 'Pacote cheio', 'Paquete lleno'],
  'l.ok': ['Reply with success', 'Resposta com sucesso', 'Respuesta correcta'],
  'l.login': ['Login', 'Login', 'Login'],
  'l.accepted': ['Accepted', 'Aceito', 'Aceptado'],
  'l.enc': ['Encrypted data', 'Dados criptografados', 'Datos cifrados'],
  'l.query': ['What is the address?', 'Qual é o endereço?', '¿Cuál es la dirección?'],
  'l.addr': ['The address is…', 'O endereço é…', 'La dirección es…'],
  'l.packet': ['Packet', 'Pacote', 'Paquete'],
  'l.whohas': ['Who has this IP?', 'Quem tem este IP?', '¿Quién tiene esta IP?'],
  'l.mine': ['It is mine (one answer)', 'É meu (uma resposta)', 'Es mía (una respuesta)'],
  'l.time': ['What time is it?', 'Que horas são?', '¿Qué hora es?'],
  'l.timeok': ['The right time', 'A hora certa', 'La hora correcta'],
  'l.voice': ['Voice', 'Voz', 'Voz'],
  // glossary
  'g.syn': [
    'SYN, SYN-ACK|the call and the answer that open a TCP connection',
    'SYN, SYN-ACK|a chamada e a resposta que abrem uma conexão TCP',
    'SYN, SYN-ACK|la llamada y la respuesta que abren una conexión TCP',
  ],
  'g.rst': [
    'RST|message that ends a connection at once',
    'RST|mensagem que encerra a conexão na hora',
    'RST|mensaje que termina la conexión de inmediato',
  ],
  'g.ack': [
    'ACK|receipt confirming that data arrived',
    'ACK|recibo que confirma a chegada dos dados',
    'ACK|recibo que confirma la llegada de los datos',
  ],
  'g.rtt': [
    'RTT|time of a round trip between two machines',
    'RTT|tempo de ida e volta entre duas máquinas',
    'RTT|tiempo de ida y vuelta entre dos máquinas',
  ],
  'g.ttl': [
    'TTL|counter that drops at each router, showing how far the packet came from',
    'TTL|contador que cai a cada roteador e mostra de que distância o pacote veio',
    'TTL|contador que baja en cada router y muestra desde qué distancia vino el paquete',
  ],
  'g.fw': [
    'Firewall|device that decides which traffic may pass',
    'Firewall|equipamento que decide que tráfego pode passar',
    'Firewall|equipo que decide qué tráfico puede pasar',
  ],
  'g.nat': [
    'NAT|swap of internal addresses for a public one',
    'NAT|troca de endereços internos por um público',
    'NAT|cambio de direcciones internas por una pública',
  ],
  'g.retx': [
    'Retransmission|sending again data that was not confirmed',
    'Retransmissão|reenvio de dados que não foram confirmados',
    'Retransmisión|reenvío de datos que no fueron confirmados',
  ],
  'g.win': [
    'TCP window|free space the receiver has for more data',
    'Janela TCP|espaço livre que o receptor tem para mais dados',
    'Ventana TCP|espacio libre que tiene el receptor para más datos',
  ],
  'g.mtu': [
    'MTU|largest packet a stretch of the network accepts',
    'MTU|maior pacote que um trecho da rede aceita',
    'MTU|mayor paquete que acepta un tramo de la red',
  ],
  'g.mss': [
    'MSS|largest piece of data TCP puts in a packet',
    'MSS|maior pedaço de dados que o TCP põe num pacote',
    'MSS|mayor trozo de datos que TCP pone en un paquete',
  ],
  'g.icmp': [
    'ICMP|warnings between network devices, such as ping',
    'ICMP|avisos entre equipamentos de rede, como o ping',
    'ICMP|avisos entre equipos de red, como el ping',
  ],
  'g.tls': [
    'TLS|encryption used by HTTPS and others',
    'TLS|criptografia usada pelo HTTPS e outros',
    'TLS|cifrado que usan HTTPS y otros',
  ],
  'g.ca': [
    'CA|authority that signs certificates',
    'CA|autoridade que assina certificados',
    'CA|autoridad que firma certificados',
  ],
  'g.sni': [
    'SNI|name of the site, sent at the start of TLS',
    'SNI|nome do site, enviado no começo do TLS',
    'SNI|nombre del sitio, enviado al inicio de TLS',
  ],
  'g.dns': [
    'DNS|service that turns names into addresses',
    'DNS|serviço que transforma nomes em endereços',
    'DNS|servicio que convierte nombres en direcciones',
  ],
  'g.nx': ['NXDOMAIN|the name does not exist', 'NXDOMAIN|o nome não existe', 'NXDOMAIN|el nombre no existe'],
  'g.sf': [
    'SERVFAIL|the DNS server tried and could not find out',
    'SERVFAIL|o servidor DNS tentou e não conseguiu descobrir',
    'SERVFAIL|el servidor DNS lo intentó y no pudo averiguarlo',
  ],
  'g.udp': [
    'UDP|sending without confirmation of delivery',
    'UDP|envio sem confirmação de entrega',
    'UDP|envío sin confirmación de entrega',
  ],
  'g.arp': [
    'ARP|question that finds out which machine has an IP',
    'ARP|pergunta que descobre que máquina tem um IP',
    'ARP|pregunta que averigua qué máquina tiene una IP',
  ],
  'g.mac': [
    'MAC|physical address of the network card',
    'MAC|endereço físico da placa de rede',
    'MAC|dirección física de la tarjeta de red',
  ],
  'g.vlan': [
    'VLAN|separate network inside the same switch',
    'VLAN|rede separada dentro do mesmo switch',
    'VLAN|red separada dentro del mismo switch',
  ],
  'g.dhcp': [
    'DHCP|service that hands out IP addresses',
    'DHCP|serviço que distribui endereços IP',
    'DHCP|servicio que reparte direcciones IP',
  ],
  'g.c2': [
    'C2|server from which an attacker commands a machine',
    'C2|servidor de onde o atacante comanda uma máquina',
    'C2|servidor desde el que un atacante controla una máquina',
  ],
  'g.jit': [
    'Jitter|variation in the interval between packets',
    'Jitter|variação no intervalo entre os pacotes',
    'Jitter|variación en el intervalo entre paquetes',
  ],
  'g.span': [
    'SPAN|port that copies traffic so it can be captured',
    'SPAN|porta que copia o tráfego para ser capturado',
    'SPAN|puerto que copia el tráfico para capturarlo',
  ],
});
