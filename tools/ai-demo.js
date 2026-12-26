/* Example answers of Flima AI, only for a page built with python3 build.py --ai-demo. No model is called: the long texts were written once, from the
   summary of examples/company-incident.pcap, and other captures and languages get a text assembled from the findings. */
function aiDemo(kind, q, { R, Engine, find }) {
  const pt = I18N.lang === 'pt';
  const own = R.D.length === 31 && R.stats.n === 14159;
  const T = (i) => Engine.txt(R.D[i]);
  const L = pt
    ? {
        s: 'Resumo',
        b: 'O que está quebrado',
        a: 'O que merece atenção',
        e: 'Evidência',
        n: 'Próximo passo',
        l: 'O que esta captura não diz',
        lt: 'O conteúdo dos pacotes não faz parte do resumo. Confirme cada item com o filtro do Wireshark indicado no diagnóstico.',
        c: (n, t) => `A captura tem ${n} conversas e ${t} achados.`,
        off: 'Só posso falar sobre esta captura. Quer que eu explique o achado mais grave dela?',
        conv: (n) => `Encontrei ${n} conversas que combinam com a pergunta:`,
        no: 'O resumo não responde a isso. Pergunte por um endereço, um nome ou uma porta desta captura.',
      }
    : {
        s: 'Summary',
        b: 'What is broken',
        a: 'What deserves attention',
        e: 'Evidence',
        n: 'Next step',
        l: 'What this capture cannot tell',
        lt: 'Packet contents are not part of the summary. Confirm each item with the Wireshark filter given in the diagnosis.',
        c: (n, t) => `The capture has ${n} conversations and ${t} findings.`,
        off: 'I can only talk about this capture. Shall I explain its most serious finding?',
        conv: (n) => `I found ${n} conversations that match the question:`,
        no: 'The summary does not answer that. Ask about an address, a name or a port of this capture.',
      };
  const item = (d, i) => `### ${T(i).t} [F${i + 1}]\n\n- **${L.e}:** ${T(i).w}\n- **${L.n}:** ${T(i).x[0] || ''}`;
  const list = (s, n) =>
    R.D.map((d, i) => [d, i])
      .filter(([d]) => d.sev === s)
      .slice(0, n)
      .map((x) => item(...x))
      .join('\n\n');
  if (kind) {
    if (own && pt) return AIDEMO_PT[kind];
    return `## ${L.s}\n\n${L.c(R.C.length, R.D.length)}\n\n## ${L.b}\n\n${list('crit', 8) || '–'}\n\n## ${L.a}\n\n${list('warn', 8) || '–'}\n\n## ${L.l}\n\n${L.lt}`;
  }
  if (/bolo|cake|receita|recipe|poema|poem|piada|joke|futebol|football|capital|código python|python code/i.test(q)) {
    return L.off;
  }
  if (own && pt) for (const [r, a] of AIDEMO_QA) if (r.test(q)) return a;
  const c = find;
  if (c.length) {
    return (
      L.conv(c.length) +
      '\n\n' +
      c
        .slice(0, 6)
        .map((x) => `- [${x[0]}] \`${x[1]}\` → \`${x[2]}\` ${x[5]} (${x[11]}${x[12] ? ': ' + x[12] : ''})`)
        .join('\n')
    );
  }
  if (/fix|first|corrig|primero|host|intrus/i.test(q)) return list('crit', 3) || list('warn', 3) || L.no;
  return L.no;
}
const AIDEMO_PT = {
  tech: `## Resumo

A captura mostra dois problemas independentes na mesma rede: **defeitos de infraestrutura**, com serviços fora do ar, e **sinais fortes de comprometimento** da máquina \`192.168.10.57\` [F18, F23, F26]. A máquina suspeita vem primeiro: ela enviou 12,2 MB para fora no fim da captura [F26]. Entre os defeitos, os que mais afetam usuários são o DNS que não responde [F2] e o banco inacessível [F4].

## O que está quebrado, na ordem de correção

### 1. DNS 192.168.10.3 não responde [F2]
- **Evidência:** 5 consultas, de 5 clientes diferentes, ficaram sem resposta.
- **Causa provável:** serviço parado ou UDP 53 bloqueado.
- **Correção:** tire este servidor da lista dos clientes até ele voltar e teste com \`dig @192.168.10.3 login.example.org\`.

### 2. PostgreSQL inacessível em 10.20.0.30:5432 [F4]
- **Evidência:** \`10.20.1.40\` enviou 24 SYNs em 6 tentativas, e nada voltou.
- **Causa provável:** um firewall que descarta em silêncio, falta de rota ou servidor desligado. Serviço parado é menos provável: nesse caso viria um RST, como em 10.20.0.26 [F6].
- **Correção:** capture no servidor com \`tcpdump -ni any host 10.20.1.40 and port 5432\`. Se o SYN chegar, o problema está na volta.

### 3. IP 192.168.10.77 em duas máquinas [F1]
- **Evidência:** dois MACs disputam o endereço, e o dono mudou 9 vezes.
- **Causa provável:** IP duplicado. ARP spoofing também produz esse padrão, e a captura sozinha não separa os dois.
- **Correção:** localize as portas dos dois MACs no switch.

### 4. Certificado vencido de supplier.example.net [F8, F9]
- **Evidência:** venceu em 19/12/2026, e 4 conexões foram encerradas pelo cliente.
- **Correção:** peça ao fornecedor a renovação. Não desligue a validação no cliente.

### 5. Relatório do ERP: lentidão que vira erro 504 [F10, F16]
- **Evidência:** \`GET /reports/consolidated?month=12\` espera até 6,30 s, enquanto a rede gasta só 2,3 ms.
- **Causa provável:** a aplicação ou a consulta dela. A rede não explica a demora.

### 6. Demais falhas
- Pacotes grandes não cabem no caminho até \`10.30.0.15\`: a MTU informada é de 1.400 bytes [F5]. Ajuste o MSS no roteador do túnel.
- \`10.20.0.26:8080\` recusa conexões [F6]: o serviço está parado ou escuta em outra porta.
- O Kerberos recusa \`192.168.10.64\` por diferença de relógio [F7]: acerte o NTP.
- Há 3,1% de retransmissão nos dados vindos do SMB em \`10.20.0.50\` [F3].

## O que merece atenção

- **Voz:** 3,9% de perda entre \`192.168.10.62\` e \`10.20.0.45\` [F11], o bastante para picotar a ligação.
- **Ataque de fora:** \`198.51.100.66\` tentou injeção de SQL em www.example.com [F24]. O site respondeu 403 a 5 pedidos [F15].
- **Latência de 267 a 288 ms** até três destinos externos [F12, F13, F14]. É coerente com distância, não com defeito.

## Plano de ação

| Prioridade | Ação | Quem | Como confirmar |
|---|---|---|---|
| 1 | Isolar 192.168.10.57 sem desligar | Segurança | Nenhum tráfego novo para 203.0.113.99 |
| 2 | Retirar ou recuperar o DNS 192.168.10.3 | Redes | \`dig\` responde |
| 3 | Liberar o caminho até o PostgreSQL | Redes e DBA | O SYN recebe SYN-ACK |
| 4 | Achar o IP duplicado | Redes | Um só MAC para .77 |
| 5 | Renovar o certificado do fornecedor | Fornecedor | Conexão sem alerta fatal |
| 6 | Investigar a consulta do ERP | Aplicação | Resposta abaixo do limite do proxy |

## O que esta captura não diz

- São 348 segundos: não dá para saber quando cada defeito começou.
- O conteúdo cifrado não é visível. O que saiu nos 12,2 MB só aparece em logs da máquina ou do proxy.`,
  exec: `## Situação

Em menos de 6 minutos de observação, a rede mostrou **um computador com sinais fortes de invasão** e **vários serviços com defeito**. As duas coisas parecem independentes. A primeira exige ação hoje.

## O que afeta o negócio

- **Possível saída de dados.** Um computador interno enviou 12,2 MB para um endereço desconhecido na internet, depois de baixar um programa suspeito [F26, F27].
- **Banco de dados fora do alcance** de uma aplicação: todas as tentativas de conexão falharam [F4].
- **Relatório consolidado do ERP com erro**, por demora no próprio sistema [F10, F16].
- **Fornecedor inacessível**, porque o certificado digital dele venceu em 19/12/2026 [F9].
- **Ligações picotadas**, com perda de 3,9% da voz [F11].

## Risco

O risco de segurança é **alto**. O mesmo computador procurou outras máquinas, tentou entrar em um servidor várias vezes e acessou áreas administrativas de pelo menos quatro delas [F18, F22, F25]. O padrão é o de um invasor se espalhando, mas ainda precisa ser confirmado na própria máquina.

## O que fazer

**Agora**
- Isolar o computador suspeito da rede, sem desligar, para preservar provas.
- Acionar a equipe de segurança.

**Esta semana**
- Restabelecer o acesso ao banco e o servidor de nomes que parou de responder [F2, F4].
- Cobrar do fornecedor a renovação do certificado.

**Depois**
- Rever o desempenho do relatório do ERP.
- Limitar quem pode usar acessos administrativos entre computadores.

## O que ainda é incerto

- O que havia nos dados enviados.
- Se outras máquinas foram comprometidas.
- Desde quando isso acontece: a observação durou só alguns minutos.`,
  dfir: `## Resumo

A máquina \`192.168.10.57\` (ws-57) apresenta uma sequência coerente com comprometimento: download de um executável, contato regular com um endereço externo, varredura, movimento lateral e envio de 12,2 MB para fora. Cada achado isolado é um indício. **A ordem e a origem única tornam a hipótese forte**, mas a confirmação depende da análise da máquina.

## Linha do tempo

| Hora (UTC) | Evento | Evidência |
|---|---|---|
| 14:30:58 | Baixa \`/2026/invoice-viewer.exe\` de files.invoice-portal.synthetic | [F27] |
| 14:31:08 | Começa o contato com 203.0.113.99:443, a cada 19,9 s | [F23] |
| 14:31:18 | Consulta 30 domínios aleatórios que não existem | [F21] |
| 14:32:00 | Procura 40 hosts nas portas 445 e 3389 | [F18] |
| 14:32:02 | Abre portas de administração em 8 hosts | [F20] |
| 14:32:40 | Insiste em entrar no RDP de 10.20.0.15, 23 conexões em 45 s | [F22] |
| 14:33:35 | Acessa ADMIN$ em 4 servidores, com NTLM | [F25, F31] |
| 14:34:25 | Envia 40 nomes longos por DNS a status-cdn.synthetic | [F19] |
| 14:35:00 | Envia 12,2 MB para 203.0.113.120:443 | [F26] |

O download ocorreu cerca de 10 segundos antes do primeiro contato regular. Isso sugere que o executável iniciou a comunicação, o que é inferência, não observação.

## Máquinas envolvidas

- **192.168.10.57:** origem de toda a atividade interna.
- **10.20.0.15, 10.20.0.21, 10.20.0.22 e mais uma:** tiveram o ADMIN$ acessado [F25]. Trate como possivelmente comprometidas.

## Técnicas (MITRE ATT&CK)

- T1105, transferência de ferramenta [F27]
- T1071 e T1568.002, comunicação com C2 e domínios gerados [F21, F23]
- T1046, varredura de serviços [F18]
- T1110, força bruta [F22]
- T1021.002, compartilhamentos administrativos [F25]
- T1041 e T1048, exfiltração [F26]

## Indicadores

| Tipo | Valor | Papel |
|---|---|---|
| Domínio | files.invoice-portal.synthetic | Origem do executável |
| IP | 203.0.113.99 | Contato regular |
| Domínio | status-cdn.synthetic | Possível túnel DNS |
| IP | 203.0.113.120 | Destino dos 12,2 MB |

## Contenção e preservação

1. Isole \`192.168.10.57\` da rede **sem desligar** e colete a memória.
2. Bloqueie os quatro indicadores na saída e no DNS.
3. Troque as credenciais usadas nessa máquina e revise as contas com acesso a ADMIN$.
4. Guarde a captura original e o SHA-256 dela.

## Fora deste incidente

\`198.51.100.66\` atacou www.example.com com injeção de SQL [F24]. Nada na captura liga esse endereço à máquina ws-57.

## Perguntas em aberto

- **O login no RDP teve sucesso?** Veja os eventos 4624 e 4625 em 10.20.0.15.
- **O que foi enviado?** Veja os logs do proxy e do EDR.
- **O ADMIN$ foi usado para executar algo?** Procure o evento 7045 nos quatro servidores.`,
};
const AIDEMO_QA = [
  [
    /primeiro|priorid|corrig/i,
    `Isole a máquina \`192.168.10.57\`. Ela baixou um executável, espalhou acessos pela rede e enviou 12,2 MB para fora [F26, F27], então cada minuto conta.

Depois, nesta ordem:

1. O DNS \`192.168.10.3\`, que não responde a 5 clientes [F2].
2. O PostgreSQL em \`10.20.0.30:5432\`, inacessível para \`10.20.1.40\` [F4].
3. O IP duplicado \`192.168.10.77\` [F1].`,
  ],
  [
    /invas|intrus|ataque|malware|hack|comprometid/i,
    `Sim, e os sinais apontam para uma máquina só: \`192.168.10.57\`.

- Baixou \`invoice-viewer.exe\` [F27] e, 10 segundos depois, passou a chamar \`203.0.113.99\` a cada 19,9 s [F23].
- Procurou 40 hosts [F18] e acessou o ADMIN$ de 4 servidores [F25].
- Enviou 12,2 MB para \`203.0.113.120\` [F26].

São indícios fortes, não prova. A confirmação vem da própria máquina: processos, memória e logs de login.

À parte, \`198.51.100.66\` tentou injeção de SQL no site [F24], sem ligação visível com esse caso.`,
  ],
  [
    /m[aá]quina|host|equipamento/i,
    `\`192.168.10.57\` (ws-57). Ela aparece em 9 dos achados de segurança e tem 73 tentativas de conexão sem sucesso só na varredura [F18].

Em segundo lugar, \`10.20.0.15\`: sofreu 23 conexões de RDP em 45 s [F22] e teve o ADMIN$ acessado [F25]. Vale conferir se foi comprometida.`,
  ],
  [
    /n[aã]o (consegue|pode|diz)|limite|falta/i,
    `Quatro coisas importantes:

- **Quando começou.** A captura tem 348 segundos.
- **O que havia nos 12,2 MB enviados** [F26]. O tráfego é cifrado.
- **Se o login por RDP funcionou** [F22]. Veja os eventos 4624 e 4625 em \`10.20.0.15\`.
- **Se o IP duplicado é erro ou ataque** [F1]. A porta de cada MAC no switch responde.`,
  ],
  [
    /banco|postgre|5432|10\.20\.0\.30/i,
    `O SYN sai de \`10.20.1.40\` e nada volta de \`10.20.0.30:5432\`: foram 24 SYNs em 6 tentativas [F4].

O silêncio aponta para um firewall que descarta, falta de rota ou servidor desligado. Um serviço parado responderia com RST, como faz \`10.20.0.26:8080\` [F6].

Para separar os casos, rode no servidor:

\`\`\`
tcpdump -ni any host 10.20.1.40 and port 5432
\`\`\`

Se o SYN aparecer, o problema está no caminho de volta. Se não aparecer, está na ida.`,
  ],
];

if (!location.hash) {
  try {
    history.replaceState(null, '', '#ai');
  } catch {}
} // the demonstration opens on its own tab
