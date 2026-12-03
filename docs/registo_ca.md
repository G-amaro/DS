# Registo da CA (passo 2 da ordem de implementação)

Estado em 03/12/2026 (CA concluída: passos 1 a 7). Até ao passo 7 chamava-se `registo_ca_online.md`. Este documento regista as decisões tomadas, o que foi alterado no código, o
porquê e o como, e o que falta. Serve de base às secções de PKI e de alternativas do relatório.

Resumo da evolução: a CA começou offline com CLI, passou a serviço HTTPS com mTLS (passo 5b) e, por
indicação do professor (as entidades são todas nossas, correm na mesma máquina e não precisam de
TLS nem de ligação de rede), passou a **processo local que escuta num socket Unix, com pedidos
assinados** (passo 5c). As decisões D16 a D21, do servidor HTTPS, ficam registadas como alternativas
substituídas.

## 1. Ponto de partida

- `src/ca/ca.py` era uma CA **offline** com CLI (`init`, `gen-csr`, `issue-server`, `issue-tsa`,
  `issue-member`, `revoke`, `crl`, `fingerprint`, `export-pkcs12`) e **um só nível**: a raiz assinava
  tudo, diretamente.
- O CSR (PKCS#10) só transporta três coisas: a chave pública, a prova de posse (assinatura do CSR) e
  um CN. A CA aproveita só a chave pública: o assunto, o SAN e as extensões são sempre decididos pela
  CA, nunca copiados do CSR.
- Falhas encontradas na revisão inicial:
  1. o certificado de login de membro aceitava qualquer tipo de chave (RSA, ECDSA), apesar de
     `sk_login` ser Ed25519;
  2. o limite RSA da CA era 2048 bits, enquanto o resto do projeto (`crypto.py`, TSA) usa 3072.

## 2. Decisões

| # | Decisão | Alternativa descartada | Porquê |
|---|---|---|---|
| D1 | Certificado de login de membro **só com Ed25519** | Aceitar ECDSA/RSA | `sk_login` é Ed25519 por definição; menos combinações a validar |
| D2 | **RSA ≥ 3072** em todos os CSRs (3072 aceite) | RSA ≥ 2048 | Coerência com `crypto.py` e com a TSA |
| D3 | **CA sem CLI**; só API Python usada pelo serviço online | Manter o CLI de administração | Pedido do grupo: a CA só é chamada pelas entidades (o Coordinator, no caso dos membros) |
| D4 | **Hierarquia de dois níveis**: raiz (`pathLen=1`) + intermédia de emissão (`pathLen=0`) | Uma só CA raiz online | A chave usada no dia a dia não é a raiz; se a intermédia for comprometida, a raiz emite outra sem redistribuir `root.cert.pem` |
| D5 | **A CA só cria o que é dela** (raiz e intermédia); cada entidade pede o seu certificado na primeira execução | A CA gerar as chaves e os certificados de todos no arranque; script de bootstrap central | As chaves privadas nunca saem do dispositivo do dono (mesma regra dos membros); comprometer a CA não compromete as chaves TLS dos servidores |
| D6 | **Sem Docker**: cada entidade corre no seu dispositivo, com as suas chaves numa pasta própria | Docker Compose com redes separadas (previsto antes) | Mais simples para o projeto; o sistema é pensado para dispositivos diferentes |
| D7 | Serviços obtêm o certificado por **TOFU** (primeiro a pedir cada nome fica com ele; um pedido por nome) | Código de uso único por serviço; aprovação manual de cada CSR | Mais simples de operar; o ataque (chegar primeiro) é detetável pela impressão digital, ver limitações |
| D8 | Membros continuam com **código de uso único**, via Coordinator | Membros pedirem diretamente à CA | O Coordinator escolhe o `member_id` e valida o código (fluxo 1); a CA só aceita pedidos de membro vindos do Coordinator |
| D9 | **Chaves cifradas em disco**, passphrase por variável de ambiente (`FED_CA_PASSPHRASE`, `FED_<SERVIÇO>_PASSPHRASE`) | Só permissões `0600` | Protege contra roubo do disco ou de cópias de segurança; custo quase nulo (o uvicorn aceita `ssl_keyfile_password`) |
| D10 | Uma passphrase para as chaves da CA (raiz e intermédia) | Uma por chave | Estão no mesmo dispositivo; se a raiz for retirada (offline), quem a guarda escolhe a sua |
| D11 | **Token da TSA leva a intermédia** (`certs =` na configuração do `openssl ts -reply`) | Distribuir `chain.pem` a todos os verificadores | O token fica autossuficiente: verifica-se só com a raiz, mesmo 30 dias depois numa disputa |
| D12 | **Validação de cadeia com `cryptography.x509.verification`** (RFC 5280) | Verificação manual assinatura a assinatura | Não reimplementar validação de caminho (regra de não improvisar criptografia); cobre `pathLen`, KeyUsage, EKU, validade, extensões críticas |
| D13 | Certificados de membro com SAN `urn:fed:member:<member_id>`; `member_id` em `[A-Za-z0-9._-]{1,64}` | Sem SAN | O verificador de cliente da biblioteca exige SAN; o URI não pode ter espaços nem `:`/`/` |
| D14 | **Só a raiz autoassinada é âncora de confiança** | Aceitar qualquer certificado como âncora | A `Store` da biblioteca aceita qualquer certificado: passar a intermédia como "raiz" validava cadeias que não chegam à raiz |
| D15 | Certificado de serviço com **`serverAuth` + `clientAuth`** (um por serviço) | Dois certificados por serviço (servidor e cliente) | Os serviços também são clientes TLS (Gateway→TSA, Arbiter→Kafka) e o Coordinator usa o seu para assinar pedidos à CA (D23); um serviço nunca passa por membro porque se exige OU=`members` |
| ~~D16~~ (substituída por D22) | Servidor da CA com **`http.server` + `ssl` da biblioteca padrão** | FastAPI + uvicorn com subclasse do protocolo; desafio assinado pela aplicação | O uvicorn (0.54) valida o certificado do cliente mas não o entrega à aplicação; a biblioteca padrão dá-o com `getpeercert()`, sem dependências novas nem detalhes internos do uvicorn |
| ~~D17~~ (substituída por D22) | Servidor da CA **só com TLS 1.3**, sem retoma de sessão (`num_tickets = 0`) | TLS ≥ 1.2 com a lista de cifras restrita a `ECDHE+AESGCM:ECDHE+CHACHA20` | Todos os clientes são nossos (OpenSSL ≥ 3); em 1.3 todas as cifras são AEAD com sigilo futuro e não há lista de cifras a escolher nem a justificar; sem retoma, cada ligação faz um handshake completo |
| ~~D18~~ (substituída por D22) | **Handshake TLS na thread de cada ligação**, com timeout por operação, prazo total por ligação e número máximo de ligações | Embrulhar o socket de escuta com `wrap_socket` (o normal) | O `SSLSocket.accept()` faz o handshake na thread que aceita ligações: um cliente calado bloqueava a CA para todos. O prazo total impede que clientes lentos de propósito ocupem as vagas |
| ~~D19~~ (substituída por D22) | **Algoritmos do certificado de cliente restritos à política de chaves** (ECDSA P-256/P-384, RSA-PSS, Ed25519) | Lista predefinida do OpenSSL (33 algoritmos, incluindo ML-DSA, SLH-DSA e SM2) | Só se anuncia o que a CA aceita; a lista longa partia o handshake com clientes antigos (o `curl` do macOS, LibreSSL 3.3) |
| ~~D20~~ (substituída por D22) | **TOFU sem restrição por IP de origem**; a restrição de rede fica para a firewall do sistema | Aceitar o pedido TOFU de cada nome só do IP indicado no `services.json` | Nem todos os serviços têm IP na tabela; na mesma rede local, falsificar ARP contorna a verificação; a firewall faz o mesmo, melhor e fora do código |
| ~~D21~~ (substituída por D22) | Corpo **JSON com `Content-Length` obrigatório** (até 32 KB), `Transfer-Encoding` recusado, HTTP/1.0 (um pedido por ligação) | Aceitar `chunked` e keep-alive | O `http.server` não interpreta `chunked`: sem esta regra entravam leituras sem limite; um pedido por ligação simplifica os limites |
| D22 | **CA como processo local num socket Unix, sem TLS** (`socketserver` da biblioteca padrão) | Servidor HTTPS com mTLS (passo 5b, D16 a D21); Docker com uma CA open source (step-ca, EJBCA) | Indicação do professor: as entidades são nossas e correm na mesma máquina. Nada do que passa pela CA é secreto (CSRs, certificados e CRL são públicos) e o socket não sai do kernel, por isso o TLS só servia para autenticar quem pede, o que D23 faz de forma mais simples. Uma CA open source substituía código já feito e testado, obrigava a configurar nela a nossa política (Ed25519 nos membros, SAN `urn:fed:member:…`, EKU `timeStamping` crítica, CRL só para o Coordinator) e trazia de volta o TLS da API dela |
| D23 | **Pedidos assinados** com a chave do certificado de serviço de quem pede: domínio `FED-CAREQ-v1`, operação, hora, nonce e parâmetros, com prefixos de comprimento; a CA aceita a hora com até 60 s de diferença e recusa um nonce já visto nessa janela | mTLS (desaparece com o TLS); credenciais do sistema operativo no socket (`SO_PEERCRED`/`LOCAL_PEERCRED`); HMAC com um segredo partilhado por serviço | A assinatura reaproveita os certificados que a CA já emite e a validação de cadeia que já existe (`verify_service_certificate`). As credenciais do sistema só distinguem utilizadores, e na demonstração todas as entidades correm com o mesmo. O HMAC obrigava a distribuir e guardar segredos, e a CA ficava com um segredo que lhe permitia fazer-se passar pelo Coordinator |
| D24 | Pedidos assinados **só com ECDSA P-256/P-384 ou Ed25519** (SHA-256 para P-256, SHA-384 para P-384) | Aceitar também RSA-PSS | São as chaves dos certificados de serviço que geramos (`generate_csr` usa P-256). Só a TSA tem RSA, e a TSA nunca faz pedidos assinados. Menos combinações a validar |
| D25 | **CRL só para o Coordinator**, que a entrega ao Arbiter e ao Kafka | Arbiter e Kafka pedirem-na diretamente à CA (versão anterior) | É o que mostram os diagramas (fluxo 8): só o Coordinator fala com a CA sobre membros. A CRL é assinada, por isso o caminho por onde chega não afeta a sua validade |
| D26 | **A CA não tem certificado TLS próprio**: o `bootstrap` cria só a raiz e a intermédia | Manter o certificado TLS da CA | Sem TLS ficava um certificado e uma chave sem uso no disco. Menos estados a validar no arranque |
| D27 | Mensagens com **4 bytes de comprimento + JSON** (até 32 KB), uma em cada sentido por ligação; JSON com campos repetidos é recusado | HTTP sobre o socket Unix | Não há cabeçalhos nem codificações a interpretar. Recusar campos repetidos garante que a assinatura cobre exatamente os parâmetros que a CA usa |
| D28 | **TSA só com o certificado de carimbos** (um CSR RSA ≥ 3072) | Certificado de carimbos + certificado TLS (dois CSRs) | Sem TLS, o segundo certificado deixou de ter uso. O serviço da TSA passa a HTTP sem TLS: o token é assinado e verifica-se só com a raiz |
| D29 | **Cliente da CA escreve a chave antes do pedido** e o `cert.pem` por último | Gerar a chave em memória e só escrever tudo no fim | Se o processo parar depois de a CA emitir, a chave não se perde (o nome já ficou tomado por TOFU); a presença do `cert.pem` marca a obtenção como concluída e torna o cliente idempotente |
| D30 | **O cliente verifica tudo o que a CA devolve contra a raiz local** (cadeia, nome, chave, impressão digital; no Coordinator também o `member_id`, a chave do CSR e a CRL) | Confiar na resposta, já que a CA é local | A raiz é a única coisa recebida fora de banda; o resto só é aceite se chegar a ela. Um processo que se fizesse passar pela CA no socket não conseguia entregar certificados aceites |
| D31 | **Limpeza do que só servia o TLS** e nomes que dizem o que o código faz: retiradas `verify_server_certificate`, `to_pkcs12` e `to_truststore`; o Kafka sai da lista de serviços (autentica com SASL/SCRAM, sem certificado); `online.py` → `policy.py`, `CAService` → `CAPolicy`, `OnlineError` → `PolicyError` | Manter o código e os nomes antigos | Código sem uso também tem de ser lido, testado e defendido; "online" já não descrevia a CA (processo local) nem o ficheiro (regras de autorização) |

Sobre a **unlinkability** (pergunta levantada a propósito de D15/D16, e válida para D22 a D27): nenhuma destas escolhas a afeta.
A CA só identifica serviços (em regra o Coordinator); os membros nunca falam com a CA. A CA vê apenas
`member_id` e a chave de login Ed25519, que nunca aparece num relatório; não vê `pk_E` nem `sk_enc`.
O Gateway continua sem pedir certificado de cliente aos membros.

## 3. O que foi feito, passo a passo

Testes no fim de cada passo: todos a passar (178 no fim do passo 5a, 239 no fim do passo 5c, 264 no fim dos passos 6 e 7).

### Passo 1: política de chaves (D1, D2)

- `MIN_RSA_BITS = 3072` em `ca.py`; `validate_csr` recusa RSA abaixo disso.
- `issue_member_cert` recusa chaves que não sejam Ed25519 (`CSRError`).
- Testes: membros só com Ed25519 (RSA-3072 e ECDSA P-256/P-384 recusados, nada fica registado);
  servidores e TSA aceitam RSA ≥ 3072, P-256/P-384 e Ed25519.
- TSA: o teste da chave fraca verifica as duas barreiras: a CA recusa emitir com RSA-2048 e, com um
  certificado forjado à mão, a própria TSA recusa arrancar (defesa em profundidade).

### Passo 2: remover o CLI (D3)

- Removidos `main`, `_build_parser`, `_passphrase`, `_load_csr`, `_pem`, `__main__` e os imports
  `argparse`, `getpass`, `sys`; removidos os dois testes de CLI. Tudo o que cobriam (0600, passphrase
  errada, impressão digital, serial desconhecido, PKCS12) já estava coberto pela API.

### Passo 3: arranque idempotente e hierarquia (D4, D5, D10)

`CertificateAuthority.bootstrap(pasta, passphrase)` substitui `init`/`load`. (Até ao passo 5c também
criava o certificado TLS da própria CA, com `tls_dns`/`tls_ips`; foi retirado, D26.)

Ficheiros na pasta da CA (`pki/ca/` por omissão, `0700`; chaves `0600` e cifradas):

```
root.key.pem     root.cert.pem       raiz (a chave pode ser retirada após o 1.º arranque)
issuing.key.pem  issuing.cert.pem    intermédia
ca_state.json                        emitidos, revogados, cRLNumber
crl.pem                              última CRL (passo 5a)
ca.sock                              socket Unix do serviço (passo 5c; caminho configurável)
```

| Certificado | `BasicConstraints` | `KeyUsage` (crítica) | EKU | Assinado por |
|---|---|---|---|---|
| Raiz (10 anos) | CA, `pathLen=1` | keyCertSign, cRLSign | — | ela própria |
| Intermédia (5 anos) | CA, `pathLen=0` | keyCertSign, cRLSign | — | raiz |

Decisões do arranque (a CA nunca regenera nada por iniciativa própria perante dúvidas):

| Situação no disco | Ação |
|---|---|
| Pasta vazia | Cria raiz, `ca_state.json` (logo a seguir à raiz) e intermédia |
| Tudo presente e válido | Só carrega |
| Intermédia em falta, nenhum certificado emitido | Recria a intermédia (cobre um 1.º arranque interrompido) |
| Intermédia em falta e já há certificados emitidos | Erro: uma intermédia nova não validaria os certificados nem as CRLs antigas |
| Intermédia em falta sem `root.key.pem` | Erro: trazer a chave da raiz |
| Chave sem certificado (ou o contrário), estado em falta | Erro |
| Intermédia de outra raiz, chave que não corresponde, intermédia expirada, passphrase errada | Erro |

Depois do arranque o objeto só tem a chave da **intermédia** (`key`), o certificado da intermédia
(`cert`) e o da raiz (`root_cert`); `chain` devolve `[intermédia, raiz]` e `fingerprint` é o da raiz
(o valor a confirmar fora de banda).

Efeito colateral na TSA (D11): o `openssl ts -verify` só aceita uma raiz autoassinada como âncora e o
token não trazia a intermédia. Correção em `src/tsa/tsa.py`:
- `TimestampAuthority(..., chain_path=...)` põe a intermédia em cada token e, no arranque, confirma
  que o seu certificado foi emitido pelo primeiro certificado de `chain_path`;
- `verify_token(token, root_cert, ..., untrusted=())` usa só a raiz como âncora; `untrusted` serve
  para tokens sem cadeia; `FED_TSA_CHAIN` no `load_from_env`.

### Passo 4: verificação de cadeia (D12, D13, D14)

- `verify_member_certificate(cert, raiz, intermédias) -> member_id`: verificador de cliente da
  biblioteca + OU=`members` + SAN igual ao CN.
- `verify_server_certificate(cert, raiz, intermédias, host)` (retirada no passo 7, sem TLS deixou de ter uso): verificador de servidor; `host` pode ser
  DNS ou IP (os dispositivos podem ser acedidos por IP).
- `_check_root`: a âncora tem de ser autoassinada e CA (falha encontrada durante os testes, D14).
- `verify_crl(crl, raiz, intermédia, ...)`: valida primeiro a intermédia (emitida pela raiz, CA,
  `cRLSign`, raiz e intermédia válidas) e depois assinatura, `lastUpdate`, `nextUpdate`, `cRLNumber`.
- Kafka (retiradas no passo 7: o Kafka usa SASL sem TLS): `to_truststore(raiz)` só aceita a raiz; `to_pkcs12(chave, cert, cadeia)` leva
  `[intermédia, raiz]`.
- `requirements.txt`: `cryptography>=43` (necessário para o verificador de cliente).

### Passo 5a: camada de autorização, sem rede (D7, D8, D15)

`ca.py`: certificados de serviço com `serverAuth` + `clientAuth`; `verify_service_certificate(cert,
raiz, intermédias, allowed) -> nome` (clientAuth, OU=`servers`, CN em `allowed`); `issued_kind` e
`service_claimed` (o TOFU usa o registo de emitidos que já existia).

`src/ca/online.py` (novo; hoje `src/ca/policy.py`, passo 7): `CAService` (hoje `CAPolicy`) e `load_services`.

| Operação | Quem | Regras |
|---|---|---|
| `request_service_certificate(nome, csr, tls_csr=None)` | Qualquer um, uma vez por nome | Nome tem de estar no `services.json`; CN/SAN da tabela; segundo pedido → `Conflict`; TSA envia dois CSRs (carimbos RSA ≥ 3072 + TLS), validados antes de emitir qualquer um |
| `issue_member_certificate(peer, member_id, csr)` | Só o Coordinator desta CA, não revogado | Ed25519, `member_id` válido |
| `revoke_member(peer, serial, motivo)` | Só o Coordinator | Só serials de membro; devolve a CRL nova |
| `current_crl(peer)` | Só o Coordinator (D25; antes também Arbiter e Kafka); nunca membros | Guardada em `crl.pem`; renovada a meio da validade ou se estiver corrompida |

Tabela de serviços `pki/ca/services.json` (escrita pelo administrador, porque os nomes de rede
dependem dos dispositivos). O tipo de cada serviço está fixo no código; a tabela só dá os SANs:

```json
{ "coordinator": {"dns": ["coordinator.lan"], "ips": ["10.0.0.2"]},
  "arbiter": {"dns": ["arbiter.lan"]}, "gateway": {"dns": ["gateway.lan"]},
  "kafka": {"dns": ["kafka.lan"]}, "tsa": {"dns": ["tsa.lan"]} }
```

Um lock serializa as operações: 8 pedidos TOFU simultâneos dão exatamente 1 sucesso (testado). As
exceções `BadRequest`/`Forbidden`/`Conflict` têm um código ao estilo HTTP (400/403/409), que o serviço
devolve na resposta.

### Passo 5b: servidor HTTPS (D16 a D21), substituído pelo passo 5c

Fica registado porque as decisões entram no relatório como alternativa comparada. O código foi
substituído no passo 5c.

`src/ca/service.py` (novo): `python -m src.ca.service`, configurado por `FED_CA_DIR`,
`FED_CA_PASSPHRASE`, `FED_CA_HOST`/`FED_CA_PORT` (por omissão `127.0.0.1:8443`),
`FED_CA_TLS_DNS`/`FED_CA_TLS_IPS` (só contam quando o TLS da CA é emitido) e `FED_CA_SERVICES`
(por omissão `<FED_CA_DIR>/services.json`). Lê a tabela **antes** do `bootstrap`: sem ela não cria
nada. No arranque mostra a impressão digital da raiz, para confirmar fora de banda, e retira a
passphrase do ambiente do processo.

| Peça | O que faz |
|---|---|
| `build_tls_context` | TLS 1.3, `CERT_OPTIONAL`, só a raiz como âncora (sem cadeias parciais), algoritmos do cliente restritos, sem bilhetes; envia folha + intermédia |
| `CAHTTPServer` | Aceita o TCP na thread principal; se não houver vaga (32), fecha logo; o handshake é feito na thread da ligação com timeout de 10 s por operação e prazo total de 15 s (`_Watchdog`, que faz `shutdown` numa cópia do descritor) |
| `CAHandler` | Rotas, validação do corpo (campos exatos, todos texto), certificado do cliente via `getpeercert(binary_form=True)`; `OnlineError` → 400/403/409, erro interno → 500 genérico; erros do próprio `http.server` também em JSON |
| Registo | Nenhum: `log_message` e `handle_error` silenciados (o predefinido escreve o IP do cliente) |

Endpoints: `POST /v1/services/<nome>/certificate` (`csr`, `tls_csr` só para a TSA),
`POST /v1/members/certificate` (`member_id`, `csr`), `POST /v1/revocations` (`serial`, `reason`),
`GET /v1/crl`, `GET /health`. O cliente mTLS tem de enviar a folha **e** a intermédia.

Nota sobre cadeias parciais: só o `ssl.create_default_context()` ativa `VERIFY_X509_PARTIAL_CHAIN`;
o contexto é construído à mão e a flag é desligada explicitamente. A autorização não depende só do
handshake: o `CAService` volta a validar a cadeia com `x509.verification`, confirma o tipo e consulta
a revogação em cada pedido.

Testes (`tests/test_ca_service.py`, 48): definições do contexto TLS; TLS 1.2 recusado; certificado
de cliente de outra CA e folha sem intermédia recusados; chaves de serviço P-384 e RSA-3072 aceites
como cliente; TOFU (200, depois 409; nome fora da tabela 403); TSA com dois CSRs; certificado de
membro só pelo Coordinator e só Ed25519; Coordinator revogado recusado; revogação e CRL (Coordinator,
Arbiter, Kafka sim; Gateway e sem certificado não); validação do corpo (JSON inválido, campos a mais
ou em falta, tipos, 413, 415, 411, `Transfer-Encoding`, dois `Content-Length`); rotas (404, 405, 501);
erro interno sem detalhes; nada escrito em stdout/stderr; ligação calada não bloqueia; limite de
ligações; prazo total corta clientes lentos; 8 pedidos TOFU simultâneos por HTTP dão 1 sucesso;
arranque por variáveis de ambiente. Total: 226 testes a passar. Teste de fumo com `curl` e
`openssl s_client`.

### Passo 5c: CA local em socket Unix, com pedidos assinados (D22 a D27)

`src/ca/protocol.py` (novo) define as mensagens e os pedidos assinados; é usado pela CA e pelos
clientes:

| Peça | O que faz |
|---|---|
| `signed_bytes(op, params, timestamp, nonce)` | `FED-CAREQ-v1` ‖ lp(op) ‖ lp(hora) ‖ lp(nonce) ‖ n.º de parâmetros ‖ lp(nome) ‖ lp(valor) por ordem do nome (lp = 4 bytes de comprimento) |
| `build_request(op, params, private_key=, certificate=)` | Constrói o pedido; com chave e certificado, junta `auth` = certificado PEM, hora (segundos Unix), nonce (16 bytes de `secrets`, em hex) e assinatura (base64) |
| `parse_request` | Valida a forma: campos exatos, parâmetros de texto para texto, hora inteira não negativa, nonce com 32 carateres hex |
| `verify_request` | Verifica a assinatura com a chave do certificado enviado e devolve o certificado (só prova a posse da chave; a validação do certificado é do `CAService`) |
| `read_message`/`write_message`/`call` | 4 bytes de comprimento + JSON UTF-8 até 32 KB; recusa comprimento 0, truncagem, JSON inválido, campos repetidos e valores que não sejam objetos |

`src/ca/service.py` (reescrito): `python -m src.ca.service`, configurado por `FED_CA_DIR`,
`FED_CA_PASSPHRASE`, `FED_CA_SERVICES` (por omissão `<FED_CA_DIR>/services.json`) e `FED_CA_SOCKET`
(por omissão `<FED_CA_DIR>/ca.sock`). Lê a tabela e confirma que o caminho do socket serve **antes**
do `bootstrap`, por isso não cria nada se algo faltar. Mostra a impressão digital da raiz e retira a
passphrase do ambiente. `SIGTERM` fecha como Ctrl+C e apaga o socket.

| Operação | Parâmetros | Quem |
|---|---|---|
| `service_certificate` | `name`, `csr`, `tls_csr` (só TSA) | Qualquer processo, sem assinatura, uma vez por nome (TOFU) |
| `member_certificate` | `member_id`, `csr` | Pedido assinado pelo Coordinator |
| `revoke` | `serial`, `reason` (opcional) | Pedido assinado pelo Coordinator; devolve a CRL nova |
| `crl` | — | Pedido assinado pelo Coordinator |
| `health` | — | Qualquer processo |

Ordem das verificações num pedido assinado: forma do pedido → parâmetros exatos da operação →
assinatura → hora e nonce (`ReplayGuard`) → certificado no `CAService` (cadeia até à raiz, OU
`servers`, nome autorizado, emitido por esta CA, não revogado). A assinatura vem antes do nonce, por
isso um pedido com assinatura falsa não gasta o nonce de um pedido legítimo.

| Peça | O que faz |
|---|---|
| `handle_request` | Trata um pedido já lido (sem rede, para testar): 400 forma, 403 assinatura/hora/nonce/autorização, 404 operação desconhecida, 409 TOFU repetido, 500 genérico |
| `CAUnixServer` | `ThreadingUnixStreamServer`; socket criado já com `0660` (umask durante o `bind`); remove um socket de um arranque anterior e recusa arrancar se outra CA estiver a escutar ou se o caminho não for um socket; caminho até 100 bytes |
| Limites | 32 ligações em simultâneo (as que excedem são fechadas logo), timeout de 10 s por operação e prazo total de 15 s por ligação (`_Watchdog`, mantido do 5b) |
| Registo | Nenhum: `handle_error` silenciado |

`src/ca/ca.py`: o `bootstrap` deixou de criar `tls.key.pem`/`tls.cert.pem` e de aceitar
`tls_dns`/`tls_ips` (D26). `src/ca/online.py` (hoje `policy.py`): `CRL_READERS = {"coordinator"}` (D25).

Testes (`tests/test_ca_service.py`, 66): bytes assinados com domínio e codificação injetiva;
assinatura e verificação com P-256, P-384 e Ed25519; RSA recusado para assinar; pedido alterado
(parâmetro, operação, hora, nonce) e assinatura com outra chave recusados; forma do pedido; mensagens
(vazia, grande, truncada, cabeçalho incompleto, não objeto, JSON inválido, não UTF-8, campos
repetidos); TOFU (200, 409, 403, 400); TSA com dois CSRs; TOFU assinado recusado; certificado de
membro só pelo Coordinator e só Ed25519; Coordinator de outra CA e Coordinator revogado recusados;
revogação e CRL; CRL recusada a Arbiter, Kafka e Gateway; repetição e janela de hora; nonces antigos
esquecidos; assinatura falsa não gasta o nonce; parâmetros a mais ou em falta; erro interno sem
detalhes; permissões `0660`; fluxo completo pelo socket; socket antigo substituído; outra CA a
escutar, ficheiro normal e caminho longo recusados; ligação calada não bloqueia; prazo total corta
clientes lentos; limite de ligações; 8 pedidos TOFU simultâneos dão 1 sucesso; nada escrito em
stdout/stderr; arranque por variáveis de ambiente. Total: 239 testes a passar (5 testes do TLS da CA
retirados de `test_ca.py`). Teste de fumo com `python -m src.ca.service` e paragem por `SIGTERM`.

### Passo 6: cliente da CA (D28 a D30)

`src/ca/online.py` (hoje `policy.py`) e `src/ca/service.py`: a TSA pede só o certificado de carimbos (D28); a operação
`service_certificate` deixou de aceitar `tls_csr`. `src/tsa/service.py`: docstring de arranque em
HTTP sem TLS (`uvicorn --uds`), com os ficheiros criados pelo cliente.

`src/ca/client.py` (novo):

| Peça | O que faz |
|---|---|
| `load_root(pasta)` | Lê `root.cert.pem`, copiado fora de banda; recusa se faltar ou não for uma raiz autoassinada. Nunca o pede à CA |
| `obtain_service_certificate(nome, pasta, socket, passphrase)` | 1.ª execução: chave nova (ECDSA P-256; RSA-3072 na TSA) escrita cifrada e `0600` antes do pedido; CSR; pedido TOFU; verificação da resposta; `chain.pem` e, por último, `cert.pem` (escritas atómicas). Se já houver `cert.pem`, só carrega; se houver só a chave, reaproveita-a (D29) |
| `load_service_identity(nome, pasta, passphrase)` | Execuções seguintes: carrega e verifica sem falar com a CA |
| `CAClient(socket, identidade)` | Pedidos assinados: `issue_member_certificate(member_id, csr)`, `revoke_member(serial, motivo)`, `current_crl(not_older_than=...)`, `health()` |

Verificação das respostas (D30): a cadeia tem de ser (intermédia, raiz local); o certificado tem de
corresponder à chave e passar `verify_service_certificate` com o nome pedido (na TSA, emissão pela
intermédia, EKU `timeStamping` crítica e única, CN `tsa` e validade, porque o verificador de cliente
da biblioteca exige clientAuth; cada token é depois verificado por completo com `openssl ts -verify`);
a impressão digital devolvida tem de coincidir. No Coordinator: certificado de membro válido até à
raiz, com o `member_id` pedido, a chave do CSR e o serial indicado; CRL verificada com `verify_crl`,
que contenha o serial revogado e com cRLNumber não inferior ao último aceite.

Testes (`tests/test_ca_client.py`, 25): ficheiros, permissões e cifra da chave; idempotência sem
contactar a CA; raiz em falta (nada criado) ou que não é raiz; raiz de outra CA (nenhum certificado
gravado); 409 com a chave guardada; arranque interrompido reaproveita a chave; passphrase errada;
argumentos inválidos e CA inacessível; ficheiros adulterados e certificado expirado detetados ao
carregar; respostas forjadas (impressão digital, certificado de outra chave, cadeia incompleta,
recusa, nome de outro serviço); TSA com RSA-3072 e ficheiros aceites pela `TimestampAuthority`
(carimbo verificado com a raiz); verificação do certificado da TSA; certificado de membro, regras da
CA (Ed25519, só o Coordinator), identidade RSA não assina pedidos; revogação e CRL (mesma aceite,
mais antiga recusada, expirada recusada); respostas forjadas de membro (outro `member_id`, outra
chave, outra CA) e de CRL (outra CA, sem o serial). Total: 264 testes a passar.

### Passo 7: limpeza e nomes (D31)

- `src/ca/ca.py`: retiradas `verify_server_certificate`, `to_pkcs12`, `to_truststore` e o import
  `pkcs12`; docstrings sem referências a TLS/mTLS (os certificados de serviço servem para assinar
  pedidos; os de membro para os pedidos ao Coordinator e ao Arbiter).
- `src/ca/policy.py` (antes `online.py`): `CAPolicy` (antes `CAService`), `PolicyError` (antes
  `OnlineError`); `"kafka"` retirado de `SERVICE_KINDS`, por isso um `services.json` com o Kafka é
  recusado. `src/ca/service.py`: o servidor guarda a política em `policy` (antes `service`).
- Testes: `tests/test_ca_policy.py` (antes `test_ca_online.py`); os testes que usavam
  `verify_server_certificate` passaram a `verify_service_certificate` (nome não autorizado, outra
  raiz, intermédia de outra raiz, sem intermédia, intermédia como âncora, expirado) ou a verificar o
  SAN diretamente; retirado o teste PKCS12; novo caso: tabela com o Kafka recusada. Total: 264.
- Documentação: `docs/registo_ca_online.md` → `docs/registo_ca.md`.

## 4. Limitações a registar no relatório

- **TOFU**: quem chegar à CA antes do serviço legítimo fica com o nome. É detetável (o serviço
  verdadeiro recebe 409 e a impressão digital registada não bate certo), não evitável.
- Um nome de serviço não pode voltar a ser pedido, nem depois de revogado: substituir um serviço
  comprometido exige intervenção do administrador no estado da CA.
- A raiz fica no mesmo dispositivo que a intermédia, a menos que o administrador retire
  `root.key.pem` depois do 1.º arranque (a CA continua a funcionar sem ela).
- Renovar a intermédia expirada é manual.
- O certificado do próprio Coordinator (ou de outro serviço) não pode ser revogado pela CA, só à mão
  no estado da CA: a revogação por pedido é só para membros (intencional).
- A passphrase da CA, numa variável de ambiente, pode ser lida por processos do mesmo utilizador
  antes de o servidor a retirar; a chave da intermédia fica em memória enquanto a CA corre.
- O socket Unix só existe na máquina da CA: quem lhe fala tem de estar na mesma máquina. Na
  demonstração está tudo numa só máquina; num desenho com dispositivos separados, o Coordinator
  ficaria no dispositivo da CA ou o socket seria trocado por uma ligação de rede.
- As permissões do socket (`0660`) só distinguem utilizadores do sistema. Na demonstração todas as
  entidades correm com o mesmo utilizador, por isso qualquer processo dele pode ligar-se; quem pode
  pedir o quê é decidido só pela assinatura (D23).
- Os nonces vistos ficam só em memória: se a CA reiniciar, um pedido assinado capturado pode ser
  repetido dentro da janela de 60 s. O efeito é limitado: repetir `member_certificate` emite outro
  certificado para a mesma chave do mesmo membro, repetir `revoke` dá erro (já revogado) e `crl`
  só devolve a CRL. Capturar o pedido exige, além disso, ler o socket de outro processo.
- A hora dos pedidos assinados é a da máquina; com dispositivos separados seria preciso relógios
  acertados (NTP) para a janela de 60 s.
- Login dos membros no Coordinator e no Arbiter: com o TLS dispensado, o problema do uvicorn (não
  entrega o certificado de cliente à aplicação) pode resolver-se com o mesmo modelo de pedido
  assinado, agora com a `sk_login` do membro. Decisão pendente do grupo.

## 5. Ficheiros alterados

| Ficheiro | Alteração |
|---|---|
| `src/ca/ca.py` | Política de chaves, sem CLI, `bootstrap`, hierarquia, verificação de cadeia, `clientAuth` nos serviços; sem certificado TLS próprio (5c) |
| `src/ca/policy.py` | Novo (como `online.py`): `CAPolicy`, `load_services`, exceções com código de resposta; CRL só para o Coordinator (5c); renomeado e sem o Kafka (7) |
| `src/tsa/tsa.py`, `src/tsa/service.py` | `chain_path`, `verify_token` com raiz + `untrusted`, `FED_TSA_CHAIN` |
| `tests/test_ca.py`, `tests/test_tsa.py` | Adaptados e alargados |
| `tests/test_ca_policy.py` | Novo (como `test_ca_online.py`; renomeado no passo 7) |
| `src/ca/service.py` | Novo (5b): servidor HTTPS da CA; reescrito (5c): servidor no socket Unix |
| `src/ca/protocol.py` | Novo (5c): mensagens e pedidos assinados |
| `src/ca/client.py` | Novo (6): cliente da CA |
| `tests/test_ca_client.py` | Novo (6) |
| `src/tsa/service.py` | Docstring de arranque: HTTP sem TLS, ficheiros do cliente (6) |
| `tests/test_ca_service.py` | Novo (5b); reescrito (5c) |
| `requirements.txt` | `cryptography>=43` |
| `CLAUDE.md` | Atualizado com estas decisões e com a fase atual |

## 6. Próximos passos

| Passo | O quê |
|---|---|
| ✔ 1 | Política de chaves |
| ✔ 2 | Retirar o CLI |
| ✔ 3 | Arranque idempotente e hierarquia (e cadeia no token da TSA) |
| ✔ 4 | Verificação de cadeia |
| ✔ 5a | Camada de autorização (`policy.py`, antes `online.py`) |
| ✔ 5b | Servidor HTTPS da CA (substituído pelo 5c) |
| ✔ 5c | CA local em socket Unix, pedidos assinados, sem TLS próprio (`src/ca/service.py`, `src/ca/protocol.py`) |
| ✔ 6 | Cliente da CA (`src/ca/client.py`) e TSA só com o certificado de carimbos |
| ✔ 7 | Limpeza do que só servia o TLS; `online.py` → `policy.py` |
| 8 | Coordinator (ordem 3 do projeto), começando pelo canal comum e pela inscrição de membros (código de uso único → CA) |
