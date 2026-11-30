# Registo: passagem da CA para online (passo 2 da ordem de implementação)

Estado em 30/11/2026. Este documento regista as decisões tomadas, o que foi alterado no código, o
porquê e o como, e o que falta. Serve de base às secções de PKI e de alternativas do relatório.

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
| D5 | **A CA só cria o que é dela** (raiz, intermédia, TLS próprio); cada entidade pede o seu certificado na primeira execução | A CA gerar as chaves e os certificados de todos no arranque; script de bootstrap central | As chaves privadas nunca saem do dispositivo do dono (mesma regra dos membros); comprometer a CA não compromete as chaves TLS dos servidores |
| D6 | **Sem Docker**: cada entidade corre no seu dispositivo, com as suas chaves numa pasta própria | Docker Compose com redes separadas (previsto antes) | Mais simples para o projeto; o sistema é pensado para dispositivos diferentes |
| D7 | Serviços obtêm o certificado por **TOFU** (primeiro a pedir cada nome fica com ele; um pedido por nome) | Código de uso único por serviço; aprovação manual de cada CSR | Mais simples de operar; o ataque (chegar primeiro) é detetável pela impressão digital, ver limitações |
| D8 | Membros continuam com **código de uso único**, via Coordinator | Membros pedirem diretamente à CA | O Coordinator escolhe o `member_id` e valida o código (fluxo 1); a CA só aceita pedidos de membro vindos do Coordinator |
| D9 | **Chaves cifradas em disco**, passphrase por variável de ambiente (`FED_CA_PASSPHRASE`, `FED_<SERVIÇO>_PASSPHRASE`) | Só permissões `0600` | Protege contra roubo do disco ou de cópias de segurança; custo quase nulo (o uvicorn aceita `ssl_keyfile_password`) |
| D10 | Uma passphrase para as três chaves da CA (raiz, intermédia, TLS) | Uma por chave | Estão no mesmo dispositivo; se a raiz for retirada (offline), quem a guarda escolhe a sua |
| D11 | **Token da TSA leva a intermédia** (`certs =` na configuração do `openssl ts -reply`) | Distribuir `chain.pem` a todos os verificadores | O token fica autossuficiente: verifica-se só com a raiz, mesmo 30 dias depois numa disputa |
| D12 | **Validação de cadeia com `cryptography.x509.verification`** (RFC 5280) | Verificação manual assinatura a assinatura | Não reimplementar validação de caminho (regra de não improvisar criptografia); cobre `pathLen`, KeyUsage, EKU, validade, extensões críticas |
| D13 | Certificados de membro com SAN `urn:fed:member:<member_id>`; `member_id` em `[A-Za-z0-9._-]{1,64}` | Sem SAN | O verificador de cliente da biblioteca exige SAN; o URI não pode ter espaços nem `:`/`/` |
| D14 | **Só a raiz autoassinada é âncora de confiança** | Aceitar qualquer certificado como âncora | A `Store` da biblioteca aceita qualquer certificado: passar a intermédia como "raiz" validava cadeias que não chegam à raiz |
| D15 | Certificado de serviço com **`serverAuth` + `clientAuth`** (um por serviço) | Dois certificados por serviço (servidor e cliente) | Os serviços também são clientes TLS (Coordinator→CA/Kafka, Gateway→TSA, Arbiter→Kafka); um serviço nunca passa por membro porque se exige OU=`members` |
| D16 | Servidor da CA com **`http.server` + `ssl` da biblioteca padrão** | FastAPI + uvicorn com subclasse do protocolo; desafio assinado pela aplicação | O uvicorn (0.54) valida o certificado do cliente mas não o entrega à aplicação; a biblioteca padrão dá-o com `getpeercert()`, sem dependências novas nem detalhes internos do uvicorn |

Sobre a **unlinkability** (pergunta levantada a propósito de D15/D16): nenhuma destas escolhas a afeta.
A CA só identifica serviços (em regra o Coordinator); os membros nunca falam com a CA. A CA vê apenas
`member_id` e a chave de login Ed25519, que nunca aparece num relatório; não vê `pk_E` nem `sk_enc`.
O Gateway continua sem pedir certificado de cliente aos membros.

## 3. O que foi feito, passo a passo

Testes no fim de cada passo: todos a passar (178 no fim do passo 5a).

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

`CertificateAuthority.bootstrap(pasta, passphrase, tls_dns=..., tls_ips=...)` substitui `init`/`load`.

Ficheiros na pasta da CA (`pki/ca/` por omissão, `0700`; chaves `0600` e cifradas):

```
root.key.pem     root.cert.pem       raiz (a chave pode ser retirada após o 1.º arranque)
issuing.key.pem  issuing.cert.pem    intermédia
tls.key.pem      tls.cert.pem        certificado de servidor da própria CA
ca_state.json                        emitidos, revogados, cRLNumber
crl.pem                              última CRL (passo 5a)
```

| Certificado | `BasicConstraints` | `KeyUsage` (crítica) | EKU | Assinado por |
|---|---|---|---|---|
| Raiz (10 anos) | CA, `pathLen=1` | keyCertSign, cRLSign | — | ela própria |
| Intermédia (5 anos) | CA, `pathLen=0` | keyCertSign, cRLSign | — | raiz |
| TLS da CA (1 ano) | não CA | digitalSignature | serverAuth | intermédia |

Decisões do arranque (a CA nunca regenera nada por iniciativa própria perante dúvidas):

| Situação no disco | Ação |
|---|---|
| Pasta vazia | Cria raiz, `ca_state.json` (logo a seguir à raiz), intermédia e TLS |
| Tudo presente e válido | Só carrega |
| TLS em falta, expirado ou de uma intermédia anterior | Reemite o TLS |
| Intermédia em falta, nenhum certificado emitido (além do TLS) | Recria a intermédia (cobre um 1.º arranque interrompido) |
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
- `verify_server_certificate(cert, raiz, intermédias, host)`: verificador de servidor; `host` pode ser
  DNS ou IP (os dispositivos podem ser acedidos por IP).
- `_check_root`: a âncora tem de ser autoassinada e CA (falha encontrada durante os testes, D14).
- `verify_crl(crl, raiz, intermédia, ...)`: valida primeiro a intermédia (emitida pela raiz, CA,
  `cRLSign`, raiz e intermédia válidas) e depois assinatura, `lastUpdate`, `nextUpdate`, `cRLNumber`.
- Kafka: `to_truststore(raiz)` só aceita a raiz; `to_pkcs12(chave, cert, cadeia)` leva
  `[intermédia, raiz]`.
- `requirements.txt`: `cryptography>=43` (necessário para o verificador de cliente).

### Passo 5a: camada online, sem rede (D7, D8, D15)

`ca.py`: certificados de serviço com `serverAuth` + `clientAuth`; `verify_service_certificate(cert,
raiz, intermédias, allowed) -> nome` (clientAuth, OU=`servers`, CN em `allowed`); `issued_kind` e
`service_claimed` (o TOFU usa o registo de emitidos que já existia).

`src/ca/online.py` (novo): `CAService` e `load_services`.

| Operação | Quem | Regras |
|---|---|---|
| `request_service_certificate(nome, csr, tls_csr=None)` | Qualquer um, uma vez por nome | Nome tem de estar no `services.json`; CN/SAN da tabela; segundo pedido → `Conflict`; TSA envia dois CSRs (carimbos RSA ≥ 3072 + TLS), validados antes de emitir qualquer um |
| `issue_member_certificate(peer, member_id, csr)` | Só o Coordinator desta CA, não revogado | Ed25519, `member_id` válido |
| `revoke_member(peer, serial, motivo)` | Só o Coordinator | Só serials de membro; devolve a CRL nova |
| `current_crl(peer)` | Coordinator, Arbiter, Kafka (nunca membros) | Guardada em `crl.pem`; renovada a meio da validade ou se estiver corrompida |

Tabela de serviços `pki/ca/services.json` (escrita pelo administrador, porque os nomes de rede
dependem dos dispositivos). O tipo de cada serviço está fixo no código; a tabela só dá os SANs:

```json
{ "coordinator": {"dns": ["coordinator.lan"], "ips": ["10.0.0.2"]},
  "arbiter": {"dns": ["arbiter.lan"]}, "gateway": {"dns": ["gateway.lan"]},
  "kafka": {"dns": ["kafka.lan"]}, "tsa": {"dns": ["tsa.lan"]} }
```

Um lock serializa as operações: 8 pedidos TOFU simultâneos dão exatamente 1 sucesso (testado). As
exceções `BadRequest`/`Forbidden`/`Conflict` têm o código HTTP correspondente (400/403/409).

## 4. Limitações a registar no relatório

- **TOFU**: quem chegar à CA antes do serviço legítimo fica com o nome. É detetável (o serviço
  verdadeiro recebe 409 e a impressão digital registada não bate certo), não evitável.
- Um nome de serviço não pode voltar a ser pedido, nem depois de revogado: substituir um serviço
  comprometido exige intervenção do administrador no estado da CA.
- A raiz fica no mesmo dispositivo que a intermédia, a menos que o administrador retire
  `root.key.pem` depois do 1.º arranque (a CA continua a funcionar sem ela).
- Renovar a intermédia expirada é manual.
- O uvicorn não entrega o certificado de cliente à aplicação: o Coordinator e o Arbiter, que precisam
  de saber que membro faz o pedido, vão ter de resolver o mesmo problema (decisão pendente).

## 5. Ficheiros alterados

| Ficheiro | Alteração |
|---|---|
| `src/ca/ca.py` | Política de chaves, sem CLI, `bootstrap`, hierarquia, verificação de cadeia, `clientAuth` nos serviços |
| `src/ca/online.py` | Novo: `CAService`, `load_services`, exceções HTTP |
| `src/tsa/tsa.py`, `src/tsa/service.py` | `chain_path`, `verify_token` com raiz + `untrusted`, `FED_TSA_CHAIN` |
| `tests/test_ca.py`, `tests/test_tsa.py` | Adaptados e alargados |
| `tests/test_ca_online.py` | Novo |
| `requirements.txt` | `cryptography>=43` |
| `CLAUDE.md` | Atualizado com estas decisões e com a fase atual |

## 6. Próximos passos

| Passo | O quê |
|---|---|
| ✔ 1 | Política de chaves |
| ✔ 2 | Retirar o CLI |
| ✔ 3 | Arranque idempotente e hierarquia (e cadeia no token da TSA) |
| ✔ 4 | Verificação de cadeia |
| ✔ 5a | Camada online (lógica) |
| **5b** | **Servidor HTTPS da CA** (`src/ca/service.py`), proposto e por aprovar |
| 6 | Cliente usado pelas entidades na 1.ª execução (gerar chave cifrada + CSR, pedir, guardar `cert.pem`/`chain.pem`/`root.cert.pem` na sua pasta) |
| 7 | Depois: inscrição de membros no Coordinator (código de uso único → CA) |

Proposta do 5b: `python -m src.ca.service` configurado por variáveis de ambiente (`FED_CA_DIR`,
`FED_CA_PASSPHRASE`, `FED_CA_HOST`/`PORT`, `FED_CA_TLS_DNS`/`IPS`); chama o `bootstrap`, lê o
`services.json` (sem ele não arranca); TLS ≥ 1.2 com `CERT_OPTIONAL` (pedidos TOFU chegam sem
certificado de cliente; quando há certificado, o OpenSSL valida a cadeia no handshake e o
`CAService` decide a autorização); `ThreadingHTTPServer` com JSON até 32 KB, timeout de 10 s por
ligação, sem logs de acesso, erros internos sem detalhes. Endpoints:
`POST /v1/services/<nome>/certificate`, `POST /v1/members/certificate`, `POST /v1/revocations`,
`GET /v1/crl`, `GET /health`.
