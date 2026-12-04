# Graph Report - DS  (2026-12-03)

## Corpus Check
- 21 files · ~35,543 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: .mermaid 9, (none) 1, .ini 1)

## Summary
- 1135 nodes · 3220 edges · 69 communities (32 shown, 37 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 315 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `46410b0a`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- pytest
- CertificateAuthority
- Open Design Questions
- Implementation Plan Architecture
- channel.py
- test_ca_policy.py
- test_ca.py
- _rsa
- handle_request
- ca/service.py
- generate_ed25519_keypair
- CLAUDE.md
- crypto.py
- Authenticity Requirement
- Federation Requirements
- 8. Estado do código
- tsa.py
- CAUnixServer
- generate_symmetric_key
- Project Statement
- TSAError
- test_crypto.py
- pytest
- verify_member_certificate
- tsa/service.py
- TimestampToken
- test_ca_service.py
- open_vault_inner
- test_ca_client.py
- fixture
- demo_channel.py
- verify_crl
- create_request
- generate_csr
- call

## God Nodes (most connected - your core abstractions)
1. `CAError` - 57 edges
2. `ChannelAuthError` - 46 edges
3. `_request()` - 41 edges
4. `CertificateAuthority` - 37 edges
5. `obtain_service_certificate()` - 36 edges
6. `CAPolicy` - 34 edges
7. `generate_csr()` - 31 edges
8. `ClientError` - 30 edges
9. `Plano de implementação em Python (19 nov 2026)` - 29 edges
10. `_verify()` - 28 edges

## Surprising Connections (you probably didn't know these)
- `Passo 5c: CA local em socket Unix, com pedidos assinados (D22 a D27)` --references--> `CAUnixServer`  [INFERRED]
  docs/registo_ca.md → src/ca/service.py
- `Passo 5b: servidor HTTPS (D16 a D21), substituído pelo passo 5c` --references--> `_Watchdog`  [INFERRED]
  docs/registo_ca.md → src/ca/service.py
- `Passo 5c: CA local em socket Unix, com pedidos assinados (D22 a D27)` --references--> `_Watchdog`  [INFERRED]
  docs/registo_ca.md → src/ca/service.py
- `Passo 6: cliente da CA (D28 a D30)` --references--> `TimestampAuthority`  [INFERRED]
  docs/registo_ca.md → src/tsa/tsa.py
- `2. Decisões` --references--> `CAPolicy`  [INFERRED]
  docs/registo_ca.md → src/ca/policy.py

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Dispute de-anonymization (Arbiter, Coordinator, two-layer vault)** — docs_plano_de_implementação_em_python_2_dispute_flow, docs_plano_de_implementação_em_python_2_arbiter, docs_plano_de_implementação_em_python_2_coordinator, docs_plano_de_implementação_em_python_2_two_layer_vault [EXTRACTED 1.00]
- **Permitted Central Servers** — docs_enunciado_federation_coordinator, docs_enunciado_pubsub_broker, docs_enunciado_federation_arbiter, docs_enunciado_certification_authority, docs_enunciado_timestamping_authority [EXTRACTED 1.00]
- **Security Requirements Set** — docs_enunciado_confidentiality, docs_enunciado_anonymity, docs_enunciado_authenticity, docs_enunciado_integrity, docs_enunciado_trusted_timestamping, docs_enunciado_accountability, docs_enunciado_unlinkability [EXTRACTED 1.00]
- **Federation components (Member, Coordinator, Gateway, Arbiter, TSA, CA, Kafka)** — docs_plano_de_implementação_em_python_2_member_cli, docs_plano_de_implementação_em_python_2_coordinator, docs_plano_de_implementação_em_python_2_gateway, docs_plano_de_implementação_em_python_2_arbiter, docs_plano_de_implementação_em_python_2_tsa, docs_plano_de_implementação_em_python_2_ca, docs_plano_de_implementação_em_python_2_kafka [EXTRACTED 1.00]
- **Kafka topics** — docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_apache_kafka, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_topico_reports, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_topico_corroborations, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_topico_control [EXTRACTED 1.00]
- **Publish report flow (K_c, ECIES, sk_E signature, K_adm HMAC, Gateway, TSA, Kafka)** — docs_plano_de_implementação_em_python_2_content_key_k_c, docs_plano_de_implementação_em_python_2_ecies, docs_plano_de_implementação_em_python_2_epoch_pseudonyms, docs_plano_de_implementação_em_python_2_k_adm_hmac_admission, docs_plano_de_implementação_em_python_2_gateway, docs_plano_de_implementação_em_python_2_tsa, docs_plano_de_implementação_em_python_2_kafka [EXTRACTED 1.00]
- **Write-revocation enforcement at Gateway** — pergunta_k_adm, pergunta_gateway, pergunta_pk_e, pergunta_blacklist_pk_e, pergunta_credenciais_em_lote, pergunta_crl [EXTRACTED 1.00]
- **Separated trusted services (Coordinator, Arbiter, TSA, CA)** — docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_federation_coordinator, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_federation_arbiter, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_tsa, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_ca_privada, docs_plataforma_de_partilha_privada_de_incidentes_estado_das_decisões_separacao_papeis [EXTRACTED 1.00]

## Communities (69 total, 37 thin omitted)

### Community 0 - "pytest"
Cohesion: 0.12
Nodes (25): TokenError, verify_token(), _make_tsa(), _stamp(), test_bad_signature_rejected(), test_concurrent_stamps_have_unique_serials(), work(), test_corrupt_serial_fails_closed() (+17 more)

### Community 1 - "CertificateAuthority"
Cohesion: 0.09
Nodes (19): Passo 4: verificação de cadeia (D12, D13, D14), CRL (blocks login certificate only), _build_sans(), _ca_key_usage(), CertificateAuthority, _check_root(), _check_valid(), _iso() (+11 more)

### Community 2 - "Open Design Questions"
Cohesion: 0.06
Nodes (42): Member blacklist at coordinator (new epoch per revocation), Design notes (diagramas/notas.txt), Pseudonyms inspired by Bitcoin wallets (unlinkability), Is report id public? (open question), TSA different entity from CA?, Automatic corroboration updates after viewing report, PK verification in corroboration is incorrect, Accountability (Arbiter identity opening) (+34 more)

### Community 3 - "Implementation Plan Architecture"
Cohesion: 0.08
Nodes (31): Plano de implementação em Python (19 nov 2026), Arbiter (serviço isolado), Ordem de construção (9 passos), CA privada offline (ca.py), Coordinator (FastAPI, PostgreSQL), Regras de corroboração (mesma época, pk_E distinto, sem repetição), Versão V (diretório de membros + K_adm), Fluxo de disputa (+23 more)

### Community 4 - "channel.py"
Cohesion: 0.13
Nodes (5): _lp(), signed_bytes(), VerifiedRequest, VerifiedResponse, test_signed_bytes_domain_and_injective()

### Community 5 - "test_ca_policy.py"
Cohesion: 0.06
Nodes (51): 1. Ponto de partida, 3. O que foi feito, passo a passo, 4. Limitações a registar no relatório, 5. Ficheiros alterados, 6. Próximos passos, Passo 2: remover o CLI (D3), Passo 3: arranque idempotente e hierarquia (D4, D5, D10), Passo 5a: camada de autorização, sem rede (D7, D8, D15) (+43 more)

### Community 6 - "test_ca.py"
Cohesion: 0.13
Nodes (26): CAError, _boot(), _member_csr(), _server_cert(), _snapshot(), _spki(), test_bootstrap_is_idempotent(), test_bootstrap_without_root_key() (+18 more)

### Community 7 - "_rsa"
Cohesion: 0.11
Nodes (16): _check_rsa_key(), ed25519_private_from_pem(), ed25519_private_to_pem(), ed25519_public_from_pem(), ed25519_public_to_pem(), _encryption_for(), _password_bytes(), rsa_private_from_pem() (+8 more)

### Community 8 - "handle_request"
Cohesion: 0.16
Nodes (9): Passo 5c: CA local em socket Unix, com pedidos assinados (D22 a D27), AuthError, _ec_hash(), _sign(), _verify(), verify_request(), handle_request(), ReplayGuard (+1 more)

### Community 9 - "ca/service.py"
Cohesion: 0.11
Nodes (9): Passo 5b: servidor HTTPS (D16 a D21), substituído pelo passo 5c, load_from_env(), main(), _prepare_socket_path(), _stop(), _Watchdog, test_load_from_env_long_socket_path_creates_nothing(), test_load_from_env_requires_dir_and_passphrase() (+1 more)

### Community 10 - "generate_ed25519_keypair"
Cohesion: 0.06
Nodes (32): Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1, create_verdict_message(), ed25519_public_from_raw(), generate_ed25519_keypair(), serialize_key_list(), sign_corroboration(), sign_credential(), sign_directory() (+24 more)

### Community 12 - "CLAUDE.md"
Cohesion: 0.13
Nodes (14): 10. Notas do professor e como foram tratadas, 11. Limitações a declarar no relatório, 12. Decisões em aberto, 13. Como trabalhar neste repositório, 1. Objetivo e prazos, 2. O que o enunciado fixa, 3. Arquitetura decidida, 4. Parâmetros (+6 more)

### Community 13 - "crypto.py"
Cohesion: 0.08
Nodes (19): _admission_message(), build_vault_payload(), create_credential_message(), create_directory_message(), create_pop_message(), envelope_digest(), _envelope_message(), _kadm_label() (+11 more)

### Community 16 - "Federation Requirements"
Cohesion: 0.17
Nodes (8): Anonymous Corroboration, Dispute Resolution, Federation Arbiter, Federation Coordinator, Anonymous Incident Reporting, Member Enrollment and Revocation, Publish/Subscribe Distribution Broker, Incident Report JSON Format

### Community 17 - "8. Estado do código"
Cohesion: 0.15
Nodes (14): 8. Estado do código, current_epoch(), derive_epoch_batch(), derive_epoch_key(), epoch_bounds(), epoch_id_for(), _hkdf32(), test_chain_batch_matches_stepwise_and_returns_next_ck() (+6 more)

### Community 18 - "tsa.py"
Cohesion: 0.16
Nodes (14): Trusted Timestamping Service (TSA), _children(), _DERError, _expect(), _generalized_time(), _oid_to_str(), parse_request(), parse_token() (+6 more)

### Community 19 - "CAUnixServer"
Cohesion: 0.18
Nodes (8): CAUnixServer, server(), short_dir(), test_load_from_env_starts(), test_refuses_regular_file_and_long_path(), test_refuses_when_another_ca_listens(), test_server_close_removes_socket(), test_stale_socket_is_replaced()

### Community 20 - "generate_symmetric_key"
Cohesion: 0.10
Nodes (25): aes_gcm_decrypt(), aes_gcm_encrypt(), build_key_list(), compute_admission_hmac(), compute_rid(), generate_symmetric_key(), parse_key_list(), recipient_key_id() (+17 more)

### Community 21 - "Project Statement"
Cohesion: 0.67
Nodes (3): Project Statement (enunciado), Deliverables (code + 10-page report, Jan 8 2027; discussion Jan 12 2027), Privacy-Preserving Security Incident Sharing Platform

### Community 22 - "TSAError"
Cohesion: 0.20
Nodes (4): _config_text(), openssl_available(), _run_openssl(), TSAError

### Community 23 - "test_crypto.py"
Cohesion: 0.10
Nodes (26): generate_rsa_keypair(), hybrid_decrypt(), hybrid_encrypt(), _oaep(), rsa_oaep_decrypt(), rsa_oaep_encrypt(), unwrap_content_key(), unwrap_k_adm() (+18 more)

### Community 25 - "pytest"
Cohesion: 0.05
Nodes (99): b64d(), b64e(), build_signed_request(), build_signed_response(), ChannelAuthError, ChannelError, _check_key_matches(), _check_label() (+91 more)

### Community 26 - "verify_member_certificate"
Cohesion: 0.23
Nodes (10): 2. Decisões, Passo 6: cliente da CA (D28 a D30), verify_member_certificate(), verify_service_certificate(), _cn(), _ext(), test_bootstrap_creates_hierarchy(), test_member_cert() (+2 more)

### Community 29 - "tsa/service.py"
Cohesion: 0.16
Nodes (10): TSA própria (token Ed25519 ou RFC 3161), app_from_env(), create_app(), load_from_env(), TimestampAuthority, test_chain_must_start_with_tsa_issuer(), test_constructor_rejects_bad_setup(), test_weak_rsa_key_rejected() (+2 more)

### Community 33 - "test_ca_service.py"
Cohesion: 0.17
Nodes (29): build_request(), _cert(), _claim(), _handle(), _member_csr(), _pem_csr(), _signed(), test_bad_signature_does_not_consume_nonce() (+21 more)

### Community 52 - "open_vault_inner"
Cohesion: 0.26
Nodes (10): ed25519_public_to_raw(), open_vault_inner(), open_vault_outer(), test_arbiter_alone_cannot_open_vault(), test_chain_is_deterministic(), test_coordinator_alone_cannot_read_vault(), test_two_layer_vault_roundtrip(), test_vault_inner_bound_to_pk_E_and_epoch() (+2 more)

### Community 53 - "test_ca_client.py"
Cohesion: 0.06
Nodes (51): fingerprint(), _key_matches(), _spki(), _write_key(), _write_private(), CAClient, _call(), CARequestError (+43 more)

### Community 56 - "demo_channel.py"
Cohesion: 0.10
Nodes (7): check_member(), check_response(), Handler, make_request(), post(), self_signed(), unsigned_error()

### Community 62 - "verify_crl"
Cohesion: 0.14
Nodes (13): crl_contains(), crl_number(), CRLError, verify_crl(), test_crl_from_other_ca_rejected(), test_crl_number_increases_and_stale_rejected(), test_crl_rejected_after_intermediate_expiry(), test_crl_signed_by_impostor_with_same_name_rejected() (+5 more)

### Community 63 - "create_request"
Cohesion: 0.17
Nodes (11): create_request(), _der_uint(), _tlv(), test_tsa_files_work_with_timestamp_authority(), test_non_sha256_request_rejected(), test_openssl_cli_accepts_reply(), test_rejection_response_raises(), test_request_is_valid_rfc3161_for_openssl() (+3 more)

### Community 64 - "generate_csr"
Cohesion: 0.15
Nodes (9): Passo 1: política de chaves (D1, D2), CSRError, generate_csr(), _sign_hash(), validate_csr(), test_csr_with_bad_signature_rejected(), test_member_csr_requires_ed25519(), test_member_serials_unique_and_recorded() (+1 more)

### Community 65 - "call"
Cohesion: 0.09
Nodes (21): call(), encode_message(), _no_duplicates(), parse_request(), ProtocolError, read_message(), _recv_exact(), write_message() (+13 more)

## Ambiguous Edges - Review These
- `Network anonymity layer` → `Gateway (anonymous publish gateway)`  [AMBIGUOUS]
  pergunta.txt · relation: conceptually_related_to

## Knowledge Gaps
- **25 isolated node(s):** `CRL (blocks login certificate only)`, `Federation Arbiter`, `Federation Coordinator`, `Publish/Subscribe Distribution Broker`, `Incident Report JSON Format` (+20 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 344 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **37 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `CertificateAuthority` connect `CertificateAuthority` to `pytest`, `test_ca_service.py`, `test_ca_policy.py`, `test_ca.py`, `ca/service.py`, `test_ca_client.py`, `pytest`, `verify_crl`?**
  _High betweenness centrality (0.072) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `CAError` (e.g. with `CAClient` and `load_root()`) actually correct?**
  _`CAError` has 31 INFERRED edges - model-reasoned connections that need verification._
- **What connects `CRL (blocks login certificate only)`, `Federation Arbiter`, `Federation Coordinator` to the rest of the system?**
  _25 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `pytest` be split into smaller, more focused modules?**
  _Cohesion score 0.11740890688259109 - nodes in this community are weakly interconnected._
- **Why does `Private federation CA` connect `Open Design Questions` to `CertificateAuthority`?**
  _High betweenness centrality (0.043) - this node is a cross-community bridge._
- **Are the 33 inferred relationships involving `ChannelAuthError` (e.g. with `test_certificate_from_other_ca_rejected()` and `test_certificate_swapped_for_another_members()`) actually correct?**
  _`ChannelAuthError` has 33 INFERRED edges - model-reasoned connections that need verification._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `Network anonymity layer` and `Gateway (anonymous publish gateway)`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._