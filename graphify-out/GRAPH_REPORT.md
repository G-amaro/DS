# Graph Report - DS  (2026-12-03)

## Corpus Check
- 18 files · ~30,727 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: .mermaid 9, (none) 1, .ini 1)

## Summary
- 983 nodes · 2613 edges · 69 communities (34 shown, 35 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 264 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `b8586f8c`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- pytest
- CertificateAuthority
- Open Design Questions
- Implementation Plan Architecture
- protocol.py
- test_ca_policy.py
- test_ca.py
- _rsa
- unwrap_from_key_list
- ca/service.py
- Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1
- CLAUDE.md
- crypto.py
- ca.py
- Federation Requirements
- 8. Estado do código
- tsa.py
- CAUnixServer
- generate_symmetric_key
- Project Statement
- TSAError
- test_crypto.py
- test_tsa.py
- parse_request
- tsa/service.py
- sign_directory
- test_ca_service.py
- open_vault_inner
- test_ca_client.py
- serial_to_hex
- verify_crl
- create_request
- generate_csr
- call

## God Nodes (most connected - your core abstractions)
1. `CAError` - 56 edges
2. `CertificateAuthority` - 36 edges
3. `obtain_service_certificate()` - 36 edges
4. `CAPolicy` - 34 edges
5. `ClientError` - 30 edges
6. `generate_csr()` - 29 edges
7. `Plano de implementação em Python (19 nov 2026)` - 29 edges
8. `verify_token()` - 28 edges
9. `_rsa()` - 23 edges
10. `verify_crl()` - 22 edges

## Surprising Connections (you probably didn't know these)
- `Passo 4: verificação de cadeia (D12, D13, D14)` --references--> `_check_root()`  [INFERRED]
  docs/registo_ca.md → src/ca/ca.py
- `Passo 1: política de chaves (D1, D2)` --references--> `CSRError`  [INFERRED]
  docs/registo_ca.md → src/ca/ca.py
- `2. Decisões` --references--> `generate_csr()`  [INFERRED]
  docs/registo_ca.md → src/ca/ca.py
- `Passo 1: política de chaves (D1, D2)` --references--> `validate_csr()`  [INFERRED]
  docs/registo_ca.md → src/ca/ca.py
- `2. Decisões` --references--> `verify_service_certificate()`  [INFERRED]
  docs/registo_ca.md → src/ca/ca.py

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

## Communities (69 total, 35 thin omitted)

### Community 0 - "pytest"
Cohesion: 0.13
Nodes (16): TokenError, _utcnow(), verify_token(), _stamp(), test_bad_signature_rejected(), test_future_token_rejected(), test_intermediate_is_not_a_trust_anchor(), test_max_age() (+8 more)

### Community 1 - "CertificateAuthority"
Cohesion: 0.11
Nodes (10): CertificateAuthority, CSRError, _read_cert(), _read_key(), validate_csr(), _write_cert(), ca(), ca() (+2 more)

### Community 2 - "Open Design Questions"
Cohesion: 0.06
Nodes (42): Member blacklist at coordinator (new epoch per revocation), Design notes (diagramas/notas.txt), Pseudonyms inspired by Bitcoin wallets (unlinkability), Is report id public? (open question), TSA different entity from CA?, Automatic corroboration updates after viewing report, PK verification in corroboration is incorrect, Accountability (Arbiter identity opening) (+34 more)

### Community 3 - "Implementation Plan Architecture"
Cohesion: 0.08
Nodes (31): Plano de implementação em Python (19 nov 2026), Arbiter (serviço isolado), Ordem de construção (9 passos), CA privada offline (ca.py), Coordinator (FastAPI, PostgreSQL), Regras de corroboração (mesma época, pk_E distinto, sem repetição), Versão V (diretório de membros + K_adm), Fluxo de disputa (+23 more)

### Community 4 - "protocol.py"
Cohesion: 0.10
Nodes (12): AuthError, _ec_hash(), _lp(), _no_duplicates(), ProtocolError, read_message(), _recv_exact(), _sign() (+4 more)

### Community 5 - "test_ca_policy.py"
Cohesion: 0.06
Nodes (53): 1. Ponto de partida, 2. Decisões, 3. O que foi feito, passo a passo, 4. Limitações a registar no relatório, 5. Ficheiros alterados, 6. Próximos passos, Passo 1: política de chaves (D1, D2), Passo 2: remover o CLI (D3) (+45 more)

### Community 6 - "test_ca.py"
Cohesion: 0.11
Nodes (29): CAError, _boot(), _member_csr(), _server_cert(), _snapshot(), _spki(), test_bootstrap_is_idempotent(), test_bootstrap_without_root_key() (+21 more)

### Community 7 - "_rsa"
Cohesion: 0.08
Nodes (25): _check_rsa_key(), create_credential_message(), ed25519_private_from_pem(), ed25519_private_to_pem(), ed25519_public_from_pem(), ed25519_public_to_pem(), ed25519_public_to_raw(), _encryption_for() (+17 more)

### Community 8 - "unwrap_from_key_list"
Cohesion: 0.20
Nodes (6): parse_key_list(), recipient_key_id(), rsa_public_to_der(), unwrap_from_key_list(), _der(), test_key_list_roundtrip_and_malformed()

### Community 9 - "ca/service.py"
Cohesion: 0.10
Nodes (10): handle_request(), load_from_env(), main(), _prepare_socket_path(), ReplayGuard, _stop(), test_load_from_env_long_socket_path_creates_nothing(), test_load_from_env_requires_dir_and_passphrase() (+2 more)

### Community 10 - "Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1"
Cohesion: 0.15
Nodes (13): Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1, serialize_key_list(), sign_corroboration(), _sign_envelope(), sign_report(), verify_corroboration(), _verify_envelope(), verify_report() (+5 more)

### Community 12 - "CLAUDE.md"
Cohesion: 0.13
Nodes (14): 10. Notas do professor e como foram tratadas, 11. Limitações a declarar no relatório, 12. Decisões em aberto, 13. Como trabalhar neste repositório, 1. Objetivo e prazos, 2. O que o enunciado fixa, 3. Arquitetura decidida, 4. Parâmetros (+6 more)

### Community 13 - "crypto.py"
Cohesion: 0.08
Nodes (22): _admission_message(), build_vault_payload(), create_directory_message(), create_pop_message(), ed25519_public_from_raw(), envelope_digest(), _envelope_message(), _kadm_label() (+14 more)

### Community 15 - "ca.py"
Cohesion: 0.12
Nodes (13): Certification Authority (trusted service), CRL (blocks login certificate only), _build_sans(), _ca_key_usage(), _check_root(), _check_valid(), _iso(), _key_matches() (+5 more)

### Community 16 - "Federation Requirements"
Cohesion: 0.17
Nodes (8): Anonymous Corroboration, Dispute Resolution, Federation Arbiter, Federation Coordinator, Anonymous Incident Reporting, Member Enrollment and Revocation, Publish/Subscribe Distribution Broker, Incident Report JSON Format

### Community 17 - "8. Estado do código"
Cohesion: 0.14
Nodes (15): 8. Estado do código, current_epoch(), derive_epoch_batch(), derive_epoch_key(), epoch_bounds(), epoch_id_for(), _hkdf32(), test_chain_batch_matches_stepwise_and_returns_next_ck() (+7 more)

### Community 18 - "tsa.py"
Cohesion: 0.13
Nodes (15): Trusted Timestamping Service (TSA), _children(), _DERError, _expect(), _generalized_time(), _oid_to_str(), parse_request(), parse_token() (+7 more)

### Community 19 - "CAUnixServer"
Cohesion: 0.10
Nodes (11): Passo 5b: servidor HTTPS (D16 a D21), substituído pelo passo 5c, Passo 5c: CA local em socket Unix, com pedidos assinados (D22 a D27), CAUnixServer, _Watchdog, server(), short_dir(), test_load_from_env_starts(), test_refuses_regular_file_and_long_path() (+3 more)

### Community 20 - "generate_symmetric_key"
Cohesion: 0.15
Nodes (18): aes_gcm_decrypt(), aes_gcm_encrypt(), build_key_list(), compute_admission_hmac(), compute_rid(), generate_symmetric_key(), verify_admission_hmac(), test_admission_hmac_boundary_not_ambiguous() (+10 more)

### Community 21 - "Project Statement"
Cohesion: 0.67
Nodes (3): Project Statement (enunciado), Deliverables (code + 10-page report, Jan 8 2027; discussion Jan 12 2027), Privacy-Preserving Security Incident Sharing Platform

### Community 22 - "TSAError"
Cohesion: 0.17
Nodes (5): _config_text(), openssl_available(), _run_openssl(), TSAError, test_deleted_serial_fails_closed()

### Community 23 - "test_crypto.py"
Cohesion: 0.10
Nodes (28): generate_rsa_keypair(), hybrid_decrypt(), hybrid_encrypt(), _oaep(), rsa_oaep_decrypt(), rsa_oaep_encrypt(), unwrap_content_key(), unwrap_k_adm() (+20 more)

### Community 25 - "test_tsa.py"
Cohesion: 0.14
Nodes (16): TimestampAuthority, ca(), _make_tsa(), test_chain_must_start_with_tsa_issuer(), test_concurrent_stamps_have_unique_serials(), work(), test_constructor_rejects_bad_setup(), test_corrupt_serial_fails_closed() (+8 more)

### Community 26 - "parse_request"
Cohesion: 0.25
Nodes (7): parse_request(), _pair_read(), test_bad_messages(), test_message_roundtrip(), test_parse_request_rejects(), test_routing_and_params(), test_sign_and_verify_roundtrip()

### Community 29 - "tsa/service.py"
Cohesion: 0.23
Nodes (5): TSA própria (token Ed25519 ou RFC 3161), app_from_env(), create_app(), load_from_env(), test_service()

### Community 31 - "sign_directory"
Cohesion: 0.16
Nodes (9): create_verdict_message(), sign_directory(), sign_verdict(), verify_directory(), verify_verdict(), test_cross_domain_signature_not_accepted(), test_directory_boundary_not_ambiguous(), test_directory_roundtrip_and_failures() (+1 more)

### Community 33 - "test_ca_service.py"
Cohesion: 0.18
Nodes (28): build_request(), _cert(), _claim(), _handle(), _member_csr(), _pem_csr(), _signed(), test_bad_signature_does_not_consume_nonce() (+20 more)

### Community 52 - "open_vault_inner"
Cohesion: 0.24
Nodes (6): open_vault_inner(), open_vault_outer(), parse_vault_payload(), test_arbiter_alone_cannot_open_vault(), test_coordinator_alone_cannot_read_vault(), test_two_layer_vault_roundtrip()

### Community 53 - "test_ca_client.py"
Cohesion: 0.06
Nodes (50): crl_contains(), fingerprint(), _write_key(), _write_private(), CAClient, _call(), CARequestError, _check_chain() (+42 more)

### Community 55 - "serial_to_hex"
Cohesion: 0.25
Nodes (3): serial_to_hex(), answer(), test_member_serials_unique_and_recorded()

### Community 62 - "verify_crl"
Cohesion: 0.23
Nodes (8): crl_number(), CRLError, verify_crl(), test_crl_from_other_ca_rejected(), test_crl_number_increases_and_stale_rejected(), test_crl_rejected_after_intermediate_expiry(), test_empty_crl_is_valid(), test_expired_and_future_crl_rejected()

### Community 63 - "create_request"
Cohesion: 0.17
Nodes (10): create_request(), _der_uint(), _tlv(), test_tsa_files_work_with_timestamp_authority(), test_non_sha256_request_rejected(), test_openssl_cli_accepts_reply(), test_rejection_response_raises(), test_request_is_valid_rfc3161_for_openssl() (+2 more)

### Community 64 - "generate_csr"
Cohesion: 0.12
Nodes (14): generate_csr(), _member_uri(), _sign_hash(), verify_member_certificate(), verify_service_certificate(), _cn(), _ext(), test_bootstrap_creates_hierarchy() (+6 more)

### Community 65 - "call"
Cohesion: 0.16
Nodes (11): call(), encode_message(), write_message(), _Handler, _raw(), test_bad_frame_gets_400(), test_connection_limit(), test_encode_refuses_oversized() (+3 more)

## Ambiguous Edges - Review These
- `Network anonymity layer` → `Gateway (anonymous publish gateway)`  [AMBIGUOUS]
  pergunta.txt · relation: conceptually_related_to

## Knowledge Gaps
- **25 isolated node(s):** `CRL (blocks login certificate only)`, `Federation Arbiter`, `Federation Coordinator`, `Publish/Subscribe Distribution Broker`, `Incident Report JSON Format` (+20 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 316 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **35 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `CertificateAuthority` connect `CertificateAuthority` to `test_ca_service.py`, `test_ca_policy.py`, `test_ca.py`, `ca/service.py`, `ca.py`, `test_ca_client.py`, `serial_to_hex`, `test_tsa.py`, `verify_crl`?**
  _High betweenness centrality (0.050) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `CAError` (e.g. with `CAClient` and `load_root()`) actually correct?**
  _`CAError` has 31 INFERRED edges - model-reasoned connections that need verification._
- **What connects `CRL (blocks login certificate only)`, `Federation Arbiter`, `Federation Coordinator` to the rest of the system?**
  _25 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `pytest` be split into smaller, more focused modules?**
  _Cohesion score 0.13227513227513227 - nodes in this community are weakly interconnected._
- **Why does `Private federation CA` connect `Open Design Questions` to `ca.py`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Are the 10 inferred relationships involving `CertificateAuthority` (e.g. with `CAPolicy` and `load_from_env()`) actually correct?**
  _`CertificateAuthority` has 10 INFERRED edges - model-reasoned connections that need verification._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `Network anonymity layer` and `Gateway (anonymous publish gateway)`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._