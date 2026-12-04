# Graph Report - DS  (2026-12-04)

## Corpus Check
- 27 files · ~39,086 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: .mermaid 9, (none) 1, .ini 1)

## Summary
- 1280 nodes · 3630 edges · 75 communities (39 shown, 36 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 333 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `66ade2ec`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- pytest
- CertificateAuthority
- Open Design Questions
- Implementation Plan Architecture
- ca.py
- test_ca_policy.py
- test_ca.py
- _rsa
- verify_request
- ca/service.py
- Ed25519PublicKey
- CLAUDE.md
- crypto.py
- init_keys
- Federation Requirements
- 8. Estado do código
- tsa.py
- CAUnixServer
- generate_symmetric_key
- Project Statement
- TSAError
- hybrid_encrypt
- pytest
- CoordinatorKeyError
- tsa/service.py
- TimestampToken
- test_ca_service.py
- test_ca_client.py
- test_coordinator_keys.py
- .bootstrap
- demo_channel.py
- verify_crl
- create_request
- CSRError
- protocol.py
- test_ca_service.py
- generate_ed25519_keypair
- test_load_rejects_unencrypted_private_key
- build_vault_payload
- test_coordinator_db.py
- _vault_generation

## God Nodes (most connected - your core abstractions)
1. `CAError` - 57 edges
2. `ChannelAuthError` - 46 edges
3. `_request()` - 41 edges
4. `CertificateAuthority` - 38 edges
5. `obtain_service_certificate()` - 37 edges
6. `CAPolicy` - 36 edges
7. `generate_csr()` - 31 edges
8. `ClientError` - 30 edges
9. `Plano de implementação em Python (19 nov 2026)` - 29 edges
10. `verify_token()` - 28 edges

## Surprising Connections (you probably didn't know these)
- `Passo 5b: servidor HTTPS (D16 a D21), substituído pelo passo 5c` --references--> `_Watchdog`  [INFERRED]
  docs/registo_ca.md → src/ca/service.py
- `TSA própria (token Ed25519 ou RFC 3161)` --implements--> `TimestampAuthority`  [INFERRED]
  docs/Plano de implementação em Python-2.pdf → src/tsa/tsa.py
- `Passo 6: cliente da CA (D28 a D30)` --references--> `TimestampAuthority`  [INFERRED]
  docs/registo_ca.md → src/tsa/tsa.py
- `2. Decisões` --references--> `CAPolicy`  [INFERRED]
  docs/registo_ca.md → src/ca/policy.py
- `2. Decisões` --references--> `PolicyError`  [INFERRED]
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

## Communities (75 total, 36 thin omitted)

### Community 0 - "pytest"
Cohesion: 0.11
Nodes (26): TokenError, _utcnow(), verify_token(), _make_tsa(), _stamp(), test_bad_signature_rejected(), test_concurrent_stamps_have_unique_serials(), work() (+18 more)

### Community 1 - "CertificateAuthority"
Cohesion: 0.12
Nodes (6): CertificateAuthority, _check_valid(), _iso(), _now(), _policy(), answer()

### Community 2 - "Open Design Questions"
Cohesion: 0.06
Nodes (42): Member blacklist at coordinator (new epoch per revocation), Design notes (diagramas/notas.txt), Pseudonyms inspired by Bitcoin wallets (unlinkability), Is report id public? (open question), TSA different entity from CA?, Automatic corroboration updates after viewing report, PK verification in corroboration is incorrect, Accountability (Arbiter identity opening) (+34 more)

### Community 3 - "Implementation Plan Architecture"
Cohesion: 0.08
Nodes (31): Plano de implementação em Python (19 nov 2026), Arbiter (serviço isolado), Ordem de construção (9 passos), CA privada offline (ca.py), Coordinator (FastAPI, PostgreSQL), Regras de corroboração (mesma época, pk_E distinto, sem repetição), Versão V (diretório de membros + K_adm), Fluxo de disputa (+23 more)

### Community 4 - "ca.py"
Cohesion: 0.10
Nodes (9): Certification Authority (trusted service), Passo 4: verificação de cadeia (D12, D13, D14), CRL (blocks login certificate only), _build_sans(), _ca_key_usage(), _check_root(), _make_issuing(), _make_root() (+1 more)

### Community 5 - "test_ca_policy.py"
Cohesion: 0.06
Nodes (53): 1. Ponto de partida, 3. O que foi feito, passo a passo, 4. Limitações a registar no relatório, 5. Ficheiros alterados, 6. Próximos passos, Passo 2: remover o CLI (D3), Passo 3: arranque idempotente e hierarquia (D4, D5, D10), Passo 5a: camada de autorização, sem rede (D7, D8, D15) (+45 more)

### Community 6 - "test_ca.py"
Cohesion: 0.10
Nodes (38): 2. Decisões, CAError, generate_csr(), _member_uri(), verify_member_certificate(), verify_service_certificate(), _boot(), _cn() (+30 more)

### Community 7 - "_rsa"
Cohesion: 0.07
Nodes (31): _check_rsa_key(), ed25519_private_from_pem(), ed25519_private_to_pem(), _encryption_for(), generate_rsa_keypair(), _kadm_label(), _oaep(), _password_bytes() (+23 more)

### Community 8 - "verify_request"
Cohesion: 0.23
Nodes (8): parse_request(), verify_request(), test_parse_request_rejects(), test_routing_and_params(), test_sign_and_verify_roundtrip(), test_signature_with_other_key_fails(), test_tampered_request_fails(), test_verify_request_rejects_bad_certificate_and_base64()

### Community 9 - "ca/service.py"
Cohesion: 0.14
Nodes (7): load_from_env(), main(), _prepare_socket_path(), _stop(), test_load_from_env_long_socket_path_creates_nothing(), test_load_from_env_requires_dir_and_passphrase(), test_load_from_env_without_table_creates_nothing()

### Community 10 - "Ed25519PublicKey"
Cohesion: 0.16
Nodes (9): ed25519_public_from_pem(), ed25519_public_from_raw(), ed25519_public_to_pem(), sign_directory(), verify_directory(), export_public_keys(), test_exported_signing_key_verifies_credentials(), test_directory_boundary_not_ambiguous() (+1 more)

### Community 12 - "CLAUDE.md"
Cohesion: 0.13
Nodes (14): 10. Notas do professor e como foram tratadas, 11. Limitações a declarar no relatório, 12. Decisões em aberto, 13. Como trabalhar neste repositório, 1. Objetivo e prazos, 2. O que o enunciado fixa, 3. Arquitetura decidida, 4. Parâmetros (+6 more)

### Community 13 - "crypto.py"
Cohesion: 0.09
Nodes (20): _admission_message(), create_credential_message(), create_directory_message(), create_pop_message(), envelope_digest(), _envelope_message(), _kc_label(), _pack_with_length() (+12 more)

### Community 15 - "init_keys"
Cohesion: 0.15
Nodes (12): init_keys(), _write_new_private(), _mode(), _snapshot(), test_init_creates_three_encrypted_keys(), test_init_is_idempotent(), test_init_key_types(), test_init_partial_state_rejected_without_changes() (+4 more)

### Community 16 - "Federation Requirements"
Cohesion: 0.17
Nodes (8): Anonymous Corroboration, Dispute Resolution, Federation Arbiter, Federation Coordinator, Anonymous Incident Reporting, Member Enrollment and Revocation, Publish/Subscribe Distribution Broker, Incident Report JSON Format

### Community 17 - "8. Estado do código"
Cohesion: 0.10
Nodes (25): 8. Estado do código, current_epoch(), derive_epoch_batch(), derive_epoch_key(), ed25519_public_to_raw(), epoch_bounds(), epoch_id_for(), _hkdf32() (+17 more)

### Community 18 - "tsa.py"
Cohesion: 0.16
Nodes (14): Trusted Timestamping Service (TSA), _children(), _DERError, _expect(), _generalized_time(), _oid_to_str(), parse_request(), parse_token() (+6 more)

### Community 19 - "CAUnixServer"
Cohesion: 0.14
Nodes (9): Passo 5b: servidor HTTPS (D16 a D21), substituído pelo passo 5c, Passo 5c: CA local em socket Unix, com pedidos assinados (D22 a D27), CAUnixServer, _Watchdog, test_load_from_env_starts(), test_refuses_regular_file_and_long_path(), test_refuses_when_another_ca_listens(), test_server_close_removes_socket() (+1 more)

### Community 20 - "generate_symmetric_key"
Cohesion: 0.09
Nodes (27): aes_gcm_decrypt(), aes_gcm_encrypt(), build_key_list(), compute_admission_hmac(), compute_rid(), generate_symmetric_key(), parse_key_list(), recipient_key_id() (+19 more)

### Community 21 - "Project Statement"
Cohesion: 0.67
Nodes (3): Project Statement (enunciado), Deliverables (code + 10-page report, Jan 8 2027; discussion Jan 12 2027), Privacy-Preserving Security Incident Sharing Platform

### Community 22 - "TSAError"
Cohesion: 0.14
Nodes (10): _config_text(), openssl_available(), _run_openssl(), TimestampAuthority, TSAError, test_tsa_files_work_with_timestamp_authority(), test_chain_must_start_with_tsa_issuer(), test_constructor_rejects_bad_setup() (+2 more)

### Community 23 - "hybrid_encrypt"
Cohesion: 0.36
Nodes (6): hybrid_decrypt(), hybrid_encrypt(), test_hybrid_bound_to_label_and_associated_data(), test_hybrid_requires_label_and_associated_data(), test_hybrid_roundtrip_large_payload(), test_hybrid_tampered_and_truncated_fail()

### Community 25 - "pytest"
Cohesion: 0.05
Nodes (101): Handler, make_request(), b64d(), b64e(), build_signed_request(), build_signed_response(), ChannelAuthError, ChannelError (+93 more)

### Community 26 - "CoordinatorKeyError"
Cohesion: 0.17
Nodes (14): CoordinatorKeyError, load_keys(), _read_private(), _read_public(), test_load_does_not_create_own_keys(), test_load_missing_out_of_band_key_names_the_file(), test_load_rejects_bad_out_of_band_key(), test_load_rejects_bad_vault_name() (+6 more)

### Community 29 - "tsa/service.py"
Cohesion: 0.25
Nodes (4): app_from_env(), create_app(), load_from_env(), test_service()

### Community 33 - "test_ca_service.py"
Cohesion: 0.14
Nodes (26): build_request(), handle_request(), ReplayGuard, _cert(), _claim(), _handle(), _member_csr(), _pem_csr() (+18 more)

### Community 52 - "test_ca_client.py"
Cohesion: 0.06
Nodes (52): _key_matches(), _read_cert(), _read_key(), _spki(), _write_key(), _write_private(), CAClient, _call() (+44 more)

### Community 53 - "test_coordinator_keys.py"
Cohesion: 0.18
Nodes (12): folder(), loaded(), _pem_public(), _spki(), test_all_keys_are_distinct(), test_export_public_keys_contents(), test_init_ignores_other_files_in_folder(), test_init_keys_are_distinct() (+4 more)

### Community 55 - ".bootstrap"
Cohesion: 0.14
Nodes (11): _write_cert(), ca(), rsa3072(), ca(), other_ca(), transport(), ca(), oob_keys() (+3 more)

### Community 56 - "demo_channel.py"
Cohesion: 0.10
Nodes (5): check_member(), check_response(), post(), self_signed(), CoordinatorKeys

### Community 62 - "verify_crl"
Cohesion: 0.15
Nodes (14): crl_contains(), crl_number(), CRLError, verify_crl(), test_crl_from_other_ca_rejected(), test_crl_number_increases_and_stale_rejected(), test_crl_rejected_after_intermediate_expiry(), test_crl_signed_by_impostor_with_same_name_rejected() (+6 more)

### Community 63 - "create_request"
Cohesion: 0.21
Nodes (9): create_request(), _der_uint(), _tlv(), test_non_sha256_request_rejected(), test_openssl_cli_accepts_reply(), test_rejection_response_raises(), test_request_is_valid_rfc3161_for_openssl(), test_request_nonce_is_random() (+1 more)

### Community 64 - "CSRError"
Cohesion: 0.25
Nodes (5): Passo 1: política de chaves (D1, D2), CSRError, validate_csr(), test_member_csr_requires_ed25519(), test_server_csr_key_policy()

### Community 65 - "protocol.py"
Cohesion: 0.13
Nodes (13): AuthError, _ec_hash(), _lp(), _no_duplicates(), ProtocolError, read_message(), _recv_exact(), _sign() (+5 more)

### Community 69 - "test_ca_service.py"
Cohesion: 0.13
Nodes (18): call(), encode_message(), ca(), _pair_read(), _raw(), server(), short_dir(), svc() (+10 more)

### Community 70 - "generate_ed25519_keypair"
Cohesion: 0.09
Nodes (22): Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1, rid = SHA-256(report_id), create_verdict_message(), generate_ed25519_keypair(), serialize_key_list(), sign_corroboration(), sign_credential(), _sign_envelope() (+14 more)

### Community 71 - "test_load_rejects_unencrypted_private_key"
Cohesion: 0.40
Nodes (3): _pem_private(), test_load_rejects_unencrypted_private_key(), test_load_rejects_wrong_key_type()

### Community 72 - "build_vault_payload"
Cohesion: 0.25
Nodes (5): build_vault_payload(), parse_vault_payload(), test_vault_inner_rejects_mismatched_content(), test_vault_payload_roundtrip(), test_vault_payload_truncated_fails()

### Community 73 - "test_coordinator_db.py"
Cohesion: 0.06
Nodes (43): connect(), create_schema(), hash_enrollment_code(), add_code(), add_epoch(), add_member(), column_types(), columns() (+35 more)

## Ambiguous Edges - Review These
- `Network anonymity layer` → `Gateway (anonymous publish gateway)`  [AMBIGUOUS]
  pergunta.txt · relation: conceptually_related_to

## Knowledge Gaps
- **25 isolated node(s):** `Federation Arbiter`, `Federation Coordinator`, `Publish/Subscribe Distribution Broker`, `Incident Report JSON Format`, `Automatic corroboration updates after viewing report` (+20 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 384 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **36 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `CAError` connect `test_ca.py` to `CSRError`, `CertificateAuthority`, `ca.py`, `test_ca_policy.py`, `test_ca_service.py`, `ca/service.py`, `CAUnixServer`, `test_ca_client.py`, `.bootstrap`, `verify_crl`?**
  _High betweenness centrality (0.042) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `CAError` (e.g. with `CAClient` and `load_root()`) actually correct?**
  _`CAError` has 31 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Federation Arbiter`, `Federation Coordinator`, `Publish/Subscribe Distribution Broker` to the rest of the system?**
  _25 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `pytest` be split into smaller, more focused modules?**
  _Cohesion score 0.10975609756097561 - nodes in this community are weakly interconnected._
- **Why does `CertificateAuthority` connect `CertificateAuthority` to `pytest`, `test_ca_service.py`, `ca.py`, `test_ca_policy.py`, `test_ca.py`, `test_ca_service.py`, `ca/service.py`, `test_ca_client.py`, `test_coordinator_keys.py`, `.bootstrap`, `pytest`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Are the 33 inferred relationships involving `ChannelAuthError` (e.g. with `test_certificate_from_other_ca_rejected()` and `test_certificate_swapped_for_another_members()`) actually correct?**
  _`ChannelAuthError` has 33 INFERRED edges - model-reasoned connections that need verification._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `Network anonymity layer` and `Gateway (anonymous publish gateway)`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._