# Graph Report - DS  (2026-11-30)

## Corpus Check
- 13 files · ~21,163 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: .mermaid 9, (none) 1, .ini 1)

## Summary
- 763 nodes · 1925 edges · 53 communities (28 shown, 25 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 183 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `e5c9dfd2`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- pytest
- CertificateAuthority
- Open Design Questions
- Implementation Plan Architecture
- test_pem_roundtrips_with_and_without_passphrase
- test_ca_online.py
- test_ca.py
- _rsa
- CSRError
- ca.py
- Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1
- verify_crl
- CLAUDE.md
- crypto.py
- verify_token
- Federation Requirements
- hybrid_encrypt
- tsa.py
- service.py
- generate_symmetric_key
- Project Statement
- TSAError
- CAError
- threading
- Authenticity Requirement
- create_request
- epoch_id_for
- fingerprint
- unwrap_from_key_list
- generate_ed25519_keypair

## God Nodes (most connected - your core abstractions)
1. `CAError` - 47 edges
2. `CertificateAuthority` - 29 edges
3. `Plano de implementação em Python (19 nov 2026)` - 29 edges
4. `verify_token()` - 27 edges
5. `_boot()` - 25 edges
6. `generate_csr()` - 24 edges
7. `_rsa()` - 23 edges
8. `TSAError` - 22 edges
9. `CAService` - 22 edges
10. `generate_ed25519_keypair()` - 21 edges

## Surprising Connections (you probably didn't know these)
- `Passo 4: verificação de cadeia (D12, D13, D14)` --references--> `_check_root()`  [INFERRED]
  docs/registo_ca_online.md → src/ca/ca.py
- `Passo 3: arranque idempotente e hierarquia (D4, D5, D10)` --references--> `load_from_env()`  [INFERRED]
  docs/registo_ca_online.md → src/tsa/tsa.py
- `5. Ficheiros alterados` --references--> `verify_token()`  [INFERRED]
  docs/registo_ca_online.md → src/tsa/tsa.py
- `6. Próximos passos` --references--> `CAService`  [INFERRED]
  docs/registo_ca_online.md → src/ca/online.py
- `TSA própria (token Ed25519 ou RFC 3161)` --implements--> `TimestampAuthority`  [INFERRED]
  docs/Plano de implementação em Python-2.pdf → src/tsa/tsa.py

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

## Communities (53 total, 25 thin omitted)

### Community 0 - "pytest"
Cohesion: 0.14
Nodes (24): TimestampAuthority, TokenError, _make_tsa(), _stamp(), test_bad_signature_rejected(), test_chain_must_start_with_tsa_issuer(), test_constructor_rejects_bad_setup(), test_corrupt_serial_fails_closed() (+16 more)

### Community 1 - "CertificateAuthority"
Cohesion: 0.15
Nodes (3): CertificateAuthority, _iso(), _now()

### Community 2 - "Open Design Questions"
Cohesion: 0.06
Nodes (42): Member blacklist at coordinator (new epoch per revocation), Design notes (diagramas/notas.txt), Pseudonyms inspired by Bitcoin wallets (unlinkability), Is report id public? (open question), TSA different entity from CA?, Automatic corroboration updates after viewing report, PK verification in corroboration is incorrect, Accountability (Arbiter identity opening) (+34 more)

### Community 3 - "Implementation Plan Architecture"
Cohesion: 0.06
Nodes (38): Plano de implementação em Python (19 nov 2026), Arbiter (serviço isolado), Ordem de construção (9 passos), CA privada offline (ca.py), Coordinator (FastAPI, PostgreSQL), Regras de corroboração (mesma época, pk_E distinto, sem repetição), Versão V (diretório de membros + K_adm), Fluxo de disputa (+30 more)

### Community 4 - "test_pem_roundtrips_with_and_without_passphrase"
Cohesion: 0.10
Nodes (21): ed25519_private_from_pem(), ed25519_private_to_pem(), ed25519_public_from_pem(), ed25519_public_from_raw(), ed25519_public_to_pem(), ed25519_public_to_raw(), _encryption_for(), generate_ed25519_keypair() (+13 more)

### Community 5 - "test_ca_online.py"
Cohesion: 0.06
Nodes (49): 1. Ponto de partida, 2. Decisões, 3. O que foi feito, passo a passo, 4. Limitações a registar no relatório, 5. Ficheiros alterados, 6. Próximos passos, Passo 2: remover o CLI (D3), Passo 4: verificação de cadeia (D12, D13, D14) (+41 more)

### Community 6 - "test_ca.py"
Cohesion: 0.10
Nodes (32): generate_csr(), _boot(), ca(), _cn(), _ext(), rsa3072(), _snapshot(), _spki() (+24 more)

### Community 7 - "_rsa"
Cohesion: 0.09
Nodes (26): 8. Estado do código, _check_rsa_key(), generate_rsa_keypair(), _kc_label(), _oaep(), rsa_oaep_decrypt(), rsa_oaep_encrypt(), rsa_public_from_der() (+18 more)

### Community 8 - "CSRError"
Cohesion: 0.25
Nodes (4): Passo 1: política de chaves (D1, D2), CSRError, _sign_hash(), validate_csr()

### Community 9 - "ca.py"
Cohesion: 0.08
Nodes (15): CRL (blocks login certificate only), _ca_key_usage(), _check_root(), _check_valid(), _key_matches(), _make_issuing(), _make_root(), _policy() (+7 more)

### Community 10 - "Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1"
Cohesion: 0.17
Nodes (12): Formatos assinados FED-REPORT/CORROB/CRED/POP/DIR/VERDICT-v1, rid = SHA-256(report_id), serialize_key_list(), sign_corroboration(), _sign_envelope(), sign_report(), verify_report(), _envelope() (+4 more)

### Community 11 - "verify_crl"
Cohesion: 0.16
Nodes (13): crl_contains(), crl_number(), CRLError, verify_crl(), test_crl_from_other_ca_rejected(), test_crl_number_increases_and_stale_rejected(), test_crl_rejected_after_intermediate_expiry(), test_crl_signed_by_impostor_with_same_name_rejected() (+5 more)

### Community 12 - "CLAUDE.md"
Cohesion: 0.13
Nodes (14): 10. Notas do professor e como foram tratadas, 11. Limitações a declarar no relatório, 12. Decisões em aberto, 13. Como trabalhar neste repositório, 1. Objetivo e prazos, 2. O que o enunciado fixa, 3. Arquitetura decidida, 4. Parâmetros (+6 more)

### Community 13 - "crypto.py"
Cohesion: 0.08
Nodes (20): _admission_message(), create_credential_message(), create_directory_message(), create_pop_message(), envelope_digest(), _envelope_message(), _kadm_label(), _pack_with_length() (+12 more)

### Community 15 - "verify_token"
Cohesion: 0.16
Nodes (5): TimestampToken, _utcnow(), verify_token(), test_members_verify_without_nonce(), test_stamp_and_verify()

### Community 16 - "Federation Requirements"
Cohesion: 0.17
Nodes (8): Anonymous Corroboration, Dispute Resolution, Federation Arbiter, Federation Coordinator, Anonymous Incident Reporting, Member Enrollment and Revocation, Publish/Subscribe Distribution Broker, Incident Report JSON Format

### Community 17 - "hybrid_encrypt"
Cohesion: 0.11
Nodes (17): build_vault_payload(), hybrid_decrypt(), hybrid_encrypt(), open_vault_inner(), open_vault_outer(), parse_vault_payload(), test_arbiter_alone_cannot_open_vault(), test_coordinator_alone_cannot_read_vault() (+9 more)

### Community 18 - "tsa.py"
Cohesion: 0.16
Nodes (14): Trusted Timestamping Service (TSA), _children(), _DERError, _expect(), _generalized_time(), _oid_to_str(), parse_request(), parse_token() (+6 more)

### Community 19 - "service.py"
Cohesion: 0.23
Nodes (5): Passo 3: arranque idempotente e hierarquia (D4, D5, D10), app_from_env(), create_app(), load_from_env(), test_service()

### Community 20 - "generate_symmetric_key"
Cohesion: 0.12
Nodes (22): aes_gcm_decrypt(), aes_gcm_encrypt(), build_key_list(), compute_admission_hmac(), compute_rid(), generate_symmetric_key(), verify_admission_hmac(), _der() (+14 more)

### Community 21 - "Project Statement"
Cohesion: 0.67
Nodes (3): Project Statement (enunciado), Deliverables (code + 10-page report, Jan 8 2027; discussion Jan 12 2027), Privacy-Preserving Security Incident Sharing Platform

### Community 22 - "TSAError"
Cohesion: 0.18
Nodes (4): _config_text(), openssl_available(), _run_openssl(), TSAError

### Community 23 - "CAError"
Cohesion: 0.11
Nodes (17): _build_sans(), CAError, _member_uri(), to_pkcs12(), to_truststore(), verify_member_certificate(), verify_server_certificate(), _member_csr() (+9 more)

### Community 25 - "threading"
Cohesion: 0.29
Nodes (5): ca(), test_concurrent_stamps_have_unique_serials(), work(), tsa(), tsa_key()

### Community 29 - "create_request"
Cohesion: 0.21
Nodes (9): create_request(), _der_uint(), _tlv(), test_non_sha256_request_rejected(), test_openssl_cli_accepts_reply(), test_rejection_response_raises(), test_request_is_valid_rfc3161_for_openssl(), test_request_nonce_is_random() (+1 more)

### Community 32 - "epoch_id_for"
Cohesion: 0.36
Nodes (5): current_epoch(), epoch_bounds(), epoch_id_for(), test_epoch_boundaries_at_00_and_12_utc(), test_epoch_respects_timezone_and_rejects_naive()

### Community 42 - "unwrap_from_key_list"
Cohesion: 0.29
Nodes (4): parse_key_list(), recipient_key_id(), unwrap_from_key_list(), test_key_list_roundtrip_and_malformed()

### Community 52 - "generate_ed25519_keypair"
Cohesion: 0.16
Nodes (9): create_verdict_message(), sign_directory(), sign_verdict(), verify_directory(), verify_verdict(), test_cross_domain_signature_not_accepted(), test_directory_boundary_not_ambiguous(), test_directory_roundtrip_and_failures() (+1 more)

## Ambiguous Edges - Review These
- `Network anonymity layer` → `Gateway (anonymous publish gateway)`  [AMBIGUOUS]
  pergunta.txt · relation: conceptually_related_to

## Knowledge Gaps
- **25 isolated node(s):** `Federation Arbiter`, `Federation Coordinator`, `Publish/Subscribe Distribution Broker`, `Incident Report JSON Format`, `Automatic corroboration updates after viewing report` (+20 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 256 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **25 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Private federation CA` connect `Open Design Questions` to `ca.py`?**
  _High betweenness centrality (0.057) - this node is a cross-community bridge._
- **Are the 24 inferred relationships involving `CAError` (e.g. with `CAService` and `_validate()`) actually correct?**
  _`CAError` has 24 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Federation Arbiter`, `Federation Coordinator`, `Publish/Subscribe Distribution Broker` to the rest of the system?**
  _25 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `pytest` be split into smaller, more focused modules?**
  _Cohesion score 0.13663663663663664 - nodes in this community are weakly interconnected._
- **Why does `CertificateAuthority` connect `CertificateAuthority` to `pytest`, `fingerprint`, `test_ca_online.py`, `test_ca.py`, `ca.py`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Are the 6 inferred relationships involving `CertificateAuthority` (e.g. with `CAService` and `_boot()`) actually correct?**
  _`CertificateAuthority` has 6 INFERRED edges - model-reasoned connections that need verification._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `Network anonymity layer` and `Gateway (anonymous publish gateway)`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._