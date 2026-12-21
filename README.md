# Protocolo NutriPlace v1.0

> **Especificación Abierta v1.0 · Implementación de Referencia y Sandbox Sintético**
>
> Este repositorio contiene la especificación normativa depurada, los esquemas JSON Schema Draft 2020-12, la implementación de referencia en Python, el verificador externo offline y **tres artefactos 100 % sintéticos** listos para auditar sin red, sin credenciales y sin datos reales.

## Principios del protocolo

1. **Integridad criptográfica (`ES256` + Merkle):** cada recurso clínico lleva huella canónica (`canonical_fhir_sha256`), firma de autoría en `Provenance`, encadenamiento `prev_event_hash → event_hash` y anclaje Merkle multi-shard verificable contra `jwks.json`. Compatible con firmas `high-S` y `low-S` de RFC 7515 y HSM/KMS estándar.
2. **Interoperabilidad HL7 FHIR R4 / IPS / CorePE:** recursos estándar (`Patient`, `Practitioner`, `Composition` IPS `60591-5`, `Observation`, `AllergyIntolerance`, `Condition`, `MedicationStatement`, `NutritionOrder`, `CarePlan`, `Procedure`, `Provenance`, `Consent`, `AuditEvent`) alineados al perfil nacional peruano `HL7.FHIR.PE.COREPE` (v0.1 en desarrollo).
3. **Regla «Sin dato» (`dataAbsentReason`):** cuando una medición no se realizó o un documento está ocluido/ilegible, se emite `null` con `dataAbsentReason` explícito (`not-performed`, `unknown`) — **nunca `0` como sustituto**.
4. **Patrón «modelo propone, script verifica, humano firma»:** la extracción automatizada (p. ej. OCR de laboratorios) vive en cuarentena con evidencia literal (`quote_ok`) y lista de abstenciones (`abstencion[]`); solo asciende al registro clínico firmado tras revisión humana (`ai_review_attestation` + `Provenance` firmado).
5. **Niveles de conformidad (1 a 3):**
   - **Nivel 1 — Registro inmutable:** sellado SHA-256, `DocumentReference` y fecha clínica original intacta.
   - **Nivel 2 — Cuarentena verificable:** normalización LOINC/UCUM con `quote_ok`, `abstencion[]` y regla «Sin dato».
   - **Nivel 3 — Expediente firmado y portable:** `Provenance` firmado, doble ledger WORM, manifiesto Merkle y verificación externa offline (`shlink:/`).

## Verificación rápida (3 líneas, 100 % offline)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/01_valid_bundle
PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/02_tampered_bundle
PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/03_degraded_lab_abstention
```

Resultado esperado:
- `01_valid_bundle`: **`PASS`** (código `0`).
- `02_tampered_bundle`: **`FAIL`** (código `1` — detecta 1 solo dígito alterado en glucosa: `92.0` → `93.0`).
- `03_degraded_lab_abstention`: **`PASS`** (código `0` — valida `valor: null`, `dataAbsentReason: "unknown"`, `quote_ok: false`, `estado: "requiere_revision"` y `0` falsos ceros).

Ver [HOW_TO_VERIFY.md](HOW_TO_VERIFY.md) para correr toda la suite de pruebas offline.

## Estructura del repositorio

```text
SPEC.md                          Especificación normativa v1.0
HOW_TO_VERIFY.md                 Guía de reproducción offline
LICENSE                          Licencia Apache-2.0
schema/                          7 esquemas JSON Schema Draft 2020-12
reference/                       Implementación de referencia (Python, cryptography>=42)
  crypto_core.py                 JSON canónico, SHA-256, Ed25519, ES256 (low-S/high-S), JWKS, Shamir 2-de-3
  fhir_nutrition_builder.py      Constructor FHIR R4 + CorePE + IPS + regla «Sin dato»
  worm_dual_ledger.py            Doble ledger WORM (Registro A clínico + Registro B auditoría)
  merkle_anchor.py               Árbol Merkle multi-shard y pruebas de inclusión
  patient_vault.py               Bóveda cifrada AES-256-GCM y enlaces shlink:/
  sidecar_async.py               Cola acotada y disyuntor fail-closed
  anomaly_detector.py            Detección de anomalías sobre auditoría minimizada
  bulk_migrator.py               Migrador masivo NDJSON / FHIR Bulk
  lab_abstention_rules.py        Normalizador LOINC/UCUM, fuzzy-alias acotado y abstenciones
verifier/
  external_clinic_verifier.py    Verificador externo independiente para shlink:/
  verify_example.py              CLI offline para auditar los 3 artefactos sintéticos
  generate_examples.py           Generador determinista de los ejemplos sintéticos
examples/
  01_valid_bundle/               Bundle FHIR R4 + CorePE sellado con ES256 + Merkle -> PASS
  02_tampered_bundle/            Copia exacta con 1 dígito alterado en glucosa (92.0 -> 93.0) -> FAIL
  03_degraded_lab_abstention/    Escaneo degradado con ferritina ocluida y vitamina D sin cita literal
tests/                           Suite de pruebas 100 % offline
```

## Estado y límites

- Este paquete es una **especificación abierta y sandbox sintético** para revisión por terceros, universidades y clínicas.
- Todas las llaves en `examples/` son **efímeras y sintéticas** (solo se publica la llave pública en `jwks.json`; ninguna llave privada se almacena en el repositorio).
- Ningún dato corresponde a personas, pacientes, profesionales ni entornos reales.

## Licencia

Apache License 2.0 — ver [LICENSE](LICENSE).
