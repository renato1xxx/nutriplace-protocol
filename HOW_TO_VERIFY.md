# Cómo verificar el Protocolo NutriPlace v1.0 (100 % offline)

Requisitos: Python 3.11+ y `cryptography>=42` (opcional `jsonschema>=4.18` para validación de esquemas JSON Schema Draft 2020-12). Sin red, sin credenciales y sin datos reales.

## 1. Verificar el expediente válido, el alterado y la abstención clínica

```bash
PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/01_valid_bundle
PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/02_tampered_bundle
PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/03_degraded_lab_abstention
```

Qué comprueba cada ejecución:
- `examples/01_valid_bundle` → **`PASS` (exit `0`)**: recalcula `canonical_fhir_sha256` del recurso de glucosa (`92.0 mg/dL`), valida la firma clínica `ES256` de `Provenance`, la firma `ES256` del evento clínico, la firma `ES256` del manifiesto de anclaje Merkle y la prueba de inclusión usando únicamente `jwks.json`.
- `examples/02_tampered_bundle` → **`FAIL` (exit `1`)**: es idéntico a `01_valid_bundle` salvo **1 solo dígito** alterado en el valor de glucosa (`92.0` → `93.0`). El verificador detecta de inmediato la ruptura de integridad.
- `examples/03_degraded_lab_abstention` → **`PASS` (exit `0`)**: confirma que ante un escaneo degradado con ferritina ocluida y vitamina D con deriva OCR, el sistema emite `valor: null`, `dataAbsentReason: "unknown"`, `quote_ok: false`, `estado: "requiere_revision"` y **`0` falsos ceros**.

## 2. Ejecutar toda la batería de pruebas offline

```bash
for t in tests/test_*.py; do PYTHONDONTWRITEBYTECODE=1 python3 "$t" || exit 1; done
```

## 3. Verificación directa de enlaces `shlink:/`

Para verificar un paquete completo cifrado con `AES-256-GCM` y enlace `shlink:/` exportado por una bóveda compatible:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 verifier/external_clinic_verifier.py "<shlink>" \
  --jwks jwks.json \
  --proveedor-archivo <directorio-publico> \
  --passcode <codigo>
```
