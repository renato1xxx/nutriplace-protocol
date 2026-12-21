#!/usr/bin/env python3
"""Verificador CLI offline para los 3 artefactos sintéticos de examples/.

Uso:
    PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/01_valid_bundle
    PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/02_tampered_bundle
    PYTHONDONTWRITEBYTECODE=1 python3 verifier/verify_example.py examples/03_degraded_lab_abstention

Devuelve exit 0 (PASS) o exit 1 (FAIL). Sin red ni credenciales.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))

import crypto_core as cc
import fhir_nutrition_builder as fnb
import merkle_anchor as ma


def _b64url_decode(texto: str) -> bytes:
    return base64.urlsafe_b64decode((texto + "=" * (-len(texto) % 4)).encode("ascii"))


def _cargar_p256_por_kid(jwks: dict, kid: str):
    for jwk in jwks.get("keys", []):
        if jwk.get("kid") == kid and jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
            x = int.from_bytes(_b64url_decode(jwk["x"]), "big")
            y = int.from_bytes(_b64url_decode(jwk["y"]), "big")
            return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raise ValueError(f"kid no encontrado en jwks.json: {kid}")


def verificar_bundle_dir(carpeta: Path) -> tuple[bool, str]:
    bundle = json.loads((carpeta / "fhir_bundle.json").read_text(encoding="utf-8"))
    event_a = json.loads((carpeta / "clinical_event.json").read_text(encoding="utf-8"))
    audit_event = json.loads((carpeta / "audit_event.json").read_text(encoding="utf-8"))
    manifest = json.loads((carpeta / "merkle_manifest.json").read_text(encoding="utf-8"))
    proof_doc = json.loads((carpeta / "merkle_proof.json").read_text(encoding="utf-8"))
    jwks = json.loads((carpeta / "jwks.json").read_text(encoding="utf-8"))

    # 1. Localizar observación de glucosa y su Provenance firmado.
    obs_glucosa = None
    prov_glucosa = None
    for entry in bundle.get("entry", []):
        res = entry.get("resource", {})
        if res.get("resourceType") == "Observation" and res.get("id") == "obs-glucosa-sint-001":
            obs_glucosa = res
        elif res.get("resourceType") == "Provenance" and res.get("id") == "prov-glucosa-sint-001":
            prov_glucosa = res
    if obs_glucosa is None or prov_glucosa is None:
        return False, "faltan Observation de glucosa o Provenance en fhir_bundle.json"

    # 2. Verificar canonical_fhir_sha256 del recurso glucosa contra Provenance y evento clínico.
    canon_bytes = fnb.json_canonico_recurso(obs_glucosa)
    canon_sha = cc.sha256_hex(canon_bytes)
    ext_sha = next(
        (e.get("valueString") for e in prov_glucosa.get("extension", []) if e.get("url") == "urn:nutriplace:protocol:v1:canonical-fhir-sha256"),
        None,
    )
    if ext_sha != canon_sha:
        return False, f"hash canónico alterado en glucosa: esperado={ext_sha}, calculado={canon_sha}"
    if event_a.get("canonical_fhir_sha256") != canon_sha:
        return False, "hash canónico de glucosa no coincide con clinical_event.json"

    # 3. Verificar firma ES256 del Provenance (compatible con low-S y high-S).
    clin_kid = next(
        (e.get("valueString") for e in prov_glucosa.get("extension", []) if e.get("url") == "urn:nutriplace:protocol:v1:key-id"),
        None,
    )
    clin_pub = _cargar_p256_por_kid(jwks, clin_kid)
    sig_prov_raw = base64.b64decode(prov_glucosa["signature"][0]["data"])
    if not cc.es256_verify(clin_pub, sig_prov_raw, canon_bytes):
        return False, "firma ES256 de Provenance inválida"

    # 4. Verificar hash encadenado y firma ES256 del evento clínico (Registro A).
    sin_hash = {k: v for k, v in event_a.items() if k != "event_hash"}
    if cc.sha256_hex(cc.canonical_json(sin_hash)) != event_a.get("event_hash"):
        return False, "event_hash del evento clínico inválido"
    sin_firma = {k: v for k, v in event_a.items() if k not in ("event_hash", "clinician_signature")}
    sig_evt_raw = _b64url_decode(event_a["clinician_signature"]["signature"])
    if not cc.es256_verify(clin_pub, sig_evt_raw, cc.canonical_json(sin_firma)):
        return False, "firma ES256 del evento clínico inválida"

    # 5. Verificar manifiesto Merkle (Registro B) y prueba de inclusión contra jwks.json.
    plat_pub = _cargar_p256_por_kid(jwks, manifest["platform_key_id"])
    if not ma.verificar_manifiesto_anclaje(manifest, plat_pub):
        return False, "firma ES256 del manifiesto Merkle inválida"
    if not ma.verificar_inclusion_en_manifiesto(audit_event, proof_doc["index"], proof_doc["proof"], manifest):
        return False, "prueba de inclusión Merkle inválida"

    return True, f"bundle FHIR R4 + Provenance ES256 + evento clínico + anclaje Merkle verificados (glucosa={obs_glucosa['valueQuantity']['value']} mg/dL)"


def verificar_abstencion_dir(carpeta: Path) -> tuple[bool, str]:
    doc = json.loads((carpeta / "extraction_result.json").read_text(encoding="utf-8"))
    if doc.get("estado") != "requiere_revision":
        return False, f"estado esperado requiere_revision, obtenido {doc.get('estado')}"
    if doc.get("falsos_ceros") != 0:
        return False, "falsos_ceros debe ser 0"
    bms = {b["clave"]: b for b in doc.get("biomarcadores", [])}
    ferr = bms.get("ferritina")
    if not ferr or ferr.get("valor") is not None or ferr.get("dataAbsentReason") != "unknown" or ferr.get("quote_ok") is not False:
        return False, "ferritina ocluida no cumple regla «Sin dato» (valor=null, dataAbsentReason=unknown, quote_ok=false)"
    vitd = bms.get("vitamina_d")
    if not vitd or vitd.get("quote_ok") is not False or vitd.get("requiere_revision") is not True:
        return False, "vitamina_d sin cita literal debe quedar con quote_ok=false y requiere_revision=true"
    if not doc.get("abstencion"):
        return False, "abstencion[] no debe estar vacío"
    return True, "cuarentena verificada: ferritina=null (dataAbsentReason=unknown), vitamina_d quote_ok=false, estado=requiere_revision, 0 falsos ceros"


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: python3 verifier/verify_example.py <carpeta-ejemplo>", file=sys.stderr)
        return 2
    carpeta = Path(sys.argv[1])
    if (carpeta / "fhir_bundle.json").exists():
        ok, msg = verificar_bundle_dir(carpeta)
    elif (carpeta / "extraction_result.json").exists():
        ok, msg = verificar_abstencion_dir(carpeta)
    else:
        print(f"FAIL | {carpeta}: estructura de ejemplo no reconocida")
        return 1
    etiqueta = "PASS" if ok else "FAIL"
    print(f"{etiqueta} | {carpeta.name} | {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
