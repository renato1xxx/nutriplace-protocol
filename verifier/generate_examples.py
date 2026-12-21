"""Generador determinista de los 3 artefactos sintéticos de examples/.

Todas las llaves criptográficas se generan de forma efímera en memoria
(nunca se guarda ninguna llave privada en disco). Todos los datos son
100 % sintéticos.
"""

from __future__ import annotations

import base64
import copy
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

TS = "2026-12-21T15:00:00Z"
ISSUER = "urn:nutriplace:protocol:v1:sandbox"
CLINICIAN_KID = "sandbox-clinician-es256-01"
PLATFORM_KID = "sandbox-platform-es256-01"
ANCHOR_UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
EVENT_A_UUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
EVENT_B_UUID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
PATIENT_PSEUDONYM = cc.sha256_hex(b"synthetic-patient-sandbox-001")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _escribir_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def main() -> None:
    # Llaves sintéticas efímeras (solo en memoria; jamás se persisten las privadas).
    clinician_priv = ec.generate_private_key(ec.SECP256R1())
    clinician_pub = clinician_priv.public_key()
    platform_priv = ec.generate_private_key(ec.SECP256R1())
    platform_pub = platform_priv.public_key()

    paciente = fnb.construir_patient(
        id_recurso="pac-sint-001",
        fecha=TS,
        nombre_familia="Ejemplo",
        nombres=["Paciente"],
        genero="female",
        fecha_nacimiento="1992-05-14",
        documento_sintetico="00000001",
    )
    profesional = fnb.construir_practitioner(
        id_recurso="prof-sint-001",
        fecha=TS,
        colegiatura_sintetica="CNP-000001",
        nombre_familia="Ejemplo",
        nombres=["Profesional"],
        genero="female",
    )
    obs_glucosa = fnb.construir_observation(
        "glucosa",
        paciente["id"],
        valor=92.0,
        unidad="mg/dL",
        codigo_unidad="mg/dL",
        profesional_id=profesional["id"],
        fecha=TS,
        resource_id="obs-glucosa-sint-001",
    )
    obs_ldl_ausente = fnb.construir_observacion_sin_dato(
        "colesterol_ldl",
        paciente["id"],
        motivo="not-performed",
        texto_ausencia="Medición no realizada en esta visita",
        profesional_id=profesional["id"],
        fecha=TS,
        resource_id="obs-ldl-sint-001",
    )
    prov_glucosa = fnb.construir_provenance(
        [obs_glucosa],
        profesional["id"],
        fecha=TS,
        resource_id="prov-glucosa-sint-001",
        llave_privada=clinician_priv,
    )
    prov_glucosa["signature"][0]["who"] = {"reference": f"Practitioner/{profesional['id']}"}
    prov_glucosa["signature"][0]["type"] = [
        {"system": "urn:iso-astm:E1762-95:2013", "code": "1.2.840.10065.1.12.1.1"}
    ]
    prov_glucosa["extension"].append(
        {"url": "urn:nutriplace:protocol:v1:key-id", "valueString": CLINICIAN_KID}
    )

    bundle = fnb.construir_bundle_ips(
        paciente,
        profesional,
        [obs_glucosa, obs_ldl_ausente],
        fecha=TS,
        procedencias=[prov_glucosa],
        bundle_id="bundle-ips-sandbox-001",
        incluir_procedencia=False,
    )

    # Evento de Registro A (clínico) firmado con ES256 sobre el recurso glucosa canónico.
    canonical_glucosa_sha = cc.sha256_hex(fnb.json_canonico_recurso(obs_glucosa))
    event_a = {
        "seq": 1,
        "event_id": EVENT_A_UUID,
        "timestamp_utc": TS,
        "patient_pseudonym_hash": PATIENT_PSEUDONYM,
        "domain": "nutrition",
        "operation": "create",
        "supersedes_event_id": None,
        "change_reason": None,
        "source_record_sha256": None,
        "fhir_resource_type": "Observation",
        "fhir_profile": obs_glucosa.get("meta", {}).get("profile", [None])[0],
        "payload_sha256": canonical_glucosa_sha,
        "canonical_fhir_sha256": canonical_glucosa_sha,
        "encrypted_payload_ref": "sandbox://synthetic/envelopes/0001.enc",
        "clinical_rule_ref": None,
        "ai_review_attestation": {
            "ai_assisted": False,
            "reviewed_by_human": True,
            "review_method": "direct_clinician_entry",
            "reviewed_at_utc": TS,
        },
        "prev_event_hash": "0" * 64,
        "alg_version": cc.ALG_ES256_V1,
    }
    sig_event_a = cc.es256_sign(clinician_priv, cc.canonical_json(event_a))
    event_a["clinician_signature"] = {
        "key_id": CLINICIAN_KID,
        "algorithm": "ES256",
        "signed_at_utc": TS,
        "signature": _b64url(sig_event_a),
    }
    event_a["event_hash"] = cc.sha256_hex(cc.canonical_json(event_a))

    # Evento de Registro B (auditoría minimizada) incluido en manifiesto Merkle multi-shard.
    audit_event = {
        "seq": 1,
        "event_id": EVENT_B_UUID,
        "timestamp_utc": TS,
        "actor_hash": cc.sha256_hex(b"synthetic-clinician-actor-001"),
        "actor_role": "clinician",
        "institution_id": "clinica-sintetica-001",
        "patient_hash_salted": cc.sha256_hex(b"salted-" + PATIENT_PSEUDONYM.encode("utf-8")),
        "consent_hash": cc.sha256_hex(b"synthetic-consent-001"),
        "purpose_of_use": "TREAT",
        "access_channel": "external_shlink",
        "scope_accessed": ["nutrition"],
        "outcome": "allow",
        "prev_event_hash": "0" * 64,
        "alg_version": cc.ALG_ES256_V1,
    }
    audit_event["event_hash"] = cc.sha256_hex(cc.canonical_json(audit_event))

    merkle_manifest = ma.crear_manifiesto_anclaje(
        [audit_event],
        platform_priv,
        clave_publica=platform_pub,
        alg_version=cc.ALG_ES256_V1,
        anchor_id=ANCHOR_UUID,
        creado_en_utc=TS,
        platform_key_id=PLATFORM_KID,
    )
    merkle_proof = ma.construir_prueba_inclusion([audit_event], 0)

    jwks = cc.export_jwks(
        [
            {"clave": clinician_pub, "kid": CLINICIAN_KID},
            {"clave": platform_pub, "kid": PLATFORM_KID},
        ],
        issuer=ISSUER,
    )

    dir_valid = RAIZ / "examples" / "01_valid_bundle"
    _escribir_json(dir_valid / "fhir_bundle.json", bundle)
    _escribir_json(dir_valid / "clinical_event.json", event_a)
    _escribir_json(dir_valid / "audit_event.json", audit_event)
    _escribir_json(dir_valid / "merkle_manifest.json", merkle_manifest)
    _escribir_json(dir_valid / "merkle_proof.json", {"index": 0, "proof": merkle_proof})
    _escribir_json(dir_valid / "jwks.json", jwks)

    # 02_tampered_bundle: copia EXACTA con 1 solo dígito alterado en glucosa (92.0 -> 93.0).
    dir_tampered = RAIZ / "examples" / "02_tampered_bundle"
    tampered_bundle = copy.deepcopy(bundle)
    alterado = False
    for entry in tampered_bundle["entry"]:
        res = entry.get("resource", {})
        if res.get("resourceType") == "Observation" and res.get("id") == "obs-glucosa-sint-001":
            assert res["valueQuantity"]["value"] == 92.0
            res["valueQuantity"]["value"] = 93.0
            alterado = True
    assert alterado, "No se encontró observación de glucosa para alterar"

    _escribir_json(dir_tampered / "fhir_bundle.json", tampered_bundle)
    _escribir_json(dir_tampered / "clinical_event.json", event_a)
    _escribir_json(dir_tampered / "audit_event.json", audit_event)
    _escribir_json(dir_tampered / "merkle_manifest.json", merkle_manifest)
    _escribir_json(dir_tampered / "merkle_proof.json", {"index": 0, "proof": merkle_proof})
    _escribir_json(dir_tampered / "jwks.json", jwks)

    # 03_degraded_lab_abstention: escaneo degradado con ferritina ocluida y vitamina D sin cita literal.
    dir_lab = RAIZ / "examples" / "03_degraded_lab_abstention"
    degraded_lab = {
        "schema_version": "1.0",
        "tipo_artefacto": "lab_extraction_quarantine",
        "documento_sintetico": "scan_05_degradado_sintetico.pdf",
        "documento_sha256": cc.sha256_hex(b"scan_05_degradado_sintetico"),
        "fecha_toma_muestra": "2026-12-18",
        "fecha_emision": "2026-12-19",
        "fallback_multimodal_activado": True,
        "estado": "requiere_revision",
        "biomarcadores": [
            {
                "clave": "glucosa",
                "nombre": "Glucosa en ayunas",
                "loinc": "2345-7",
                "ucum": "mg/dL",
                "valor": 92.0,
                "valor_crudo": "92",
                "unidad_cruda": "mg/dL",
                "operador": "=",
                "dataAbsentReason": None,
                "alias_exacto": True,
                "quote_ok": True,
                "p_confianza": 0.96,
                "page": 1,
                "bbox": [48, 210, 412, 232],
                "requiere_revision": False,
            },
            {
                "clave": "ferritina",
                "nombre": "Ferritina sérica",
                "loinc": "2276-4",
                "ucum": "ng/mL",
                "valor": None,
                "valor_crudo": None,
                "unidad_cruda": "ng/mL",
                "operador": None,
                "dataAbsentReason": "unknown",
                "alias_exacto": True,
                "quote_ok": False,
                "p_confianza": 0.0,
                "page": 1,
                "bbox": [48, 286, 412, 308],
                "motivo_abstencion": "region_ocluida_en_escaneo",
                "requiere_revision": True,
            },
            {
                "clave": "vitamina_d",
                "nombre": "Vitamina D (25-OH)",
                "loinc": "1989-3",
                "ucum": "ng/mL",
                "valor": 29.4,
                "valor_crudo": "29.4",
                "unidad_cruda": "ng/mL",
                "operador": "=",
                "dataAbsentReason": None,
                "alias_exacto": False,
                "quote_ok": False,
                "p_confianza": 0.42,
                "page": 1,
                "bbox": [48, 320, 412, 342],
                "motivo_revision": "cita_literal_no_verificada_en_ocr",
                "requiere_revision": True,
            },
        ],
        "abstencion": [
            {
                "clave": "ferritina",
                "motivo": "region_ocluida_en_escaneo",
                "dataAbsentReason": "unknown",
                "politica": "sin_dato_nunca_cero",
            }
        ],
        "politica_aplicada": "modelo_propone_script_verifica_humano_firma",
        "falsos_ceros": 0,
    }
    _escribir_json(dir_lab / "extraction_result.json", degraded_lab)
    print("EXAMPLES_GENERATED_OK")


if __name__ == "__main__":
    main()
