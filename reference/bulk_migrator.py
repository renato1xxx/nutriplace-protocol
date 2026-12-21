"""Migrador masivo histórico del Protocolo NutriPlace v1.0.

Lee en flujo, línea a línea, lotes NDJSON y FHIR Bulk Data procedentes de
motores legados (`oracle`, `sqlserver`, `informix`, `postgres`,
`his_proprietary`, `pdf_archive`, `fhir_bulk`) y los normaliza en tres
niveles de conformidad:

- Nivel 1: `DocumentReference` legado o PDF convertido a `DocumentReference`.
- Nivel 2: `Bundle` IPS de tipo `document`; toda `Observation` lleva
  exactamente `valueQuantity` o `dataAbsentReason` y nunca cero como ausencia.
- Nivel 3: códigos LOINC, UCUM y CIE-10 más `clinical_rule_ref` obligatorio.

Cada registro se valida por completo antes de tocar el Registro A. Los
registros corruptos se aíslan en una zona de cuarentena en disco y nunca se
encadenan. La idempotencia se garantiza por `source_record_sha256`: el evento
sellado conserva esa huella en el carril clínico del registro, que rechaza
una segunda inserción con la misma huella aunque provenga de otra instancia
del migrador o de otro directorio de trabajo.

El sellado usa la operación `historical_import` del Registro A, con
`supersedes_event_id: null` y `change_reason` descriptivo. El instante del
evento es el de sellado; la fecha clínica original se conserva dentro del
recurso FHIR normalizado (`DocumentReference.date`, `Bundle.timestamp`,
`Observation.effectiveDateTime`, `Condition.recordedDate`).
"""

import base64
import copy
import json
import math
import os
import re
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import crypto_core as cc
import fhir_nutrition_builder as fb
import worm_dual_ledger as wdl
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MOTORES = (
    "oracle",
    "sqlserver",
    "informix",
    "postgres",
    "his_proprietary",
    "pdf_archive",
    "fhir_bulk",
)
FORMATOS = ("ndjson", "fhir_bulk")
NIVELES = (1, 2, 3)
DOMINIOS = (
    "nutrition",
    "general_medicine",
    "laboratory",
    "mental_health",
    "other",
)
DOMINIO_PSEUDONIMO_REGISTRO_A = "registro-a-paciente"

PATRON_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
PATRON_HEX64 = re.compile(r"^[0-9a-f]{64}$")
PATRON_UTC = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)
PATRON_FECHA = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
PATRON_URI_ESQUEMA = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s]+$")
PATRON_RECURSO = re.compile(r"^[A-Z][A-Za-z]+$")

CAMPOS_REGISTRO = (
    "record_version",
    "import_id",
    "operation",
    "source_engine",
    "source_format",
    "source_record_id",
    "source_record_sha256",
    "conformity_level",
    "patient_pseudonym_hash",
    "domain",
    "clinical_date_utc",
    "fhir_resource_type",
    "fhir_profile",
    "fhir_resource",
    "canonical_fhir_sha256",
    "clinical_rule_ref",
    "data_absent_reason_used",
    "terminology",
    "normalized_at_utc",
)


class RegistroCorrupto(ValueError):
    """Registro de importación corrupto o no normalizable."""


def _es_entero(valor):
    return isinstance(valor, int) and not isinstance(valor, bool)


def _cargar_publica(material):
    if isinstance(material, (str, bytes, bytearray, Path)):
        return cc.load_public_key(material)
    return material


def _normalizar_fecha_utc(valor):
    if not isinstance(valor, str):
        raise RegistroCorrupto("la fecha clínica debe ser texto ISO 8601 UTC")
    texto = valor.strip()
    if PATRON_FECHA.fullmatch(texto):
        texto = texto + "T00:00:00Z"
    try:
        cc.parse_utc(texto)
    except ValueError as exc:
        raise RegistroCorrupto("fecha clínica inválida: %s" % exc) from exc
    return texto


def _fecha_en_recurso(obj):
    """Busca una fecha clínica explícita dentro de un recurso FHIR."""
    if not isinstance(obj, dict):
        return None
    claves_directas = (
        "clinical_date_utc",
        "fecha_clinica_utc",
        "effectiveDateTime",
        "recordedDate",
        "timestamp",
        "date",
        "authoredOn",
        "issued",
    )
    for clave in claves_directas:
        valor = obj.get(clave)
        if isinstance(valor, str) and valor.strip():
            return valor
    for clave in ("effectivePeriod", "period"):
        periodo = obj.get(clave)
        if isinstance(periodo, dict) and isinstance(periodo.get("start"), str):
            return periodo["start"]
    for clave in ("entry", "contained"):
        lista = obj.get(clave)
        if isinstance(lista, list):
            for item in lista:
                if isinstance(item, dict):
                    recurso = item.get("resource", item)
                    fecha = _fecha_en_recurso(recurso)
                    if fecha is not None:
                        return fecha
    return None


def _perfil_de_recurso(recurso):
    meta = recurso.get("meta")
    if isinstance(meta, dict):
        perfiles = meta.get("profile")
        if isinstance(perfiles, list) and perfiles and isinstance(perfiles[0], str):
            perfil = perfiles[0]
            if len(perfil) <= 300:
                return perfil
    return None


def _recolectar_terminologia(recurso):
    """Recoge códigos LOINC, UCUM y CIE-10 presentes en el recurso."""
    loinc = set()
    ucum = set()
    icd10 = set()

    def visitar(obj):
        if isinstance(obj, dict):
            system = obj.get("system")
            code = obj.get("code")
            if isinstance(system, str) and isinstance(code, str) and code.strip():
                baja = system.lower()
                if system == fb.LOINC or "loinc.org" in baja:
                    loinc.add(code.strip())
                elif system == fb.SISTEMA_CIE10 or "icd-10" in baja:
                    icd10.add(code.strip())
                elif system == fb.UCUM or "unitsofmeasure.org" in baja:
                    ucum.add(code.strip())
            for valor in obj.values():
                visitar(valor)
        elif isinstance(obj, list):
            for valor in obj:
                visitar(valor)

    visitar(recurso)
    return {
        "loinc": sorted(loinc),
        "ucum": sorted(ucum),
        "icd10": sorted(icd10),
    }


def _validar_regla_clinica(valor):
    if not isinstance(valor, dict):
        raise RegistroCorrupto("clinical_rule_ref debe ser un objeto")
    extras = set(valor) - {"rule_id", "rule_version", "rule_sha256"}
    if extras:
        raise RegistroCorrupto(
            "clinical_rule_ref contiene campos extra: " + ", ".join(sorted(extras))
        )
    rule_id = valor.get("rule_id")
    rule_version = valor.get("rule_version")
    if not isinstance(rule_id, str) or not (1 <= len(rule_id.strip()) <= 120):
        raise RegistroCorrupto("clinical_rule_ref.rule_id inválido")
    if not isinstance(rule_version, str) or not (1 <= len(rule_version.strip()) <= 60):
        raise RegistroCorrupto("clinical_rule_ref.rule_version inválido")
    resultado = {
        "rule_id": rule_id.strip(),
        "rule_version": rule_version.strip(),
    }
    if valor.get("rule_sha256") is not None:
        sha = valor.get("rule_sha256")
        if not isinstance(sha, str) or not PATRON_HEX64.fullmatch(sha):
            raise RegistroCorrupto("clinical_rule_ref.rule_sha256 inválido")
        resultado["rule_sha256"] = sha
    return resultado


def _regla_desde_extension(recurso):
    if isinstance(recurso, dict):
        if recurso.get("url") == fb.EXT_REGLA_CLINICA:
            sub = recurso.get("extension")
            if isinstance(sub, list):
                datos = {}
                for item in sub:
                    if not isinstance(item, dict):
                        continue
                    url = item.get("url")
                    if url in ("rule_id", "rule_version", "rule_sha256"):
                        if isinstance(item.get("valueString"), str):
                            datos[url] = item["valueString"]
                if "rule_id" in datos or "rule_version" in datos:
                    return datos
        for valor in recurso.values():
            hallado = _regla_desde_extension(valor)
            if hallado is not None:
                return hallado
    elif isinstance(recurso, list):
        for valor in recurso:
            hallado = _regla_desde_extension(valor)
            if hallado is not None:
                return hallado
    return None


def _resolver_regla_clinica(meta, payload):
    for contenedor in (meta, payload):
        if not isinstance(contenedor, dict):
            continue
        for clave in ("clinical_rule_ref", "regla_clinica"):
            if contenedor.get(clave) is not None:
                return _validar_regla_clinica(contenedor[clave])
        if (
            contenedor.get("rule_id") is not None
            or contenedor.get("rule_version") is not None
        ):
            candidato = {
                "rule_id": contenedor.get("rule_id"),
                "rule_version": contenedor.get("rule_version"),
            }
            if contenedor.get("rule_sha256") is not None:
                candidato["rule_sha256"] = contenedor.get("rule_sha256")
            return _validar_regla_clinica(candidato)
    extraida = _regla_desde_extension(payload)
    if extraida is not None:
        return _validar_regla_clinica(extraida)
    return None


# ---------------------------------------------------------------------------
# 1. Normalización por niveles de conformidad
# ---------------------------------------------------------------------------


def _es_pdf_legado(payload, source_engine):
    if not isinstance(payload, dict):
        return False
    claves_pdf = (
        "pdf",
        "contenido_pdf",
        "pdf_crudo_ref",
        "documento_pdf",
    )
    if any(k in payload for k in claves_pdf):
        return True
    if payload.get("content_type") == "application/pdf":
        return True
    if payload.get("contentType") == "application/pdf":
        return True
    if source_engine == "pdf_archive" and payload.get("resourceType") is None:
        return True
    return False


def normalizar_nivel_1(
    payload,
    *,
    clinical_date_utc,
    patient_hash,
    source_record_sha256,
    source_engine="his_proprietary",
):
    """Nivel 1: DocumentReference legado o PDF convertido a DocumentReference."""
    if not isinstance(payload, dict):
        raise RegistroCorrupto("Nivel 1 requiere un objeto de documento legado")
    if payload.get("resourceType") == "DocumentReference":
        recurso = copy.deepcopy(payload)
        if not isinstance(recurso.get("id"), str) or not recurso["id"].strip():
            recurso["id"] = "doc-" + source_record_sha256[:12]
        if not isinstance(recurso.get("status"), str) or not recurso["status"].strip():
            recurso["status"] = "current"
        recurso["date"] = clinical_date_utc
        if not isinstance(recurso.get("content"), list) or not recurso["content"]:
            recurso["content"] = [
                {
                    "attachment": {
                        "contentType": "application/pdf",
                        "url": "almacen://documentos/" + source_record_sha256,
                    }
                }
            ]
        if not isinstance(recurso.get("subject"), dict):
            recurso["subject"] = {"reference": "Patient/" + patient_hash}
        term = _recolectar_terminologia(recurso)
        return recurso, term, None, False
    if not _es_pdf_legado(payload, source_engine):
        raise RegistroCorrupto(
            "Nivel 1 requiere DocumentReference legado o un PDF identificable"
        )
    titulo = payload.get("titulo") or payload.get("title")
    if not isinstance(titulo, str) or not titulo.strip():
        titulo = "Documento clínico legado en PDF"
    tipo_texto = payload.get("tipo_documento") or payload.get("type")
    if not isinstance(tipo_texto, str) or not tipo_texto.strip():
        tipo_texto = "Documento clínico legado"
    url = payload.get("url")
    if not isinstance(url, str) or not PATRON_URI_ESQUEMA.fullmatch(url):
        url = "almacen://documentos/" + source_record_sha256
    adjunto = {
        "contentType": "application/pdf",
        "url": url,
        "title": titulo.strip()[:200],
    }
    tamano = payload.get("tamano_bytes", payload.get("size"))
    if _es_entero(tamano) and tamano >= 0:
        adjunto["size"] = tamano
    descripcion = payload.get("descripcion", payload.get("description"))
    if not isinstance(descripcion, str) or not descripcion.strip():
        descripcion = "Importación histórica de documento legado en PDF"
    recurso = {
        "resourceType": "DocumentReference",
        "id": "doc-" + source_record_sha256[:12],
        "meta": {
            "profile": ["urn:nutriplace:protocolo:v1:perfil:DocumentoImportado"]
        },
        "status": "current",
        "docStatus": "final",
        "type": {"text": tipo_texto.strip()[:200]},
        "subject": {"reference": "Patient/" + patient_hash},
        "date": clinical_date_utc,
        "description": descripcion.strip()[:500],
        "content": [{"attachment": adjunto}],
        "context": {"period": {"start": clinical_date_utc}},
    }
    term = _recolectar_terminologia(recurso)
    return recurso, term, None, False


def _normalizar_observation_sin_dato(observacion, clinical_date_utc):
    """Aplica la regla «Sin dato»: valor válido o dataAbsentReason, nunca cero."""
    if not isinstance(observacion, dict):
        raise RegistroCorrupto("la Observation debe ser un objeto JSON")
    if "effectiveDateTime" not in observacion:
        observacion["effectiveDateTime"] = clinical_date_utc
    valor_q = observacion.get("valueQuantity")
    valor = valor_q.get("value") if isinstance(valor_q, dict) else None
    if isinstance(valor, (int, float)) and not isinstance(valor, bool) and not math.isfinite(valor):
        raise RegistroCorrupto("valueQuantity.value debe ser finito (no NaN ni Infinity)")
    valido = (
        isinstance(valor, (int, float))
        and not isinstance(valor, bool)
        and valor != 0
    )
    ausencia = observacion.get("dataAbsentReason")
    if valido:
        observacion.pop("dataAbsentReason", None)
        return False
    observacion.pop("valueQuantity", None)
    if ausencia is None:
        codigo = "unknown"
        observacion["dataAbsentReason"] = {
            "coding": [
                {
                    "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                    "code": codigo,
                    "display": fb.MOTIVOS_AUSENCIA.get(codigo, codigo),
                }
            ]
        }
    elif isinstance(ausencia, str):
        codigo = ausencia.strip() or "unknown"
        observacion["dataAbsentReason"] = {
            "coding": [
                {
                    "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                    "code": codigo,
                    "display": fb.MOTIVOS_AUSENCIA.get(codigo, codigo),
                }
            ]
        }
    elif isinstance(ausencia, dict):
        if not ausencia.get("coding") and not ausencia.get("text"):
            observacion["dataAbsentReason"] = {
                "coding": [
                    {
                        "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                        "code": "unknown",
                    }
                ]
            }
    else:
        raise RegistroCorrupto("dataAbsentReason inválido en Observation")
    return True


def normalizar_nivel_2(
    payload,
    *,
    clinical_date_utc,
    patient_hash,
    source_record_sha256,
):
    """Nivel 2: Bundle IPS de tipo document con regla «Sin dato» aplicada."""
    if not isinstance(payload, dict) or payload.get("resourceType") != "Bundle":
        raise RegistroCorrupto("Nivel 2 requiere un Bundle IPS")
    bundle = copy.deepcopy(payload)
    tipo = bundle.get("type")
    if tipo is None:
        bundle["type"] = "document"
    elif tipo != "document":
        raise RegistroCorrupto("Nivel 2 requiere un Bundle IPS de tipo document")
    entries = bundle.get("entry")
    if not isinstance(entries, list) or not entries:
        raise RegistroCorrupto("el Bundle IPS del Nivel 2 no tiene entradas")
    if not isinstance(bundle.get("id"), str) or not bundle["id"].strip():
        bundle["id"] = "ips-" + source_record_sha256[:12]
    bundle["timestamp"] = clinical_date_utc
    ausencia_usada = False
    for entrada in entries:
        if not isinstance(entrada, dict) or not isinstance(
            entrada.get("resource"), dict
        ):
            raise RegistroCorrupto("entrada inválida en el Bundle IPS")
        recurso = entrada["resource"]
        tipo_recurso = recurso.get("resourceType")
        if tipo_recurso == "Observation":
            if _normalizar_observation_sin_dato(recurso, clinical_date_utc):
                ausencia_usada = True
        elif tipo_recurso == "Condition":
            if not recurso.get("recordedDate"):
                recurso["recordedDate"] = clinical_date_utc
        elif tipo_recurso == "Composition":
            if not recurso.get("date"):
                recurso["date"] = clinical_date_utc
        elif tipo_recurso == "DocumentReference":
            recurso["date"] = clinical_date_utc
    term = _recolectar_terminologia(bundle)
    return bundle, term, None, ausencia_usada


def _construir_observacion_nivel3(
    *,
    loinc,
    ucum,
    valor,
    ausencia,
    unidad_texto,
    clinical_date_utc,
    patient_hash,
    regla,
    resource_id,
):
    observacion = {
        "resourceType": "Observation",
        "id": resource_id,
        "meta": {"profile": [fb.PERFIL_OBSERVACION]},
        "status": "final",
        "category": [
            {
                "coding": [
                    {
                        "system": fb.SISTEMA_CATEGORIA_OBSERVACION,
                        "code": "laboratory",
                        "display": "laboratory",
                    }
                ]
            }
        ],
        "code": {
            "coding": [
                {
                    "system": fb.LOINC,
                    "code": loinc,
                    "display": loinc,
                }
            ]
        },
        "subject": {"reference": "Patient/" + patient_hash},
        "effectiveDateTime": clinical_date_utc,
        "issued": clinical_date_utc,
    }
    if isinstance(valor, (int, float)) and not isinstance(valor, bool) and not math.isfinite(valor):
        raise RegistroCorrupto("el valor de la Observation debe ser finito (no NaN ni Infinity)")
    valido = (
        isinstance(valor, (int, float))
        and not isinstance(valor, bool)
        and valor != 0
    )
    if valido:
        observacion["valueQuantity"] = {
            "value": valor,
            "unit": (unidad_texto or ucum),
            "system": fb.UCUM,
            "code": ucum,
        }
        ausencia_usada = False
    else:
        codigo = ausencia.strip() if isinstance(ausencia, str) and ausencia.strip() else "not-performed"
        observacion["dataAbsentReason"] = {
            "coding": [
                {
                    "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                    "code": codigo,
                    "display": fb.MOTIVOS_AUSENCIA.get(codigo, codigo),
                }
            ]
        }
        ausencia_usada = True
    sub_regla = [
        {"url": "rule_id", "valueString": regla["rule_id"]},
        {"url": "rule_version", "valueString": regla["rule_version"]},
    ]
    if regla.get("rule_sha256"):
        sub_regla.append(
            {"url": "rule_sha256", "valueString": regla["rule_sha256"]}
        )
    observacion["extension"] = [
        {"url": fb.EXT_ORIGEN_VALOR, "valueCode": fb.ORIGEN_CALCULADO_REGLA},
        {"url": fb.EXT_REGLA_CLINICA, "extension": sub_regla},
    ]
    return observacion, ausencia_usada


def _construir_condicion_nivel3(
    *, cie10, clinical_date_utc, patient_hash, resource_id
):
    return {
        "resourceType": "Condition",
        "id": resource_id,
        "meta": {"profile": [fb.PERFIL_CONDICION]},
        "clinicalStatus": {
            "coding": [
                {
                    "system": fb.SISTEMA_ESTADO_CLINICO_CONDICION,
                    "code": "active",
                }
            ]
        },
        "verificationStatus": {
            "coding": [
                {
                    "system": fb.SISTEMA_VERIFICACION_CONDICION,
                    "code": "confirmed",
                }
            ]
        },
        "code": {
            "coding": [
                {
                    "system": fb.SISTEMA_CIE10,
                    "code": cie10,
                }
            ]
        },
        "subject": {"reference": "Patient/" + patient_hash},
        "recordedDate": clinical_date_utc,
    }


def _empaquetar_bundle_nivel3(resources, *, clinical_date_utc, source_record_sha256):
    entries = []
    for i, recurso in enumerate(resources):
        semilla = "urn:nutriplace:protocolo:v1:importacion:%s:%d" % (
            source_record_sha256,
            i,
        )
        entries.append(
            {
                "fullUrl": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, semilla)),
                "resource": recurso,
            }
        )
    return {
        "resourceType": "Bundle",
        "id": "hist-" + source_record_sha256[:12],
        "type": "collection",
        "timestamp": clinical_date_utc,
        "entry": entries,
    }


def normalizar_nivel_3(
    payload,
    *,
    clinical_date_utc,
    patient_hash,
    source_record_sha256,
    regla_clinica=None,
):
    """Nivel 3: LOINC, UCUM y CIE-10 más clinical_rule_ref obligatorio."""
    if not isinstance(payload, dict):
        raise RegistroCorrupto("Nivel 3 requiere un objeto de recurso o legado")
    regla = (
        _validar_regla_clinica(regla_clinica)
        if regla_clinica is not None
        else _resolver_regla_clinica({}, payload)
    )
    if regla is None:
        raise RegistroCorrupto("Nivel 3 exige clinical_rule_ref obligatorio")

    ausencia_usada = False

    if payload.get("resourceType") == "Bundle":
        bundle = copy.deepcopy(payload)
        if not isinstance(bundle.get("id"), str) or not bundle["id"].strip():
            bundle["id"] = "hist-" + source_record_sha256[:12]
        if not isinstance(bundle.get("type"), str) or not bundle["type"].strip():
            bundle["type"] = "collection"
        entries = bundle.get("entry")
        if not isinstance(entries, list) or not entries:
            raise RegistroCorrupto("el Bundle del Nivel 3 no tiene entradas")
        for entrada in entries:
            if not isinstance(entrada, dict) or not isinstance(
                entrada.get("resource"), dict
            ):
                raise RegistroCorrupto("entrada inválida en el Bundle del Nivel 3")
            recurso = entrada["resource"]
            tipo_recurso = recurso.get("resourceType")
            if tipo_recurso == "Observation":
                if _normalizar_observation_sin_dato(recurso, clinical_date_utc):
                    ausencia_usada = True
            elif tipo_recurso == "Condition":
                if not recurso.get("recordedDate"):
                    recurso["recordedDate"] = clinical_date_utc
        bundle["timestamp"] = clinical_date_utc
        term = _recolectar_terminologia(bundle)
        if not term["loinc"] or not term["ucum"] or not term["icd10"]:
            raise RegistroCorrupto(
                "Nivel 3 requiere códigos LOINC, UCUM y CIE-10 en el recurso"
            )
        return bundle, term, regla, ausencia_usada

    if payload.get("resourceType") in ("Observation", "Condition"):
        recursos = [copy.deepcopy(payload)]
        extra = payload.get("condition", payload.get("condicion"))
        if isinstance(extra, dict):
            recursos.append(copy.deepcopy(extra))
        bundle = _empaquetar_bundle_nivel3(
            recursos,
            clinical_date_utc=clinical_date_utc,
            source_record_sha256=source_record_sha256,
        )
        term = _recolectar_terminologia(bundle)
        if not term["loinc"] or not term["ucum"] or not term["icd10"]:
            raise RegistroCorrupto(
                "Nivel 3 requiere códigos LOINC, UCUM y CIE-10 en el recurso"
            )
        return bundle, term, regla, ausencia_usada

    # Formato legado plano del Nivel 3: loinc, ucum, cie10 y datos clínicos.
    loinc = payload.get("loinc")
    ucum = payload.get("unidad_ucum", payload.get("ucum"))
    cie10 = payload.get("cie10")
    if not isinstance(loinc, str) or not loinc.strip():
        raise RegistroCorrupto("Nivel 3 requiere código LOINC")
    if not isinstance(ucum, str) or not ucum.strip():
        raise RegistroCorrupto("Nivel 3 requiere unidad UCUM")
    if not isinstance(cie10, str) or not cie10.strip():
        raise RegistroCorrupto("Nivel 3 requiere código CIE-10")
    loinc = loinc.strip()
    ucum = ucum.strip()
    cie10 = cie10.strip()
    valor = payload.get("valor", payload.get("value"))
    ausencia = payload.get("data_absent_reason", payload.get("ausencia"))
    unidad_texto = payload.get("unidad")
    observacion, ausencia_usada = _construir_observacion_nivel3(
        loinc=loinc,
        ucum=ucum,
        valor=valor,
        ausencia=ausencia,
        unidad_texto=unidad_texto if isinstance(unidad_texto, str) else None,
        clinical_date_utc=clinical_date_utc,
        patient_hash=patient_hash,
        regla=regla,
        resource_id="obs-" + source_record_sha256[:12],
    )
    condicion = _construir_condicion_nivel3(
        cie10=cie10,
        clinical_date_utc=clinical_date_utc,
        patient_hash=patient_hash,
        resource_id="cond-" + source_record_sha256[:12],
    )
    bundle = _empaquetar_bundle_nivel3(
        [observacion, condicion],
        clinical_date_utc=clinical_date_utc,
        source_record_sha256=source_record_sha256,
    )
    term = {"loinc": [loinc], "ucum": [ucum], "icd10": [cie10]}
    return bundle, term, regla, ausencia_usada


# ---------------------------------------------------------------------------
# 2. Validación estructural del registro normalizado
# ---------------------------------------------------------------------------


def validar_registro_importacion(registro) -> list:
    """Valida el registro normalizado; devuelve lista de errores."""
    errores = []
    if not isinstance(registro, dict):
        return ["el registro de importación no es un objeto JSON"]
    faltan = [c for c in CAMPOS_REGISTRO if c not in registro]
    if faltan:
        errores.append("faltan campos obligatorios: " + ", ".join(faltan))
    extras = sorted(set(registro) - set(CAMPOS_REGISTRO))
    if extras:
        errores.append("contiene campos extra no permitidos: " + ", ".join(extras))
    if errores:
        return errores

    if not _es_entero(registro["record_version"]) or registro["record_version"] < 1:
        errores.append("record_version debe ser un entero mayor o igual que 1")
    if not isinstance(registro["import_id"], str) or not PATRON_UUID.fullmatch(
        registro["import_id"]
    ):
        errores.append("import_id debe ser un UUID hexadecimal en minúsculas")
    if registro["operation"] != "historical_import":
        errores.append("operation debe ser 'historical_import'")
    if registro["source_engine"] not in MOTORES:
        errores.append("source_engine inválido: %r" % (registro["source_engine"],))
    if registro["source_format"] not in FORMATOS:
        errores.append("source_format inválido: %r" % (registro["source_format"],))
    rid = registro["source_record_id"]
    if not isinstance(rid, str) or not (1 <= len(rid) <= 300):
        errores.append("source_record_id debe ser texto de 1 a 300 caracteres")
    if not isinstance(registro["source_record_sha256"], str) or not PATRON_HEX64.fullmatch(
        registro["source_record_sha256"]
    ):
        errores.append("source_record_sha256 debe ser hexadecimal de 64 caracteres")
    nivel = registro["conformity_level"]
    if not _es_entero(nivel) or nivel not in NIVELES:
        errores.append("conformity_level debe ser 1, 2 o 3")
    if not isinstance(registro["patient_pseudonym_hash"], str) or not PATRON_HEX64.fullmatch(
        registro["patient_pseudonym_hash"]
    ):
        errores.append("patient_pseudonym_hash debe ser hexadecimal de 64 caracteres")
    if registro["domain"] not in DOMINIOS:
        errores.append("domain inválido: %r" % (registro["domain"],))
    try:
        cc.parse_utc(registro["clinical_date_utc"])
    except (ValueError, TypeError):
        errores.append("clinical_date_utc debe ser un instante UTC válido")
    tipo_recurso = registro["fhir_resource_type"]
    if not isinstance(tipo_recurso, str) or not (1 <= len(tipo_recurso) <= 64) or not PATRON_RECURSO.fullmatch(tipo_recurso):
        errores.append("fhir_resource_type inválido")
    perfil = registro["fhir_profile"]
    if perfil is not None and (not isinstance(perfil, str) or len(perfil) > 300):
        errores.append("fhir_profile debe ser null o texto de hasta 300 caracteres")
    recurso = registro["fhir_resource"]
    if not isinstance(recurso, dict) or not isinstance(recurso.get("resourceType"), str):
        errores.append("fhir_resource debe ser un objeto con resourceType")
    else:
        if recurso["resourceType"] != tipo_recurso:
            errores.append("fhir_resource.resourceType no coincide con fhir_resource_type")
        if not PATRON_RECURSO.fullmatch(recurso["resourceType"]):
            errores.append("fhir_resource.resourceType inválido")
        huella_esperada = cc.sha256_hex(cc.canonical_json(recurso))
        if registro["canonical_fhir_sha256"] != huella_esperada:
            errores.append("canonical_fhir_sha256 no coincide con fhir_resource")
    if not isinstance(registro["canonical_fhir_sha256"], str) or not PATRON_HEX64.fullmatch(
        registro["canonical_fhir_sha256"]
    ):
        errores.append("canonical_fhir_sha256 debe ser hexadecimal de 64 caracteres")

    regla = registro["clinical_rule_ref"]
    if regla is not None:
        try:
            _validar_regla_clinica(regla)
        except RegistroCorrupto as exc:
            errores.append(str(exc))
    if not isinstance(registro["data_absent_reason_used"], bool):
        errores.append("data_absent_reason_used debe ser booleano")
    term = registro["terminology"]
    if not isinstance(term, dict):
        errores.append("terminology debe ser un objeto")
    else:
        faltan_t = [k for k in ("loinc", "ucum", "icd10") if k not in term]
        extras_t = sorted(set(term) - {"loinc", "ucum", "icd10"})
        if faltan_t:
            errores.append("terminology sin claves: " + ", ".join(faltan_t))
        if extras_t:
            errores.append("terminology con claves extra: " + ", ".join(extras_t))
        for clave in ("loinc", "ucum", "icd10"):
            lista = term.get(clave)
            if not isinstance(lista, list):
                errores.append("terminology.%s debe ser una lista" % clave)
                continue
            if len(set(map(str, lista))) != len(lista):
                errores.append("terminology.%s contiene duplicados" % clave)
            for codigo in lista:
                if not isinstance(codigo, str) or not (1 <= len(codigo) <= 60):
                    errores.append("terminology.%s contiene un código inválido" % clave)
    try:
        cc.parse_utc(registro["normalized_at_utc"])
    except (ValueError, TypeError):
        errores.append("normalized_at_utc debe ser un instante UTC válido")

    if not _es_entero(nivel) or nivel not in NIVELES:
        return errores
    if nivel == 1:
        if tipo_recurso != "DocumentReference":
            errores.append("Nivel 1 exige fhir_resource_type DocumentReference")
        if isinstance(recurso, dict) and recurso.get("resourceType") != "DocumentReference":
            errores.append("Nivel 1 exige fhir_resource DocumentReference")
        if regla is not None:
            errores.append("Nivel 1 no admite clinical_rule_ref")
        if registro["data_absent_reason_used"] is not False:
            errores.append("Nivel 1 no usa dataAbsentReason")
    elif nivel == 2:
        if tipo_recurso != "Bundle":
            errores.append("Nivel 2 exige fhir_resource_type Bundle")
        if isinstance(recurso, dict):
            if recurso.get("resourceType") != "Bundle":
                errores.append("Nivel 2 exige fhir_resource Bundle")
            if recurso.get("type") != "document":
                errores.append("Nivel 2 exige Bundle IPS de tipo document")
    elif nivel == 3:
        if tipo_recurso != "Bundle":
            errores.append("Nivel 3 exige fhir_resource_type Bundle")
        if isinstance(recurso, dict) and recurso.get("resourceType") != "Bundle":
            errores.append("Nivel 3 exige fhir_resource Bundle")
        if not isinstance(regla, dict):
            errores.append("Nivel 3 exige clinical_rule_ref obligatorio")
        if isinstance(term, dict):
            for clave in ("loinc", "ucum", "icd10"):
                lista = term.get(clave)
                if not isinstance(lista, list) or not lista:
                    errores.append("Nivel 3 exige códigos %s" % clave)
    return errores


# ---------------------------------------------------------------------------
# 3. Migrador en flujo, cuarentena e idempotencia
# ---------------------------------------------------------------------------


class MigradorMasivo:
    """Migrador en flujo con cuarentena previa al sellado e idempotencia."""

    def __init__(
        self,
        dir_trabajo,
        registro,
        *,
        import_id=None,
        motor_por_defecto=None,
        nivel_por_defecto=None,
        semilla_pacientes=None,
        dek=None,
        clave_firma_privada=None,
        clave_firma_publica=None,
        platform_key_id=None,
        ahora=None,
    ):
        self.dir = Path(dir_trabajo)
        self.dir_cuarentena = self.dir / "cuarentena"
        self.dir_cuarentena.mkdir(parents=True, exist_ok=True)
        self.registro = registro

        if import_id is None:
            import_id = str(uuid.uuid4())
        elif not isinstance(import_id, str) or not PATRON_UUID.fullmatch(import_id):
            raise ValueError("import_id debe ser un UUID hexadecimal en minúsculas")
        self.import_id = import_id

        if motor_por_defecto is not None and motor_por_defecto not in MOTORES:
            raise ValueError("motor_por_defecto no admitido: %r" % (motor_por_defecto,))
        self.motor_por_defecto = motor_por_defecto
        if nivel_por_defecto is not None:
            if not _es_entero(nivel_por_defecto) or nivel_por_defecto not in NIVELES:
                raise ValueError("nivel_por_defecto debe ser 1, 2 o 3")
        self.nivel_por_defecto = nivel_por_defecto

        if semilla_pacientes is not None:
            if not isinstance(semilla_pacientes, (bytes, bytearray)) or not semilla_pacientes:
                raise ValueError("semilla_pacientes debe ser bytes no vacíos")
            semilla_pacientes = bytes(semilla_pacientes)
        self.semilla_pacientes = semilla_pacientes

        self.dek = dek if dek is not None else cc.generate_dek()
        # Valida la DEK de inmediato para fallar antes de procesar el lote.
        cc.aes_gcm_encrypt(self.dek, b"", b"")

        alg_ledger = None
        if isinstance(getattr(registro, "alg_version", None), str):
            alg_ledger = registro.alg_version
        else:
            auditoria = getattr(registro, "auditoria", None)
            if isinstance(getattr(auditoria, "alg_version", None), str):
                alg_ledger = auditoria.alg_version
        if alg_ledger is None:
            alg_ledger = cc.ALG_ED25519_V1
        cc.exigir_alg_implementado(alg_ledger)
        self._alg_evento = alg_ledger

        if clave_firma_privada is None:
            if alg_ledger == cc.ALG_ES256_V1:
                clave_firma_privada = ec.generate_private_key(ec.SECP256R1())
            else:
                clave_firma_privada = Ed25519PrivateKey.generate()
        self._priv_firma = clave_firma_privada
        if clave_firma_publica is None:
            clave_firma_publica = clave_firma_privada.public_key()
        else:
            clave_firma_publica = _cargar_publica(clave_firma_publica)
        self._pub_firma = clave_firma_publica
        if isinstance(self._priv_firma, Ed25519PrivateKey):
            self._alg_firma = "ed25519"
            alg_firma_version = cc.ALG_ED25519_V1
        elif isinstance(self._priv_firma, ec.EllipticCurvePrivateKey) and isinstance(
            self._priv_firma.curve, ec.SECP256R1
        ):
            self._alg_firma = "es256"
            alg_firma_version = cc.ALG_ES256_V1
        else:
            raise ValueError("la llave de firma debe ser Ed25519 o ECDSA P-256")
        if alg_firma_version != self._alg_evento:
            raise ValueError(
                "la llave de firma (%s) no corresponde al alg_version del registro (%r)"
                % (alg_firma_version, self._alg_evento)
            )
        huella = cc.fingerprint(self._pub_firma)
        key_id = platform_key_id if platform_key_id is not None else huella
        if not isinstance(key_id, str) or not (1 <= len(key_id) <= 200):
            raise ValueError("platform_key_id debe ser texto de 1 a 200 caracteres")
        self._key_id_firma = key_id

        self._ahora_callable = ahora if ahora is not None else cc.utc_now_iso
        self.ruta_cuarentena = self.dir_cuarentena / (
            "cuarentena-%s.jsonl" % self.import_id
        )

    # ------------------------------------------------------------------
    # Cuarentena
    # ------------------------------------------------------------------

    def _ahora_utc(self):
        valor = self._ahora_callable()
        if not isinstance(valor, str):
            raise ValueError("el reloj del migrador debe devolver texto ISO 8601 UTC")
        cc.parse_utc(valor)
        return valor

    def _poner_en_cuarentena(self, numero, sha, motivo):
        entrada = {
            "linea": numero,
            "sha256_linea": sha,
            "motivo": str(motivo)[:500],
            "import_id": self.import_id,
            "cuarentena_utc": self._ahora_utc(),
        }
        linea = cc.canonical_json(entrada) + b"\n"
        with open(self.ruta_cuarentena, "ab") as fh:
            fh.write(linea)
            fh.flush()
            os.fsync(fh.fileno())
        return entrada

    # ------------------------------------------------------------------
    # Interpretación de la línea de origen
    # ------------------------------------------------------------------

    def _inferir_nivel(self, payload):
        if not isinstance(payload, dict):
            raise RegistroCorrupto("no se puede inferir el nivel de conformidad")
        tipo = payload.get("resourceType")
        if tipo == "DocumentReference" or _es_pdf_legado(payload, "pdf_archive"):
            return 1
        if tipo == "Bundle":
            return 2 if payload.get("type") == "document" else 3
        if any(k in payload for k in ("loinc", "cie10", "unidad_ucum")):
            return 3
        raise RegistroCorrupto("no se puede inferir el nivel de conformidad")

    def _resolver_paciente(self, meta, payload):
        """Resuelve el seudónimo estable del paciente para el Registro A.

        Deriva `patient_pseudonym_hash` con HMAC-SHA256 sobre la semilla de
        pacientes del migrador y el dominio fijo de Registro A
        `registro-a-paciente`, sin depender de la fecha clínica. La sal
        rotativa por hora solo aplica a `patient_hash_salted` del Registro B.
        """
        for contenedor in (meta, payload):
            if not isinstance(contenedor, dict):
                continue
            valor = contenedor.get("patient_pseudonym_hash")
            if valor is not None:
                if not isinstance(valor, str) or not PATRON_HEX64.fullmatch(valor):
                    raise RegistroCorrupto("patient_pseudonym_hash inválido")
                return valor
        paciente_id = None
        for contenedor in (meta, payload):
            if not isinstance(contenedor, dict):
                continue
            for clave in ("patient_id", "paciente_id", "patient_ref"):
                valor = contenedor.get(clave)
                if isinstance(valor, str) and valor.strip():
                    paciente_id = valor.strip()
                    break
            if paciente_id is not None:
                break
        if paciente_id is None:
            paciente_id = self._referencia_paciente(payload)
        if paciente_id is None:
            raise RegistroCorrupto(
                "falta patient_pseudonym_hash o identificador de paciente"
            )
        if paciente_id.startswith("Patient/"):
            paciente_id = paciente_id[len("Patient/") :]
        if not paciente_id:
            raise RegistroCorrupto("identificador de paciente vacío")
        if self.semilla_pacientes is None:
            raise RegistroCorrupto(
                "se requiere semilla_pacientes para pseudonimizar identificadores"
            )
        dominio = DOMINIO_PSEUDONIMO_REGISTRO_A.encode("utf-8")
        return cc.hmac_hex(
            self.semilla_pacientes, dominio + b"|" + paciente_id.encode("utf-8")
        )

    def _referencia_paciente(self, obj):
        if isinstance(obj, dict):
            for clave in ("subject", "patient"):
                ref_obj = obj.get(clave)
                if isinstance(ref_obj, dict):
                    ref = ref_obj.get("reference")
                    if isinstance(ref, str) and ref.strip():
                        return ref.strip()
            for valor in obj.values():
                hallado = self._referencia_paciente(valor)
                if hallado is not None:
                    return hallado
        elif isinstance(obj, list):
            for valor in obj:
                hallado = self._referencia_paciente(valor)
                if hallado is not None:
                    return hallado
        return None

    def _normalizar_linea(self, datos, sha, formato, motor, nivel_override):
        if not isinstance(datos, dict):
            raise RegistroCorrupto("la línea no es un objeto JSON")
        claves_sobre = (
            "conformity_level",
            "nivel_conformidad",
            "source_record_id",
            "source_engine",
            "clinical_date_utc",
            "fecha_clinica_utc",
        )
        es_sobre = isinstance(datos.get("resource"), dict) or any(
            k in datos for k in claves_sobre
        )
        if es_sobre:
            if not isinstance(datos.get("resource"), dict):
                raise RegistroCorrupto("el sobre de importación requiere resource")
            payload = datos["resource"]
            meta = datos
        else:
            payload = datos
            meta = {}

        motor_res = meta.get("source_engine") or motor or self.motor_por_defecto
        if motor_res is None:
            if formato == "fhir_bulk" or payload.get("resourceType") is not None:
                motor_res = "fhir_bulk"
            else:
                motor_res = "his_proprietary"
        if motor_res not in MOTORES:
            raise RegistroCorrupto("motor de origen no admitido: %r" % (motor_res,))

        fmt = meta.get("source_format")
        if fmt is None:
            fmt = formato
        if fmt not in FORMATOS:
            raise RegistroCorrupto("formato de origen no admitido: %r" % (fmt,))

        nivel = meta.get("conformity_level", meta.get("nivel_conformidad"))
        if nivel is None:
            nivel = nivel_override
        if nivel is None:
            nivel = self.nivel_por_defecto
        if nivel is None:
            nivel = self._inferir_nivel(payload)
        if not _es_entero(nivel) or nivel not in NIVELES:
            raise RegistroCorrupto(
                "nivel de conformidad inválido: %r" % (nivel,)
            )

        fecha_origen = meta.get("clinical_date_utc", meta.get("fecha_clinica_utc"))
        if fecha_origen is None:
            fecha_origen = _fecha_en_recurso(payload)
        if fecha_origen is None:
            raise RegistroCorrupto(
                "falta la fecha clínica original (clinical_date_utc)"
            )
        clinical_date = _normalizar_fecha_utc(fecha_origen)

        patient_hash = self._resolver_paciente(meta, payload)

        dominio = meta.get("domain", payload.get("domain", "other"))
        if dominio not in DOMINIOS:
            raise RegistroCorrupto("dominio clínico no admitido: %r" % (dominio,))

        regla = _resolver_regla_clinica(meta, payload)

        if nivel == 1:
            recurso, term, rule_ref, ausencia_usada = normalizar_nivel_1(
                payload,
                clinical_date_utc=clinical_date,
                patient_hash=patient_hash,
                source_record_sha256=sha,
                source_engine=motor_res,
            )
        elif nivel == 2:
            recurso, term, rule_ref, ausencia_usada = normalizar_nivel_2(
                payload,
                clinical_date_utc=clinical_date,
                patient_hash=patient_hash,
                source_record_sha256=sha,
            )
        else:
            recurso, term, rule_ref, ausencia_usada = normalizar_nivel_3(
                payload,
                clinical_date_utc=clinical_date,
                patient_hash=patient_hash,
                source_record_sha256=sha,
                regla_clinica=regla,
            )
        if nivel != 3:
            rule_ref = None

        source_id = meta.get("source_record_id")
        if source_id is None:
            if isinstance(payload.get("id"), str) and payload["id"].strip():
                source_id = payload["id"].strip()
            else:
                source_id = "registro-" + sha[:16]
        if not isinstance(source_id, str) or not (1 <= len(source_id) <= 300):
            raise RegistroCorrupto("source_record_id inválido")

        huella = cc.sha256_hex(cc.canonical_json(recurso))
        registro = {
            "record_version": 1,
            "import_id": self.import_id,
            "operation": "historical_import",
            "source_engine": motor_res,
            "source_format": fmt,
            "source_record_id": source_id,
            "source_record_sha256": sha,
            "conformity_level": nivel,
            "patient_pseudonym_hash": patient_hash,
            "domain": dominio,
            "clinical_date_utc": clinical_date,
            "fhir_resource_type": recurso["resourceType"],
            "fhir_profile": _perfil_de_recurso(recurso),
            "fhir_resource": recurso,
            "canonical_fhir_sha256": huella,
            "clinical_rule_ref": rule_ref,
            "data_absent_reason_used": bool(ausencia_usada),
            "terminology": term,
            "normalized_at_utc": self._ahora_utc(),
        }
        errores = validar_registro_importacion(registro)
        if errores:
            raise RegistroCorrupto(
                "registro normalizado inválido: " + "; ".join(errores)
            )
        return registro, patient_hash

    # ------------------------------------------------------------------
    # Sellado como historical_import
    # ------------------------------------------------------------------

    def _construir_evento(self, registro):
        recurso = registro["fhir_resource"]
        canonico = cc.canonical_json(recurso)
        event_id = str(uuid.uuid4())
        aad = cc.canonical_json(
            {
                "v": 1,
                "patient_pseudonym_hash": registro["patient_pseudonym_hash"],
                "event_id": event_id,
                "canonical_fhir_sha256": registro["canonical_fhir_sha256"],
            }
        )
        sobre = cc.aes_gcm_encrypt(self.dek, canonico, aad=aad)
        bytes_sobre = cc.canonical_json(sobre)
        payload_sha = cc.sha256_hex(bytes_sobre)
        ahora = self._ahora_utc()
        motivo = (
            "Importación histórica desde motor %s, nivel %d, registro %s"
            % (
                registro["source_engine"],
                registro["conformity_level"],
                registro["source_record_id"],
            )
        )[:1000]
        evento = {
            "event_id": event_id,
            "timestamp_utc": ahora,
            "patient_pseudonym_hash": registro["patient_pseudonym_hash"],
            "domain": registro["domain"],
            "operation": "historical_import",
            "supersedes_event_id": None,
            "change_reason": motivo,
            "source_record_sha256": registro["source_record_sha256"],
            "fhir_resource_type": registro["fhir_resource_type"],
            "fhir_profile": registro["fhir_profile"],
            "payload_sha256": payload_sha,
            "canonical_fhir_sha256": registro["canonical_fhir_sha256"],
            "encrypted_payload_ref": "almacen://importaciones/%s/%s"
            % (self.import_id, payload_sha[:32]),
            "clinical_rule_ref": copy.deepcopy(registro["clinical_rule_ref"]),
            "ai_review_attestation": {
                "ai_used": False,
                "model_ref": None,
                "human_reviewer_hash": None,
                "human_review_timestamp_utc": None,
                "decision": None,
            },
            "alg_version": self._alg_evento,
        }
        # La firma del profesional cubre el JSON canónico del evento sin
        # clinician_signature ni event_hash (especificación §4.1).
        firma = cc.sign(self._priv_firma, cc.canonical_json(evento))
        evento["clinician_signature"] = {
            "key_id": self._key_id_firma,
            "algorithm": self._alg_firma,
            "signed_at_utc": ahora,
            "signature": base64.b64encode(firma).decode("ascii"),
        }
        return evento

    # ------------------------------------------------------------------
    # Flujo línea a línea
    # ------------------------------------------------------------------

    def _procesar_linea(self, numero, linea, *, formato, motor, nivel):
        if isinstance(linea, str):
            crudo = linea.encode("utf-8")
        elif isinstance(linea, (bytes, bytearray)):
            crudo = bytes(linea)
        else:
            raise TypeError("cada línea debe ser texto o bytes")
        if crudo.endswith(b"\n"):
            crudo = crudo[:-1]
        if crudo.endswith(b"\r"):
            crudo = crudo[:-1]
        if not crudo.strip():
            return {"linea": numero, "estado": "omitida"}
        sha = cc.sha256_hex(crudo)
        try:
            texto = crudo.decode("utf-8")
            datos = json.loads(texto)
        except Exception as exc:
            self._poner_en_cuarentena(numero, sha, "JSON inválido: %s" % exc)
            return {
                "linea": numero,
                "estado": "cuarentena",
                "source_record_sha256": sha,
                "motivo": "JSON inválido",
            }
        try:
            registro, patient_hash = self._normalizar_linea(
                datos, sha, formato, motor, nivel
            )
        except Exception as exc:  # noqa: BLE001
            self._poner_en_cuarentena(numero, sha, str(exc))
            return {
                "linea": numero,
                "estado": "cuarentena",
                "source_record_sha256": sha,
                "motivo": str(exc),
            }

        # El estado de deduplicación vive en el carril clínico del registro,
        # no en el directorio de trabajo del migrador.
        carril = self.registro.carril_clinico(patient_hash)
        existente = carril.buscar_source_record_sha256(sha)
        if existente is not None:
            return {
                "linea": numero,
                "estado": "duplicado",
                "source_record_sha256": sha,
                "event_id": existente.get("event_id"),
                "seq": existente.get("seq"),
            }

        try:
            evento = self._construir_evento(registro)
            sellado = self.registro.agregar_clinico(patient_hash, evento)
        except wdl.EventoDuplicado as exc:
            existente = carril.buscar_source_record_sha256(sha) or {}
            return {
                "linea": numero,
                "estado": "duplicado",
                "source_record_sha256": sha,
                "event_id": existente.get("event_id"),
                "seq": existente.get("seq"),
                "motivo": str(exc),
            }
        except Exception as exc:  # noqa: BLE001
            self._poner_en_cuarentena(numero, sha, "error al sellar: %s" % exc)
            return {
                "linea": numero,
                "estado": "cuarentena",
                "source_record_sha256": sha,
                "motivo": "error al sellar: %s" % exc,
            }
        return {
            "linea": numero,
            "estado": "sellado",
            "source_record_sha256": sha,
            "event_id": sellado["event_id"],
            "seq": sellado["seq"],
            "registro": registro,
        }

    def procesar_flujo(self, flujo, *, formato="ndjson", motor=None, nivel=None):
        """Generador en flujo: procesa y produce el resultado de cada línea."""
        if formato not in FORMATOS:
            raise ValueError("formato debe ser 'ndjson' o 'fhir_bulk'")
        if motor is not None and motor not in MOTORES:
            raise ValueError("motor no admitido: %r" % (motor,))
        if nivel is not None and (not _es_entero(nivel) or nivel not in NIVELES):
            raise ValueError("nivel debe ser 1, 2 o 3")
        for numero, linea in enumerate(flujo, start=1):
            yield self._procesar_linea(
                numero, linea, formato=formato, motor=motor, nivel=nivel
            )

    def migrar_flujo(self, flujo, *, formato="ndjson", motor=None, nivel=None):
        """Consume un flujo completo y devuelve el resumen del lote."""
        resumen = {
            "import_id": self.import_id,
            "leidos": 0,
            "sellados": 0,
            "duplicados": 0,
            "cuarentena": 0,
            "omitidos": 0,
        }
        for resultado in self.procesar_flujo(
            flujo, formato=formato, motor=motor, nivel=nivel
        ):
            resumen["leidos"] += 1
            estado = resultado["estado"]
            if estado == "sellado":
                resumen["sellados"] += 1
            elif estado == "duplicado":
                resumen["duplicados"] += 1
            elif estado == "cuarentena":
                resumen["cuarentena"] += 1
            elif estado == "omitida":
                resumen["omitidos"] += 1
        return resumen

    def migrar_archivo(self, ruta, *, formato="ndjson", motor=None, nivel=None):
        """Lee un archivo línea a línea sin cargar todo el lote en memoria."""
        archivo = Path(ruta)
        if not archivo.is_file():
            raise FileNotFoundError("no existe el archivo de importación: %s" % archivo)
        with open(archivo, "rb") as fh:
            return self.migrar_flujo(
                fh, formato=formato, motor=motor, nivel=nivel
            )
