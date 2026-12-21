"""Constructor y validador de recursos FHIR R4 e IPS del Protocolo NutriPlace v1.0.

Módulo de nutrición clínica (Módulo 1) sobre HL7 FHIR R4, perfil nacional
peruano (guía en desarrollo, versión 0.1) y Resumen Internacional del Paciente
(IPS). Todos los datos de ejemplo son sintéticos: no contienen información de
personas reales ni realizan llamadas de red.

Reglas del protocolo implementadas:
- Regla «Sin dato»: cada Observation lleva exactamente valueQuantity o
  dataAbsentReason, nunca ambos, y el cero no se usa como ausencia.
- Cada Observation declara el origen del valor: medido por el profesional,
  referido por el paciente o calculado por una regla clínica versionada.
- Versionado por adición: amend y entered_in_error crean una versión nueva y
  conservan el historial completo; exigen change_reason de 10 a 1000 caracteres.
- Bundle IPS de tipo document con Composition (LOINC 60591-5), Patient,
  Practitioner y al menos una Observation; admite recursos de otros dominios
  en el mismo contenedor sin cambios estructurales.

Única dependencia: el núcleo criptográfico local src/crypto_core.py y la
librería cryptography que este ya requiere (solo para firmar el Provenance).
"""

from __future__ import annotations

import base64
import copy
import math
import re
import sys
import uuid
from collections import Counter
from pathlib import Path

_DIR_SRC = Path(__file__).resolve().parent
if str(_DIR_SRC) not in sys.path:
    sys.path.insert(0, str(_DIR_SRC))

import crypto_core as cc

# ---------------------------------------------------------------------------
# 1. Constantes del Protocolo NutriPlace v1.0
# ---------------------------------------------------------------------------

LOINC = "http://loinc.org"
UCUM = "http://unitsofmeasure.org"
SISTEMA_CATEGORIA_OBSERVACION = "http://terminology.hl7.org/CodeSystem/observation-category"
SISTEMA_MOTIVO_AUSENCIA = "http://terminology.hl7.org/CodeSystem/data-absent-reason"
SISTEMA_ESTADO_CLINICO_ALERGIA = "http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical"
SISTEMA_VERIFICACION_ALERGIA = "http://terminology.hl7.org/CodeSystem/allergyintolerance-verification"
SISTEMA_ESTADO_CLINICO_CONDICION = "http://terminology.hl7.org/CodeSystem/condition-clinical"
SISTEMA_VERIFICACION_CONDICION = "http://terminology.hl7.org/CodeSystem/condition-ver-status"
SISTEMA_CATEGORIA_CONDICION = "http://terminology.hl7.org/CodeSystem/condition-category"
SISTEMA_CIE10 = "http://hl7.org/fhir/sid/icd-10"
SISTEMA_SNOMED = "http://snomed.info/sct"
SISTEMA_ALCANCE_CONSENTIMIENTO = "http://terminology.hl7.org/CodeSystem/consentscope"
SISTEMA_CATEGORIA_INFORME = "http://terminology.hl7.org/CodeSystem/v2-0074"

SISTEMA_DOCUMENTO_PACIENTE = "urn:nutriplace:protocolo:v1:documento:dni-sintetico"
SISTEMA_COLEGIATURA = "urn:nutriplace:protocolo:v1:colegiatura:cnp-sintetica"
SISTEMA_IDENTIFICADOR_IPS = "urn:nutriplace:protocolo:v1:identificador:ips"
SISTEMA_PRODUCTO_SINTETICO = "urn:nutriplace:protocolo:v1:CodeSystem:producto-sintetico"
SISTEMA_ALERGENO_SINTETICO = "urn:nutriplace:protocolo:v1:CodeSystem:alergeno-sintetico"
SISTEMA_MEDICAMENTO_SINTETICO = "urn:nutriplace:protocolo:v1:CodeSystem:medicamento-sintetico"
SISTEMA_PROCEDIMIENTO_NUTRICIONAL = "urn:nutriplace:protocolo:v1:CodeSystem:procedimiento-nutricional"
SISTEMA_TIPO_PRODUCTO = "urn:nutriplace:protocolo:v1:CodeSystem:tipo-producto"
SISTEMA_ORIGEN_VALOR = "urn:nutriplace:protocolo:v1:CodeSystem:origen-valor"
SISTEMA_ESTADO_RECURSO = "urn:nutriplace:protocolo:v1:CodeSystem:estado-recurso"
SISTEMA_CONSENTIMIENTO_POLITICA = "urn:nutriplace:protocolo:v1:CodeSystem:consentimiento-politica"
SISTEMA_FIRMA_CLINICA = "urn:nutriplace:protocolo:v1:CodeSystem:firma-clinica"

EXT_ORIGEN_VALOR = "urn:nutriplace:protocolo:v1:StructureDefinition:origen-valor"
EXT_REGLA_CLINICA = "urn:nutriplace:protocolo:v1:StructureDefinition:regla-clinica"
EXT_TIPO_PRODUCTO = "urn:nutriplace:protocolo:v1:StructureDefinition:tipo-producto"
EXT_ESTADO_VERSION = "urn:nutriplace:protocolo:v1:StructureDefinition:estado-version"
EXT_CANONICAL_FHIR_SHA256 = "urn:nutriplace:protocol:v1:canonical-fhir-sha256"


def _perfil(nombre: str) -> str:
    return "urn:nutriplace:protocolo:v1:perfil:" + nombre


# Guía nacional HL7.FHIR.PE.COREPE fijada en su versión 0.1 (en desarrollo).
# El nombre exacto del perfil de paciente está pendiente de verificación
# contra la lista de artefactos de la guía (especificación, sección 3.1).
VERSION_GUIA_NACIONAL = "0.1"
PERFIL_PACIENTE_PE = "https://dyaku.minsa.gob.pe/guides/StructureDefinition/PacientePe"

PERFIL_PRACTICIONARIO = _perfil("PractitionerNutricionPe")
PERFIL_BUNDLE_IPS = _perfil("BundleIpsNutricion")
PERFIL_COMPOSICION_IPS = _perfil("CompositionIpsNutricion")
PERFIL_OBSERVACION = _perfil("ObservationNutricion")
PERFIL_ALERGIA = _perfil("AllergyIntoleranceNutricion")
PERFIL_CONDICION = _perfil("ConditionNutricion")
PERFIL_MEDICACION = _perfil("MedicationStatementNutricion")
PERFIL_ORDEN_NUTRICIONAL = _perfil("NutritionOrderNutricion")
PERFIL_PRODUCTO_NUTRICIONAL = _perfil("NutritionProductNutricion")
PERFIL_PLAN_CUIDADO = _perfil("CarePlanNutricion")
PERFIL_PROCEDIMIENTO = _perfil("ProcedureConsejeriaNutricional")
PERFIL_PROCEDENCIA = _perfil("ProvenanceNutricion")
PERFIL_CONSENTIMIENTO = _perfil("ConsentRENHICEPe")
PERFIL_INFORME_LABORATORIO = _perfil("DiagnosticReportLaboratorio")

ORIGEN_MEDIDO_PROFESIONAL = "medido_por_profesional"
ORIGEN_REFERIDO_PACIENTE = "referido_por_paciente"
ORIGEN_CALCULADO_REGLA = "calculado_por_regla"

ORIGENES_VALIDOS = {
    ORIGEN_MEDIDO_PROFESIONAL: "Medido por el profesional",
    ORIGEN_REFERIDO_PACIENTE: "Referido por el paciente",
    ORIGEN_CALCULADO_REGLA: "Calculado por una regla clínica",
}

MOTIVOS_AUSENCIA = {
    "not-performed": "No realizado",
    "unknown": "Desconocido",
    "asked-unknown": "No se preguntó o no se conoce",
    "not-asked": "No se preguntó",
    "masked": "Enmascarado",
    "unsupported": "No soportado",
    "astext": "Texto libre",
    "error": "Error de medición",
    "not-applicable": "No aplica",
}

# Catálogo del perfil nutricional: LOINC, UCUM, categoría FHIR y agrupación.
OBSERVACIONES_PERFIL = {
    "peso": {
        "loinc": "29463-7",
        "display": "Peso corporal",
        "unidad": "kg",
        "codigo_unidad": "kg",
        "categoria": "vital-signs",
        "grupo": "antropometria",
        "slug": "peso",
    },
    "talla": {
        "loinc": "8302-2",
        "display": "Talla corporal",
        "unidad": "cm",
        "codigo_unidad": "cm",
        "categoria": "vital-signs",
        "grupo": "antropometria",
        "slug": "talla",
    },
    "imc": {
        "loinc": "39156-5",
        "display": "Índice de masa corporal",
        "unidad": "kg/m2",
        "codigo_unidad": "kg/m2",
        "categoria": "vital-signs",
        "grupo": "antropometria",
        "slug": "imc",
    },
    "grasa_corporal": {
        "loinc": "41982-0",
        "display": "Porcentaje de grasa corporal",
        "unidad": "%",
        "codigo_unidad": "%",
        "categoria": "vital-signs",
        "grupo": "antropometria",
        "slug": "grasa-corporal",
    },
    "masa_muscular": {
        "loinc": "73963-6",
        "display": "Masa muscular",
        "unidad": "kg",
        "codigo_unidad": "kg",
        "categoria": "vital-signs",
        "grupo": "antropometria",
        "slug": "masa-muscular",
    },
    "glucosa": {
        "loinc": "2345-7",
        "display": "Glucosa en suero o plasma",
        "unidad": "mg/dL",
        "codigo_unidad": "mg/dL",
        "categoria": "laboratory",
        "grupo": "bioquimica",
        "slug": "glucosa",
    },
    "colesterol_total": {
        "loinc": "2093-3",
        "display": "Colesterol total en suero o plasma",
        "unidad": "mg/dL",
        "codigo_unidad": "mg/dL",
        "categoria": "laboratory",
        "grupo": "bioquimica",
        "slug": "colesterol-total",
    },
    "colesterol_hdl": {
        "loinc": "2085-9",
        "display": "Colesterol HDL en suero o plasma",
        "unidad": "mg/dL",
        "codigo_unidad": "mg/dL",
        "categoria": "laboratory",
        "grupo": "bioquimica",
        "slug": "colesterol-hdl",
    },
    "colesterol_ldl": {
        "loinc": "2089-1",
        "display": "Colesterol LDL calculado",
        "unidad": "mg/dL",
        "codigo_unidad": "mg/dL",
        "categoria": "laboratory",
        "grupo": "bioquimica",
        "slug": "colesterol-ldl",
    },
    "trigliceridos": {
        "loinc": "2571-8",
        "display": "Triglicéridos en suero o plasma",
        "unidad": "mg/dL",
        "codigo_unidad": "mg/dL",
        "categoria": "laboratory",
        "grupo": "bioquimica",
        "slug": "trigliceridos",
    },
}

# Valores sintéticos por defecto de la ficha nutricional completa.
VALORES_SINTETICOS_NUTRICIONALES = {
    "peso": {"valor": 72.5, "origen": ORIGEN_MEDIDO_PROFESIONAL},
    "talla": {"valor": 165.0, "origen": ORIGEN_MEDIDO_PROFESIONAL},
    "imc": {
        "valor": 26.6,
        "origen": ORIGEN_CALCULADO_REGLA,
        "regla_clinica": {"rule_id": "imc", "rule_version": "1.0.0"},
    },
    "grasa_corporal": {"valor": 31.2, "origen": ORIGEN_MEDIDO_PROFESIONAL},
    "masa_muscular": {"valor": 24.8, "origen": ORIGEN_MEDIDO_PROFESIONAL},
    "glucosa": {"valor": 92.0, "origen": ORIGEN_REFERIDO_PACIENTE},
    "colesterol_total": {"valor": 185.0, "origen": ORIGEN_MEDIDO_PROFESIONAL},
    "colesterol_hdl": {"valor": 52.0, "origen": ORIGEN_MEDIDO_PROFESIONAL},
    "colesterol_ldl": {
        "valor": 107.0,
        "origen": ORIGEN_CALCULADO_REGLA,
        "regla_clinica": {"rule_id": "friedewald_ldl", "rule_version": "1.0.0"},
    },
    "trigliceridos": {"valor": 130.0, "origen": ORIGEN_MEDIDO_PROFESIONAL},
}

_PATRON_INSTANTE_UTC = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)

_TIPOS_CON_ESTADO_ANULABLE = {
    "Observation",
    "Composition",
    "MedicationStatement",
    "NutritionOrder",
    "NutritionProduct",
    "CarePlan",
    "Procedure",
    "Consent",
    "DiagnosticReport",
    "Encounter",
}

__all__ = [
    "RecursoVersionado",
    "construir_patient",
    "construir_practitioner",
    "construir_composition",
    "construir_observation",
    "construir_observacion_sin_dato",
    "construir_observaciones_nutricionales",
    "construir_allergy_intolerance",
    "construir_condition",
    "construir_medication_statement",
    "construir_nutrition_order",
    "construir_nutrition_product",
    "construir_care_plan",
    "construir_procedure",
    "construir_provenance",
    "construir_consent",
    "construir_diagnostic_report",
    "construir_bundle_ips",
    "construir_ficha_nutricional",
    "validar_bundle_ips",
    "es_bundle_ips_valido",
    "crear_version",
    "amend",
    "entered_in_error",
    "enmendar_recurso",
    "anular_recurso",
    "json_canonico_recurso",
    "campos_envoltura_evento",
]


# ---------------------------------------------------------------------------
# 2. Utilidades internas
# ---------------------------------------------------------------------------


def _ahora(fecha=None) -> str:
    return fecha if isinstance(fecha, str) and fecha else cc.utc_now_iso()


def _meta(perfil: str, fecha=None) -> dict:
    meta = {"profile": [perfil], "versionId": "1"}
    if fecha:
        meta["lastUpdated"] = fecha
    return meta


def _es_instante_utc(valor) -> bool:
    return isinstance(valor, str) and bool(_PATRON_INSTANTE_UTC.match(valor))


def _referencia(recurso_o_ref) -> dict:
    """Construye una Reference FHIR a partir de un recurso, versión o texto."""
    if isinstance(recurso_o_ref, RecursoVersionado):
        recurso_o_ref = recurso_o_ref.vigente()
    if isinstance(recurso_o_ref, dict):
        rt = recurso_o_ref.get("resourceType")
        rid = recurso_o_ref.get("id")
        if not isinstance(rt, str) or not rt or not isinstance(rid, str) or not rid:
            raise ValueError("el recurso referenciado requiere resourceType e id")
        return {"reference": rt + "/" + rid}
    if isinstance(recurso_o_ref, str) and recurso_o_ref.strip():
        return {"reference": recurso_o_ref.strip()}
    raise ValueError("referencia FHIR inválida: use un recurso con id o 'Tipo/id'")


def _norm_lista(valor) -> list:
    if valor is None:
        return []
    if isinstance(valor, (dict, RecursoVersionado)):
        return [valor]
    if isinstance(valor, (list, tuple)):
        return list(valor)
    raise TypeError("se esperaba un recurso o una lista de recursos")


def _vigente(recurso) -> dict:
    if isinstance(recurso, RecursoVersionado):
        return recurso.vigente()
    if isinstance(recurso, dict):
        return copy.deepcopy(recurso)
    raise TypeError("se esperaba un recurso FHIR como diccionario o RecursoVersionado")


def _preparar_recurso(recurso, tipo_esperado=None, indice=0) -> dict:
    actual = _vigente(recurso)
    rt = actual.get("resourceType")
    if not isinstance(rt, str) or not rt:
        raise ValueError("el recurso FHIR carece de resourceType")
    if tipo_esperado is not None and rt != tipo_esperado:
        raise ValueError(
            "se esperaba un recurso " + tipo_esperado + " y se recibió " + rt
        )
    rid = actual.get("id")
    if not isinstance(rid, str) or not rid:
        actual["id"] = rt.lower() + "-sint-" + str(indice).zfill(3)
    return actual


def _fusionar(base: dict, cambios: dict) -> dict:
    for clave, valor in cambios.items():
        if isinstance(valor, dict) and isinstance(base.get(clave), dict):
            _fusionar(base[clave], valor)
        else:
            base[clave] = copy.deepcopy(valor)
    return base


def _version_actual(recurso: dict) -> int:
    meta = recurso.get("meta")
    if isinstance(meta, dict):
        vid = meta.get("versionId")
        if isinstance(vid, str) and vid.isdigit():
            return int(vid)
        if isinstance(vid, int) and not isinstance(vid, bool):
            return vid
    return 1


def _agregar_tag_meta(recurso: dict, sistema: str, codigo: str, display: str) -> None:
    meta = recurso.get("meta")
    if not isinstance(meta, dict):
        meta = {}
        recurso["meta"] = meta
    tags = meta.get("tag")
    if not isinstance(tags, list):
        tags = []
        meta["tag"] = tags
    for tag in tags:
        if isinstance(tag, dict) and tag.get("system") == sistema and tag.get("code") == codigo:
            return
    tags.append({"system": sistema, "code": codigo, "display": display})


# ---------------------------------------------------------------------------
# 3. Constructores de recursos FHIR R4 (datos sintéticos)
# ---------------------------------------------------------------------------


def construir_patient(
    *,
    id_recurso: str = "pac-sint-001",
    fecha=None,
    nombre_familia: str = "Sintético",
    nombres: list | None = None,
    genero: str = "female",
    fecha_nacimiento: str = "1990-01-01",
    documento_sintetico: str = "00000001",
) -> dict:
    """Patient con perfil nacional peruano e identificador de documento sintético."""
    if not documento_sintetico or not str(documento_sintetico).strip():
        raise ValueError("el Patient requiere un identificador de documento sintético")
    return {
        "resourceType": "Patient",
        "id": id_recurso,
        "meta": _meta(PERFIL_PACIENTE_PE, fecha),
        "identifier": [
            {
                "use": "official",
                "type": {
                    "coding": [
                        {
                            "system": "http://terminology.hl7.org/CodeSystem/v2-0203",
                            "code": "NN",
                            "display": "Documento Nacional de Identidad (sintético)",
                        }
                    ],
                    "text": "Documento Nacional de Identidad sintético",
                },
                "system": SISTEMA_DOCUMENTO_PACIENTE,
                "value": str(documento_sintetico),
            }
        ],
        "active": True,
        "name": [
            {
                "use": "official",
                "family": nombre_familia,
                "given": list(nombres) if nombres else ["Paciente", "Sintético"],
                "text": "Paciente Sintético de Ejemplo",
            }
        ],
        "gender": genero,
        "birthDate": fecha_nacimiento,
    }


def construir_practitioner(
    *,
    id_recurso: str = "prof-sint-001",
    fecha=None,
    colegiatura_sintetica: str = "CNP-000001",
    nombre_familia: str = "Profesional",
    nombres: list | None = None,
    genero: str = "female",
) -> dict:
    """Practitioner con identificador de colegiatura CNP sintético."""
    if not colegiatura_sintetica or not str(colegiatura_sintetica).strip():
        raise ValueError("el Practitioner requiere una colegiatura sintética")
    identificador = {
        "use": "official",
        "type": {
            "coding": [
                {
                    "system": SISTEMA_COLEGIATURA,
                    "code": "CNP",
                    "display": "Colegio de Nutricionistas del Perú (sintético)",
                }
            ],
            "text": "Colegiatura profesional sintética",
        },
        "system": SISTEMA_COLEGIATURA,
        "value": str(colegiatura_sintetica),
    }
    return {
        "resourceType": "Practitioner",
        "id": id_recurso,
        "meta": _meta(PERFIL_PRACTICIONARIO, fecha),
        "identifier": [identificador],
        "active": True,
        "name": [
            {
                "use": "official",
                "family": nombre_familia,
                "given": list(nombres) if nombres else ["Profesional", "Sintética"],
                "text": "Profesional Sintética de Ejemplo",
            }
        ],
        "gender": genero,
        "qualification": [
            {
                "code": {
                    "coding": [
                        {
                            "system": PERFIL_PRACTICIONARIO,
                            "code": "nutricionista",
                            "display": "Nutricionista",
                        }
                    ],
                    "text": "Nutricionista clínica (sintética)",
                },
                "identifier": [copy.deepcopy(identificador)],
            }
        ],
    }


def _codigo_observacion(codigo):
    if isinstance(codigo, str):
        if codigo not in OBSERVACIONES_PERFIL:
            raise ValueError("código de observación desconocido: " + repr(codigo))
        info = OBSERVACIONES_PERFIL[codigo]
        codeable = {
            "coding": [
                {
                    "system": LOINC,
                    "code": info["loinc"],
                    "display": info["display"],
                }
            ],
            "text": info["display"],
        }
        return codeable, info
    if isinstance(codigo, dict):
        coding = codigo.get("coding")
        if not isinstance(coding, list) or not coding or not isinstance(coding[0], dict):
            raise ValueError("el código de Observation requiere coding")
        if not coding[0].get("code") or not coding[0].get("system"):
            raise ValueError("el coding de Observation requiere system y code")
        info = {
            "unidad": None,
            "codigo_unidad": None,
            "categoria": "vital-signs",
            "grupo": "otras",
            "slug": str(coding[0]["code"]).lower().replace("_", "-"),
        }
        return copy.deepcopy(codigo), info
    raise ValueError("código de observación inválido")


def construir_observation(
    codigo,
    paciente_id: str,
    *,
    valor=None,
    unidad: str | None = None,
    codigo_unidad: str | None = None,
    data_absent_reason=None,
    texto_ausencia: str | None = None,
    origen: str = ORIGEN_MEDIDO_PROFESIONAL,
    regla_clinica: dict | None = None,
    profesional_id: str | None = None,
    fecha=None,
    resource_id: str | None = None,
    estado: str = "final",
) -> dict:
    """Construye una Observation aplicando la regla «Sin dato» y el origen del valor.

    Debe recibir exactamente uno de 'valor' (numérico distinto de cero) o
    'data_absent_reason'. Si el origen es calculado por regla, exige
    'regla_clinica' con rule_id y rule_version.
    """
    codeable, info = _codigo_observacion(codigo)
    ss = _ahora(fecha)

    if origen not in ORIGENES_VALIDOS:
        raise ValueError("origen del valor no permitido: " + repr(origen))

    if valor is not None and data_absent_reason is not None:
        raise ValueError(
            "Regla «Sin dato»: la Observation no puede llevar valor y dataAbsentReason a la vez"
        )
    if valor is None and data_absent_reason is None:
        raise ValueError(
            "Regla «Sin dato»: la Observation requiere valueQuantity o dataAbsentReason"
        )

    if valor is not None:
        if isinstance(valor, bool) or not isinstance(valor, (int, float)):
            raise ValueError("Regla «Sin dato»: el valor debe ser numérico")
        if not math.isfinite(valor):
            raise ValueError("Regla «Sin dato»: el valor debe ser finito (no NaN ni Infinity)")
        if valor == 0:
            raise ValueError(
                "Regla «Sin dato»: el cero no puede usarse como ausencia; use dataAbsentReason"
            )
        unidad_final = unidad if unidad is not None else info.get("unidad")
        codigo_unidad_final = (
            codigo_unidad if codigo_unidad is not None else info.get("codigo_unidad")
        )
        if not unidad_final or not codigo_unidad_final:
            raise ValueError("la Observation con valor requiere unidad y código UCUM")
    else:
        unidad_final = None
        codigo_unidad_final = None

    if origen == ORIGEN_CALCULADO_REGLA:
        if not isinstance(regla_clinica, dict):
            raise ValueError("una observación calculada requiere regla_clinica")
        rule_id = regla_clinica.get("rule_id")
        rule_version = regla_clinica.get("rule_version")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("regla_clinica.rule_id es obligatorio")
        if not isinstance(rule_version, str) or not rule_version.strip():
            raise ValueError("regla_clinica.rule_version es obligatorio")
    elif regla_clinica is not None:
        raise ValueError("regla_clinica solo aplica cuando el origen es calculado_por_regla")

    extensiones = [{"url": EXT_ORIGEN_VALOR, "valueCode": origen}]
    if origen == ORIGEN_CALCULADO_REGLA:
        sub = [
            {"url": "rule_id", "valueString": str(regla_clinica["rule_id"]).strip()},
            {
                "url": "rule_version",
                "valueString": str(regla_clinica["rule_version"]).strip(),
            },
        ]
        if regla_clinica.get("rule_sha256"):
            sub.append(
                {"url": "rule_sha256", "valueString": str(regla_clinica["rule_sha256"])}
            )
        extensiones.append({"url": EXT_REGLA_CLINICA, "extension": sub})

    if resource_id is None:
        resource_id = "obs-" + info["slug"] + "-" + paciente_id

    observacion = {
        "resourceType": "Observation",
        "id": resource_id,
        "meta": _meta(PERFIL_OBSERVACION, ss),
        "status": estado,
        "category": [
            {
                "coding": [
                    {
                        "system": SISTEMA_CATEGORIA_OBSERVACION,
                        "code": info["categoria"],
                        "display": info["categoria"],
                    }
                ]
            }
        ],
        "code": codeable,
        "subject": {"reference": "Patient/" + paciente_id},
        "effectiveDateTime": ss,
        "issued": ss,
        "extension": extensiones,
    }
    if profesional_id:
        observacion["performer"] = [{"reference": "Practitioner/" + profesional_id}]

    if valor is not None:
        observacion["valueQuantity"] = {
            "value": valor,
            "unit": unidad_final,
            "system": UCUM,
            "code": codigo_unidad_final,
        }
    else:
        if isinstance(data_absent_reason, dict):
            motivo = copy.deepcopy(data_absent_reason)
        else:
            codigo_motivo = str(data_absent_reason).strip()
            if not codigo_motivo:
                raise ValueError("dataAbsentReason no puede estar vacío")
            motivo = {
                "coding": [
                    {
                        "system": SISTEMA_MOTIVO_AUSENCIA,
                        "code": codigo_motivo,
                        "display": MOTIVOS_AUSENCIA.get(codigo_motivo, codigo_motivo),
                    }
                ]
            }
        if texto_ausencia:
            motivo["text"] = texto_ausencia
        observacion["dataAbsentReason"] = motivo

    return observacion


def construir_observacion_sin_dato(
    codigo,
    paciente_id: str,
    *,
    motivo: str = "not-performed",
    texto_ausencia: str | None = "Medición no realizada",
    origen: str = ORIGEN_MEDIDO_PROFESIONAL,
    regla_clinica: dict | None = None,
    profesional_id: str | None = None,
    fecha=None,
    resource_id: str | None = None,
) -> dict:
    """Atajo para una Observation sin dato: dataAbsentReason y nunca cero."""
    return construir_observation(
        codigo,
        paciente_id,
        valor=None,
        data_absent_reason=motivo,
        texto_ausencia=texto_ausencia,
        origen=origen,
        regla_clinica=regla_clinica,
        profesional_id=profesional_id,
        fecha=fecha,
        resource_id=resource_id,
    )


def construir_observaciones_nutricionales(
    paciente_id: str,
    profesional_id: str | None = None,
    *,
    valores: dict | None = None,
    fecha=None,
) -> list:
    """Construye las 10 observaciones del perfil nutricional con datos sintéticos.

    'valores' permite sobrescribir cada clave del catálogo: un número, None
    (para registrar ausencia con dataAbsentReason) o un diccionario con
    'valor' o 'ausencia', 'origen' y 'regla_clinica'.
    """
    sobrescrituras = dict(valores or {})
    desconocidas = set(sobrescrituras) - set(OBSERVACIONES_PERFIL)
    if desconocidas:
        raise ValueError(
            "claves de observación desconocidas: " + ", ".join(sorted(desconocidas))
        )

    resultado = []
    for clave in OBSERVACIONES_PERFIL:
        especificacion = copy.deepcopy(VALORES_SINTETICOS_NUTRICIONALES[clave])
        if clave in sobrescrituras:
            cambio = sobrescrituras[clave]
            if cambio is None:
                especificacion["valor"] = None
                especificacion["ausencia"] = "not-performed"
            elif isinstance(cambio, (int, float)) and not isinstance(cambio, bool):
                especificacion["valor"] = cambio
                especificacion.setdefault("origen", ORIGEN_MEDIDO_PROFESIONAL)
            elif isinstance(cambio, dict):
                especificacion.update(copy.deepcopy(cambio))
            else:
                raise ValueError("sobrescritura inválida para la observación " + clave)

        ausencia = especificacion.get("ausencia")
        valor = especificacion.get("valor")
        if ausencia is not None:
            resultado.append(
                construir_observation(
                    clave,
                    paciente_id,
                    valor=None,
                    data_absent_reason=ausencia,
                    texto_ausencia=especificacion.get("texto_ausencia"),
                    origen=especificacion.get("origen", ORIGEN_MEDIDO_PROFESIONAL),
                    regla_clinica=especificacion.get("regla_clinica"),
                    profesional_id=profesional_id,
                    fecha=fecha,
                )
            )
        else:
            resultado.append(
                construir_observation(
                    clave,
                    paciente_id,
                    valor=valor,
                    origen=especificacion.get("origen", ORIGEN_MEDIDO_PROFESIONAL),
                    regla_clinica=especificacion.get("regla_clinica"),
                    profesional_id=profesional_id,
                    fecha=fecha,
                )
            )
    return resultado


def construir_allergy_intolerance(
    paciente_id: str,
    profesional_id: str | None = None,
    *,
    fecha=None,
    resource_id: str = "aler-sint-001",
    texto: str = "Alergia sintética de ejemplo a la proteína de leche de vaca",
    categoria: str = "food",
    tipo: str = "allergy",
    criticidad: str = "low",
    estado_clinico: str = "active",
    verificado: str = "confirmed",
) -> dict:
    """AllergyIntolerance sintética a partir de texto libre normalizado."""
    ss = _ahora(fecha)
    recurso = {
        "resourceType": "AllergyIntolerance",
        "id": resource_id,
        "meta": _meta(PERFIL_ALERGIA, ss),
        "clinicalStatus": {
            "coding": [
                {
                    "system": SISTEMA_ESTADO_CLINICO_ALERGIA,
                    "code": estado_clinico,
                    "display": estado_clinico,
                }
            ]
        },
        "verificationStatus": {
            "coding": [
                {
                    "system": SISTEMA_VERIFICACION_ALERGIA,
                    "code": verificado,
                    "display": verificado,
                }
            ]
        },
        "type": tipo,
        "category": [categoria],
        "criticality": criticidad,
        "code": {
            "coding": [
                {
                    "system": SISTEMA_ALERGENO_SINTETICO,
                    "code": "ALERG-SINT-001",
                    "display": texto,
                }
            ],
            "text": texto,
        },
        "patient": {"reference": "Patient/" + paciente_id},
        "recordedDate": ss,
        "reaction": [
            {
                "manifestation": [{"text": "Reacción sintética leve de ejemplo"}],
                "severity": "mild",
            }
        ],
    }
    if profesional_id:
        recurso["recorder"] = {"reference": "Practitioner/" + profesional_id}
    return recurso


def construir_condition(
    paciente_id: str,
    profesional_id: str | None = None,
    *,
    fecha=None,
    resource_id: str = "cond-sint-001",
    codigo_cie10: str = "E66.9",
    texto: str = "Diagnóstico nutricional sintético de ejemplo (CIE-10 E66.9)",
    estado_clinico: str = "active",
    verificado: str = "confirmed",
) -> dict:
    """Condition con codificación CIE-10 y estado clínico."""
    ss = _ahora(fecha)
    recurso = {
        "resourceType": "Condition",
        "id": resource_id,
        "meta": _meta(PERFIL_CONDICION, ss),
        "clinicalStatus": {
            "coding": [
                {
                    "system": SISTEMA_ESTADO_CLINICO_CONDICION,
                    "code": estado_clinico,
                    "display": estado_clinico,
                }
            ]
        },
        "verificationStatus": {
            "coding": [
                {
                    "system": SISTEMA_VERIFICACION_CONDICION,
                    "code": verificado,
                    "display": verificado,
                }
            ]
        },
        "category": [
            {
                "coding": [
                    {
                        "system": SISTEMA_CATEGORIA_CONDICION,
                        "code": "problem-list-item",
                        "display": "Lista de problemas",
                    }
                ]
            }
        ],
        "code": {
            "coding": [
                {
                    "system": SISTEMA_CIE10,
                    "code": codigo_cie10,
                    "display": "Obesidad, no especificada",
                }
            ],
            "text": texto,
        },
        "subject": {"reference": "Patient/" + paciente_id},
        "recordedDate": ss,
    }
    if profesional_id:
        recurso["recorder"] = {"reference": "Practitioner/" + profesional_id}
        recurso["asserter"] = {"reference": "Practitioner/" + profesional_id}
    return recurso


def construir_medication_statement(
    paciente_id: str,
    tipo_producto: str = "medicamento",
    *,
    profesional_id: str | None = None,
    fecha=None,
    resource_id: str | None = None,
    codigo: str | None = None,
    texto: str | None = None,
    estado: str = "active",
) -> dict:
    """MedicationStatement que separa medicamento de suplemento mediante extensión."""
    if tipo_producto not in ("medicamento", "suplemento"):
        raise ValueError("tipo_producto debe ser 'medicamento' o 'suplemento'")
    ss = _ahora(fecha)
    if codigo is None:
        codigo = "MED-SINT-001" if tipo_producto == "medicamento" else "SUP-SINT-001"
    if texto is None:
        texto = (
            "Medicamento sintético de ejemplo"
            if tipo_producto == "medicamento"
            else "Suplemento nutricional sintético de ejemplo"
        )
    if resource_id is None:
        resource_id = "med-" + tipo_producto + "-sint-001"
    recurso = {
        "resourceType": "MedicationStatement",
        "id": resource_id,
        "meta": _meta(PERFIL_MEDICACION, ss),
        "extension": [
            {"url": EXT_TIPO_PRODUCTO, "valueCode": tipo_producto}
        ],
        "status": estado,
        "medicationCodeableConcept": {
            "coding": [
                {
                    "system": SISTEMA_MEDICAMENTO_SINTETICO,
                    "code": codigo,
                    "display": texto,
                }
            ],
            "text": texto,
        },
        "subject": {"reference": "Patient/" + paciente_id},
        "effectiveDateTime": ss,
        "dateAsserted": ss,
        "dosage": [{"text": "Indicación sintética de ejemplo"}],
    }
    if profesional_id:
        recurso["informationSource"] = {
            "reference": "Practitioner/" + profesional_id
        }
    return recurso


def construir_nutrition_order(
    paciente_id: str,
    profesional_id: str,
    *,
    fecha=None,
    resource_id: str = "orden-nut-sint-001",
    descripcion: str = "Plan alimentario sintético de ejemplo",
    estado: str = "active",
    intencion: str = "order",
) -> dict:
    """NutritionOrder con la indicación nutricional vigente."""
    ss = _ahora(fecha)
    return {
        "resourceType": "NutritionOrder",
        "id": resource_id,
        "meta": _meta(PERFIL_ORDEN_NUTRICIONAL, ss),
        "identifier": [
            {
                "system": SISTEMA_IDENTIFICADOR_IPS,
                "value": "ORDEN-NUT-SINT-001",
            }
        ],
        "status": estado,
        "intent": intencion,
        "patient": {"reference": "Patient/" + paciente_id},
        "dateTime": ss,
        "orderer": {"reference": "Practitioner/" + profesional_id},
        "oralDiet": {
            "type": [
                {
                    "coding": [
                        {
                            "system": SISTEMA_PROCEDIMIENTO_NUTRICIONAL,
                            "code": "dieta-nutricional-sintetica",
                            "display": descripcion,
                        }
                    ],
                    "text": descripcion,
                }
            ],
            "schedule": [
                {
                    "repeat": {
                        "frequency": 3,
                        "period": 1,
                        "periodUnit": "d",
                    }
                }
            ],
            "text": descripcion,
        },
        "note": [{"text": "Orden nutricional sintética de ejemplo"}],
    }


def construir_nutrition_product(
    *,
    fecha=None,
    resource_id: str = "prod-nut-sint-001",
    codigo: str = "PROD-SINT-001",
    nombre: str = "Preparación proteica sintética de ejemplo",
    estado: str = "active",
) -> dict:
    """NutritionProduct para productos y preparaciones nutricionales."""
    ss = _ahora(fecha)
    return {
        "resourceType": "NutritionProduct",
        "id": resource_id,
        "meta": _meta(PERFIL_PRODUCTO_NUTRICIONAL, ss),
        "status": estado,
        "category": [
            {
                "coding": [
                    {
                        "system": SISTEMA_PRODUCTO_SINTETICO,
                        "code": "suplemento-nutricional",
                        "display": "Suplemento nutricional",
                    }
                ]
            }
        ],
        "code": {
            "coding": [
                {
                    "system": SISTEMA_PRODUCTO_SINTETICO,
                    "code": codigo,
                    "display": nombre,
                }
            ],
            "text": nombre,
        },
        "nutrient": [
            {
                "nutrient": {
                    "coding": [
                        {
                            "system": SISTEMA_PRODUCTO_SINTETICO,
                            "code": "proteina",
                            "display": "Proteína",
                        }
                    ],
                    "text": "Proteína",
                },
                "amount": {"value": 20, "unit": "g", "system": UCUM, "code": "g"},
            }
        ],
    }


def construir_care_plan(
    paciente_id: str,
    profesional_id: str,
    *,
    fecha=None,
    resource_id: str = "plan-cuidado-sint-001",
    titulo: str = "Plan de cuidado nutricional sintético",
    descripcion: str = "Plan de ejemplo con datos sintéticos para revisión periódica",
    estado: str = "active",
    intencion: str = "plan",
) -> dict:
    """CarePlan nutricional con objetivo, vigencia y actividad."""
    ss = _ahora(fecha)
    return {
        "resourceType": "CarePlan",
        "id": resource_id,
        "meta": _meta(PERFIL_PLAN_CUIDADO, ss),
        "status": estado,
        "intent": intencion,
        "title": titulo,
        "description": descripcion,
        "subject": {"reference": "Patient/" + paciente_id},
        "period": {"start": ss},
        "created": ss,
        "author": {"reference": "Practitioner/" + profesional_id},
        "activity": [
            {
                "detail": {
                    "code": {
                        "coding": [
                            {
                                "system": SISTEMA_PROCEDIMIENTO_NUTRICIONAL,
                                "code": "seguimiento-nutricional",
                                "display": "Seguimiento nutricional",
                            }
                        ],
                        "text": "Seguimiento nutricional sintético",
                    },
                    "status": "in-progress",
                    "description": "Actividad nutricional sintética de ejemplo",
                }
            }
        ],
    }


def construir_procedure(
    paciente_id: str,
    profesional_id: str,
    *,
    fecha=None,
    resource_id: str = "proc-consejeria-sint-001",
    texto: str = "Consejería nutricional sintética de ejemplo",
    estado: str = "completed",
) -> dict:
    """Procedure de consejería nutricional."""
    ss = _ahora(fecha)
    return {
        "resourceType": "Procedure",
        "id": resource_id,
        "meta": _meta(PERFIL_PROCEDIMIENTO, ss),
        "status": estado,
        "category": {
            "coding": [
                {
                    "system": SISTEMA_PROCEDIMIENTO_NUTRICIONAL,
                    "code": "consejeria-nutricional",
                    "display": "Consejería nutricional",
                }
            ]
        },
        "code": {
            "coding": [
                {
                    "system": SISTEMA_SNOMED,
                    "code": "409063005",
                    "display": "Consejería",
                }
            ],
            "text": texto,
        },
        "subject": {"reference": "Patient/" + paciente_id},
        "performer": [
            {
                "actor": {"reference": "Practitioner/" + profesional_id},
                "onBehalfOf": {"display": "Establecimiento sintético de ejemplo"},
            }
        ],
        "performedDateTime": ss,
        "note": [{"text": texto}],
    }


def construir_provenance(
    objetivos,
    profesional_id: str,
    *,
    fecha=None,
    resource_id: str = "prov-sint-001",
    llave_privada=None,
) -> dict:
    """Provenance firmado por el profesional que declara autoría y fecha.

    Incluye la extensión canonical-fhir-sha256 con la huella SHA-256 del JSON
    canónico del recurso objetivo en texto plano. La firma del profesional
    cubre esos mismos bytes canónicos, de modo que un centro externo pueda
    verificar autoría e integridad sobre un extracto descifrado sin la llave
    maestra del paciente. Si no se entrega 'llave_privada', se genera una
    llave Ed25519 efímera en memoria usando la librería cryptography que ya
    requiere crypto_core.
    """
    lista = _norm_lista(objetivos)
    if not lista:
        raise ValueError("Provenance requiere al menos un target")
    refs = [_referencia(o) for o in lista]
    contenidos = []
    for objetivo in lista:
        if not isinstance(objetivo, (dict, RecursoVersionado)):
            raise ValueError(
                "Provenance requiere el recurso objetivo para firmar su JSON canónico"
            )
        contenidos.append(json_canonico_recurso(objetivo))
    if len(contenidos) == 1:
        datos_firmados = contenidos[0]
    else:
        datos_firmados = cc.canonical_json([_vigente(o) for o in lista])
    huella_canonica = cc.sha256_hex(datos_firmados)
    grabado = _ahora(fecha)
    agente = {"who": {"reference": "Practitioner/" + profesional_id}}
    if llave_privada is None:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )
        except Exception as exc:
            raise ValueError(
                "se requiere llave_privada para firmar el Provenance"
            ) from exc
        llave_privada = Ed25519PrivateKey.generate()
    firma = cc.sign(llave_privada, datos_firmados)
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _Ed25519PrivateKey,
    )

    if isinstance(llave_privada, _Ed25519PrivateKey):
        etiqueta_alg = "Ed25519"
    elif isinstance(llave_privada, _ec.EllipticCurvePrivateKey) and isinstance(
        llave_privada.curve, _ec.SECP256R1
    ):
        etiqueta_alg = "ES256"
    else:
        etiqueta_alg = type(llave_privada).__name__
    return {
        "resourceType": "Provenance",
        "id": resource_id,
        "meta": _meta(PERFIL_PROCEDENCIA, grabado),
        "extension": [
            {
                "url": EXT_CANONICAL_FHIR_SHA256,
                "valueString": huella_canonica,
            }
        ],
        "target": refs,
        "recorded": grabado,
        "agent": [agente],
        "activity": {
            "coding": [
                {
                    "system": SISTEMA_FIRMA_CLINICA,
                    "code": "creacion-registro-clinico",
                    "display": "Creación de registro clínico",
                }
            ]
        },
        "signature": [
            {
                "type": [
                    {
                        "system": SISTEMA_FIRMA_CLINICA,
                        "code": "firma-profesional",
                        "display": f"Firma del profesional ({etiqueta_alg}, Protocolo NutriPlace v1)",
                    }
                ],
                "when": grabado,
                "who": {"reference": "Practitioner/" + profesional_id},
                "targetFormat": "application/fhir+json",
                "sigFormat": "application/octet-stream",
                "data": base64.b64encode(firma).decode("ascii"),
            }
        ],
    }


def construir_consent(
    paciente_id: str,
    profesional_id: str | None = None,
    *,
    fecha=None,
    resource_id: str = "cons-sint-001",
    estado: str = "active",
    proposito: str = "intercambio-externo",
    vigencia_desde: str | None = None,
    vigencia_hasta: str | None = None,
) -> dict:
    """Consent con alcance, categoría y propósito de intercambio externo."""
    ss = _ahora(fecha)
    provision = {
        "type": "permit",
        "purpose": [
            {
                "coding": [
                    {
                        "system": SISTEMA_CONSENTIMIENTO_POLITICA,
                        "code": proposito,
                        "display": "Intercambio externo de datos de salud",
                    }
                ]
            }
        ],
    }
    if vigencia_desde or vigencia_hasta:
        periodo = {}
        if vigencia_desde:
            periodo["start"] = vigencia_desde
        if vigencia_hasta:
            periodo["end"] = vigencia_hasta
        provision["period"] = periodo
    recurso = {
        "resourceType": "Consent",
        "id": resource_id,
        "meta": _meta(PERFIL_CONSENTIMIENTO, ss),
        "status": estado,
        "scope": {
            "coding": [
                {
                    "system": SISTEMA_ALCANCE_CONSENTIMIENTO,
                    "code": "patient-privacy",
                    "display": "Privacidad del paciente",
                }
            ]
        },
        "category": [
            {
                "coding": [
                    {
                        "system": LOINC,
                        "code": "59284-0",
                        "display": "Documento de consentimiento",
                    }
                ]
            }
        ],
        "patient": {"reference": "Patient/" + paciente_id},
        "dateTime": ss,
        "performer": [{"reference": "Patient/" + paciente_id}],
        "policyRule": {
            "coding": [
                {
                    "system": SISTEMA_CONSENTIMIENTO_POLITICA,
                    "code": proposito,
                    "display": "Propósito de intercambio externo (RENHICE)",
                }
            ]
        },
        "provision": provision,
    }
    if profesional_id:
        recurso["sourceReference"] = {"reference": "Practitioner/" + profesional_id}
    return recurso


def construir_diagnostic_report(
    paciente_id: str,
    profesional_id: str | None = None,
    *,
    resultados=None,
    fecha=None,
    resource_id: str = "diag-lab-sint-001",
    codigo_loinc: str = "24331-1",
    texto: str = "Perfil lipídico y glucosa sintéticos de ejemplo",
    estado: str = "final",
) -> dict:
    """DiagnosticReport de laboratorio: recurso de un segundo dominio clínico."""
    ss = _ahora(fecha)
    refs = [_referencia(o) for o in _norm_lista(resultados)]
    recurso = {
        "resourceType": "DiagnosticReport",
        "id": resource_id,
        "meta": _meta(PERFIL_INFORME_LABORATORIO, ss),
        "status": estado,
        "category": [
            {
                "coding": [
                    {
                        "system": SISTEMA_CATEGORIA_INFORME,
                        "code": "LAB",
                        "display": "Laboratorio",
                    }
                ]
            }
        ],
        "code": {
            "coding": [
                {
                    "system": LOINC,
                    "code": codigo_loinc,
                    "display": "Panel de lípidos en suero o plasma",
                }
            ],
            "text": texto,
        },
        "subject": {"reference": "Patient/" + paciente_id},
        "effectiveDateTime": ss,
        "issued": ss,
        "conclusion": "Informe de laboratorio sintético de ejemplo",
    }
    if profesional_id:
        recurso["performer"] = [{"reference": "Practitioner/" + profesional_id}]
    if refs:
        recurso["result"] = refs
    return recurso


def construir_composition(
    paciente_id: str,
    profesional_id: str,
    *,
    secciones=None,
    fecha=None,
    titulo: str | None = None,
    resource_id: str = "comp-ips-nutricion-001",
    estado: str = "final",
) -> dict:
    """Composition IPS nutricional con type LOINC 60591-5 y campos obligatorios."""
    ss = _ahora(fecha)
    if secciones is None:
        secciones = [{"title": "Resumen nutricional"}]
    if not isinstance(secciones, list):
        raise ValueError("secciones debe ser una lista")
    return {
        "resourceType": "Composition",
        "id": resource_id,
        "meta": _meta(PERFIL_COMPOSICION_IPS, ss),
        "identifier": {
            "system": SISTEMA_IDENTIFICADOR_IPS,
            "value": "IPS-" + resource_id + "-SINT",
        },
        "status": estado,
        "type": {
            "coding": [
                {
                    "system": LOINC,
                    "code": "60591-5",
                    "display": "Patient summary Document",
                }
            ],
            "text": "Resumen Internacional del Paciente (IPS)",
        },
        "subject": {"reference": "Patient/" + paciente_id},
        "date": ss,
        "author": [{"reference": "Practitioner/" + profesional_id}],
        "title": titulo
        or "Resumen Internacional del Paciente (IPS) - Nutrición clínica",
        "section": copy.deepcopy(secciones),
    }


# ---------------------------------------------------------------------------
# 4. Bundle IPS y ficha nutricional completa
# ---------------------------------------------------------------------------


def _refs_de(recursos) -> list:
    return [{"reference": r["resourceType"] + "/" + r["id"]} for r in recursos]


def _seccion(titulo: str, recursos: list, codigo_loinc: str | None = None) -> dict | None:
    if not recursos:
        return None
    seccion = {"title": titulo, "entry": _refs_de(recursos)}
    if codigo_loinc:
        seccion["code"] = {
            "coding": [{"system": LOINC, "code": codigo_loinc, "display": titulo}]
        }
    return seccion


def _secciones_ips(
    observaciones: list,
    alergias: list,
    condiciones: list,
    medicaciones: list,
    ordenes: list,
    productos: list,
    planes: list,
    procedimientos: list,
    consentimientos: list,
    extra: list,
) -> list:
    codigos_antro = {
        OBSERVACIONES_PERFIL[c]["loinc"]
        for c in ("peso", "talla", "imc", "grasa_corporal", "masa_muscular")
    }
    codigos_bio = {
        OBSERVACIONES_PERFIL[c]["loinc"]
        for c in (
            "glucosa",
            "colesterol_total",
            "colesterol_hdl",
            "colesterol_ldl",
            "trigliceridos",
        )
    }
    antro, bio, otras = [], [], []
    for obs in observaciones:
        code = None
        try:
            code = obs["code"]["coding"][0]["code"]
        except (KeyError, IndexError, TypeError):
            code = None
        if code in codigos_antro:
            antro.append(obs)
        elif code in codigos_bio:
            bio.append(obs)
        else:
            otras.append(obs)

    informes = [r for r in extra if r.get("resourceType") == "DiagnosticReport"]
    otros_extra = [r for r in extra if r.get("resourceType") != "DiagnosticReport"]

    candidatas = [
        _seccion("Antropometría y composición corporal", antro),
        _seccion("Bioquímica sanguínea (glucosa y perfil lipídico)", bio),
        _seccion("Otras observaciones nutricionales", otras),
        _seccion("Alergias e intolerancias", alergias, "48765-2"),
        _seccion("Problemas y diagnósticos", condiciones, "11450-4"),
        _seccion("Medicación y suplementación", medicaciones, "10160-0"),
        _seccion(
            "Orden y plan nutricional",
            ordenes + productos + planes,
            "18776-5",
        ),
        _seccion("Consejería nutricional y procedimientos", procedimientos, "47519-4"),
        _seccion("Estudios de laboratorio (segunda especialidad)", informes, "30954-2"),
        _seccion("Consentimiento informado", consentimientos),
        _seccion("Otros recursos clínicos", otros_extra),
    ]
    secciones = [s for s in candidatas if s]
    if not secciones:
        secciones.append({"title": "Resumen nutricional"})
    return secciones


def _full_url(recurso: dict) -> str:
    semilla = "urn:nutriplace:protocolo:v1:recurso/" + recurso["resourceType"] + "/" + recurso["id"]
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, semilla))


def construir_bundle_ips(
    paciente,
    profesional,
    observaciones,
    *,
    fecha=None,
    composicion=None,
    alergias=None,
    condiciones=None,
    medicaciones=None,
    ordenes_nutricionales=None,
    productos_nutricionales=None,
    planes_cuidado=None,
    procedimientos=None,
    procedencias=None,
    consentimientos=None,
    recursos_extra=None,
    bundle_id: str = "bundle-ips-nutricion-001",
    incluir_procedencia: bool = True,
) -> dict:
    """Construye un Bundle IPS de tipo document con datos sintéticos.

    Incluye Composition (IPS), Patient, Practitioner y al menos una
    Observation, más todos los recursos presentes. Si no se entrega
    'composicion', se arma una con secciones que referencian los recursos.
    Si no se entregan 'procedencias' y 'incluir_procedencia' es True, se crea
    un Provenance firmado por el profesional sobre la Composition.
    'recursos_extra' admite recursos de otros dominios (por ejemplo
    DiagnosticReport de laboratorio o Encounter de medicina general).
    """
    ts = _ahora(fecha)
    pac = _preparar_recurso(paciente, "Patient", 0)
    prof = _preparar_recurso(profesional, "Practitioner", 0)

    obs_lista = [
        _preparar_recurso(r, "Observation", i)
        for i, r in enumerate(_norm_lista(observaciones))
    ]
    if not obs_lista:
        raise ValueError("el Bundle IPS requiere al menos una Observation")

    def preparar_lista(valor, tipo, base=0):
        return [
            _preparar_recurso(r, tipo, base + i)
            for i, r in enumerate(_norm_lista(valor))
        ]

    alergias_l = preparar_lista(alergias, "AllergyIntolerance", 10)
    condiciones_l = preparar_lista(condiciones, "Condition", 20)
    medicaciones_l = preparar_lista(medicaciones, "MedicationStatement", 30)
    ordenes_l = preparar_lista(ordenes_nutricionales, "NutritionOrder", 40)
    productos_l = preparar_lista(productos_nutricionales, "NutritionProduct", 50)
    planes_l = preparar_lista(planes_cuidado, "CarePlan", 60)
    procedimientos_l = preparar_lista(procedimientos, "Procedure", 70)
    consentimientos_l = preparar_lista(consentimientos, "Consent", 80)
    extra_l = [
        _preparar_recurso(r, None, 90 + i)
        for i, r in enumerate(_norm_lista(recursos_extra))
    ]

    if composicion is None:
        secciones = _secciones_ips(
            obs_lista,
            alergias_l,
            condiciones_l,
            medicaciones_l,
            ordenes_l,
            productos_l,
            planes_l,
            procedimientos_l,
            consentimientos_l,
            extra_l,
        )
        comp = construir_composition(
            pac["id"],
            prof["id"],
            secciones=secciones,
            fecha=ts,
        )
    else:
        comp = _preparar_recurso(composicion, "Composition", 0)

    if procedencias is None:
        if incluir_procedencia:
            prov_l = [construir_provenance([comp], prof["id"], fecha=ts)]
        else:
            prov_l = []
    else:
        prov_l = preparar_lista(procedencias, "Provenance", 100)

    recursos = [comp, pac, prof] + obs_lista
    recursos += alergias_l + condiciones_l + medicaciones_l
    recursos += ordenes_l + productos_l + planes_l + procedimientos_l
    recursos += consentimientos_l + extra_l + prov_l

    vistos = set()
    entries = []
    for recurso in recursos:
        clave = (recurso["resourceType"], recurso["id"])
        if clave in vistos:
            raise ValueError(
                "recurso duplicado en el Bundle: "
                + recurso["resourceType"]
                + "/"
                + recurso["id"]
            )
        vistos.add(clave)
        entries.append(
            {
                "fullUrl": _full_url(recurso),
                "resource": copy.deepcopy(recurso),
            }
        )

    return {
        "resourceType": "Bundle",
        "id": bundle_id,
        "meta": {"profile": [PERFIL_BUNDLE_IPS]},
        "identifier": {
            "system": SISTEMA_IDENTIFICADOR_IPS,
            "value": "IPS-" + bundle_id + "-SINT",
        },
        "type": "document",
        "timestamp": ts,
        "entry": entries,
    }


def construir_ficha_nutricional(*, fecha=None) -> dict:
    """Ficha nutricional completa con datos sintéticos y su Bundle IPS."""
    ts = _ahora(fecha)
    paciente = construir_patient(fecha=ts)
    profesional = construir_practitioner(fecha=ts)
    observaciones = construir_observaciones_nutricionales(
        paciente["id"], profesional["id"], fecha=ts
    )
    alergia = construir_allergy_intolerance(
        paciente["id"], profesional["id"], fecha=ts
    )
    condicion = construir_condition(paciente["id"], profesional["id"], fecha=ts)
    medicacion = construir_medication_statement(
        paciente["id"], "medicamento", profesional_id=profesional["id"], fecha=ts
    )
    suplemento = construir_medication_statement(
        paciente["id"], "suplemento", profesional_id=profesional["id"], fecha=ts
    )
    producto = construir_nutrition_product(fecha=ts)
    orden = construir_nutrition_order(
        paciente["id"], profesional["id"], fecha=ts
    )
    plan = construir_care_plan(paciente["id"], profesional["id"], fecha=ts)
    procedimiento = construir_procedure(
        paciente["id"], profesional["id"], fecha=ts
    )
    consentimiento = construir_consent(
        paciente["id"], profesional["id"], fecha=ts
    )
    codigos_bioquimicos = {
        OBSERVACIONES_PERFIL[k]["loinc"]
        for k in (
            "glucosa",
            "colesterol_total",
            "colesterol_hdl",
            "colesterol_ldl",
            "trigliceridos",
        )
    }
    bioquimicas = [
        o
        for o in observaciones
        if any(
            isinstance(c, dict) and c.get("code") in codigos_bioquimicos
            for c in o.get("code", {}).get("coding", [])
        )
    ]
    informe = construir_diagnostic_report(
        paciente["id"],
        profesional["id"],
        resultados=bioquimicas,
        fecha=ts,
    )
    bundle = construir_bundle_ips(
        paciente,
        profesional,
        observaciones,
        fecha=ts,
        alergias=[alergia],
        condiciones=[condicion],
        medicaciones=[medicacion, suplemento],
        ordenes_nutricionales=[orden],
        productos_nutricionales=[producto],
        planes_cuidado=[plan],
        procedimientos=[procedimiento],
        consentimientos=[consentimiento],
        recursos_extra=[informe],
    )
    recursos = [e["resource"] for e in bundle["entry"]]
    composicion = next(r for r in recursos if r["resourceType"] == "Composition")
    procedencia = next(r for r in recursos if r["resourceType"] == "Provenance")
    return {
        "paciente": paciente,
        "profesional": profesional,
        "observaciones": observaciones,
        "alergia": alergia,
        "condicion": condicion,
        "medicacion": medicacion,
        "suplemento": suplemento,
        "producto": producto,
        "orden": orden,
        "plan": plan,
        "procedimiento": procedimiento,
        "consentimiento": consentimiento,
        "informe_laboratorio": informe,
        "composicion": composicion,
        "procedencia": procedencia,
        "bundle": bundle,
    }


# ---------------------------------------------------------------------------
# 5. Validador propio del Bundle IPS (sin dependencias externas)
# ---------------------------------------------------------------------------


def _validar_identificador(recurso: dict, prefijo: str, errores: list) -> None:
    identificadores = recurso.get("identifier")
    if not isinstance(identificadores, list) or not identificadores:
        errores.append(prefijo + "requiere identifier con al menos un elemento")
        return
    hay_valor = False
    for ident in identificadores:
        if isinstance(ident, dict) and isinstance(ident.get("value"), str) and ident["value"].strip():
            hay_valor = True
            break
    if not hay_valor:
        errores.append(prefijo + "el identifier debe incluir un value no vacío")


def _validar_composition(recurso: dict, prefijo: str, errores: list) -> None:
    for campo in ("status", "type", "date", "author", "title"):
        if campo not in recurso:
            errores.append(prefijo + "falta el campo obligatorio " + campo)
    if "status" in recurso and (
        not isinstance(recurso.get("status"), str) or not recurso["status"].strip()
    ):
        errores.append(prefijo + "status debe ser texto no vacío")
    if "date" in recurso and not _es_instante_utc(recurso.get("date")):
        errores.append(prefijo + "date debe ser un instante ISO 8601 UTC")
    if "title" in recurso and (
        not isinstance(recurso.get("title"), str) or not recurso["title"].strip()
    ):
        errores.append(prefijo + "title debe ser texto no vacío")
    if "author" in recurso:
        autores = recurso.get("author")
        if not isinstance(autores, list) or not autores:
            errores.append(prefijo + "author debe ser una lista no vacía")
    tipo = recurso.get("type")
    coding = tipo.get("coding") if isinstance(tipo, dict) else None
    tiene_ips = isinstance(coding, list) and any(
        isinstance(c, dict)
        and c.get("system") == LOINC
        and c.get("code") == "60591-5"
        for c in coding
    )
    if "type" in recurso and not tiene_ips:
        errores.append(prefijo + "type debe incluir el código LOINC 60591-5")
    sujeto = recurso.get("subject")
    if sujeto is not None:
        if not isinstance(sujeto, dict) or not isinstance(sujeto.get("reference"), str):
            errores.append(prefijo + "subject debe ser una Reference con reference")


def _validar_observation(recurso: dict, prefijo: str, errores: list) -> None:
    if not isinstance(recurso.get("status"), str) or not recurso["status"].strip():
        errores.append(prefijo + "requiere status")
    codigo = recurso.get("code")
    coding = codigo.get("coding") if isinstance(codigo, dict) else None
    if not isinstance(coding, list) or not coding:
        errores.append(prefijo + "requiere code con coding")
    tiene_valor = "valueQuantity" in recurso
    tiene_ausencia = "dataAbsentReason" in recurso
    if tiene_valor and tiene_ausencia:
        errores.append(
            prefijo + "no puede llevar valueQuantity y dataAbsentReason a la vez"
        )
    elif not tiene_valor and not tiene_ausencia:
        errores.append(
            prefijo + "debe llevar exactamente uno de valueQuantity o dataAbsentReason"
        )
    if tiene_valor:
        vq = recurso.get("valueQuantity")
        if not isinstance(vq, dict):
            errores.append(prefijo + "valueQuantity debe ser un objeto")
        else:
            valor = vq.get("value")
            if isinstance(valor, bool) or not isinstance(valor, (int, float)):
                errores.append(prefijo + "valueQuantity.value debe ser numérico")
            elif not math.isfinite(valor):
                errores.append(prefijo + "valueQuantity.value debe ser finito")
            elif valor == 0:
                errores.append(
                    prefijo
                    + "el cero no puede usarse como ausencia; use dataAbsentReason"
                )
            if "unit" in vq and not isinstance(vq.get("unit"), str):
                errores.append(prefijo + "valueQuantity.unit debe ser texto")
    if tiene_ausencia:
        dar = recurso.get("dataAbsentReason")
        if not isinstance(dar, dict):
            errores.append(prefijo + "dataAbsentReason debe ser un objeto")
        else:
            dar_coding = dar.get("coding")
            if (
                not isinstance(dar_coding, list)
                or not dar_coding
            ) and not (isinstance(dar.get("text"), str) and dar["text"].strip()):
                errores.append(prefijo + "dataAbsentReason requiere coding o text")

    extensiones = recurso.get("extension")
    origen = None
    regla = None
    if isinstance(extensiones, list):
        for ext in extensiones:
            if not isinstance(ext, dict):
                continue
            if ext.get("url") == EXT_ORIGEN_VALOR:
                origen = ext.get("valueCode")
            elif ext.get("url") == EXT_REGLA_CLINICA:
                regla = ext
    if origen not in ORIGENES_VALIDOS:
        errores.append(
            prefijo + "debe declarar el origen del valor (medido, referido o calculado)"
        )
    elif origen == ORIGEN_CALCULADO_REGLA:
        sub = regla.get("extension") if isinstance(regla, dict) else None
        claves = {
            e.get("url"): e.get("valueString")
            for e in (sub or [])
            if isinstance(e, dict)
        }
        if not claves.get("rule_id") or not claves.get("rule_version"):
            errores.append(
                prefijo
                + "una observación calculada requiere regla_clinica con rule_id y rule_version"
            )


def _validar_provenance(recurso: dict, prefijo: str, errores: list) -> None:
    for campo in ("target", "agent", "recorded"):
        if campo not in recurso:
            errores.append(prefijo + "falta el campo obligatorio " + campo)
    if "target" in recurso:
        objetivo = recurso.get("target")
        if not isinstance(objetivo, list) or not objetivo:
            errores.append(prefijo + "target debe ser una lista no vacía")
    if "agent" in recurso:
        agente = recurso.get("agent")
        if not isinstance(agente, list) or not agente:
            errores.append(prefijo + "agent debe ser una lista no vacía")
    if "recorded" in recurso and not _es_instante_utc(recurso.get("recorded")):
        errores.append(prefijo + "recorded debe ser un instante ISO 8601 UTC")
    firmas = recurso.get("signature")
    if firmas is not None:
        if not isinstance(firmas, list) or not firmas:
            errores.append(prefijo + "signature debe ser una lista no vacía")
        else:
            for firma in firmas:
                if not isinstance(firma, dict):
                    errores.append(prefijo + "cada signature debe ser un objeto")
                    continue
                datos = firma.get("data")
                if not isinstance(datos, str) or not datos:
                    errores.append(prefijo + "signature requiere data")
                else:
                    try:
                        decodificado = base64.b64decode(datos, validate=True)
                        if not decodificado:
                            raise ValueError("vacía")
                    except Exception:
                        errores.append(prefijo + "signature.data no es base64 válido")


def _validar_consent(recurso: dict, prefijo: str, errores: list) -> None:
    if not isinstance(recurso.get("status"), str) or not recurso["status"].strip():
        errores.append(prefijo + "requiere status")
    alcance = recurso.get("scope")
    if not isinstance(alcance, dict) or not alcance:
        errores.append(prefijo + "requiere scope")
    categoria = recurso.get("category")
    if not isinstance(categoria, list) or not categoria:
        errores.append(prefijo + "requiere category")


def validar_bundle_ips(bundle) -> list:
    """Valida el Bundle IPS con reglas propias del Protocolo NutriPlace.

    Devuelve una lista de mensajes de error; lista vacía significa válido.
    Comprueba: tipo document, timestamp UTC, Composition con LOINC 60591-5 y
    campos obligatorios, Patient y Practitioner con identificador, Observation
    con valor o ausencia (nunca ambos, nunca cero como ausencia) y origen del
    valor, Provenance con target/agent/recorded y Consent con status/scope/
    category. No usa dependencias externas.
    """
    errores = []
    if not isinstance(bundle, dict):
        return ["El Bundle debe ser un objeto JSON"]
    if bundle.get("resourceType") != "Bundle":
        errores.append("resourceType debe ser 'Bundle'")
    if bundle.get("type") != "document":
        errores.append("El Bundle IPS debe ser de tipo 'document'")
    if not _es_instante_utc(bundle.get("timestamp")):
        errores.append("timestamp debe ser un instante ISO 8601 UTC terminado en Z")
    entries = bundle.get("entry")
    if not isinstance(entries, list) or len(entries) < 3:
        errores.append("entry debe ser una lista con al menos 3 elementos")
        entries = entries if isinstance(entries, list) else []
    if isinstance(entries, list) and len(entries) > 500:
        errores.append("entry no puede superar los 500 elementos")

    recursos = []
    vistos = set()
    for indice, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errores.append("entry[" + str(indice) + "] debe ser un objeto")
            continue
        campos_extra = sorted(set(entry) - {"fullUrl", "resource"})
        if campos_extra:
            errores.append(
                "entry["
                + str(indice)
                + "] contiene campos no permitidos: "
                + ", ".join(campos_extra)
            )
        if "fullUrl" in entry and (
            not isinstance(entry.get("fullUrl"), str)
            or len(entry["fullUrl"]) > 500
        ):
            errores.append("entry[" + str(indice) + "].fullUrl inválido")
        recurso = entry.get("resource")
        if not isinstance(recurso, dict):
            errores.append("entry[" + str(indice) + "].resource debe ser un objeto")
            continue
        rt = recurso.get("resourceType")
        if not isinstance(rt, str) or not re.fullmatch(r"[A-Z][A-Za-z]+", rt):
            errores.append(
                "entry[" + str(indice) + "].resource.resourceType inválido"
            )
            continue
        rid = recurso.get("id")
        if isinstance(rid, str) and rid:
            clave = (rt, rid)
            if clave in vistos:
                errores.append("recurso duplicado en el Bundle: " + rt + "/" + rid)
            vistos.add(clave)
        recursos.append((indice, recurso))

    conteo = Counter(r["resourceType"] for _, r in recursos)
    for obligatorio in ("Composition", "Patient", "Practitioner", "Observation"):
        if conteo[obligatorio] < 1:
            errores.append(
                "El Bundle IPS debe contener al menos un recurso " + obligatorio
            )

    for indice, recurso in recursos:
        rt = recurso["resourceType"]
        rid = recurso.get("id") if isinstance(recurso.get("id"), str) else "#" + str(indice)
        prefijo = "entry[" + str(indice) + "] " + rt + "/" + rid + ": "
        if rt == "Composition":
            _validar_composition(recurso, prefijo, errores)
        elif rt == "Patient":
            _validar_identificador(recurso, prefijo, errores)
        elif rt == "Practitioner":
            _validar_identificador(recurso, prefijo, errores)
        elif rt == "Observation":
            _validar_observation(recurso, prefijo, errores)
        elif rt == "Provenance":
            _validar_provenance(recurso, prefijo, errores)
        elif rt == "Consent":
            _validar_consent(recurso, prefijo, errores)
    return errores


def es_bundle_ips_valido(bundle) -> bool:
    """Atajo booleano sobre validar_bundle_ips."""
    return not validar_bundle_ips(bundle)


# ---------------------------------------------------------------------------
# 6. Versionado por adición: amend y entered_in_error
# ---------------------------------------------------------------------------


class RecursoVersionado:
    """Recurso FHIR con su cadena completa de versiones conservada.

    Cada versión es un registro nuevo que apunta a la anterior; el historial
    conserva la instantánea completa de cada versión, incluida la marcada como
    errónea. Ninguna versión anterior se sobrescribe ni se elimina.
    """

    def __init__(self, recurso: dict, historial: list):
        self._recurso = copy.deepcopy(recurso)
        self._historial = copy.deepcopy(historial)

    @property
    def recurso(self) -> dict:
        return copy.deepcopy(self._recurso)

    @property
    def historial(self) -> list:
        return copy.deepcopy(self._historial)

    @property
    def version(self) -> int:
        return _version_actual(self._recurso)

    def vigente(self) -> dict:
        return copy.deepcopy(self._recurso)

    def copiar_historial(self) -> list:
        return copy.deepcopy(self._historial)

    def json_canonico(self) -> bytes:
        return cc.canonical_json(self._recurso)

    def campos_envoltura_evento(self) -> dict:
        return campos_envoltura_evento(self._recurso)

    def __repr__(self) -> str:
        rt = self._recurso.get("resourceType")
        rid = self._recurso.get("id")
        return "RecursoVersionado(" + str(rt) + "/" + str(rid) + ", v" + str(self.version) + ")"


def _marcar_entered_in_error(recurso: dict) -> dict:
    rt = recurso.get("resourceType")
    if rt in _TIPOS_CON_ESTADO_ANULABLE and "status" in recurso:
        recurso["status"] = "entered-in-error"
    if rt == "AllergyIntolerance":
        recurso["verificationStatus"] = {
            "coding": [
                {
                    "system": SISTEMA_VERIFICACION_ALERGIA,
                    "code": "entered-in-error",
                    "display": "Registrado por error",
                }
            ]
        }
    elif rt == "Condition":
        recurso["verificationStatus"] = {
            "coding": [
                {
                    "system": SISTEMA_VERIFICACION_CONDICION,
                    "code": "entered-in-error",
                    "display": "Registrado por error",
                }
            ]
        }
    _agregar_tag_meta(
        recurso,
        SISTEMA_ESTADO_RECURSO,
        "entered-in-error",
        "Registro marcado como erróneo",
    )
    extensiones = recurso.get("extension")
    if not isinstance(extensiones, list):
        extensiones = []
    extensiones = [
        e
        for e in extensiones
        if not (isinstance(e, dict) and e.get("url") == EXT_ESTADO_VERSION)
    ]
    extensiones.append(
        {"url": EXT_ESTADO_VERSION, "valueCode": "entered_in_error"}
    )
    recurso["extension"] = extensiones
    return recurso


def _verificar_observation(recurso: dict) -> None:
    tiene_valor = "valueQuantity" in recurso
    tiene_ausencia = "dataAbsentReason" in recurso
    if tiene_valor == tiene_ausencia:
        raise ValueError(
            "Regla «Sin dato»: la Observation debe llevar exactamente uno de valueQuantity o dataAbsentReason"
        )
    if tiene_valor:
        vq = recurso.get("valueQuantity")
        valor = vq.get("value") if isinstance(vq, dict) else None
        if isinstance(valor, bool) or not isinstance(valor, (int, float)):
            raise ValueError("Regla «Sin dato»: valueQuantity.value debe ser numérico")
        if not math.isfinite(valor):
            raise ValueError("Regla «Sin dato»: valueQuantity.value debe ser finito")
        if valor == 0:
            raise ValueError(
                "Regla «Sin dato»: el cero no puede usarse como ausencia; use dataAbsentReason"
            )


def crear_version(
    recurso,
    operacion: str,
    change_reason: str | None = None,
    *,
    cambios=None,
    fecha=None,
):
    """Crea una versión nueva ('amend' o 'entered_in_error') con historial completo.

    Exige change_reason de 10 a 1000 caracteres; lanza ValueError si falta,
    está en blanco o no cumple la longitud del esquema del evento clínico.
    'cambios' puede ser un diccionario de cambios (fusión recursiva de objetos)
    o una función que recibe una copia del recurso y devuelve la versión nueva.
    """
    if operacion not in ("amend", "entered_in_error"):
        raise ValueError("operacion debe ser 'amend' o 'entered_in_error'")
    motivo = change_reason.strip() if isinstance(change_reason, str) else ""
    if not motivo:
        raise ValueError(
            "change_reason es obligatorio y no puede estar vacío en amend y entered_in_error"
        )
    if len(motivo) < 10:
        raise ValueError(
            "change_reason debe tener al menos 10 caracteres en amend y entered_in_error"
        )
    if len(motivo) > 1000:
        raise ValueError("change_reason no puede superar los 1000 caracteres")
    ts = _ahora(fecha)

    if isinstance(recurso, RecursoVersionado):
        base = recurso.vigente()
        historial = recurso.copiar_historial()
    elif isinstance(recurso, dict):
        base = copy.deepcopy(recurso)
        if not isinstance(base.get("resourceType"), str) or not base["resourceType"]:
            raise ValueError("el recurso FHIR carece de resourceType")
        historial = [
            {
                "version": _version_actual(base),
                "operacion": "create",
                "supersedes_version": None,
                "change_reason": None,
                "timestamp_utc": None,
                "sha256_recurso": cc.sha256_hex(cc.canonical_json(base)),
                "recurso": copy.deepcopy(base),
            }
        ]
    else:
        raise TypeError("recurso debe ser un diccionario FHIR o RecursoVersionado")

    version_previa = _version_actual(base)
    nueva = copy.deepcopy(base)

    if cambios is not None:
        if callable(cambios):
            resultado = cambios(copy.deepcopy(nueva))
            if isinstance(resultado, dict):
                nueva = resultado
            elif resultado is not None:
                raise ValueError("la función de cambios debe devolver un recurso o None")
        elif isinstance(cambios, dict):
            _fusionar(nueva, cambios)
        else:
            raise TypeError("cambios debe ser un diccionario o una función")

    if not isinstance(nueva, dict) or nueva.get("resourceType") != base.get("resourceType"):
        raise ValueError("los cambios no pueden alterar el resourceType del recurso")

    if operacion == "entered_in_error":
        _marcar_entered_in_error(nueva)

    if nueva.get("resourceType") == "Observation":
        _verificar_observation(nueva)

    nueva_version = version_previa + 1
    meta = nueva.get("meta")
    if not isinstance(meta, dict):
        meta = {}
        nueva["meta"] = meta
    meta["versionId"] = str(nueva_version)
    meta["lastUpdated"] = ts

    historial.append(
        {
            "version": nueva_version,
            "operacion": operacion,
            "supersedes_version": version_previa,
            "change_reason": motivo,
            "timestamp_utc": ts,
            "sha256_recurso": cc.sha256_hex(cc.canonical_json(nueva)),
            "recurso": copy.deepcopy(nueva),
        }
    )
    return RecursoVersionado(nueva, historial)


def amend(recurso, change_reason: str | None = None, *, cambios=None, fecha=None):
    """Versión corregida de un recurso; exige change_reason de 10 a 1000 caracteres."""
    return crear_version(
        recurso, "amend", change_reason, cambios=cambios, fecha=fecha
    )


def entered_in_error(
    recurso, change_reason: str | None = None, *, cambios=None, fecha=None
):
    """Marca el recurso como erróneo sin borrarlo; exige change_reason de 10 a 1000 caracteres."""
    return crear_version(
        recurso, "entered_in_error", change_reason, cambios=cambios, fecha=fecha
    )


def enmendar_recurso(recurso, change_reason: str | None = None, *, cambios=None, fecha=None):
    """Alias en español de amend."""
    return amend(recurso, change_reason, cambios=cambios, fecha=fecha)


def anular_recurso(recurso, change_reason: str | None = None, *, cambios=None, fecha=None):
    """Alias en español de entered_in_error."""
    return entered_in_error(recurso, change_reason, cambios=cambios, fecha=fecha)


# ---------------------------------------------------------------------------
# 7. Conversión al sobre del evento del registro clínico
# ---------------------------------------------------------------------------


def json_canonico_recurso(recurso) -> bytes:
    """JSON canónico (UTF-8, claves ordenadas, sin espacios) del recurso vigente."""
    actual = _vigente(recurso)
    if not isinstance(actual.get("resourceType"), str) or not actual["resourceType"]:
        raise ValueError("el recurso FHIR carece de resourceType")
    return cc.canonical_json(actual)


def campos_envoltura_evento(recurso) -> dict:
    """Campos de envoltura del evento: tipo, perfil y huella canónica del recurso."""
    actual = _vigente(recurso)
    rt = actual.get("resourceType")
    if not isinstance(rt, str) or not rt:
        raise ValueError("el recurso FHIR carece de resourceType")
    perfil = None
    meta = actual.get("meta")
    if isinstance(meta, dict):
        perfiles = meta.get("profile")
        if isinstance(perfiles, list) and perfiles and isinstance(perfiles[0], str):
            perfil = perfiles[0]
    huella = cc.sha256_hex(cc.canonical_json(actual))
    return {
        "fhir_resource_type": rt,
        "fhir_profile": perfil,
        "canonical_fhir_sha256": huella,
    }
