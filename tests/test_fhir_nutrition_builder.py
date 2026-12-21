"""Pruebas del constructor y validador FHIR R4 + perfil nacional + IPS.

Protocolo NutriPlace v1.0, Módulo 1 (nutrición clínica). Todos los datos son
sintéticos; no se usa red ni servicios en la nube.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_fhir_nutrition_builder.py

Requiere cryptography>=42 y jsonschema (declarados en requirements-dev.txt);
la validación contra JSON Schema es obligatoria.
"""

import base64
import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import crypto_core as cc
import fhir_nutrition_builder as fb

FECHA = "2026-12-21T15:00:00Z"
PACIENTE_ID = "pac-sint-001"
PROFESIONAL_ID = "prof-sint-001"

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


def esperar_error(tipo, fn, *args, contiene=None, **kwargs):
    try:
        fn(*args, **kwargs)
    except tipo as exc:
        if contiene is not None:
            assert contiene.lower() in str(exc).lower(), (
                "el mensaje de error no contiene " + repr(contiene) + ": " + str(exc)
            )
        return True
    except Exception as exc:
        raise AssertionError(
            "se esperaba " + tipo.__name__ + " y se obtuvo " + type(exc).__name__ + ": " + str(exc)
        )
    raise AssertionError("se esperaba " + tipo.__name__ + " y no se lanzó ningún error")


def recursos_por_tipo(bundle):
    por_tipo = {}
    for entry in bundle["entry"]:
        recurso = entry["resource"]
        por_tipo.setdefault(recurso["resourceType"], []).append(recurso)
    return por_tipo


def mutar_primer_recurso(bundle, tipo, mutador):
    copia = copy.deepcopy(bundle)
    for entry in copia["entry"]:
        if entry["resource"].get("resourceType") == tipo:
            mutador(entry["resource"])
            return copia
    raise AssertionError("no se encontró el recurso " + tipo + " en el Bundle")


def codigos_loinc(recurso):
    coding = recurso.get("code", {}).get("coding", [])
    return [c.get("code") for c in coding if isinstance(c, dict)]


def origen_de(observacion):
    for ext in observacion.get("extension", []):
        if ext.get("url") == fb.EXT_ORIGEN_VALOR:
            return ext.get("valueCode")
    return None


def regla_de(observacion):
    for ext in observacion.get("extension", []):
        if ext.get("url") == fb.EXT_REGLA_CLINICA:
            return {
                e.get("url"): e.get("valueString")
                for e in ext.get("extension", [])
                if isinstance(e, dict)
            }
    return None


@prueba
def test_ficha_nutricional_completa_con_datos_sinteticos():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]
    assert bundle["resourceType"] == "Bundle"
    assert bundle["type"] == "document"
    assert bundle["timestamp"] == FECHA
    assert fb.validar_bundle_ips(bundle) == []
    assert fb.es_bundle_ips_valido(bundle) is True

    por_tipo = recursos_por_tipo(bundle)
    for tipo in (
        "Composition",
        "Patient",
        "Practitioner",
        "Observation",
        "AllergyIntolerance",
        "Condition",
        "MedicationStatement",
        "NutritionOrder",
        "NutritionProduct",
        "CarePlan",
        "Procedure",
        "Provenance",
        "Consent",
        "DiagnosticReport",
    ):
        assert tipo in por_tipo and por_tipo[tipo], "falta el recurso " + tipo

    paciente = por_tipo["Patient"][0]
    assert paciente["identifier"][0]["value"] == "00000001"
    assert paciente["identifier"][0]["system"] == fb.SISTEMA_DOCUMENTO_PACIENTE
    assert paciente["meta"]["profile"] == [fb.PERFIL_PACIENTE_PE]
    assert "Sintético" in paciente["name"][0]["text"]

    profesional = por_tipo["Practitioner"][0]
    assert profesional["identifier"][0]["value"] == "CNP-000001"
    assert profesional["identifier"][0]["system"] == fb.SISTEMA_COLEGIATURA

    composicion = por_tipo["Composition"][0]
    assert composicion["status"] == "final"
    assert composicion["subject"]["reference"] == "Patient/" + PACIENTE_ID
    assert composicion["author"][0]["reference"] == "Practitioner/" + PROFESIONAL_ID
    assert composicion["title"]
    assert composicion["date"] == FECHA
    assert any(
        c.get("system") == fb.LOINC and c.get("code") == "60591-5"
        for c in composicion["type"]["coding"]
    )
    assert composicion["section"], "la Composition IPS debe tener secciones"

    observaciones = por_tipo["Observation"]
    assert len(observaciones) == 10
    loinc_esperados = {
        "29463-7",
        "8302-2",
        "39156-5",
        "41982-0",
        "73963-6",
        "2345-7",
        "2093-3",
        "2085-9",
        "2089-1",
        "2571-8",
    }
    loinc_presentes = set()
    for obs in observaciones:
        assert obs["status"] == "final"
        assert ("valueQuantity" in obs) != ("dataAbsentReason" in obs)
        assert obs["valueQuantity"]["value"] != 0
        assert obs["valueQuantity"]["system"] == fb.UCUM
        assert obs["subject"]["reference"] == "Patient/" + PACIENTE_ID
        origen = origen_de(obs)
        assert origen in fb.ORIGENES_VALIDOS
        if origen == fb.ORIGEN_CALCULADO_REGLA:
            regla = regla_de(obs)
            assert regla and regla.get("rule_id") and regla.get("rule_version")
        loinc_presentes.update(codigos_loinc(obs))
    assert loinc_esperados.issubset(loinc_presentes)
    origenes = {origen_de(o) for o in observaciones}
    assert origenes == set(fb.ORIGENES_VALIDOS)

    medicaciones = por_tipo["MedicationStatement"]
    tipos_producto = set()
    for med in medicaciones:
        for ext in med.get("extension", []):
            if ext.get("url") == fb.EXT_TIPO_PRODUCTO:
                tipos_producto.add(ext.get("valueCode"))
    assert tipos_producto == {"medicamento", "suplemento"}

    procedencia = por_tipo["Provenance"][0]
    assert procedencia["target"]
    assert procedencia["agent"][0]["who"]["reference"] == "Practitioner/" + PROFESIONAL_ID
    assert procedencia["recorded"] == FECHA
    firma = procedencia["signature"][0]
    assert firma["who"]["reference"] == "Practitioner/" + PROFESIONAL_ID
    assert len(base64.b64decode(firma["data"], validate=True)) == 64

    consentimiento = por_tipo["Consent"][0]
    assert consentimiento["status"] == "active"
    assert consentimiento["scope"]["coding"]
    assert consentimiento["category"]
    assert consentimiento["policyRule"]["coding"][0]["code"] == "intercambio-externo"


@prueba
def test_observation_sin_dato_usa_data_absent_reason_y_no_cero():
    obs = fb.construir_observacion_sin_dato(
        "trigliceridos",
        PACIENTE_ID,
        motivo="not-performed",
        profesional_id=PROFESIONAL_ID,
        fecha=FECHA,
    )
    assert obs["resourceType"] == "Observation"
    assert "valueQuantity" not in obs
    assert "dataAbsentReason" in obs
    assert obs["dataAbsentReason"]["coding"][0]["code"] == "not-performed"
    assert obs["dataAbsentReason"]["coding"][0]["system"] == fb.SISTEMA_MOTIVO_AUSENCIA
    assert obs["dataAbsentReason"]["text"] == "Medición no realizada"
    assert origen_de(obs) == fb.ORIGEN_MEDIDO_PROFESIONAL

    obs_directa = fb.construir_observation(
        "peso",
        PACIENTE_ID,
        data_absent_reason="unknown",
        origen=fb.ORIGEN_REFERIDO_PACIENTE,
        fecha=FECHA,
    )
    assert "valueQuantity" not in obs_directa
    assert obs_directa["dataAbsentReason"]["coding"][0]["code"] == "unknown"

    esperar_error(
        ValueError,
        fb.construir_observation,
        "peso",
        PACIENTE_ID,
        valor=0,
        fecha=FECHA,
        contiene="cero",
    )

    paciente = fb.construir_patient(fecha=FECHA)
    profesional = fb.construir_practitioner(fecha=FECHA)
    bundle = fb.construir_bundle_ips(
        paciente, profesional, [obs], fecha=FECHA
    )
    assert fb.validar_bundle_ips(bundle) == []
    obs_en_bundle = recursos_por_tipo(bundle)["Observation"][0]
    assert "dataAbsentReason" in obs_en_bundle
    assert "valueQuantity" not in obs_en_bundle


@prueba
def test_observation_rechaza_valor_y_ausencia_a_la_vez():
    esperar_error(
        ValueError,
        fb.construir_observation,
        "peso",
        PACIENTE_ID,
        valor=72.5,
        data_absent_reason="not-performed",
        fecha=FECHA,
        contiene="a la vez",
    )
    obs = fb.construir_observation(
        "peso",
        PACIENTE_ID,
        valor=72.5,
        profesional_id=PROFESIONAL_ID,
        fecha=FECHA,
    )
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]

    def poner_ambos(recurso):
        recurso["dataAbsentReason"] = {
            "coding": [
                {
                    "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                    "code": "not-performed",
                    "display": "No realizado",
                }
            ]
        }

    con_ambos = mutar_primer_recurso(bundle, "Observation", poner_ambos)
    errores = fb.validar_bundle_ips(con_ambos)
    assert any("a la vez" in e for e in errores), errores
    assert fb.es_bundle_ips_valido(con_ambos) is False

    def quitar_valor(recurso):
        recurso.pop("valueQuantity", None)

    sin_ninguno = mutar_primer_recurso(bundle, "Observation", quitar_valor)
    errores = fb.validar_bundle_ips(sin_ninguno)
    assert any("exactamente uno" in e for e in errores), errores

    def poner_cero(recurso):
        recurso["valueQuantity"]["value"] = 0

    con_cero = mutar_primer_recurso(bundle, "Observation", poner_cero)
    errores = fb.validar_bundle_ips(con_cero)
    assert any("cero" in e for e in errores), errores

    esperar_error(
        ValueError,
        fb.amend,
        obs,
        "Corrección que introduce ausencia sin quitar el valor",
        cambios={
            "dataAbsentReason": {
                "coding": [
                    {
                        "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                        "code": "not-performed",
                    }
                ]
            }
        },
        fecha=FECHA,
        contiene="Sin dato",
    )


@prueba
def test_amend_y_entered_in_error_conservan_historial():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    original = ficha["observaciones"][0]
    assert original["valueQuantity"]["value"] == 72.5
    assert original["status"] == "final"
    assert original["meta"]["versionId"] == "1"

    enmendado = fb.amend(
        original,
        "Corrección de peso tras nueva medición verificada",
        cambios={"valueQuantity": {"value": 73.0}},
        fecha="2026-12-21T16:00:00Z",
    )
    assert enmendado.version == 2
    assert enmendado.recurso["valueQuantity"]["value"] == 73.0
    assert enmendado.recurso["valueQuantity"]["unit"] == "kg"
    assert enmendado.recurso["meta"]["versionId"] == "2"
    assert original["valueQuantity"]["value"] == 72.5, "no se debe mutar el original"

    historial = enmendado.historial
    assert len(historial) == 2
    assert historial[0]["operacion"] == "create"
    assert historial[0]["recurso"]["valueQuantity"]["value"] == 72.5
    assert historial[0]["recurso"]["meta"]["versionId"] == "1"
    assert historial[1]["operacion"] == "amend"
    assert historial[1]["supersedes_version"] == 1
    assert historial[1]["change_reason"] == "Corrección de peso tras nueva medición verificada"
    assert historial[1]["recurso"]["valueQuantity"]["value"] == 73.0
    assert historial[0]["sha256_recurso"] != historial[1]["sha256_recurso"]

    anulado = fb.entered_in_error(
        enmendado,
        "Medición duplicada por error de carga",
        fecha="2026-12-21T16:30:00Z",
    )
    assert anulado.version == 3
    assert anulado.recurso["status"] == "entered-in-error"
    assert anulado.recurso["meta"]["versionId"] == "3"
    tags = anulado.recurso["meta"].get("tag", [])
    assert any(t.get("code") == "entered-in-error" for t in tags)
    assert any(
        e.get("url") == fb.EXT_ESTADO_VERSION and e.get("valueCode") == "entered_in_error"
        for e in anulado.recurso.get("extension", [])
    )
    historial3 = anulado.historial
    assert len(historial3) == 3
    assert historial3[0]["operacion"] == "create"
    assert historial3[0]["recurso"]["status"] == "final"
    assert historial3[0]["recurso"]["valueQuantity"]["value"] == 72.5
    assert historial3[1]["operacion"] == "amend"
    assert historial3[1]["recurso"]["status"] == "final"
    assert historial3[1]["recurso"]["valueQuantity"]["value"] == 73.0
    assert historial3[2]["operacion"] == "entered_in_error"
    assert historial3[2]["recurso"]["status"] == "entered-in-error"
    assert historial3[2]["change_reason"] == "Medición duplicada por error de carga"
    assert historial3[2]["supersedes_version"] == 2

    directo = fb.entered_in_error(
        original, "Registro creado por duplicado", fecha="2026-12-21T17:00:00Z"
    )
    assert directo.version == 2
    assert len(directo.historial) == 2
    assert directo.historial[0]["recurso"]["status"] == "final"
    assert directo.recurso["status"] == "entered-in-error"
    assert original["status"] == "final"


@prueba
def test_rechazo_amend_y_entered_in_error_sin_change_reason():
    obs = fb.construir_observation(
        "peso", PACIENTE_ID, valor=72.5, profesional_id=PROFESIONAL_ID, fecha=FECHA
    )
    esperar_error(ValueError, fb.amend, obs, contiene="change_reason")
    esperar_error(ValueError, fb.amend, obs, None, contiene="change_reason")
    esperar_error(ValueError, fb.amend, obs, "", contiene="change_reason")
    esperar_error(ValueError, fb.amend, obs, "   ", contiene="change_reason")
    esperar_error(ValueError, fb.entered_in_error, obs, contiene="change_reason")
    esperar_error(ValueError, fb.entered_in_error, obs, None, contiene="change_reason")
    esperar_error(ValueError, fb.entered_in_error, obs, "  ", contiene="change_reason")
    esperar_error(
        ValueError,
        fb.crear_version,
        obs,
        "create",
        "motivo de prueba válido",
        contiene="amend",
    )
    for corto in ("corto", "123456789", "   corto   "):
        esperar_error(ValueError, fb.amend, obs, corto, contiene="change_reason")
        esperar_error(
            ValueError, fb.entered_in_error, obs, corto, contiene="change_reason"
        )
    aceptado = fb.amend(obs, "1234567890")
    assert aceptado.version == 2
    assert obs["meta"]["versionId"] == "1"


@prueba
def test_bundle_ips_valido_y_bundle_sin_practitioner_invalido():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]
    assert fb.validar_bundle_ips(bundle) == []
    assert fb.es_bundle_ips_valido(bundle) is True

    sin_profesional = copy.deepcopy(bundle)
    sin_profesional["entry"] = [
        e
        for e in sin_profesional["entry"]
        if e["resource"].get("resourceType") != "Practitioner"
    ]
    errores = fb.validar_bundle_ips(sin_profesional)
    assert errores, "un Bundle sin Practitioner debe ser inválido"
    assert any("Practitioner" in e for e in errores), errores
    assert fb.es_bundle_ips_valido(sin_profesional) is False

    sin_observaciones = copy.deepcopy(bundle)
    sin_observaciones["entry"] = [
        e
        for e in sin_observaciones["entry"]
        if e["resource"].get("resourceType") != "Observation"
    ]
    errores_obs = fb.validar_bundle_ips(sin_observaciones)
    assert any("Observation" in e for e in errores_obs), errores_obs

    esperar_error(
        ValueError,
        fb.construir_bundle_ips,
        ficha["paciente"],
        ficha["profesional"],
        [],
        fecha=FECHA,
        contiene="Observation",
    )


@prueba
def test_recurso_de_segunda_especialidad_en_el_mismo_bundle():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]
    por_tipo = recursos_por_tipo(bundle)
    assert "DiagnosticReport" in por_tipo
    assert "Observation" in por_tipo
    informe = por_tipo["DiagnosticReport"][0]
    assert informe["status"] == "final"
    assert informe["meta"]["profile"] == [fb.PERFIL_INFORME_LABORATORIO]
    assert "24331-1" in [
        c.get("code") for c in informe["code"]["coding"]
    ]
    ids_obs = {r["id"] for r in por_tipo["Observation"]}
    assert informe["result"], "el informe debe referenciar observaciones"
    for ref in informe["result"]:
        tipo, rid = ref["reference"].split("/")
        assert tipo == "Observation"
        assert rid in ids_obs
    assert fb.validar_bundle_ips(bundle) == []

    env = fb.campos_envoltura_evento(informe)
    assert env == {
        "fhir_resource_type": "DiagnosticReport",
        "fhir_profile": fb.PERFIL_INFORME_LABORATORIO,
        "canonical_fhir_sha256": cc.sha256_hex(fb.json_canonico_recurso(informe)),
    }

    paciente = fb.construir_patient(fecha=FECHA)
    profesional = fb.construir_practitioner(fecha=FECHA)
    obs = fb.construir_observation(
        "glucosa",
        PACIENTE_ID,
        valor=92.0,
        origen=fb.ORIGEN_REFERIDO_PACIENTE,
        profesional_id=PROFESIONAL_ID,
        fecha=FECHA,
    )
    informe_min = fb.construir_diagnostic_report(
        PACIENTE_ID,
        PROFESIONAL_ID,
        resultados=[obs],
        fecha=FECHA,
    )
    bundle_min = fb.construir_bundle_ips(
        paciente,
        profesional,
        [obs],
        fecha=FECHA,
        recursos_extra=[informe_min],
    )
    assert fb.validar_bundle_ips(bundle_min) == []
    tipos_min = {e["resource"]["resourceType"] for e in bundle_min["entry"]}
    assert {"Composition", "Patient", "Practitioner", "Observation", "DiagnosticReport"}.issubset(
        tipos_min
    )


@prueba
def test_json_canonico_y_campos_envoltura_evento():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    obs = ficha["observaciones"][0]
    canon = fb.json_canonico_recurso(obs)
    assert isinstance(canon, bytes)
    assert canon == cc.canonical_json(obs)
    assert canon == json.dumps(
        obs, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")

    env = fb.campos_envoltura_evento(obs)
    assert set(env.keys()) == {
        "fhir_resource_type",
        "fhir_profile",
        "canonical_fhir_sha256",
    }
    assert env["fhir_resource_type"] == "Observation"
    assert env["fhir_profile"] == fb.PERFIL_OBSERVACION
    assert env["fhir_profile"] == obs["meta"]["profile"][0]
    assert env["canonical_fhir_sha256"] == cc.sha256_hex(canon)
    assert len(env["canonical_fhir_sha256"]) == 64

    versionado = fb.amend(
        obs,
        "Corrección de peso para verificar el sobre canónico",
        cambios={"valueQuantity": {"value": 73.0}},
        fecha=FECHA,
    )
    assert fb.json_canonico_recurso(versionado) == cc.canonical_json(versionado.recurso)
    assert versionado.json_canonico() == cc.canonical_json(versionado.recurso)
    env_versionado = fb.campos_envoltura_evento(versionado)
    assert env_versionado["fhir_resource_type"] == env["fhir_resource_type"]
    assert env_versionado["fhir_profile"] == env["fhir_profile"]
    assert env_versionado["canonical_fhir_sha256"] == cc.sha256_hex(
        versionado.json_canonico()
    )
    assert env_versionado["canonical_fhir_sha256"] != env["canonical_fhir_sha256"]
    assert versionado.campos_envoltura_evento() == env_versionado

    informe = ficha["informe_laboratorio"]
    env_informe = fb.campos_envoltura_evento(informe)
    assert env_informe["fhir_resource_type"] == "DiagnosticReport"
    assert env_informe["fhir_profile"] == fb.PERFIL_INFORME_LABORATORIO
    assert env_informe["canonical_fhir_sha256"] == cc.sha256_hex(
        fb.json_canonico_recurso(informe)
    )

    esperar_error(ValueError, fb.json_canonico_recurso, {"id": "sin-tipo"})
    esperar_error(ValueError, fb.campos_envoltura_evento, {"id": "sin-tipo"})


@prueba
def test_provenance_extension_coincide_con_envoltura_y_firma_el_recurso():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    obs = ficha["observaciones"][0]
    env = fb.campos_envoltura_evento(obs)
    privada = Ed25519PrivateKey.generate()
    publica = privada.public_key()
    prov = fb.construir_provenance(
        [obs], PROFESIONAL_ID, fecha=FECHA, llave_privada=privada
    )
    extensiones = [
        ext
        for ext in prov.get("extension", [])
        if ext.get("url") == fb.EXT_CANONICAL_FHIR_SHA256
    ]
    assert len(extensiones) == 1
    assert fb.EXT_CANONICAL_FHIR_SHA256 == (
        "urn:nutriplace:protocol:v1:canonical-fhir-sha256"
    )
    assert extensiones[0]["valueString"] == env["canonical_fhir_sha256"]
    assert extensiones[0]["valueString"] == cc.sha256_hex(fb.json_canonico_recurso(obs))
    firma = base64.b64decode(prov["signature"][0]["data"], validate=True)
    assert cc.verify(publica, firma, fb.json_canonico_recurso(obs)) is True

    versionado = fb.amend(
        obs,
        "Corrección de peso para verificar la firma del Provenance",
        cambios={"valueQuantity": {"value": 73.0}},
        fecha=FECHA,
    )
    env_versionado = fb.campos_envoltura_evento(versionado)
    prov_versionado = fb.construir_provenance(
        versionado, PROFESIONAL_ID, fecha=FECHA, llave_privada=privada
    )
    extension_versionada = [
        ext
        for ext in prov_versionado.get("extension", [])
        if ext.get("url") == fb.EXT_CANONICAL_FHIR_SHA256
    ]
    assert extension_versionada[0]["valueString"] == env_versionado["canonical_fhir_sha256"]
    firma_versionada = base64.b64decode(
        prov_versionado["signature"][0]["data"], validate=True
    )
    assert cc.verify(publica, firma_versionada, versionado.json_canonico()) is True


@prueba
def test_validador_propio_detecta_reglas_incumplidas():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]

    def quitar_loinc(recurso):
        recurso["type"]["coding"][0]["code"] = "99999-9"

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Composition", quitar_loinc))
    assert any("60591-5" in e for e in errores), errores

    def quitar_autor(recurso):
        recurso.pop("author", None)

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Composition", quitar_autor))
    assert any("author" in e for e in errores), errores

    def vaciar_identificador(recurso):
        recurso["identifier"] = []

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Patient", vaciar_identificador))
    assert any("identifier" in e for e in errores), errores

    def quitar_identificador(recurso):
        recurso.pop("identifier", None)

    errores = fb.validar_bundle_ips(
        mutar_primer_recurso(bundle, "Practitioner", quitar_identificador)
    )
    assert any("identifier" in e for e in errores), errores

    def quitar_recorded(recurso):
        recurso.pop("recorded", None)

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Provenance", quitar_recorded))
    assert any("recorded" in e for e in errores), errores

    def quitar_target(recurso):
        recurso.pop("target", None)

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Provenance", quitar_target))
    assert any("target" in e for e in errores), errores

    def quitar_categoria_consentimiento(recurso):
        recurso.pop("category", None)

    errores = fb.validar_bundle_ips(
        mutar_primer_recurso(bundle, "Consent", quitar_categoria_consentimiento)
    )
    assert any("category" in e for e in errores), errores

    def quitar_scope(recurso):
        recurso.pop("scope", None)

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Consent", quitar_scope))
    assert any("scope" in e for e in errores), errores

    def quitar_origen(recurso):
        recurso.pop("extension", None)

    errores = fb.validar_bundle_ips(mutar_primer_recurso(bundle, "Observation", quitar_origen))
    assert any("origen" in e for e in errores), errores

    def calculada_sin_regla(recurso):
        recurso["extension"] = [
            {"url": fb.EXT_ORIGEN_VALOR, "valueCode": fb.ORIGEN_CALCULADO_REGLA}
        ]

    errores = fb.validar_bundle_ips(
        mutar_primer_recurso(bundle, "Observation", calculada_sin_regla)
    )
    assert any("regla_clinica" in e for e in errores), errores

    otro_tipo = copy.deepcopy(bundle)
    otro_tipo["type"] = "collection"
    assert any("document" in e for e in fb.validar_bundle_ips(otro_tipo))

    mal_timestamp = copy.deepcopy(bundle)
    mal_timestamp["timestamp"] = "21-12-2026 15:00"
    assert any("timestamp" in e for e in fb.validar_bundle_ips(mal_timestamp))

    assert fb.validar_bundle_ips({"resourceType": "Bundle"}) != []
    assert fb.validar_bundle_ips("no-es-un-bundle") != []


@prueba
def test_validador_rechaza_campos_extra_en_entry_y_mas_de_500_entradas():
    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]
    con_extra = copy.deepcopy(bundle)
    con_extra["entry"][0]["campo_extra"] = "no-permitido"
    errores = fb.validar_bundle_ips(con_extra)
    assert any(
        "campos no permitidos" in e and "campo_extra" in e for e in errores
    ), errores
    assert fb.es_bundle_ips_valido(con_extra) is False

    grande = copy.deepcopy(bundle)
    base = bundle["entry"]
    grande["entry"] = [copy.deepcopy(base[i % len(base)]) for i in range(501)]
    errores_grande = fb.validar_bundle_ips(grande)
    assert any("500" in e for e in errores_grande), errores_grande


@prueba
def test_validacion_contra_esquema_json_obligatoria():
    try:
        import jsonschema
    except ImportError as exc:
        raise AssertionError(
            "falta la dependencia de pruebas 'jsonschema'; instalarla con: "
            "pip install -r requirements-dev.txt"
        ) from exc

    ruta_esquema = RAIZ / "schema" / "fhir-nutrition-ips-bundle.schema.json"
    esquema = json.loads(ruta_esquema.read_text(encoding="utf-8"))
    validador = jsonschema.Draft202012Validator(esquema)

    ficha = fb.construir_ficha_nutricional(fecha=FECHA)
    bundle = ficha["bundle"]
    errores = sorted(validador.iter_errors(bundle), key=lambda e: list(e.path))
    assert errores == [], [e.message for e in errores]

    sin_practitioner = copy.deepcopy(bundle)
    sin_practitioner["entry"] = [
        e
        for e in sin_practitioner["entry"]
        if e["resource"].get("resourceType") != "Practitioner"
    ]
    assert list(validador.iter_errors(sin_practitioner)), (
        "el esquema debe rechazar un Bundle sin Practitioner"
    )

    con_ausencia = copy.deepcopy(bundle)
    for entry in con_ausencia["entry"]:
        recurso = entry["resource"]
        if recurso.get("resourceType") == "Observation":
            recurso.pop("valueQuantity", None)
            recurso["dataAbsentReason"] = {
                "coding": [
                    {
                        "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                        "code": "not-performed",
                        "display": "No realizado",
                    }
                ]
            }
            break
    errores_ausencia = sorted(
        validador.iter_errors(con_ausencia), key=lambda e: list(e.path)
    )
    assert errores_ausencia == [], [e.message for e in errores_ausencia]

    con_ambos = copy.deepcopy(bundle)
    for entry in con_ambos["entry"]:
        recurso = entry["resource"]
        if recurso.get("resourceType") == "Observation":
            recurso["dataAbsentReason"] = {
                "coding": [
                    {
                        "system": fb.SISTEMA_MOTIVO_AUSENCIA,
                        "code": "not-performed",
                    }
                ]
            }
            break
    assert list(validador.iter_errors(con_ambos)), (
        "el esquema debe rechazar una Observation con valor y ausencia a la vez"
    )


@prueba
def test_observation_rechaza_nan_infinity_y_provenance_etiqueta_es256():
    for malo in (float("nan"), float("inf"), float("-inf")):
        try:
            fb.construir_observation("peso", "pac-nan", valor=malo, fecha=FECHA)
            raise AssertionError("debía rechazar valor no finito en construir_observation")
        except ValueError as exc:
            assert "finito" in str(exc).lower()

        obs = fb.construir_observation("peso", "pac-nan", valor=70.0, fecha=FECHA)
        obs["valueQuantity"]["value"] = malo
        errores = []
        fb._validar_observation(obs, "Observation: ", errores)
        assert any("finito" in e.lower() for e in errores), errores
        try:
            fb._verificar_observation(obs)
            raise AssertionError("debía rechazar valor no finito en _verificar_observation")
        except ValueError as exc:
            assert "finito" in str(exc).lower()

    obs_ok = fb.construir_observation("peso", "pac-alg", valor=70.0, fecha=FECHA)
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv_es = ec.generate_private_key(ec.SECP256R1())
    prov_es = fb.construir_provenance(obs_ok, "prof-1", fecha=FECHA, llave_privada=priv_es)
    assert "ES256" in prov_es["signature"][0]["type"][0]["display"]
    assert "Ed25519" not in prov_es["signature"][0]["type"][0]["display"]

    priv_ed = Ed25519PrivateKey.generate()
    prov_ed = fb.construir_provenance(obs_ok, "prof-1", fecha=FECHA, llave_privada=priv_ed)
    assert "Ed25519" in prov_ed["signature"][0]["type"][0]["display"]


def main():
    fallos = 0
    for fn in PRUEBAS:
        try:
            fn()
            print("OK     " + fn.__name__)
        except Exception as exc:
            fallos += 1
            print("FALLO  " + fn.__name__ + ": " + repr(exc))
    total = len(PRUEBAS)
    print("RESULTADO: {}/{} PASS".format(total - fallos, total))
    return 0 if fallos == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
