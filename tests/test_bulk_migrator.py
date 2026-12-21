"""Pruebas del migrador masivo histórico del Protocolo NutriPlace v1.0.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_bulk_migrator.py

Sin red, sin datos reales. Requiere cryptography>=42 y jsonschema (declarados
en requirements-dev.txt); la validación contra JSON Schema es obligatoria.
"""

import copy
import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import bulk_migrator as bm
import crypto_core as cc
import fhir_nutrition_builder as fb
import worm_dual_ledger as wdl
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


PACIENTE = cc.sha256_hex(b"paciente-sintetico-importacion")
SEMILLA = b"semilla-sintetica-pruebas-importacion"
AHORA = "2026-12-21T15:00:00Z"
DOMINIO = "nutrition"


def _nuevo_entorno(tmp):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    registro = wdl.RegistroDual(
        Path(tmp) / "registro",
        priv,
        pub,
        platform_key_id="plataforma-pruebas-nutriplace",
        alg_version=cc.ALG_ED25519_V1,
        tamano_bloque=10,
    )
    return priv, pub, registro, Path(tmp) / "trabajo-importacion"


def _sobre_ndjson(
    recurso,
    *,
    motor,
    nivel,
    fecha,
    rid,
    paciente=PACIENTE,
    dominio=DOMINIO,
):
    sobre = {
        "source_engine": motor,
        "source_record_id": rid,
        "conformity_level": nivel,
        "patient_pseudonym_hash": paciente,
        "domain": dominio,
        "clinical_date_utc": fecha,
        "resource": recurso,
    }
    return (json.dumps(sobre, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def _linea_doc_legado(fecha="2018-05-14T09:20:00Z", rid="doc-legado-001"):
    recurso = {
        "resourceType": "DocumentReference",
        "id": rid,
        "status": "current",
        "type": {"text": "Historia clínica legada"},
        "description": "Documento legado sin fecha propia",
        "content": [
            {
                "attachment": {
                    "contentType": "application/pdf",
                    "url": "almacen://documentos/" + cc.sha256_hex(b"pdf-legado-1"),
                }
            }
        ],
    }
    return _sobre_ndjson(
        recurso,
        motor="oracle",
        nivel=1,
        fecha=fecha,
        rid=rid,
        dominio="general_medicine",
    )


def _linea_pdf_legado(fecha="2017-02-03T11:00:00Z", rid="pdf-legado-002"):
    recurso = {
        "pdf": "contenido-sintetico-sin-datos-reales",
        "tipo_documento": "Informe nutricional legado",
        "titulo": "Informe nutricional 2017",
        "descripcion": "PDF sintético de prueba",
        "tamano_bytes": 2048,
    }
    return _sobre_ndjson(
        recurso,
        motor="pdf_archive",
        nivel=1,
        fecha=fecha,
        rid=rid,
        dominio="nutrition",
    )


def _bundle_ips_legado(fecha="2019-08-20T14:30:00Z"):
    return {
        "resourceType": "Bundle",
        "id": "ips-legado-001",
        "type": "document",
        "timestamp": fecha,
        "entry": [
            {
                "resource": {
                    "resourceType": "Composition",
                    "id": "comp-legado-001",
                    "status": "final",
                    "date": fecha,
                    "title": "Resumen IPS legado",
                }
            },
            {"resource": {"resourceType": "Patient", "id": "pac-ips-legado"}},
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-peso",
                    "status": "final",
                    "code": {
                        "coding": [{"system": fb.LOINC, "code": "29463-7"}]
                    },
                    "subject": {"reference": "Patient/pac-ips-legado"},
                    "valueQuantity": {
                        "value": 0,
                        "unit": "kg",
                        "system": fb.UCUM,
                        "code": "kg",
                    },
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-talla",
                    "status": "final",
                    "code": {
                        "coding": [{"system": fb.LOINC, "code": "8302-2"}]
                    },
                    "subject": {"reference": "Patient/pac-ips-legado"},
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-imc",
                    "status": "final",
                    "code": {
                        "coding": [{"system": fb.LOINC, "code": "39156-5"}]
                    },
                    "subject": {"reference": "Patient/pac-ips-legado"},
                    "valueQuantity": {
                        "value": 26.6,
                        "unit": "kg/m2",
                        "system": fb.UCUM,
                        "code": "kg/m2",
                    },
                }
            },
        ],
    }


def _linea_nivel2(fecha="2019-08-20T14:30:00Z", rid="ips-legado-001"):
    return _sobre_ndjson(
        _bundle_ips_legado(fecha),
        motor="sqlserver",
        nivel=2,
        fecha=fecha,
        rid=rid,
        dominio="nutrition",
    )


def _linea_nivel3_plana(
    fecha="2016-11-05T08:15:00Z",
    rid="lab-legado-003",
    valor=92.0,
    ausencia=None,
):
    recurso = {
        "loinc": "2345-7",
        "unidad_ucum": "mg/dL",
        "unidad": "mg/dL",
        "valor": valor,
        "cie10": "E66.9",
        "rule_id": "glucosa_ayunas",
        "rule_version": "2.1.0",
    }
    if ausencia is not None:
        recurso["data_absent_reason"] = ausencia
    return _sobre_ndjson(
        recurso,
        motor="informix",
        nivel=3,
        fecha=fecha,
        rid=rid,
        dominio="laboratory",
    )


def _leer_eventos(registro, paciente=PACIENTE):
    carril = registro.carril_clinico(paciente)
    lineas = carril.events_path.read_bytes().split(b"\n")
    eventos = []
    for linea in lineas:
        if linea.strip():
            eventos.append(json.loads(linea.decode("utf-8")))
    return eventos


def _leer_eventos_clinicos(registro):
    """Lee todos los eventos clínicos de todos los carriles del registro."""
    eventos = []
    dir_clinica = Path(registro.dir) / "clinical"
    for sub in sorted(p for p in dir_clinica.iterdir() if p.is_dir()):
        ruta = sub / "events.jsonl"
        if not ruta.is_file():
            continue
        for linea in ruta.read_bytes().split(b"\n"):
            if linea.strip():
                eventos.append(json.loads(linea.decode("utf-8")))
    return eventos


def _jsonschema_obligatorio():
    try:
        import jsonschema
    except ImportError as exc:
        raise AssertionError(
            "falta la dependencia de pruebas 'jsonschema'; instalarla con: "
            "pip install -r requirements-dev.txt"
        ) from exc
    return jsonschema


def _validar_esquema(documento, nombre_esquema):
    jsonschema = _jsonschema_obligatorio()
    esquema = json.loads(
        (RAIZ / "schema" / nombre_esquema).read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator.check_schema(esquema)
    validador = jsonschema.Draft202012Validator(esquema)
    errores = sorted(validador.iter_errors(documento), key=lambda e: list(e.path))
    return errores


def _errores_esquema(documento, nombre_esquema):
    return list(_validar_esquema(documento, nombre_esquema))


@prueba
def test_esquemas_meta_validados_y_operacion_historica():
    for nombre in (
        "merkle-anchor-manifest.schema.json",
        "bulk-import-record.schema.json",
        "clinical-record-event.schema.json",
    ):
        ruta = RAIZ / "schema" / nombre
        esquema = json.loads(ruta.read_text(encoding="utf-8"))
        assert esquema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert esquema["additionalProperties"] is False
        jsonschema = _jsonschema_obligatorio()
        jsonschema.Draft202012Validator.check_schema(esquema)

    evento = {
        "seq": 1,
        "event_id": "11111111-1111-4111-8111-111111111111",
        "timestamp_utc": AHORA,
        "patient_pseudonym_hash": PACIENTE,
        "domain": "laboratory",
        "operation": "historical_import",
        "supersedes_event_id": None,
        "change_reason": "Importación histórica de registro legado en lote",
        "source_record_sha256": cc.sha256_hex(b"linea-de-origen"),
        "fhir_resource_type": "DocumentReference",
        "fhir_profile": None,
        "payload_sha256": cc.sha256_hex(b"sobre-cifrado"),
        "canonical_fhir_sha256": cc.sha256_hex(b"recurso-historico"),
        "encrypted_payload_ref": "almacen://importaciones/lote/registro",
        "clinical_rule_ref": None,
        "ai_review_attestation": {
            "ai_used": False,
            "model_ref": None,
            "human_reviewer_hash": None,
            "human_review_timestamp_utc": None,
            "decision": None,
        },
        "clinician_signature": {
            "key_id": "profesional-sintetico-01",
            "algorithm": "ed25519",
            "signed_at_utc": AHORA,
            "signature": "ZmlybWEtc2ludGV0aWNh",
        },
        "prev_event_hash": cc.GENESIS_HASH,
        "event_hash": cc.sha256_hex(b"evento"),
        "alg_version": cc.ALG_ED25519_V1,
    }
    assert _errores_esquema(evento, "clinical-record-event.schema.json") == []
    con_supersedes = copy.deepcopy(evento)
    con_supersedes["supersedes_event_id"] = "22222222-2222-4222-8222-222222222222"
    assert _errores_esquema(con_supersedes, "clinical-record-event.schema.json")
    sin_motivo = copy.deepcopy(evento)
    sin_motivo["change_reason"] = None
    assert _errores_esquema(sin_motivo, "clinical-record-event.schema.json")
    motivo_corto = copy.deepcopy(evento)
    motivo_corto["change_reason"] = "corto"
    assert _errores_esquema(motivo_corto, "clinical-record-event.schema.json")
    sha_invalida = copy.deepcopy(evento)
    sha_invalida["source_record_sha256"] = "no-es-hexadecimal"
    assert _errores_esquema(sha_invalida, "clinical-record-event.schema.json")


@prueba
def test_flujo_ndjson_tres_niveles_y_fecha_clinica():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv, pub, registro, dir_trabajo = _nuevo_entorno(tmp)
        migrador = bm.MigradorMasivo(
            dir_trabajo,
            registro,
            import_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        lineas = [
            _linea_doc_legado(),
            _linea_pdf_legado(),
            _linea_nivel2(),
            _linea_nivel3_plana(),
            _linea_nivel3_plana(
                fecha="2016-11-06T08:15:00Z",
                rid="lab-legado-004",
                valor=0,
                ausencia="not-performed",
            ),
        ]
        resultados = list(migrador.procesar_flujo(lineas, formato="ndjson"))
        assert [r["estado"] for r in resultados] == ["sellado"] * 5
        registros = [r["registro"] for r in resultados]

        for registro_norm in registros:
            assert registro_norm["operation"] == "historical_import"
            errores = _errores_esquema(
                registro_norm, "bulk-import-record.schema.json"
            )
            assert errores == [], [e.message for e in errores]

        # Nivel 1: DocumentReference legado y PDF conservan la fecha clínica.
        doc_legado = registros[0]
        assert doc_legado["conformity_level"] == 1
        assert doc_legado["fhir_resource_type"] == "DocumentReference"
        assert doc_legado["fhir_resource"]["date"] == doc_legado["clinical_date_utc"]
        assert doc_legado["clinical_date_utc"] == "2018-05-14T09:20:00Z"
        assert doc_legado["data_absent_reason_used"] is False
        pdf = registros[1]["fhir_resource"]
        assert pdf["resourceType"] == "DocumentReference"
        assert pdf["date"] == registros[1]["clinical_date_utc"] == "2017-02-03T11:00:00Z"
        adjunto = pdf["content"][0]["attachment"]
        assert adjunto["contentType"] == "application/pdf"
        assert registros[1]["source_engine"] == "pdf_archive"

        # Nivel 2: IPS con dataAbsentReason y nunca cero como ausencia.
        ips_reg = registros[2]
        assert ips_reg["conformity_level"] == 2
        assert ips_reg["fhir_resource_type"] == "Bundle"
        ips = ips_reg["fhir_resource"]
        assert ips["type"] == "document"
        assert ips["timestamp"] == ips_reg["clinical_date_utc"] == "2019-08-20T14:30:00Z"
        obs = {
            e["resource"]["id"]: e["resource"]
            for e in ips["entry"]
            if e["resource"]["resourceType"] == "Observation"
        }
        for ident in ("obs-peso", "obs-talla"):
            assert "valueQuantity" not in obs[ident]
            assert "dataAbsentReason" in obs[ident]
        assert "dataAbsentReason" not in obs["obs-imc"]
        assert obs["obs-imc"]["valueQuantity"]["value"] == 26.6
        assert ips_reg["data_absent_reason_used"] is True

        # Nivel 3: LOINC, UCUM, CIE-10 y clinical_rule_ref con valor presente.
        n3 = registros[3]
        assert n3["conformity_level"] == 3
        assert n3["clinical_rule_ref"]["rule_id"] == "glucosa_ayunas"
        assert n3["clinical_rule_ref"]["rule_version"] == "2.1.0"
        assert n3["terminology"] == {
            "loinc": ["2345-7"],
            "ucum": ["mg/dL"],
            "icd10": ["E66.9"],
        }
        bundle3 = n3["fhir_resource"]
        assert bundle3["resourceType"] == "Bundle"
        assert bundle3["timestamp"] == n3["clinical_date_utc"] == "2016-11-05T08:15:00Z"
        obs3 = [
            e["resource"]
            for e in bundle3["entry"]
            if e["resource"]["resourceType"] == "Observation"
        ][0]
        cond3 = [
            e["resource"]
            for e in bundle3["entry"]
            if e["resource"]["resourceType"] == "Condition"
        ][0]
        assert obs3["code"]["coding"][0]["system"] == fb.LOINC
        assert obs3["code"]["coding"][0]["code"] == "2345-7"
        assert obs3["valueQuantity"]["system"] == fb.UCUM
        assert obs3["valueQuantity"]["code"] == "mg/dL"
        assert obs3["valueQuantity"]["value"] == 92.0
        assert obs3["effectiveDateTime"] == "2016-11-05T08:15:00Z"
        assert cond3["code"]["coding"][0]["system"] == fb.SISTEMA_CIE10
        assert cond3["code"]["coding"][0]["code"] == "E66.9"
        assert cond3["recordedDate"] == "2016-11-05T08:15:00Z"
        assert n3["data_absent_reason_used"] is False

        # Nivel 3 sin dato: dataAbsentReason y no valor cero.
        n3_ausente = registros[4]
        obs_ausente = [
            e["resource"]
            for e in n3_ausente["fhir_resource"]["entry"]
            if e["resource"]["resourceType"] == "Observation"
        ][0]
        assert "valueQuantity" not in obs_ausente
        assert obs_ausente["dataAbsentReason"]["coding"][0]["code"] == "not-performed"
        assert n3_ausente["data_absent_reason_used"] is True
        assert n3_ausente["terminology"]["ucum"] == ["mg/dL"]

        # Eventos sellados en el Registro A como historical_import.
        eventos = _leer_eventos(registro)
        assert len(eventos) == 5
        for i, evento in enumerate(eventos, start=1):
            assert evento["seq"] == i
            assert evento["operation"] == "historical_import"
            assert evento["supersedes_event_id"] is None
            assert isinstance(evento["change_reason"], str)
            assert 10 <= len(evento["change_reason"]) <= 1000
            assert evento["timestamp_utc"] == AHORA
            assert evento["patient_pseudonym_hash"] == PACIENTE
            assert evento["canonical_fhir_sha256"] == registros[i - 1][
                "canonical_fhir_sha256"
            ]
            assert evento["source_record_sha256"] == cc.sha256_hex(
                lineas[i - 1].rstrip(b"\n")
            )
            assert cc.sha256_hex(cc.canonical_json(registros[i - 1]["fhir_resource"])) == evento[
                "canonical_fhir_sha256"
            ]
            assert evento["encrypted_payload_ref"].startswith(
                "almacen://importaciones/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/"
            )
            errores = _errores_esquema(evento, "clinical-record-event.schema.json")
            assert errores == [], [e.message for e in errores]
        assert eventos[3]["clinical_rule_ref"]["rule_id"] == "glucosa_ayunas"
        assert eventos[4]["clinical_rule_ref"]["rule_id"] == "glucosa_ayunas"

        # Esquema de importación rechaza campos extra, motor y nivel inválidos.
        con_extra = copy.deepcopy(registros[0])
        con_extra["campo_extra"] = "no permitido"
        assert _errores_esquema(con_extra, "bulk-import-record.schema.json")
        motor_malo = copy.deepcopy(registros[0])
        motor_malo["source_engine"] = "motor_desconocido"
        assert _errores_esquema(motor_malo, "bulk-import-record.schema.json")
        sin_regla = copy.deepcopy(registros[3])
        sin_regla["clinical_rule_ref"] = None
        assert _errores_esquema(sin_regla, "bulk-import-record.schema.json")
        sin_loinc = copy.deepcopy(registros[3])
        sin_loinc["terminology"]["loinc"] = []
        assert _errores_esquema(sin_loinc, "bulk-import-record.schema.json")

        registro.cerrar()
        ok, mensaje = wdl.verificar_carril(
            registro.carril_clinico(PACIENTE).dir, pub, "clinical"
        )
        assert ok, mensaje


@prueba
def test_cuarentena_aisla_corruptos_sin_contaminar_registro_a():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv, pub, registro, dir_trabajo = _nuevo_entorno(tmp)
        migrador = bm.MigradorMasivo(
            dir_trabajo,
            registro,
            import_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        sin_fecha = _sobre_ndjson(
            {
                "resourceType": "DocumentReference",
                "id": "doc-sin-fecha",
                "status": "current",
            },
            motor="postgres",
            nivel=1,
            fecha="2018-01-01T00:00:00Z",
            rid="doc-sin-fecha",
        )
        sin_fecha_json = json.loads(sin_fecha.decode("utf-8"))
        del sin_fecha_json["clinical_date_utc"]
        linea_sin_fecha = (
            json.dumps(sin_fecha_json, ensure_ascii=False, sort_keys=True) + "\n"
        ).encode("utf-8")
        nivel2_malo = _sobre_ndjson(
            {"resourceType": "Observation", "id": "obs-no-bundle"},
            motor="sqlserver",
            nivel=2,
            fecha="2019-01-01T00:00:00Z",
            rid="nivel2-malo",
        )
        nivel4 = _sobre_ndjson(
            {
                "resourceType": "DocumentReference",
                "id": "doc-nivel4",
                "status": "current",
            },
            motor="oracle",
            nivel=4,
            fecha="2018-01-01T00:00:00Z",
            rid="nivel4",
        )
        lineas = [
            _linea_doc_legado(),
            b"{esto no es json}\n",
            b"[]\n",
            linea_sin_fecha,
            nivel2_malo,
            nivel4,
            b"\n",
            _linea_pdf_legado(),
        ]
        resumen = migrador.migrar_flujo(lineas, formato="ndjson")
        assert resumen["leidos"] == 8
        assert resumen["sellados"] == 2
        assert resumen["duplicados"] == 0
        assert resumen["cuarentena"] == 5
        assert resumen["omitidos"] == 1

        assert migrador.ruta_cuarentena.is_file()
        cuarentena = [
            json.loads(linea.decode("utf-8"))
            for linea in migrador.ruta_cuarentena.read_bytes().split(b"\n")
            if linea.strip()
        ]
        assert len(cuarentena) == 5
        assert [c["linea"] for c in cuarentena] == [2, 3, 4, 5, 6]
        for entrada in cuarentena:
            assert entrada["motivo"]
            assert len(entrada["sha256_linea"]) == 64
            assert entrada["import_id"] == "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
            assert "raw" not in entrada

        eventos = _leer_eventos(registro)
        assert len(eventos) == 2
        assert all(e["operation"] == "historical_import" for e in eventos)
        ev_sin_hash = dict(eventos[0])
        ev_sin_hash.pop("event_hash")
        assert cc.sha256_hex(cc.canonical_json(ev_sin_hash)) == eventos[0]["event_hash"]

        registro.cerrar()
        ok, mensaje = wdl.verificar_carril(
            registro.carril_clinico(PACIENTE).dir, pub, "clinical"
        )
        assert ok, mensaje


@prueba
def test_idempotencia_por_source_record_sha256_sin_duplicados():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv, pub, registro, dir_trabajo = _nuevo_entorno(tmp)
        lineas = [_linea_doc_legado(), _linea_nivel2()]
        migrador = bm.MigradorMasivo(
            dir_trabajo,
            registro,
            import_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        primero = migrador.migrar_flujo(lineas, formato="ndjson")
        assert primero["sellados"] == 2
        assert primero["duplicados"] == 0
        assert len(_leer_eventos(registro)) == 2

        segundo = migrador.migrar_flujo(lineas, formato="ndjson")
        assert segundo["sellados"] == 0
        assert segundo["duplicados"] == 2
        assert len(_leer_eventos(registro)) == 2

        # Otra instancia con un directorio de trabajo nuevo sobre el mismo
        # registro: la deduplicación vive en el carril clínico del Registro A.
        dir_trabajo_b = Path(tmp) / "trabajo-importacion-b"
        migrador_b = bm.MigradorMasivo(
            dir_trabajo_b,
            registro,
            import_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        assert migrador_b.dir != migrador.dir
        tercero = migrador_b.migrar_flujo(lineas, formato="ndjson")
        assert tercero["sellados"] == 0
        assert tercero["duplicados"] == 2
        assert len(_leer_eventos(registro)) == 2

        # Duplicado dentro del mismo lote: se sella una sola vez.
        with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp2:
            priv2, pub2, registro2, dir_trabajo2 = _nuevo_entorno(tmp2)
            migrador2 = bm.MigradorMasivo(
                dir_trabajo2,
                registro2,
                import_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                dek=bytes(range(32)),
                ahora=lambda: AHORA,
            )
            lote = [_linea_doc_legado(), _linea_doc_legado()]
            r1 = migrador2.migrar_flujo(lote, formato="ndjson")
            assert r1["sellados"] == 1
            assert r1["duplicados"] == 1
            r2 = migrador2.migrar_flujo(lote, formato="ndjson")
            assert r2["sellados"] == 0
            assert r2["duplicados"] == 2
            assert len(_leer_eventos(registro2)) == 1
            registro2.cerrar()
            ok, mensaje = wdl.verificar_carril(
                registro2.carril_clinico(PACIENTE).dir, pub2, "clinical"
            )
            assert ok, mensaje

        huellas_esperadas = {
            cc.sha256_hex(linea.rstrip(b"\n")) for linea in lineas
        }
        carril = registro.carril_clinico(PACIENTE)
        for huella in huellas_esperadas:
            existente = carril.buscar_source_record_sha256(huella)
            assert existente is not None
            assert existente["seq"] >= 1
        assert {e["source_record_sha256"] for e in _leer_eventos(registro)} == (
            huellas_esperadas
        )

        registro.cerrar()
        ok, mensaje = wdl.verificar_carril(
            registro.carril_clinico(PACIENTE).dir, pub, "clinical"
        )
        assert ok, mensaje


@prueba
def test_fhir_bulk_data_en_flujo_y_migrar_archivo():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv, pub, registro, dir_trabajo = _nuevo_entorno(tmp)
        migrador = bm.MigradorMasivo(
            dir_trabajo,
            registro,
            import_id="ffffffff-ffff-4fff-8fff-ffffffffffff",
            semilla_pacientes=SEMILLA,
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        doc = {
            "resourceType": "DocumentReference",
            "id": "doc-bulk-001",
            "status": "current",
            "date": "2015-07-01T10:00:00Z",
            "subject": {"reference": "Patient/pac-bulk-001"},
            "content": [
                {
                    "attachment": {
                        "contentType": "application/pdf",
                        "url": "almacen://documentos/bulk-001",
                    }
                }
            ],
        }
        ips = {
            "resourceType": "Bundle",
            "id": "ips-bulk-001",
            "type": "document",
            "timestamp": "2016-04-12T07:45:00Z",
            "entry": [
                {"resource": {"resourceType": "Patient", "id": "pac-bulk-001"}},
                {
                    "resource": {
                        "resourceType": "Observation",
                        "id": "obs-bulk-1",
                        "status": "final",
                        "code": {"coding": [{"system": fb.LOINC, "code": "8302-2"}]},
                        "subject": {"reference": "Patient/pac-bulk-001"},
                    }
                },
            ],
        }
        obs3 = {
            "resourceType": "Observation",
            "id": "obs-bulk-3",
            "status": "final",
            "code": {"coding": [{"system": fb.LOINC, "code": "2093-3"}]},
            "subject": {"reference": "Patient/pac-bulk-001"},
            "effectiveDateTime": "2017-01-09T09:00:00Z",
            "valueQuantity": {
                "value": 185.0,
                "unit": "mg/dL",
                "system": fb.UCUM,
                "code": "mg/dL",
            },
            "extension": [
                {
                    "url": fb.EXT_REGLA_CLINICA,
                    "extension": [
                        {"url": "rule_id", "valueString": "perfil_lipidico"},
                        {"url": "rule_version", "valueString": "1.0.0"},
                    ],
                }
            ],
        }
        cond3 = {
            "resourceType": "Condition",
            "id": "cond-bulk-3",
            "subject": {"reference": "Patient/pac-bulk-001"},
            "recordedDate": "2017-01-09T09:00:00Z",
            "code": {"coding": [{"system": fb.SISTEMA_CIE10, "code": "E78.5"}]},
        }
        bundle3 = {
            "resourceType": "Bundle",
            "id": "hist-bulk-003",
            "type": "collection",
            "timestamp": "2017-01-09T09:00:00Z",
            "entry": [
                {"resource": obs3},
                {"resource": cond3},
            ],
        }
        lineas = [
            (json.dumps(doc, sort_keys=True) + "\n").encode("utf-8"),
            (json.dumps(ips, sort_keys=True) + "\n").encode("utf-8"),
            (json.dumps(bundle3, sort_keys=True) + "\n").encode("utf-8"),
        ]

        # Generador en flujo: cada next() procesa exactamente una línea.
        generador = migrador.procesar_flujo(iter(lineas), formato="fhir_bulk")
        r1 = next(generador)
        assert r1["estado"] == "sellado"
        assert len(_leer_eventos_clinicos(registro)) == 1
        r2 = next(generador)
        assert r2["estado"] == "sellado"
        r3 = next(generador)
        assert r3["estado"] == "sellado"
        assert len(_leer_eventos_clinicos(registro)) == 3
        try:
            next(generador)
            raise AssertionError("el generador debía terminar")
        except StopIteration:
            pass

        assert r1["registro"]["source_engine"] == "fhir_bulk"
        assert r1["registro"]["source_format"] == "fhir_bulk"
        assert r1["registro"]["conformity_level"] == 1
        assert r2["registro"]["conformity_level"] == 2
        assert r2["registro"]["data_absent_reason_used"] is True
        obs2 = [
            e["resource"]
            for e in r2["registro"]["fhir_resource"]["entry"]
            if e["resource"]["resourceType"] == "Observation"
        ][0]
        assert "valueQuantity" not in obs2
        assert "dataAbsentReason" in obs2
        assert r3["registro"]["conformity_level"] == 3
        assert r3["registro"]["clinical_rule_ref"]["rule_id"] == "perfil_lipidico"
        assert r3["registro"]["terminology"] == {
            "loinc": ["2093-3"],
            "ucum": ["mg/dL"],
            "icd10": ["E78.5"],
        }
        esperado_paciente = cc.hmac_hex(
            SEMILLA, b"registro-a-paciente|pac-bulk-001"
        )
        for resultado in (r1, r2, r3):
            # El seudónimo del Registro A es estable aunque cambie la fecha.
            assert (
                resultado["registro"]["patient_pseudonym_hash"] == esperado_paciente
            )
            errores = _errores_esquema(
                resultado["registro"], "bulk-import-record.schema.json"
            )
            assert errores == [], [e.message for e in errores]

        # Lectura de archivo .ndjson en flujo con sobre NDJSON.
        ruta = Path(tmp) / "lote-ndjson.ndjson"
        ruta.write_bytes(_linea_doc_legado(fecha="2014-03-02T06:30:00Z", rid="doc-lote-100"))
        resumen = migrador.migrar_archivo(ruta, formato="ndjson")
        assert resumen["sellados"] == 1
        assert resumen["cuarentena"] == 0
        assert len(_leer_eventos_clinicos(registro)) == 4

        registro.cerrar()
        for sub in sorted(
            p for p in (Path(registro.dir) / "clinical").iterdir() if p.is_dir()
        ):
            ok, mensaje = wdl.verificar_carril(sub, pub, "clinical")
            assert ok, mensaje


@prueba
def test_seudonimo_registro_a_estable_entre_fechas_clinicas():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv, pub, registro, dir_trabajo = _nuevo_entorno(tmp)
        migrador = bm.MigradorMasivo(
            dir_trabajo,
            registro,
            import_id="99999999-9999-4999-8999-999999999999",
            semilla_pacientes=SEMILLA,
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        fechas = ("2015-07-01T10:00:00Z", "2024-02-29T23:45:00Z")
        lineas = []
        for i, fecha in enumerate(fechas, start=1):
            recurso = {
                "resourceType": "DocumentReference",
                "id": "doc-regresion-%03d" % i,
                "status": "current",
                "content": [
                    {
                        "attachment": {
                            "contentType": "application/pdf",
                            "url": "almacen://documentos/regresion-%03d" % i,
                        }
                    }
                ],
            }
            sobre = {
                "patient_id": "pac-regresion-001",
                "source_engine": "fhir_bulk",
                "source_record_id": "doc-regresion-%03d" % i,
                "conformity_level": 1,
                "domain": "general_medicine",
                "clinical_date_utc": fecha,
                "resource": recurso,
            }
            lineas.append(
                (
                    json.dumps(sobre, ensure_ascii=False, sort_keys=True) + "\n"
                ).encode("utf-8")
            )
        resultados = list(migrador.procesar_flujo(lineas, formato="fhir_bulk"))
        assert [r["estado"] for r in resultados] == ["sellado", "sellado"]
        assert (
            resultados[0]["registro"]["clinical_date_utc"]
            != resultados[1]["registro"]["clinical_date_utc"]
        )
        pacientes = {r["registro"]["patient_pseudonym_hash"] for r in resultados}
        assert len(pacientes) == 1
        paciente = pacientes.pop()
        assert paciente == cc.hmac_hex(
            SEMILLA, b"registro-a-paciente|pac-regresion-001"
        )

        directorios = sorted(
            p.name
            for p in (Path(registro.dir) / "clinical").iterdir()
            if p.is_dir()
        )
        assert directorios == [paciente]
        eventos = _leer_eventos(registro, paciente)
        assert [e["seq"] for e in eventos] == [1, 2]
        assert all(e["patient_pseudonym_hash"] == paciente for e in eventos)

        registro.cerrar()
        ok, mensaje = wdl.verificar_carril(
            registro.carril_clinico(paciente).dir, pub, "clinical"
        )
        assert ok, mensaje


@prueba
def test_historical_import_esquema_firma_evento_aad_y_alg_version():
    # Esquema exige source_record_sha256 obligatorio y no nulo en historical_import.
    evento_base = {
        "seq": 1,
        "event_id": "11111111-1111-4111-8111-111111111111",
        "timestamp_utc": AHORA,
        "patient_pseudonym_hash": PACIENTE,
        "domain": "laboratory",
        "operation": "historical_import",
        "supersedes_event_id": None,
        "change_reason": "Importación histórica de registro legado en lote",
        "source_record_sha256": cc.sha256_hex(b"linea-esquema"),
        "fhir_resource_type": "DocumentReference",
        "fhir_profile": None,
        "payload_sha256": cc.sha256_hex(b"sobre-esquema"),
        "canonical_fhir_sha256": cc.sha256_hex(b"fhir-esquema"),
        "encrypted_payload_ref": "almacen://importaciones/lote/registro",
        "clinical_rule_ref": None,
        "ai_review_attestation": {
            "ai_used": False,
            "model_ref": None,
            "human_reviewer_hash": None,
            "human_review_timestamp_utc": None,
            "decision": None,
        },
        "clinician_signature": {
            "key_id": "profesional-sintetico-01",
            "algorithm": "ed25519",
            "signed_at_utc": AHORA,
            "signature": "ZmlybWEtc2ludGV0aWNh",
        },
        "prev_event_hash": cc.GENESIS_HASH,
        "event_hash": cc.sha256_hex(b"evento"),
        "alg_version": cc.ALG_ED25519_V1,
    }
    assert _errores_esquema(evento_base, "clinical-record-event.schema.json") == []
    sin_sha = copy.deepcopy(evento_base)
    sin_sha.pop("source_record_sha256")
    assert _errores_esquema(sin_sha, "clinical-record-event.schema.json")
    con_sha_nulo = copy.deepcopy(evento_base)
    con_sha_nulo["source_record_sha256"] = None
    assert _errores_esquema(con_sha_nulo, "clinical-record-event.schema.json")

    import base64
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    # Firma sobre JSON canónico del evento sin clinician_signature ni event_hash,
    # y AAD contextual.
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv, pub, registro, dir_trabajo = _nuevo_entorno(tmp)
        dek = bytes(range(32))
        migrador = bm.MigradorMasivo(
            dir_trabajo,
            registro,
            import_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            dek=dek,
            ahora=lambda: AHORA,
        )
        linea = _sobre_ndjson(
            {
                "resourceType": "DocumentReference",
                "id": "doc-firma-evento",
                "status": "current",
                "subject": {"reference": "Patient/" + PACIENTE},
            },
            motor="postgres",
            nivel=1,
            fecha="2020-05-01T12:00:00Z",
            rid="doc-firma-evento",
        )
        resultados = list(migrador.procesar_flujo([linea], formato="ndjson"))
        assert len(resultados) == 1 and resultados[0]["estado"] == "sellado"
        reg_norm = resultados[0]["registro"]
        ev_firmado = migrador._construir_evento(reg_norm)
        ev_sin_firma = {
            k: v for k, v in ev_firmado.items() if k not in ("clinician_signature", "event_hash")
        }
        firma_bytes = base64.b64decode(ev_firmado["clinician_signature"]["signature"])
        assert cc.verify(migrador._pub_firma, firma_bytes, cc.canonical_json(ev_sin_firma)) is True
        assert cc.verify(migrador._pub_firma, firma_bytes, cc.canonical_json(reg_norm["fhir_resource"])) is False

        # Comprobar AAD contextual en cifrado directo.
        canonico = cc.canonical_json(reg_norm["fhir_resource"])
        aad_ctx = cc.canonical_json(
            {
                "v": 1,
                "patient_pseudonym_hash": reg_norm["patient_pseudonym_hash"],
                "event_id": ev_firmado["event_id"],
                "canonical_fhir_sha256": reg_norm["canonical_fhir_sha256"],
            }
        )
        sobre_ctx = cc.aes_gcm_encrypt(dek, canonico, aad=aad_ctx)
        assert cc.aes_gcm_decrypt(dek, sobre_ctx, aad=aad_ctx) == canonico
        try:
            cc.aes_gcm_decrypt(dek, sobre_ctx, aad=b"historical_import")
            raise AssertionError("debía fallar con AAD fijo antiguo")
        except ValueError:
            pass

        # NaN/Infinity en Observation va a cuarentena.
        obs_nan = '{"resourceType":"Observation","status":"final","valueQuantity":{"value":NaN,"unit":"kg"},"subject":{"reference":"Patient/' + PACIENTE + '"}}'
        linea_nan = (
            '{"conformity_level":2,"source_engine":"postgres","patient_pseudonym_hash":"'
            + PACIENTE
            + '","clinical_date_utc":"2020-05-01T12:00:00Z","resource":{"resourceType":"Bundle","type":"document","entry":[{"resource":'
            + obs_nan
            + "}]}}\n"
        ).encode("utf-8")
        res_nan = list(migrador.procesar_flujo([linea_nan], formato="ndjson"))
        assert res_nan[0]["estado"] == "cuarentena"
        assert "finito" in res_nan[0]["motivo"].lower(), res_nan[0]

    # Respeto a registro.alg_version (es256-sha256-v1).
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        priv_es = ec.generate_private_key(ec.SECP256R1())
        pub_es = priv_es.public_key()
        registro_es = wdl.RegistroDual(
            Path(tmp) / "registro-es",
            priv_es,
            pub_es,
            platform_key_id="plataforma-es256-migracion",
            alg_version=cc.ALG_ES256_V1,
            tamano_bloque=10,
        )
        migrador_es = bm.MigradorMasivo(
            Path(tmp) / "trabajo-es",
            registro_es,
            import_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            dek=bytes(range(32)),
            ahora=lambda: AHORA,
        )
        assert migrador_es._alg_evento == cc.ALG_ES256_V1
        assert migrador_es._alg_firma == "es256"

        # Rechazar llave Ed25519 en registro es256-sha256-v1.
        try:
            bm.MigradorMasivo(
                Path(tmp) / "trabajo-malo",
                registro_es,
                clave_firma_privada=Ed25519PrivateKey.generate(),
                dek=bytes(range(32)),
                ahora=lambda: AHORA,
            )
            raise AssertionError("debía rechazar llave Ed25519 en registro ES256")
        except ValueError as exc:
            assert "alg_version" in str(exc)


def main():
    fallos = 0
    for fn in PRUEBAS:
        try:
            fn()
            print("OK     " + fn.__name__)
        except Exception as exc:  # noqa: BLE001
            fallos += 1
            print("FALLO  " + fn.__name__ + ": " + repr(exc))
    total = len(PRUEBAS)
    print("RESULTADO: {}/{} PASS".format(total - fallos, total))
    return 0 if fallos == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
