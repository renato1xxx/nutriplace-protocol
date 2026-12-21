"""Pruebas del doble registro, la capa lateral y el detector del Protocolo NutriPlace v1.0.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_dual_ledger.py

Sin red, sin datos reales y sin dependencias distintas de cryptography>=42.
"""

import json
import sys
import tempfile
import threading
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import anomaly_detector as ad
import crypto_core as cc
import sidecar_async as sa
import worm_dual_ledger as wdl
from cryptography.hazmat.primitives.asymmetric import ec

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


_LLAVES_TMP = tempfile.TemporaryDirectory(prefix="protocolo-llaves-")
_LLAVES = cc.generate_ephemeral_keypair(Path(_LLAVES_TMP.name) / "plataforma")
PRIV = cc.load_private_key(_LLAVES["privada"])
PUB = cc.load_public_key(_LLAVES["publica"])

ALG = cc.ALG_ED25519_V1
PLATAFORMA_ID = "plataforma-pruebas-v1"
PACIENTE_A = cc.sha256_hex(b"paciente-sintetico-a")
PACIENTE_B = cc.sha256_hex(b"paciente-sintetico-b")
ACTOR_A = cc.sha256_hex(b"actor-sintetico-a")
ACTOR_B = cc.sha256_hex(b"actor-sintetico-b")


# ----------------------------------------------------------------------
# Constructores sintéticos y utilidades de manipulación
# ----------------------------------------------------------------------


def _evento_clinico(paciente, indice=0):
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp_utc": "2026-12-01T10:%02d:00Z" % (indice % 60),
        "patient_pseudonym_hash": paciente,
        "domain": "nutrition",
        "operation": "create",
        "supersedes_event_id": None,
        "change_reason": None,
        "fhir_resource_type": "Observation",
        "fhir_profile": None,
        "payload_sha256": cc.sha256_hex(b"sobre-cifrado-sintetico-%d" % indice),
        "canonical_fhir_sha256": cc.sha256_hex(
            b"recurso-fhir-canonico-sintetico-%d" % indice
        ),
        "encrypted_payload_ref": "https://almacen.nutriplace.io/sobres/sintetico-%03d" % indice,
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
            "signed_at_utc": "2026-12-01T10:00:00Z",
            "signature": "ZmlybWEtc2ludGV0aWNh",
        },
        "alg_version": ALG,
    }


def _evento_auditoria(
    ts,
    actor,
    canal="app",
    outcome="success",
    purpose="treatment",
    consent=None,
    scope=None,
):
    if canal == "break_glass":
        purpose = "emergency"
        consent = None
    elif consent is None:
        consent = cc.sha256_hex(b"consentimiento-sintetico")
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp_utc": ts,
        "actor_hash": actor,
        "actor_role": "professional",
        "institution_id": "institucion-sintetica-01",
        "patient_hash_salted": cc.sha256_hex(b"paciente-sintetico"),
        "consent_hash": consent,
        "purpose_of_use": purpose,
        "access_channel": canal,
        "scope_accessed": list(scope or ["nutrition"]),
        "outcome": outcome,
        "alg_version": ALG,
    }


def _nuevo_registro(tmp, tamano_bloque=2):
    return wdl.RegistroDual(
        Path(tmp) / "registro",
        PRIV,
        PUB,
        platform_key_id=PLATAFORMA_ID,
        alg_version=ALG,
        tamano_bloque=tamano_bloque,
    )


def _nuevo_carril(tmp, ledger_type="audit", tamano_bloque=2, nombre=None):
    if nombre is None:
        nombre = "audit" if ledger_type == "audit" else "clinical"
    return wdl.CarrilRegistro(
        Path(tmp) / nombre,
        PRIV,
        PUB,
        ledger_type=ledger_type,
        alg_version=ALG,
        tamano_bloque=tamano_bloque,
        platform_key_id=PLATAFORMA_ID,
    )


def _sembrar_carril(tmp, ledger_type="audit", n=4, tamano=2):
    carril = _nuevo_carril(tmp, ledger_type, tamano)
    for i in range(n):
        if ledger_type == "audit":
            actor = ACTOR_A if i % 2 == 0 else ACTOR_B
            ev = _evento_auditoria("2026-12-01T10:%02d:00Z" % i, actor)
        else:
            ev = _evento_clinico(PACIENTE_A, i)
        carril.append(ev)
    carril.cerrar()
    return carril.dir


def _leer_lineas(events_path):
    datos = Path(events_path).read_bytes()
    lineas = datos.split(b"\n")
    if lineas and lineas[-1] == b"":
        lineas = lineas[:-1]
    return lineas


def _escribir_lineas(events_path, lineas):
    Path(events_path).write_bytes(b"\n".join(lineas) + b"\n")


def _json_de_linea(linea):
    return json.loads(linea.decode("utf-8"))


def _linea_de_evento(ev):
    return cc.canonical_json(ev)


def _ruta_manifiesto(dir_carril, block_id):
    return Path(dir_carril) / "blocks" / ("block-%04d.manifest.json" % block_id)


def _ruta_firma(dir_carril, block_id):
    return Path(dir_carril) / "blocks" / ("block-%04d.manifest.sig" % block_id)


def _cargar_manifiesto(dir_carril, block_id):
    return json.loads(_ruta_manifiesto(dir_carril, block_id).read_bytes().decode("utf-8"))


def _guardar_manifiesto_firmado(dir_carril, block_id, manifiesto):
    mb = cc.canonical_json(manifiesto) + b"\n"
    _ruta_manifiesto(dir_carril, block_id).write_bytes(mb)
    _ruta_firma(dir_carril, block_id).write_bytes(cc.sign(PRIV, mb))
    return mb


def _assert_invalido(resultado, *fragmentos):
    ok, msg = resultado
    assert ok is False, "se esperaba verificación inválida y resultó válida: %s" % msg
    minusculas = msg.lower()
    for fragmento in fragmentos:
        assert fragmento.lower() in minusculas, (
            "el mensaje %r no contiene %r" % (msg, fragmento)
        )


def _assert_alerta_revision_humana(alerta):
    assert alerta["requiere_revision_humana"] is True
    assert "revisión humana" in alerta["nota"]
    assert "no bloquea" in alerta["nota"]
    assert "no sanciona" in alerta["nota"]


# ----------------------------------------------------------------------
# 1. Flujo válido en ambos carriles
# ----------------------------------------------------------------------


@prueba
def test_flujo_valido_ambos_carriles():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        reg = _nuevo_registro(tmp, tamano_bloque=2)
        previo = cc.GENESIS_HASH
        for i in range(3):
            ev = reg.agregar_clinico(PACIENTE_A, _evento_clinico(PACIENTE_A, i))
            assert ev["seq"] == i + 1
            assert ev["prev_event_hash"] == previo
            sin_hash = dict(ev)
            sin_hash.pop("event_hash")
            assert ev["event_hash"] == cc.sha256_hex(cc.canonical_json(sin_hash))
            previo = ev["event_hash"]
        # El segundo paciente reinicia su propia secuencia en 1.
        for i in range(2):
            ev = reg.agregar_clinico(PACIENTE_B, _evento_clinico(PACIENTE_B, i))
            assert ev["seq"] == i + 1
        # El carril de auditoría es global: la secuencia sigue entre actores.
        for i in range(3):
            actor = ACTOR_A if i < 2 else ACTOR_B
            ev = reg.agregar_auditoria(
                _evento_auditoria("2026-12-01T10:%02d:00Z" % i, actor)
            )
            assert ev["seq"] == i + 1
        reg.cerrar()

        base = Path(tmp) / "registro"
        ok, msg = wdl.verificar_registro(base, PUB)
        assert ok, msg
        for paciente, esperados in ((PACIENTE_A, 3), (PACIENTE_B, 2)):
            ok_p, msg_p = wdl.verificar_carril(
                base / "clinical" / paciente, PUB, "clinical"
            )
            assert ok_p, msg_p
            assert len(_leer_lineas(base / "clinical" / paciente / "events.jsonl")) == esperados
        ok_a, msg_a = wdl.verificar_carril(base / "audit", PUB, "audit")
        assert ok_a, msg_a

        dir_clinico = base / "clinical" / PACIENTE_A
        campos_esquema = {
            "manifest_version",
            "ledger_type",
            "block_id",
            "alg_version",
            "closed_at",
            "first_seq",
            "last_seq",
            "event_count",
            "first_prev_event_hash",
            "last_event_hash",
            "events_sha256",
            "prev_manifest_sha256",
            "platform_key_id",
            "platform_key_fingerprint",
        }
        man1 = _cargar_manifiesto(dir_clinico, 1)
        assert set(man1) == campos_esquema
        assert man1["ledger_type"] == "clinical"
        assert man1["platform_key_id"] == PLATAFORMA_ID
        assert man1["platform_key_fingerprint"] == cc.fingerprint(PUB)
        assert (man1["first_seq"], man1["last_seq"], man1["event_count"]) == (1, 2, 2)
        assert man1["prev_manifest_sha256"] is None
        man2 = _cargar_manifiesto(dir_clinico, 2)
        assert (man2["first_seq"], man2["last_seq"], man2["event_count"]) == (3, 3, 1)
        assert man2["prev_manifest_sha256"] == cc.sha256_hex(
            _ruta_manifiesto(dir_clinico, 1).read_bytes()
        )
        exactos = b"".join(
            ln + b"\n" for ln in _leer_lineas(dir_clinico / "events.jsonl")[:2]
        )
        assert man1["events_sha256"] == cc.sha256_hex(exactos)

        man_aud1 = _cargar_manifiesto(base / "audit", 1)
        assert man_aud1["ledger_type"] == "audit"
        assert (man_aud1["first_seq"], man_aud1["last_seq"]) == (1, 2)
        man_aud2 = _cargar_manifiesto(base / "audit", 2)
        assert (man_aud2["first_seq"], man_aud2["last_seq"]) == (3, 3)


@prueba
def test_evento_clinico_sin_canonical_fhir_sha256_se_rechaza():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        reg = _nuevo_registro(tmp, tamano_bloque=2)
        sin_huella = _evento_clinico(PACIENTE_A, 0)
        sin_huella.pop("canonical_fhir_sha256")
        try:
            reg.agregar_clinico(PACIENTE_A, sin_huella)
            raise AssertionError(
                "se esperaba rechazo del evento clínico sin canonical_fhir_sha256"
            )
        except ValueError as exc:
            assert "canonical_fhir_sha256" in str(exc)

        huella_invalida = _evento_clinico(PACIENTE_A, 1)
        huella_invalida["canonical_fhir_sha256"] = "g" * 64
        try:
            reg.agregar_clinico(PACIENTE_A, huella_invalida)
            raise AssertionError(
                "se esperaba rechazo del evento clínico con huella no hexadecimal"
            )
        except ValueError as exc:
            assert "canonical_fhir_sha256" in str(exc)

        valido = reg.agregar_clinico(PACIENTE_A, _evento_clinico(PACIENTE_A, 2))
        assert valido["canonical_fhir_sha256"] == cc.sha256_hex(
            b"recurso-fhir-canonico-sintetico-2"
        )
        reg.cerrar()
        ok, msg = wdl.verificar_carril(
            Path(tmp) / "registro" / "clinical" / PACIENTE_A, PUB, "clinical"
        )
        assert ok, msg


# ----------------------------------------------------------------------
# 2-6. Alteraciones, borrados y saltos de secuencia
# ----------------------------------------------------------------------


@prueba
def test_alteracion_un_byte_en_evento():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "clinical", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "clinical")[0]
        events_path = dir_carril / "events.jsonl"
        original = events_path.read_bytes()
        lineas = _leer_lineas(events_path)
        objetivo = lineas[1]
        pos = objetivo.index(b"Observation")
        alterada = bytearray(objetivo)
        alterada[pos + len(b"Observation") - 1] = ord("N")
        lineas[1] = bytes(alterada)
        _escribir_lineas(events_path, lineas)
        nueva = events_path.read_bytes()
        assert sum(1 for a, b in zip(original, nueva) if a != b) == 1
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "clinical"), "event_hash"
        )


@prueba
def test_alteracion_un_byte_en_manifiesto():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        ruta = _ruta_manifiesto(dir_carril, 1)
        original = ruta.read_bytes()
        assert b'"ledger_type":"audit"' in original
        alterado = original.replace(
            b'"ledger_type":"audit"', b'"ledger_type":"audiT"', 1
        )
        assert len(alterado) == len(original)
        assert sum(1 for a, b in zip(original, alterado) if a != b) == 1
        ruta.write_bytes(alterado)
        _assert_invalido(wdl.verificar_carril(dir_carril, PUB, "audit"), "firma")


@prueba
def test_borrado_linea_intermedia():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        events_path = dir_carril / "events.jsonl"
        lineas = _leer_lineas(events_path)
        del lineas[1]
        _escribir_lineas(events_path, lineas)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "seq no contiguo",
            "se esperaba 2",
        )


@prueba
def test_salto_de_seq():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        events_path = dir_carril / "events.jsonl"
        lineas = _leer_lineas(events_path)
        ev = _json_de_linea(lineas[1])
        ev["seq"] = 3
        lineas[1] = _linea_de_evento(ev)
        _escribir_lineas(events_path, lineas)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "seq no contiguo",
            "se esperaba 2",
        )


@prueba
def test_borrado_bloque_completo():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        # Último bloque borrado: quedan eventos sin bloque cerrado.
        dir_a = _sembrar_carril(Path(tmp) / "caso1", "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_a, PUB, "audit")[0]
        _ruta_manifiesto(dir_a, 2).unlink()
        _ruta_firma(dir_a, 2).unlink()
        _assert_invalido(wdl.verificar_carril(dir_a, PUB, "audit"), "sin bloque")

        # Primer bloque borrado: se rompe la numeración y la cadena de manifiestos.
        dir_b = _sembrar_carril(Path(tmp) / "caso2", "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_b, PUB, "audit")[0]
        _ruta_manifiesto(dir_b, 1).unlink()
        _ruta_firma(dir_b, 1).unlink()
        _assert_invalido(wdl.verificar_carril(dir_b, PUB, "audit"), "block_id")


@prueba
def test_prev_manifest_sha_alterado_y_refirmado():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        manifiesto = _cargar_manifiesto(dir_carril, 2)
        manifiesto["prev_manifest_sha256"] = "f" * 64
        _guardar_manifiesto_firmado(dir_carril, 2, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"), "prev_manifest_sha256"
        )


# ----------------------------------------------------------------------
# 7-8. first_seq / last_seq / event_count y firma de plataforma
# ----------------------------------------------------------------------


@prueba
def test_first_seq_no_contiguo_refirmado():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        manifiesto = _cargar_manifiesto(dir_carril, 2)
        manifiesto["first_seq"] = 4
        manifiesto["last_seq"] = 4
        manifiesto["event_count"] = 1
        _guardar_manifiesto_firmado(dir_carril, 2, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "first_seq",
            "no contiguo",
        )


@prueba
def test_first_seq_booleano_refirmado():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        manifiesto = _cargar_manifiesto(dir_carril, 2)
        manifiesto["first_seq"] = True
        _guardar_manifiesto_firmado(dir_carril, 2, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "first_seq",
            "inválidos",
        )


@prueba
def test_manifiesto_incompleto_o_con_campos_extra_refirmado_se_rechaza():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=1, tamano=1)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        original = _cargar_manifiesto(dir_carril, 1)

        sin_closed_at = dict(original)
        sin_closed_at.pop("closed_at")
        _guardar_manifiesto_firmado(dir_carril, 1, sin_closed_at)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"), "closed_at"
        )

        con_extra = dict(original)
        con_extra["campo_extra"] = "no-permitido"
        _guardar_manifiesto_firmado(dir_carril, 1, con_extra)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"), "extra"
        )

        closed_sin_relleno = dict(original)
        closed_sin_relleno["closed_at"] = "2026-1-1T1:2:3Z"
        _guardar_manifiesto_firmado(dir_carril, 1, closed_sin_relleno)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"), "closed_at"
        )


@prueba
def test_rango_invertido_refirmado():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        manifiesto = _cargar_manifiesto(dir_carril, 1)
        manifiesto["first_seq"] = 2
        manifiesto["last_seq"] = 1
        manifiesto["event_count"] = 0
        _guardar_manifiesto_firmado(dir_carril, 1, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"), "invertido"
        )


@prueba
def test_append_rechaza_timestamp_sin_relleno_de_ceros():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        carril = _nuevo_carril(tmp, "audit", tamano_bloque=2)
        rechazos = 0
        for malo in (
            "2026-1-1T1:2:3Z",
            "2026-01-01T1:02:03Z",
            "2026-01-01T01:02:3Z",
        ):
            ev = _evento_auditoria(malo, ACTOR_A)
            try:
                carril.append(ev)
            except ValueError:
                rechazos += 1
        assert rechazos == 3, "los timestamps sin relleno deben rechazarse"
        assert carril.events_path.read_bytes() == b""
        bueno = carril.append(_evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A))
        assert bueno["seq"] == 1
        carril.cerrar()
        assert wdl.verificar_carril(carril.dir, PUB, "audit")[0]


# ----------------------------------------------------------------------
# 9-10. Agilidad criptográfica
# ----------------------------------------------------------------------


@prueba
def test_alg_no_implementado_en_evento():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        # La escritura rechaza explícitamente un alg_version no implementado.
        carril = _nuevo_carril(Path(tmp) / "escritura", "audit", tamano_bloque=2)
        ev_malo = _evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A)
        ev_malo["alg_version"] = cc.ALG_MLDSA_FUTURE
        try:
            carril.append(ev_malo)
            raise AssertionError("se esperaba rechazo del alg_version no implementado")
        except cc.AlgoritmoNoImplementado as exc:
            assert "rechazado" in str(exc)

        dir_carril = _sembrar_carril(Path(tmp) / "verificacion", "audit", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        events_path = dir_carril / "events.jsonl"
        lineas = _leer_lineas(events_path)
        ev = _json_de_linea(lineas[1])
        ev["alg_version"] = cc.ALG_MLDSA_FUTURE
        lineas[1] = _linea_de_evento(ev)
        _escribir_lineas(events_path, lineas)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "alg_version",
            "rechazado",
        )
        ev["alg_version"] = "algoritmo-inventado-v9"
        lineas[1] = _linea_de_evento(ev)
        _escribir_lineas(events_path, lineas)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "alg_version",
            "no implementado",
        )


@prueba
def test_alg_no_implementado_en_manifiesto():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        dir_carril = _sembrar_carril(tmp, "clinical", n=4, tamano=2)
        assert wdl.verificar_carril(dir_carril, PUB, "clinical")[0]
        manifiesto = _cargar_manifiesto(dir_carril, 1)
        manifiesto["alg_version"] = cc.ALG_MLDSA_FUTURE
        _guardar_manifiesto_firmado(dir_carril, 1, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "clinical"),
            "alg_version",
            "rechazado",
        )
        manifiesto["alg_version"] = "algoritmo-inventado-v9"
        _guardar_manifiesto_firmado(dir_carril, 1, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "clinical"),
            "alg_version",
            "no implementado",
        )


@prueba
def test_alg_evento_distinto_al_de_su_bloque():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        carril = _nuevo_carril(tmp, "audit", tamano_bloque=10)
        for i in range(3):
            carril.append(
                _evento_auditoria("2026-12-01T10:%02d:00Z" % i, ACTOR_A)
            )
        carril.cerrar()
        dir_carril = carril.dir
        assert wdl.verificar_carril(dir_carril, PUB, "audit")[0]
        events_path = dir_carril / "events.jsonl"
        lineas = _leer_lineas(events_path)
        eventos = [_json_de_linea(ln) for ln in lineas]
        assert eventos[1]["alg_version"] == ALG
        # Algoritmo implementado pero distinto del declarado por el bloque.
        eventos[1]["alg_version"] = cc.ALG_ES256_V1
        previo = eventos[0]["event_hash"]
        for i in range(1, len(eventos)):
            ev = eventos[i]
            ev["prev_event_hash"] = previo
            sin_hash = dict(ev)
            sin_hash.pop("event_hash", None)
            ev["event_hash"] = cc.sha256_hex(cc.canonical_json(sin_hash))
            previo = ev["event_hash"]
        lineas = [_linea_de_evento(ev) for ev in eventos]
        _escribir_lineas(events_path, lineas)
        manifiesto = _cargar_manifiesto(dir_carril, 1)
        manifiesto["last_event_hash"] = eventos[-1]["event_hash"]
        manifiesto["events_sha256"] = cc.sha256_hex(
            b"".join(ln + b"\n" for ln in lineas)
        )
        _guardar_manifiesto_firmado(dir_carril, 1, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(dir_carril, PUB, "audit"),
            "alg_version",
            "no coincide con la del bloque",
        )


# ----------------------------------------------------------------------
# 11. Recuperación tras reinicio
# ----------------------------------------------------------------------


@prueba
def test_recuperacion_tras_reinicio():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        reg1 = _nuevo_registro(tmp, tamano_bloque=3)
        for i in range(5):
            reg1.agregar_clinico(PACIENTE_A, _evento_clinico(PACIENTE_A, i))
        for i in range(4):
            reg1.agregar_auditoria(
                _evento_auditoria("2026-12-01T10:%02d:00Z" % i, ACTOR_A)
            )
        base = Path(tmp) / "registro"
        dir_clinico = base / "clinical" / PACIENTE_A
        dir_auditoria = base / "audit"
        # Corte sin cerrar: un bloque sellado y eventos abiertos en ambos carriles.
        assert len(list((dir_clinico / "blocks").glob("block-*.manifest.json"))) == 1
        assert len(list((dir_auditoria / "blocks").glob("block-*.manifest.json"))) == 1
        ultimo_clinico = _json_de_linea(_leer_lineas(dir_clinico / "events.jsonl")[-1])
        ultimo_auditoria = _json_de_linea(
            _leer_lineas(dir_auditoria / "events.jsonl")[-1]
        )
        assert ultimo_clinico["seq"] == 5 and ultimo_auditoria["seq"] == 4

        reg2 = _nuevo_registro(tmp, tamano_bloque=3)
        ev6 = reg2.agregar_clinico(PACIENTE_A, _evento_clinico(PACIENTE_A, 5))
        assert ev6["seq"] == 6
        assert ev6["prev_event_hash"] == ultimo_clinico["event_hash"]
        bloques_clinicos = sorted(
            (dir_clinico / "blocks").glob("block-*.manifest.json")
        )
        # Los 2 eventos recuperados más el nuevo cierran el bloque 2 (4..6).
        assert len(bloques_clinicos) == 2
        ev5 = reg2.agregar_auditoria(
            _evento_auditoria("2026-12-01T10:05:00Z", ACTOR_B)
        )
        assert ev5["seq"] == 5
        assert ev5["prev_event_hash"] == ultimo_auditoria["event_hash"]
        reg2.cerrar()

        ok, msg = wdl.verificar_registro(base, PUB)
        assert ok, msg
        man_clinico2 = json.loads(bloques_clinicos[1].read_bytes().decode("utf-8"))
        assert (
            man_clinico2["first_seq"],
            man_clinico2["last_seq"],
            man_clinico2["event_count"],
        ) == (4, 6, 3)
        assert man_clinico2["block_id"] == 2
        assert man_clinico2["prev_manifest_sha256"] == cc.sha256_hex(
            bloques_clinicos[0].read_bytes()
        )
        man_aud2 = _cargar_manifiesto(dir_auditoria, 2)
        assert (
            man_aud2["first_seq"],
            man_aud2["last_seq"],
            man_aud2["event_count"],
        ) == (4, 5, 2)


# ----------------------------------------------------------------------
# 12-13. Capa lateral asíncrona: errores del hilo y disyuntor en modo cerrado
# ----------------------------------------------------------------------


class _CarrilQueFalla:
    def __init__(self):
        self.intentos = 0
        self.cerrado = False

    def append(self, evento):
        self.intentos += 1
        raise IOError("fallo simulado del nodo de registro")

    def cerrar(self):
        self.cerrado = True
        return {"cerrado": True}


@prueba
def test_error_hilo_se_propaga_en_esperar_y_cerrar():
    carril = _CarrilQueFalla()
    side = sa.SidecarAuditoria(
        carril, tamano_cola_max=8, tiempo_max_sin_confirmacion=60.0
    )
    side.despachar(_evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A))
    fallo_esperar = None
    try:
        side.esperar()
    except RuntimeError as exc:
        fallo_esperar = exc
    assert fallo_esperar is not None, "esperar() debía relanzar el error del hilo"
    assert "auditoría no disponible" in str(fallo_esperar)
    assert isinstance(fallo_esperar.__cause__, IOError)
    assert carril.intentos >= 1

    fallo_cerrar = None
    try:
        side.cerrar()
    except RuntimeError as exc:
        fallo_cerrar = exc
    assert fallo_cerrar is not None, "cerrar() debía relanzar el error del hilo"
    assert "auditoría no disponible" in str(fallo_cerrar)
    assert isinstance(fallo_cerrar.__cause__, IOError)
    assert carril.cerrado

    rechazado = False
    try:
        side.despachar(_evento_auditoria("2026-12-01T10:01:00Z", ACTOR_A))
    except sa.AuditoriaNoDisponible:
        rechazado = True
    assert rechazado, "tras un fallo del hilo el despacho debe rechazarse en modo cerrado"


class _CarrilBloqueado:
    def __init__(self):
        self.iniciado = threading.Event()
        self.liberar = threading.Event()
        self.procesados = 0

    def append(self, evento):
        self.iniciado.set()
        self.liberar.wait(timeout=10)
        self.procesados += 1
        return evento

    def cerrar(self):
        return None


@prueba
def test_disyuntor_modo_cerrado_por_saturacion():
    carril = _CarrilBloqueado()
    side = sa.SidecarAuditoria(
        carril, tamano_cola_max=2, tiempo_max_sin_confirmacion=60.0
    )
    rechazo = None
    try:
        side.despachar({"n": 1})
        assert carril.iniciado.wait(timeout=5), "el trabajador no tomó el primer evento"
        side.despachar({"n": 2})
        side.despachar({"n": 3})
        assert side.cola.qsize() == 2
        try:
            side.despachar({"n": 4})
        except sa.AuditoriaNoDisponible as exc:
            rechazo = exc
        assert rechazo is not None, "la cola saturada debía rechazar el despacho"
        assert "auditoría no disponible" in str(rechazo).lower()
        assert side.cola.qsize() == 2
    finally:
        carril.liberar.set()
        side.cerrar()
    assert carril.procesados == 3


class _RelojFalso:
    def __init__(self, valor=100.0):
        self.valor = valor

    def __call__(self):
        return self.valor

    def avanzar(self, segundos):
        self.valor += segundos


class _CarrilContador:
    def __init__(self):
        self.eventos = []

    def append(self, evento):
        self.eventos.append(evento)
        return evento

    def cerrar(self):
        return None


@prueba
def test_disyuntor_modo_cerrado_sin_confirmacion():
    reloj = _RelojFalso(100.0)
    nodo = {"sano": False}
    carril = _CarrilContador()
    side = sa.SidecarAuditoria(
        carril,
        tamano_cola_max=10,
        tiempo_max_sin_confirmacion=2.0,
        reloj=reloj,
        sonda_nodo=lambda: nodo["sano"],
    )
    try:
        side.despachar({"n": 1})
        side.esperar()  # confirma en t=100
        assert len(carril.eventos) == 1
        reloj.avanzar(1.5)
        side.despachar({"n": 2})
        side.esperar()  # confirma en t=101.5
        assert len(carril.eventos) == 2
        reloj.avanzar(2.5)  # 2.5 s > 2 s sin confirmación
        rechazo = None
        try:
            side.despachar({"n": 3})
        except sa.AuditoriaNoDisponible as exc:
            rechazo = exc
        assert rechazo is not None, "el nodo sin confirmar debía rechazar el despacho"
        assert "auditoría no disponible" in str(rechazo).lower()
        assert len(carril.eventos) == 2
        # Con la sonda de salud confirmando, el disyuntor se restablece.
        nodo["sano"] = True
        side.despachar({"n": 3})
        side.esperar()
        assert len(carril.eventos) == 3
    finally:
        side.cerrar()


@prueba
def test_carrera_despachar_cerrar_no_pierde_eventos():
    carril = _CarrilContador()
    side = sa.SidecarAuditoria(
        carril, tamano_cola_max=10, tiempo_max_sin_confirmacion=60.0
    )
    comprobado = threading.Event()
    continuar = threading.Event()
    original = side._verificar_disponibilidad_bloqueado

    def verificacion_con_pausa():
        original()
        comprobado.set()
        assert continuar.wait(timeout=10), "no se liberó la pausa de la prueba"

    side._verificar_disponibilidad_bloqueado = verificacion_con_pausa
    evento = _evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A)
    resultado = {}

    def despachador():
        try:
            side.despachar(evento)
            resultado["aceptado"] = True
        except Exception as exc:  # noqa: BLE001
            resultado["error"] = exc

    en_cierre = threading.Event()
    cierre_terminado = threading.Event()

    def cerrador():
        en_cierre.set()
        try:
            side.cerrar()
            resultado["cerrado"] = True
        except Exception as exc:  # noqa: BLE001
            resultado["error_cierre"] = exc
        finally:
            cierre_terminado.set()

    hilo_despacho = threading.Thread(target=despachador)
    hilo_despacho.start()
    assert comprobado.wait(timeout=10), "el despacho no llegó a la comprobación"
    hilo_cierre = threading.Thread(target=cerrador)
    hilo_cierre.start()
    assert en_cierre.wait(timeout=10)
    assert not cierre_terminado.wait(timeout=0.1), (
        "el cierre no puede completarse mientras hay un despacho entre comprobación y encolado"
    )
    continuar.set()
    hilo_despacho.join(timeout=10)
    hilo_cierre.join(timeout=10)
    assert not hilo_despacho.is_alive() and not hilo_cierre.is_alive()
    assert resultado.get("aceptado") is True and "error" not in resultado, resultado
    assert resultado.get("cerrado") is True, resultado
    assert carril.eventos == [evento], (
        "todo evento aceptado debe quedar escrito; no puede haber pérdida silenciosa"
    )
    rechazado = False
    try:
        side.despachar(_evento_auditoria("2026-12-01T10:01:00Z", ACTOR_A))
    except sa.AuditoriaNoDisponible:
        rechazado = True
    assert rechazado, "un despacho posterior al cierre debe rechazarse con error explícito"


# ----------------------------------------------------------------------
# 14-19. Detector de anomalías: seis reglas, solo alertas para revisión humana
# ----------------------------------------------------------------------


@prueba
def test_detector_volumen_anomalo_por_actor():
    eventos = []
    for i in range(30):
        ev = _evento_auditoria("2026-12-01T10:%02d:00Z" % i, ACTOR_A)
        ev["seq"] = i + 1
        eventos.append(ev)
    alertas = ad.analizar(eventos, umbral_volumen=25)
    reglas = [a["regla"] for a in alertas]
    assert reglas == ["volumen_anomalo_por_actor"]
    alerta = alertas[0]
    assert alerta["actor_hash"] == ACTOR_A
    assert alerta["conteo"] == 30 and alerta["umbral"] == 25
    _assert_alerta_revision_humana(alerta)


@prueba
def test_detector_acceso_fuera_de_horario_utc():
    eventos = [
        _evento_auditoria("2026-12-01T03:00:00Z", ACTOR_A),
        _evento_auditoria("2026-12-01T03:20:00Z", ACTOR_A),
        _evento_auditoria("2026-12-01T03:40:00Z", ACTOR_A),
    ]
    alertas = ad.analizar(eventos)
    assert len(alertas) == 1, alertas
    alerta = alertas[0]
    assert alerta["regla"] == "acceso_fuera_de_horario"
    assert alerta["actor_hash"] == ACTOR_A
    assert alerta["conteo"] == 3
    assert alerta["zona_horaria"] == "UTC"
    assert "UTC-5" in alerta["equivalencia_hora_peru"]
    assert "22:00" in alerta["equivalencia_hora_peru"]
    _assert_alerta_revision_humana(alerta)


@prueba
def test_detector_rafaga_secuencial():
    eventos = []
    for i in range(12):
        ev = _evento_auditoria("2026-12-01T12:00:%02dZ" % i, ACTOR_B)
        ev["seq"] = i + 1
        eventos.append(ev)
    alertas = ad.analizar(eventos)
    assert len(alertas) == 1, alertas
    alerta = alertas[0]
    assert alerta["regla"] == "rafaga_secuencial"
    assert alerta["actor_hash"] == ACTOR_B
    assert alerta["conteo"] == 12 and alerta["umbral"] == 10
    _assert_alerta_revision_humana(alerta)


@prueba
def test_detector_break_glass_alerta_critica_inmediata():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        carril = _nuevo_carril(tmp, "audit", tamano_bloque=5)
        original = _evento_auditoria(
            "2026-12-01T14:00:00Z",
            ACTOR_B,
            canal="break_glass",
            outcome="success",
        )
        assert original["purpose_of_use"] == "emergency"
        assert original["consent_hash"] is None
        guardado = carril.append(original)
        carril.cerrar()
        alertas = ad.analizar_carril(carril.dir)
        assert len(alertas) == 1, alertas
        alerta = alertas[0]
        assert alerta["regla"] == "acceso_break_glass"
        assert alerta["severidad"] == "CRITICAL"
        assert alerta["alerta_inmediata"] is True
        assert alerta["event_id"] == guardado["event_id"]
        assert alerta["seq"] == 1
        _assert_alerta_revision_humana(alerta)


@prueba
def test_detector_intentos_enlaces_revocados_o_expirados():
    eventos = [
        _evento_auditoria(
            "2026-12-01T15:00:00Z",
            ACTOR_A,
            canal="shl_qr",
            outcome="revoked",
            purpose="portability",
        ),
        _evento_auditoria(
            "2026-12-01T16:00:00Z",
            ACTOR_A,
            canal="shl_qr",
            outcome="expired",
            purpose="portability",
        ),
        _evento_auditoria(
            "2026-12-01T17:00:00Z",
            ACTOR_A,
            canal="shl_qr",
            outcome="success",
            purpose="portability",
        ),
        _evento_auditoria(
            "2026-12-01T18:00:00Z",
            ACTOR_A,
            canal="shl_qr",
            outcome="denied",
            purpose="portability",
        ),
    ]
    alertas = ad.analizar(eventos)
    assert len(alertas) == 2, alertas
    assert all(
        a["regla"] == "intento_enlace_revocado_o_expirado" for a in alertas
    )
    assert {a["outcome"] for a in alertas} == {"revoked", "expired"}
    for alerta in alertas:
        _assert_alerta_revision_humana(alerta)


@prueba
def test_vista_agregada_sin_identidad_y_extraccion_lenta():
    seudonimo_diario_a = cc.sha256_hex(b"actor-a-seudonimo-diario")
    seudonimo_diario_b = cc.sha256_hex(b"actor-b-seudonimo-diario")
    hashes_horarios_a = {
        hora: cc.sha256_hex(b"actor-a-horario-%d" % hora)
        for hora in (10, 11, 12)
    }
    hash_horario_b = cc.sha256_hex(b"actor-b-horario-10")

    eventos = []
    seq = 1
    for hora in (10, 11, 12):
        for minuto in range(4):
            ev = _evento_auditoria(
                "2026-12-01T%02d:%02d:00Z" % (hora, minuto),
                hashes_horarios_a[hora],
            )
            ev["seudonimo_extraccion"] = seudonimo_diario_a
            ev["seq"] = seq
            seq += 1
            eventos.append(ev)
    ev_b = _evento_auditoria("2026-12-01T10:30:00Z", hash_horario_b)
    ev_b["seudonimo_extraccion"] = seudonimo_diario_b
    ev_b["seq"] = seq
    eventos.append(ev_b)

    # El actor_hash del Registro B rota cada hora y no coincide entre horas.
    assert len({e["actor_hash"] for e in eventos[:4]}) == 1
    assert eventos[0]["actor_hash"] != eventos[4]["actor_hash"]

    vista = ad.vista_agregada(eventos)
    assert vista["intervalo_horas"] == 1
    filas = vista["conteos"]
    assert filas
    claves = {
        "ventana_inicio_utc",
        "ventana_fin_utc",
        "actor_hash",
        "institution_id",
        "conteo",
    }
    assert all(set(f) == claves for f in filas)
    texto = json.dumps(vista, sort_keys=True)
    assert "patient" not in texto
    assert eventos[0]["patient_hash_salted"] not in texto
    filas_a = [f for f in filas if f["actor_hash"] == seudonimo_diario_a]
    assert len(filas_a) == 3
    assert all(f["conteo"] == 4 for f in filas_a)
    assert [f["ventana_inicio_utc"] for f in filas_a] == [
        "2026-12-01T10:00:00Z",
        "2026-12-01T11:00:00Z",
        "2026-12-01T12:00:00Z",
    ]
    filas_b = [f for f in filas if f["actor_hash"] == seudonimo_diario_b]
    assert len(filas_b) == 1 and filas_b[0]["conteo"] == 1

    alertas = ad.detectar_extraccion_lenta(
        eventos, umbral_extraccion_lenta=10, ventanas_extraccion_lenta=3
    )
    assert len(alertas) == 1, alertas
    alerta = alertas[0]
    assert alerta["regla"] == "extraccion_lenta"
    assert alerta["actor_hash"] == seudonimo_diario_a
    assert alerta["institution_id"] == eventos[0]["institution_id"]
    assert alerta["conteo_acumulado"] == 12
    assert alerta["ventanas_consecutivas"] == 3
    assert alerta["umbral"] == 10
    assert alerta["ventana_inicio_utc"] == "2026-12-01T10:00:00Z"
    assert alerta["ventana_fin_utc"] == "2026-12-01T13:00:00Z"
    _assert_alerta_revision_humana(alerta)

    # Sin seudónimo ampliado ni generador, el hash horario no enlaza horas y
    # no se dispara la alerta de extracción lenta.
    solo_horario = [
        {k: v for k, v in ev.items() if k != ad.CAMPO_SEUDONIMO_EXTRACCION}
        for ev in eventos
    ]
    assert (
        ad.detectar_extraccion_lenta(
            solo_horario, umbral_extraccion_lenta=10, ventanas_extraccion_lenta=3
        )
        == []
    )
    mapa_diario = {hash_horario: seudonimo_diario_a for hash_horario in hashes_horarios_a.values()}
    mapa_diario[hash_horario_b] = seudonimo_diario_b
    alertas_generador = ad.detectar_extraccion_lenta(
        solo_horario,
        umbral_extraccion_lenta=10,
        ventanas_extraccion_lenta=3,
        generador_pseudonimo=lambda ev, indice: mapa_diario[ev["actor_hash"]],
    )
    assert len(alertas_generador) == 1, alertas_generador
    assert alertas_generador[0]["actor_hash"] == seudonimo_diario_a

    con_hueco = [
        ev
        for ev in eventos
        if ev["seudonimo_extraccion"] == seudonimo_diario_a
        and ev["timestamp_utc"][11:13] != "11"
    ]
    assert (
        ad.detectar_extraccion_lenta(
            con_hueco, umbral_extraccion_lenta=5, ventanas_extraccion_lenta=3
        )
        == []
    )

    alertas_analizar = ad.analizar(
        eventos,
        umbral_volumen=1000,
        umbral_rafaga=1000,
        minimo_fuera_horario=1000,
        umbral_extraccion_lenta=10,
        ventanas_extraccion_lenta=3,
    )
    assert [a["regla"] for a in alertas_analizar] == ["extraccion_lenta"], alertas_analizar
    assert alertas_analizar[0]["actor_hash"] == seudonimo_diario_a
    _assert_alerta_revision_humana(alertas_analizar[0])


@prueba
def test_tipo_clave_coincide_con_alg_version():
    priv_p256 = ec.generate_private_key(ec.SECP256R1())
    pub_p256 = priv_p256.public_key()
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        # Ed25519 con alg_version ES256: se rechaza al crear el carril.
        try:
            wdl.CarrilRegistro(
                Path(tmp) / "ed-con-es256",
                PRIV,
                PUB,
                ledger_type="audit",
                alg_version=cc.ALG_ES256_V1,
            )
            raise AssertionError("se esperaba rechazo de Ed25519 con ES256")
        except ValueError as exc:
            assert "alg_version" in str(exc)
        # P-256 con alg_version Ed25519: se rechaza al crear el carril.
        try:
            wdl.CarrilRegistro(
                Path(tmp) / "p256-con-ed",
                priv_p256,
                pub_p256,
                ledger_type="audit",
                alg_version=cc.ALG_ED25519_V1,
            )
            raise AssertionError("se esperaba rechazo de P-256 con Ed25519")
        except ValueError as exc:
            assert "alg_version" in str(exc)

        # P-256 con ES256: combinación coherente, carril válido.
        carril = wdl.CarrilRegistro(
            Path(tmp) / "p256-es256",
            priv_p256,
            pub_p256,
            ledger_type="audit",
            alg_version=cc.ALG_ES256_V1,
            tamano_bloque=10,
            platform_key_id=PLATAFORMA_ID,
        )
        ev = _evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A)
        ev["alg_version"] = cc.ALG_ES256_V1
        carril.append(ev)
        carril.cerrar()
        assert wdl.verificar_carril(carril.dir, pub_p256, "audit")[0]

        # Carril Ed25519 con manifiesto alterado a ES256 y re-firmado con la
        # misma llave Ed25519: el verificador rechaza el tipo de clave.
        carril_ed = _nuevo_carril(
            Path(tmp) / "ed-manifiesto-es256",
            "audit",
            tamano_bloque=10,
            nombre="ed-manifiesto-es256",
        )
        carril_ed.append(_evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A))
        carril_ed.cerrar()
        manifiesto = _cargar_manifiesto(carril_ed.dir, 1)
        manifiesto["alg_version"] = cc.ALG_ES256_V1
        _guardar_manifiesto_firmado(carril_ed.dir, 1, manifiesto)
        _assert_invalido(
            wdl.verificar_carril(carril_ed.dir, PUB, "audit"),
            "tipo de clave",
            "alg_version",
        )


@prueba
def test_operacion_importacion_historica_aditiva():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        registro = _nuevo_registro(tmp)
        ev = _evento_clinico(PACIENTE_A, 0)
        ev["operation"] = "historical_import"
        ev["supersedes_event_id"] = None
        ev["change_reason"] = "Importación histórica de registro legado en lote"
        ev["source_record_sha256"] = cc.sha256_hex(b"registro-historico-aditivo-0")
        sellado = registro.agregar_clinico(PACIENTE_A, ev)
        assert sellado["operation"] == "historical_import"
        assert sellado["supersedes_event_id"] is None
        assert sellado["source_record_sha256"] == ev["source_record_sha256"]
        assert sellado["seq"] == 1

        # Rechaza historical_import sin source_record_sha256 (ausente, nulo o inválido).
        for sha_invalido in ("__ausente__", None, "no-hex"):
            sin_sha = _evento_clinico(PACIENTE_A, 9)
            sin_sha["operation"] = "historical_import"
            sin_sha["supersedes_event_id"] = None
            sin_sha["change_reason"] = "Importación histórica sin huella de origen válida"
            if sha_invalido == "__ausente__":
                sin_sha.pop("source_record_sha256", None)
            else:
                sin_sha["source_record_sha256"] = sha_invalido
            try:
                registro.agregar_clinico(PACIENTE_A, sin_sha)
                raise AssertionError("se esperaba rechazo de source_record_sha256 ausente/inválido")
            except ValueError as exc:
                assert "source_record_sha256" in str(exc)

        # Rechaza supersedes_event_id no nulo sin alterar el carril.
        con_supersedes = _evento_clinico(PACIENTE_A, 1)
        con_supersedes["operation"] = "historical_import"
        con_supersedes["supersedes_event_id"] = str(uuid.uuid4())
        con_supersedes["change_reason"] = "Intento inválido de importación histórica"
        con_supersedes["source_record_sha256"] = cc.sha256_hex(b"registro-historico-aditivo-1")
        try:
            registro.agregar_clinico(PACIENTE_A, con_supersedes)
            raise AssertionError("se esperaba rechazo de supersedes_event_id no nulo")
        except ValueError as exc:
            assert "supersedes_event_id" in str(exc)

        # Rechaza change_reason ausente, nulo o demasiado corto.
        for motivo in (None, "corto"):
            sin_motivo = _evento_clinico(PACIENTE_A, 2)
            sin_motivo["operation"] = "historical_import"
            sin_motivo["supersedes_event_id"] = None
            sin_motivo["change_reason"] = motivo
            sin_motivo["source_record_sha256"] = cc.sha256_hex(b"registro-historico-aditivo-2")
            try:
                registro.agregar_clinico(PACIENTE_A, sin_motivo)
                raise AssertionError("se esperaba rechazo de change_reason inválido")
            except ValueError as exc:
                assert "change_reason" in str(exc)

        registro.cerrar()
        ok, mensaje = wdl.verificar_carril(
            registro.carril_clinico(PACIENTE_A).dir, PUB, "clinical"
        )
        assert ok, mensaje
        assert len(_leer_lineas(registro.carril_clinico(PACIENTE_A).events_path)) == 1


@prueba
def test_rechazo_source_record_sha256_duplicado_en_carril():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        registro = _nuevo_registro(tmp)
        clave = Path(tmp) / "registro"
        sha = cc.sha256_hex(b"linea-origen-importada-sintetica")

        primero = _evento_clinico(PACIENTE_A, 0)
        primero["operation"] = "historical_import"
        primero["supersedes_event_id"] = None
        primero["change_reason"] = "Importación histórica de registro legado en lote"
        primero["source_record_sha256"] = sha
        sellado = registro.agregar_clinico(PACIENTE_A, primero)
        assert sellado["source_record_sha256"] == sha
        assert registro.carril_clinico(PACIENTE_A).buscar_source_record_sha256(sha)[
            "seq"
        ] == 1

        # Mismo carril y misma huella: error específico de duplicado.
        segundo = _evento_clinico(PACIENTE_A, 1)
        segundo["operation"] = "historical_import"
        segundo["supersedes_event_id"] = None
        segundo["change_reason"] = "Segundo intento de importación duplicada"
        segundo["source_record_sha256"] = sha
        try:
            registro.agregar_clinico(PACIENTE_A, segundo)
            raise AssertionError("se esperaba rechazo por source_record_sha256 duplicado")
        except wdl.EventoDuplicado as exc:
            texto = str(exc).lower()
            assert "source_record_sha256" in texto and "duplicado" in texto
        assert len(_leer_lineas(registro.carril_clinico(PACIENTE_A).events_path)) == 1

        # Huella mal formada: también se rechaza.
        malformado = _evento_clinico(PACIENTE_A, 2)
        malformado["source_record_sha256"] = "no-es-hexadecimal"
        try:
            registro.agregar_clinico(PACIENTE_A, malformado)
            raise AssertionError("se esperaba rechazo de source_record_sha256 inválido")
        except ValueError as exc:
            assert "source_record_sha256" in str(exc)

        # Otro carril clínico (otro paciente) admite la misma huella.
        otro = _evento_clinico(PACIENTE_B, 3)
        otro["operation"] = "historical_import"
        otro["supersedes_event_id"] = None
        otro["change_reason"] = "Importación histórica en otro carril clínico"
        otro["source_record_sha256"] = sha
        assert registro.agregar_clinico(PACIENTE_B, otro)["source_record_sha256"] == sha

        # La huella persiste en el carril al reabrir el registro.
        registro.agregar_auditoria(
            _evento_auditoria("2026-12-01T10:00:00Z", ACTOR_A)
        )
        registro.cerrar()
        reabierto = wdl.RegistroDual(
            clave, PRIV, PUB, platform_key_id=PLATAFORMA_ID, alg_version=ALG,
            tamano_bloque=2,
        )
        tercero = _evento_clinico(PACIENTE_A, 4)
        tercero["operation"] = "historical_import"
        tercero["supersedes_event_id"] = None
        tercero["change_reason"] = "Reintento tras reinicio con huella ya sellada"
        tercero["source_record_sha256"] = sha
        try:
            reabierto.agregar_clinico(PACIENTE_A, tercero)
            raise AssertionError("se esperaba rechazo tras reabrir el registro")
        except wdl.EventoDuplicado:
            pass
        reabierto.cerrar()
        ok, mensaje = wdl.verificar_registro(clave, PUB)
        assert ok, mensaje


@prueba
def test_verificar_carril_event_id_duplicado_estructura_y_manifiesto():
    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        registro = _nuevo_registro(tmp, tamano_bloque=2)
        ev1 = _evento_clinico(PACIENTE_A, 0)
        ev2 = _evento_clinico(PACIENTE_A, 1)
        ev2["event_id"] = ev1["event_id"]
        registro.agregar_clinico(PACIENTE_A, ev1)
        registro.agregar_clinico(PACIENTE_A, ev2)
        registro.cerrar()
        carril_dir = registro.carril_clinico(PACIENTE_A).dir
        ok, msg = wdl.verificar_carril(carril_dir, PUB, "clinical")
        assert not ok and "event_id duplicado" in msg

    with tempfile.TemporaryDirectory(prefix="protocolo-") as tmp:
        registro = _nuevo_registro(tmp, tamano_bloque=1)
        ev = _evento_clinico(PACIENTE_A, 0)
        registro.agregar_clinico(PACIENTE_A, ev)
        registro.cerrar()
        carril = registro.carril_clinico(PACIENTE_A)
        leido = json.loads(carril.events_path.read_text(encoding="utf-8").strip())
        leido.pop("event_id")
        leido.pop("event_hash", None)
        leido["event_hash"] = cc.sha256_hex(cc.canonical_json(leido))
        carril.events_path.write_bytes(cc.canonical_json(leido) + b"\n")
        ok, msg = wdl.verificar_carril(carril.dir, PUB, "clinical")
        assert not ok and "event_id" in msg

    # _validar_manifiesto_estructura rechaza last_seq < first_seq y event_count inconsistente.
    base_m = {
        "manifest_version": 1,
        "ledger_type": "audit",
        "block_id": 1,
        "alg_version": ALG,
        "closed_at": "2026-12-01T10:00:00Z",
        "first_seq": 5,
        "last_seq": 3,
        "event_count": 1,
        "first_prev_event_hash": cc.GENESIS_HASH,
        "last_event_hash": cc.GENESIS_HASH,
        "events_sha256": cc.GENESIS_HASH,
        "prev_manifest_sha256": None,
        "platform_key_id": PLATAFORMA_ID,
        "platform_key_fingerprint": cc.fingerprint(PUB),
    }
    err_rango = wdl._validar_manifiesto_estructura(base_m)
    assert err_rango is not None and "rango" in err_rango

    base_m["first_seq"] = 1
    base_m["last_seq"] = 3
    base_m["event_count"] = 2
    err_count = wdl._validar_manifiesto_estructura(base_m)
    assert err_count is not None and "event_count" in err_count


@prueba
def test_detector_fuera_de_horario_cruce_medianoche_utc():
    eventos = [
        _evento_auditoria("2026-10-01T22:30:00Z", ACTOR_A),
        _evento_auditoria("2026-10-01T23:45:00Z", ACTOR_A),
        _evento_auditoria("2026-10-02T01:15:00Z", ACTOR_A),
        _evento_auditoria("2026-10-02T04:50:00Z", ACTOR_A),
    ]
    alertas = [
        a
        for a in ad.analizar(
            eventos, hora_inicio_utc=22, hora_fin_utc=5, minimo_fuera_horario=3
        )
        if a["regla"] == "acceso_fuera_de_horario"
    ]
    assert len(alertas) == 1, alertas
    alerta = alertas[0]
    assert alerta["dia_utc"] == "2026-10-01"
    assert alerta["ventana_inicio_utc"] == "2026-10-01T22:00:00Z"
    assert alerta["ventana_fin_utc"] == "2026-10-02T05:00:00Z"
    assert alerta["ventana_inicio_utc"] < alerta["ventana_fin_utc"]
    assert alerta["conteo"] == 4


def main():
    fallos = 0
    for fn in PRUEBAS:
        try:
            fn()
            print("OK     %s" % fn.__name__)
        except Exception as exc:  # noqa: BLE001
            fallos += 1
            print("FALLO  %s: %r" % (fn.__name__, exc))
    total = len(PRUEBAS)
    print("RESULTADO: %d/%d PASS" % (total - fallos, total))
    return 0 if fallos == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
