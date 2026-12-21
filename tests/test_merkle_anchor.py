"""Pruebas del anclaje Merkle multi-shard del Protocolo NutriPlace v1.0.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_merkle_anchor.py

Sin red, sin datos reales. Requiere cryptography>=42 y jsonschema (declarados
en requirements-dev.txt); la validación contra JSON Schema es obligatoria.
"""

import copy
import hashlib
import json
import sys
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import crypto_core as cc
import merkle_anchor as ma
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


PRIV_ED = Ed25519PrivateKey.generate()
PUB_ED = PRIV_ED.public_key()
PRIV_EC = ec.generate_private_key(ec.SECP256R1())
PUB_EC = PRIV_EC.public_key()


def _evento_auditoria(institucion, seq, hora="10"):
    nombre = "evento-%s-%d" % (institucion, seq)
    return {
        "seq": seq,
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:nutriplace:" + nombre)),
        "timestamp_utc": "2026-12-01T%s:%02d:00Z" % (hora, seq % 60),
        "institution_id": institucion,
        "actor_hash": cc.sha256_hex(("actor-" + nombre).encode("utf-8")),
        "event_hash": cc.sha256_hex(("hash-" + nombre).encode("utf-8")),
    }


def _alterar_hex(valor):
    return valor[:-1] + ("0" if valor[-1] != "0" else "1")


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
    ruta = RAIZ / "schema" / nombre_esquema
    esquema = json.loads(ruta.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(esquema)
    validador = jsonschema.Draft202012Validator(esquema)
    errores = sorted(validador.iter_errors(documento), key=lambda e: list(e.path))
    assert errores == [], [e.message for e in errores]


@prueba
def test_hoja_nodo_separacion_dominio_y_determinismo():
    assert ma.hash_hoja(b"abc").hex() == hashlib.sha256(b"\x00abc").hexdigest()
    esperado_nodo = hashlib.sha256(
        b"\x01" + bytes([7]) * 32 + bytes([9]) * 32
    ).digest()
    assert ma.hash_nodo(bytes([7]) * 32, bytes([9]) * 32) == esperado_nodo
    # La misma hoja suele colisionar con un nodo si no hubiera dominio.
    assert ma.hash_hoja(bytes(64)).hex() != hashlib.sha256(bytes(64)).hexdigest()

    hojas = [b"hoja-uno", b"hoja-dos", b"hoja-tres"]
    r1 = ma.ArbolMerkle(hojas).raiz_hex
    r2 = ma.ArbolMerkle(list(hojas)).raiz_hex
    assert r1 == r2
    assert ma.ArbolMerkle(hojas[:1]).raiz_hex == ma.hash_hoja(b"hoja-uno").hex()
    assert ma.ArbolMerkle([b"hoja-uno", b"hoja-dos"]).raiz_hex != r1
    try:
        ma.ArbolMerkle([])
        raise AssertionError("se esperaba rechazo de árbol vacío")
    except ValueError:
        pass


@prueba
def test_pruebas_inclusion_orden_logaritmico():
    for n in (1, 2, 3, 5, 7, 8, 16, 257, 1024):
        hojas = [("hoja-%04d" % i).encode("utf-8") for i in range(n)]
        arbol = ma.ArbolMerkle(hojas)
        altura = (n - 1).bit_length()
        indices = list(range(n)) if n <= 16 else sorted({0, n // 2, n - 2, n - 1})
        for i in indices:
            prueba = arbol.prueba_inclusion(i)
            assert len(prueba) == altura, (n, i, len(prueba), altura)
            assert ma.verificar_inclusion(
                hojas[i], i, n, prueba, arbol.raiz_hex
            )
            assert not ma.verificar_inclusion(
                b"hoja-ajena", i, n, prueba, arbol.raiz_hex
            )
            assert not ma.verificar_inclusion(
                hojas[i], (i + 1) % n if n > 1 else 1, n, prueba, arbol.raiz_hex
            )
            if prueba:
                alterada = list(prueba)
                alterada[-1] = _alterar_hex(alterada[-1])
                assert not ma.verificar_inclusion(
                    hojas[i], i, n, alterada, arbol.raiz_hex
                )
                assert not ma.verificar_inclusion(
                    hojas[i], i, n, prueba[:-1], arbol.raiz_hex
                )
                assert not ma.verificar_inclusion(
                    hojas[i], i, n, prueba + [prueba[-1]], arbol.raiz_hex
                )
    # 1024 hojas exigen exactamente 10 hashes hermanos.
    assert len(ma.ArbolMerkle([b"x%d" % i for i in range(1024)]).prueba_inclusion(1023)) == 10


@prueba
def test_un_solo_byte_alterado_invalida_hoja_prueba_y_manifiesto():
    eventos = [
        _evento_auditoria("institucion-a", 1, "10"),
        _evento_auditoria("institucion-a", 2, "10"),
        _evento_auditoria("institucion-a", 3, "10"),
    ]
    shard = ma.eventos_de_shard(eventos, "institucion-a", "2026-12-01T10")
    hojas = [cc.canonical_json(ev) for ev in shard]
    arbol = ma.ArbolMerkle(hojas)
    prueba = arbol.prueba_inclusion(1)
    assert ma.verificar_inclusion(hojas[1], 1, 3, prueba, arbol.raiz_hex)

    alterada = bytearray(hojas[1])
    alterada[0] = alterada[0] ^ 0x01
    assert not ma.verificar_inclusion(bytes(alterada), 1, 3, prueba, arbol.raiz_hex)

    manifiesto = ma.crear_manifiesto_anclaje(
        eventos, PRIV_EC, creado_en_utc="2026-12-01T11:00:00Z"
    )
    assert ma.verificar_manifiesto_anclaje(manifiesto, PUB_EC)[0]
    assert ma.verificar_inclusion_en_manifiesto(shard[1], 1, prueba, manifiesto)

    # Alterar un byte de la raíz del shard invalida firma/estructura.
    con_raiz_alterada = copy.deepcopy(manifiesto)
    con_raiz_alterada["shards"][0]["root_sha256"] = _alterar_hex(
        con_raiz_alterada["shards"][0]["root_sha256"]
    )
    assert not ma.verificar_manifiesto_anclaje(con_raiz_alterada, PUB_EC)[0]

    # Alterar un byte de la firma base64 invalida la firma.
    con_firma_alterada = copy.deepcopy(manifiesto)
    sig = con_firma_alterada["platform_signature"]["signature"]
    pos = len(sig) // 2
    sustituto = "A" if sig[pos] != "A" else "B"
    con_firma_alterada["platform_signature"]["signature"] = (
        sig[:pos] + sustituto + sig[pos + 1 :]
    )
    assert not ma.verificar_manifiesto_anclaje(con_firma_alterada, PUB_EC)[0]

    # Alterar un byte de la raíz de anclaje invalida la verificación.
    con_anclaje_alterado = copy.deepcopy(manifiesto)
    con_anclaje_alterado["anchor_root_sha256"] = _alterar_hex(
        con_anclaje_alterado["anchor_root_sha256"]
    )
    assert not ma.verificar_manifiesto_anclaje(con_anclaje_alterado, PUB_EC)[0]

    # Alterar un byte del evento sellado invalida su prueba de inclusión.
    evento_alterado = copy.deepcopy(shard[1])
    evento_alterado["institution_id"] = "institucion-a"
    evento_alterado["actor_hash"] = _alterar_hex(evento_alterado["actor_hash"])
    assert not ma.verificar_inclusion_en_manifiesto(
        evento_alterado, 1, prueba, manifiesto
    )


@prueba
def test_manifiesto_multi_shard_es256_y_ed25519_validado_por_esquema():
    eventos = [
        _evento_auditoria("institucion-b", 1, "10"),
        _evento_auditoria("institucion-a", 2, "10"),
        _evento_auditoria("institucion-a", 1, "10"),
        _evento_auditoria("institucion-a", 3, "11"),
    ]
    for priv, pub, alg in (
        (PRIV_EC, PUB_EC, cc.ALG_ES256_V1),
        (PRIV_ED, PUB_ED, cc.ALG_ED25519_V1),
    ):
        manifiesto = ma.crear_manifiesto_anclaje(
            eventos,
            priv,
            clave_publica=pub,
            creado_en_utc="2026-12-01T12:00:00Z",
            platform_key_id="plataforma-pruebas-nutriplace",
        )
        assert manifiesto["alg_version"] == alg
        assert manifiesto["platform_signature"]["algorithm"] == alg
        assert manifiesto["leaf_domain_prefix"] == "00"
        assert manifiesto["node_domain_prefix"] == "01"
        pares = [
            (s["institution_id"], s["window_utc"]) for s in manifiesto["shards"]
        ]
        assert pares == [
            ("institucion-a", "2026-12-01T10"),
            ("institucion-a", "2026-12-01T11"),
            ("institucion-b", "2026-12-01T10"),
        ]
        assert sum(s["leaf_count"] for s in manifiesto["shards"]) == len(eventos)
        assert manifiesto["anchor_root_sha256"] == ma.calcular_raiz_anclaje(
            manifiesto["shards"]
        )
        ok, mensaje = ma.verificar_manifiesto_anclaje(manifiesto, pub)
        assert ok, mensaje
        _validar_esquema(manifiesto, "merkle-anchor-manifest.schema.json")

    # Clave pública que no corresponde a la firma: se rechaza.
    manifiesto_es256 = ma.crear_manifiesto_anclaje(eventos, PRIV_EC)
    assert not ma.verificar_manifiesto_anclaje(manifiesto_es256, PUB_ED)[0]
    # Campo extra en el manifiesto: se rechaza.
    con_extra = copy.deepcopy(manifiesto_es256)
    con_extra["campo_extra"] = "no permitido"
    assert not ma.verificar_manifiesto_anclaje(con_extra, PUB_EC)[0]


@prueba
def test_rechazo_explicito_ml_dsa():
    eventos = [_evento_auditoria("institucion-a", 1, "10")]
    manifiesto = ma.crear_manifiesto_anclaje(eventos, PRIV_EC)
    try:
        ma.crear_manifiesto_anclaje(
            eventos, PRIV_EC, alg_version=cc.ALG_MLDSA_FUTURE
        )
        raise AssertionError("se esperaba rechazo de ml-dsa al crear el anclaje")
    except cc.AlgoritmoNoImplementado as exc:
        assert cc.ALG_MLDSA_FUTURE in str(exc)
        assert "rechazado de forma explícita" in str(exc)

    mutado = copy.deepcopy(manifiesto)
    mutado["alg_version"] = cc.ALG_MLDSA_FUTURE
    mutado["platform_signature"]["algorithm"] = cc.ALG_MLDSA_FUTURE
    ok, mensaje = ma.verificar_manifiesto_anclaje(mutado, PUB_EC)
    assert ok is False
    assert cc.ALG_MLDSA_FUTURE in mensaje
    assert "rechazado de forma explícita" in mensaje


@prueba
def test_prueba_no_expone_hojas_de_otras_instituciones():
    eventos_a = [
        _evento_auditoria("institucion-a", 1, "10"),
        _evento_auditoria("institucion-a", 2, "10"),
        _evento_auditoria("institucion-a", 3, "10"),
        _evento_auditoria("institucion-a", 4, "10"),
    ]
    eventos_b = [
        _evento_auditoria("institucion-b", 5, "10"),
        _evento_auditoria("institucion-b", 6, "10"),
    ]
    manifiesto = ma.crear_manifiesto_anclaje(
        eventos_a + eventos_b, PRIV_ED, creado_en_utc="2026-12-01T12:00:00Z"
    )
    assert len(manifiesto["shards"]) == 2
    shard_a = ma.eventos_de_shard(eventos_a + eventos_b, "institucion-a", "2026-12-01T10")
    prueba_a = ma.construir_prueba_inclusion(shard_a, 2)
    assert len(prueba_a) == (len(shard_a) - 1).bit_length()
    texto_prueba = json.dumps(prueba_a)
    assert all(
        len(h) == 64 and all(c in "0123456789abcdef" for c in h) for h in prueba_a
    )
    for ev_b in eventos_b:
        assert ev_b["event_id"] not in texto_prueba
        assert cc.canonical_json(ev_b).decode("utf-8") not in texto_prueba
    assert ma.verificar_inclusion_en_manifiesto(shard_a[2], 2, prueba_a, manifiesto)
    # La prueba del shard A no sirve para un evento del shard B.
    shard_b = ma.eventos_de_shard(eventos_a + eventos_b, "institucion-b", "2026-12-01T10")
    assert not ma.verificar_inclusion_en_manifiesto(
        shard_b[0], 0, prueba_a, manifiesto
    )
    # Un hash hermano cambiado invalida la prueba.
    alterada = list(prueba_a)
    alterada[0] = _alterar_hex(alterada[0])
    assert not ma.verificar_inclusion_en_manifiesto(
        shard_a[2], 2, alterada, manifiesto
    )


@prueba
def test_verificacion_liga_tamano_forma_y_posiciones_duplicadas():
    hojas = [b"h-0", b"h-1", b"h-2"]
    arbol = ma.ArbolMerkle(hojas)
    prueba = arbol.prueba_inclusion(0)
    assert ma.verificar_inclusion(hojas[0], 0, 3, prueba, arbol.raiz_hex)
    for tamano in (4, 5, 6, 7, 8):
        assert not ma.verificar_inclusion(
            hojas[0], 0, tamano, prueba, arbol.raiz_hex
        )
        assert not ma.verificar_inclusion(
            hojas[0], 0, tamano, list(prueba), arbol.raiz_hex
        )

    # Índice 2 de tres hojas: única posición duplicada del nivel impar.
    prueba2 = arbol.prueba_inclusion(2)
    assert ma.verificar_inclusion(hojas[2], 2, 3, prueba2, arbol.raiz_hex)
    assert not ma.verificar_inclusion(hojas[2], 2, 4, prueba2, arbol.raiz_hex)
    alterada = list(prueba2)
    alterada[0] = _alterar_hex(alterada[0])
    assert not ma.verificar_inclusion(hojas[2], 2, 3, alterada, arbol.raiz_hex)
    # Una lista JSON simple con posición duplicada no prevista se rechaza.
    simple = [str(h) for h in prueba2]
    assert not ma.verificar_inclusion(hojas[2], 2, 4, simple, arbol.raiz_hex)


@prueba
def test_hojas_duplicadas_se_rechazan_por_unicidad_del_shard():
    # Las hojas de un shard se asumen únicas (seq y event_id en el Registro B);
    # por eso se rechaza un hermano idéntico al nodo actual.
    hojas = [b"hoja-repetida", b"hoja-repetida"]
    arbol = ma.ArbolMerkle(hojas)
    prueba = arbol.prueba_inclusion(0)
    assert not ma.verificar_inclusion(hojas[0], 0, 2, prueba, arbol.raiz_hex)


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
