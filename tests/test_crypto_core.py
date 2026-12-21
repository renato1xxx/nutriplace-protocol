"""Pruebas del núcleo criptográfico del Protocolo NutriPlace v1.0.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_crypto_core.py

Sin dependencias externas distintas de cryptography>=42.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tempfile
from datetime import timezone
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import crypto_core as cc
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


def esperar_error(tipo, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except tipo:
        return True
    except Exception as exc:
        raise AssertionError(
            f"se esperaba {tipo.__name__} y se obtuvo {type(exc).__name__}: {exc}"
        )
    raise AssertionError(f"se esperaba {tipo.__name__} y no se lanzó ningún error")


def b64url_dec(texto):
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


@prueba
def test_json_canonico_sha256_y_genesis():
    assert cc.canonical_json({"b": 1, "a": {"d": 2, "c": 3}}) == b'{"a":{"c":3,"d":2},"b":1}'
    assert cc.canonical_json({"texto": "ñandú"}) == '{"texto":"ñandú"}'.encode("utf-8")
    assert cc.sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert cc.GENESIS_HASH == "0" * 64


@prueba
def test_tiempo_utc_y_parseo():
    ahora = cc.utc_now_iso()
    assert re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", ahora)
    assert cc.parse_utc(ahora).tzinfo == timezone.utc
    con_fraccion = cc.parse_utc("2026-12-21T12:34:56.123456Z")
    assert con_fraccion.year == 2026 and con_fraccion.microsecond == 123456
    assert con_fraccion.tzinfo == timezone.utc
    assert cc.parse_utc("2026-12-21T12:34:56.5Z").microsecond == 500000
    assert cc.parse_utc("2026-12-21T12:34:56.000001Z").microsecond == 1
    sin_fraccion = cc.parse_utc("2026-12-21T12:34:56Z")
    assert sin_fraccion.microsecond == 0
    assert sin_fraccion.hour == 12 and sin_fraccion.minute == 34 and sin_fraccion.second == 56
    esperar_error(ValueError, cc.parse_utc, "2026-12-21T12:34:56.1234567Z")
    esperar_error(ValueError, cc.parse_utc, "2026-12-21T12:34:56")
    assert cc.hour_bucket("2026-12-21T12:34:56Z") == "2026-12-21T12"
    assert cc.hour_bucket("2026-12-21T12:34:56.987Z") == "2026-12-21T12"


@prueba
def test_parse_utc_rechaza_timestamps_sin_relleno_de_ceros():
    for malo in (
        "2026-1-1T1:2:3Z",
        "2026-01-01T1:02:03Z",
        "2026-01-01T01:2:03Z",
        "2026-01-01T01:02:3Z",
        "2026-1-01T01:02:03Z",
        "2026-01-01T01:02:03.5Z\n",
    ):
        esperar_error(ValueError, cc.parse_utc, malo)
    assert cc.parse_utc("2026-01-01T01:02:03.5Z").microsecond == 500000


@prueba
def test_sal_rotativa_por_hora():
    semilla = b"semilla-sintetica-de-prueba-32bytes"
    b1 = "2026-12-21T12"
    b2 = "2026-12-21T13"
    actor = "actor-sintetico-001"
    paciente = "paciente-sintetico-001"
    h_actor_1 = cc.hash_actor(semilla, b1, actor)
    h_actor_1b = cc.hash_actor(semilla, b1, actor)
    h_actor_2 = cc.hash_actor(semilla, b2, actor)
    assert h_actor_1 == h_actor_1b
    assert h_actor_1 != h_actor_2
    assert len(h_actor_1) == 64 and all(c in "0123456789abcdef" for c in h_actor_1)
    h_pac_1 = cc.hash_patient(semilla, b1, paciente)
    h_pac_1b = cc.hash_patient(semilla, b1, paciente)
    h_pac_2 = cc.hash_patient(semilla, b2, paciente)
    assert h_pac_1 == h_pac_1b
    assert h_pac_1 != h_pac_2
    assert h_actor_1 != h_pac_1
    salt1 = cc.salt_for_bucket(semilla, b1)
    assert salt1 == cc.salt_for_bucket(semilla, b1)
    assert salt1 != cc.salt_for_bucket(semilla, b2)
    assert len(salt1) == 32
    assert cc.hmac_hex(b"clave", b"mensaje") == hmac.new(
        b"clave", b"mensaje", hashlib.sha256
    ).hexdigest()


@prueba
def test_ed25519_efimera_firma_y_aviso():
    with tempfile.TemporaryDirectory() as tmp:
        claves = cc.generate_ephemeral_keypair(tmp)
        for campo in ("privada", "publica", "aviso", "fingerprint"):
            assert campo in claves
        assert os.path.exists(claves["privada"])
        assert os.path.exists(claves["publica"])
        assert os.path.exists(claves["aviso"])
        modo = stat.S_IMODE(os.stat(claves["privada"]).st_mode)
        assert modo == 0o600, oct(modo)
        aviso = Path(claves["aviso"]).read_text(encoding="utf-8")
        assert "NO APTA PARA PRODUCCIÓN" in aviso
        priv = cc.load_private_key(claves["privada"])
        pub = cc.load_public_key(claves["publica"])
        assert claves["fingerprint"] == cc.fingerprint(pub)
        assert claves["fingerprint"].startswith("sha256:")
        assert len(claves["fingerprint"]) == len("sha256:") + 64
        mensaje = cc.canonical_json({"seq": 1, "event_id": "sintetico"})
        firma = cc.sign(priv, mensaje)
        assert cc.verify(pub, firma, mensaje) is True
        assert cc.verify(pub, firma, mensaje + b" ") is False
        alterada = bytearray(firma)
        alterada[0] ^= 0x01
        assert cc.verify(pub, bytes(alterada), mensaje) is False
        esperar_error(ValueError, cc.es256_verify, pub, firma, mensaje)


@prueba
def test_es256_firma_cruda_y_rechazo():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    mensaje = cc.canonical_json({"evento": "sintetico", "seq": 2})
    firma = cc.es256_sign(priv, mensaje)
    assert isinstance(firma, bytes) and len(firma) == 64
    assert cc.es256_verify(pub, firma, mensaje) is True
    assert cc.es256_verify(pub, firma, mensaje + b"x") is False
    alterada = bytearray(firma)
    alterada[10] ^= 0x80
    assert cc.es256_verify(pub, bytes(alterada), mensaje) is False
    assert cc.es256_verify(pub, firma[:-1], mensaje) is False
    assert cc.es256_verify(pub, b"\x00" * 64, mensaje) is False
    firma_generica = cc.sign(priv, mensaje)
    assert len(firma_generica) == 64
    assert cc.verify(pub, firma_generica, mensaje) is True
    assert cc.verify(pub, firma_generica, mensaje + b"x") is False
    otra = ec.generate_private_key(ec.SECP384R1())
    esperar_error(ValueError, cc.es256_sign, otra, mensaje)
    esperar_error(ValueError, cc.es256_verify, otra.public_key(), firma, mensaje)
    with tempfile.TemporaryDirectory() as tmp:
        claves_ed = cc.generate_ephemeral_keypair(tmp)
        pub_ed = cc.load_public_key(claves_ed["publica"])
        esperar_error(ValueError, cc.es256_verify, pub_ed, firma, mensaje)


@prueba
def test_agilidad_criptografica_rechazo_mldsa():
    assert cc.ALG_ED25519_V1 == "ed25519-sha256-v1"
    assert cc.ALG_ES256_V1 == "es256-sha256-v1"
    assert cc.ALG_MLDSA_FUTURE == "ml-dsa-65-sha3-256-v2"
    assert cc.ALG_IMPLEMENTADOS == (cc.ALG_ED25519_V1, cc.ALG_ES256_V1)
    assert cc.ALG_MLDSA_FUTURE not in cc.ALG_IMPLEMENTADOS
    assert cc.alg_implementado(cc.ALG_ED25519_V1) is True
    assert cc.alg_implementado(cc.ALG_ES256_V1) is True
    assert cc.alg_implementado(cc.ALG_MLDSA_FUTURE) is False
    assert cc.alg_implementado("algoritmo-desconocido") is False
    assert cc.exigir_alg_implementado(cc.ALG_ED25519_V1) is None
    assert cc.exigir_alg_implementado(cc.ALG_ES256_V1) is None
    esperar_error(cc.AlgoritmoNoImplementado, cc.exigir_alg_implementado, cc.ALG_MLDSA_FUTURE)
    esperar_error(NotImplementedError, cc.exigir_alg_implementado, cc.ALG_MLDSA_FUTURE)
    try:
        cc.exigir_alg_implementado(cc.ALG_MLDSA_FUTURE)
    except cc.AlgoritmoNoImplementado as exc:
        assert "ml-dsa-65-sha3-256-v2" in str(exc)
    else:
        raise AssertionError("se esperaba rechazo explícito de ML-DSA")
    esperar_error(cc.AlgoritmoNoImplementado, cc.exigir_alg_implementado, "desconocido")


@prueba
def test_export_jwks_ed25519_y_es256():
    with tempfile.TemporaryDirectory() as tmp:
        claves_ed = cc.generate_ephemeral_keypair(tmp)
        pub_ed = cc.load_public_key(claves_ed["publica"])
        priv_ec = ec.generate_private_key(ec.SECP256R1())
        pub_ec = priv_ec.public_key()
        doc = cc.export_jwks(
            [pub_ed, {"clave": pub_ec, "alg": "ES256"}], "https://nutriplace.io"
        )
        assert doc["issuer"] == "https://nutriplace.io"
        assert len(doc["keys"]) == 2
        jwk_ed = next(k for k in doc["keys"] if k["kty"] == "OKP")
        jwk_ec = next(k for k in doc["keys"] if k["kty"] == "EC")
        assert jwk_ed["crv"] == "Ed25519"
        assert jwk_ed["alg"] == "EdDSA"
        assert jwk_ed["use"] == "sig"
        assert jwk_ed["kid"] == cc.fingerprint(pub_ed)
        assert jwk_ed["kid"].startswith("sha256:")
        raw_ed = pub_ed.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert b64url_dec(jwk_ed["x"]) == raw_ed
        assert jwk_ec["crv"] == "P-256"
        assert jwk_ec["alg"] == "ES256"
        assert jwk_ec["use"] == "sig"
        assert jwk_ec["kid"] == cc.fingerprint(pub_ec)
        nums = pub_ec.public_numbers()
        x = b64url_dec(jwk_ec["x"])
        y = b64url_dec(jwk_ec["y"])
        assert len(x) == 32 and len(y) == 32
        assert int.from_bytes(x, "big") == nums.x
        assert int.from_bytes(y, "big") == nums.y
        doc2 = cc.export_jwks([{"clave": claves_ed["publica"]}], "https://nutriplace.io")
        assert doc2["keys"][0]["kid"] == jwk_ed["kid"]
        doc3 = cc.export_jwks([priv_ec], "https://nutriplace.io")
        assert doc3["keys"][0]["kid"] == jwk_ec["kid"]
        esperar_error(
            ValueError,
            cc.export_jwks,
            [{"clave": pub_ed, "alg": "ES256"}],
            "https://nutriplace.io",
        )


@prueba
def test_aes_gcm_con_y_sin_aad():
    dek = cc.generate_dek()
    assert isinstance(dek, bytes) and len(dek) == 32
    assert cc.generate_dek() != dek
    claro = cc.canonical_json({"patient": "sintetico", "nota": "sin datos reales"})
    sobre = cc.aes_gcm_encrypt(dek, claro)
    assert isinstance(sobre, dict)
    assert sobre["alg"] == "AES-256-GCM" and sobre["v"] == 1
    assert cc.aes_gcm_decrypt(dek, sobre) == claro
    sobre2 = cc.aes_gcm_encrypt(dek, claro)
    assert sobre["nonce"] != sobre2["nonce"]
    assert sobre["ciphertext"] != sobre2["ciphertext"]
    assert cc.aes_gcm_decrypt(dek, json.dumps(sobre).encode("utf-8")) == claro
    aad = b"paciente-hash-sintetico"
    sobre_aad = cc.aes_gcm_encrypt(dek, claro, aad=aad)
    assert cc.aes_gcm_decrypt(dek, sobre_aad, aad=aad) == claro
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, sobre_aad, aad=b"otro-aad")
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, sobre_aad)
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, sobre, aad=aad)
    esperar_error(ValueError, cc.aes_gcm_decrypt, cc.generate_dek(), sobre)
    alterado = dict(sobre)
    c = bytearray(b64url_dec(alterado["ciphertext"]))
    c[0] ^= 0x01
    alterado["ciphertext"] = base64.urlsafe_b64encode(bytes(c)).rstrip(b"=").decode("ascii")
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, alterado)
    etiqueta = dict(sobre)
    t = bytearray(b64url_dec(etiqueta["tag"]))
    t[0] ^= 0x01
    etiqueta["tag"] = base64.urlsafe_b64encode(bytes(t)).rstrip(b"=").decode("ascii")
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, etiqueta)
    esperar_error(ValueError, cc.aes_gcm_encrypt, b"corta", claro)


@prueba
def test_shamir_2_de_3_y_umbral():
    secreto = cc.generate_dek()
    fragmentos = cc.shamir_split(secreto, k=2, n=3)
    assert len(fragmentos) == 3
    assert [f["x"] for f in fragmentos] == [1, 2, 3]
    for f in fragmentos:
        assert f["k"] == 2 and f["n"] == 3
        assert isinstance(f["y"], str) and len(f["y"]) == 64
    for i, j in [(0, 1), (0, 2), (1, 2)]:
        assert cc.shamir_combine([fragmentos[i], fragmentos[j]], k=2) == secreto
    esperar_error(ValueError, cc.shamir_combine, [fragmentos[0]], k=2)
    esperar_error(ValueError, cc.shamir_combine, [], k=2)
    copia_json = json.loads(json.dumps(fragmentos))
    assert cc.shamir_combine([copia_json[1], copia_json[2]], k=2) == secreto
    secreto2 = bytes([0, 1, 255, 0, 128, 77, 0, 255]) + cc.generate_dek()
    frag5 = cc.shamir_split(secreto2, k=3, n=5)
    assert len(frag5) == 5
    assert cc.shamir_combine([frag5[0], frag5[2], frag5[4]], k=3) == secreto2
    esperar_error(ValueError, cc.shamir_combine, [frag5[0], frag5[2]], k=3)
    esperar_error(ValueError, cc.shamir_combine, [frag5[0], frag5[0], frag5[2]], k=3)


@prueba
def test_shamir_bytes_extremos_sin_perdida_de_ceros():
    secreto = b"\x00\xff\x00\x01\x00"
    fragmentos = cc.shamir_split(secreto, k=2, n=3)
    assert len(fragmentos) == 3
    for i, j in [(0, 1), (0, 2), (1, 2)]:
        recuperado = cc.shamir_combine([fragmentos[i], fragmentos[j]], k=2)
        assert recuperado == secreto
        assert len(recuperado) == len(secreto)
        assert recuperado.startswith(b"\x00")
    for fragmento in fragmentos:
        esperar_error(ValueError, cc.shamir_combine, [fragmento], k=2)


@prueba
def test_es256_high_s_valida_y_rechazo_r_s_fuera_de_rango():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    mensaje = b"mensaje-prueba-high-s"
    firma = cc.es256_sign(priv, mensaje)
    r = int.from_bytes(firma[:32], "big")
    s = int.from_bytes(firma[32:], "big")
    n = cc._P256_ORDER
    # Convertir a su contraparte (high-S si era low-S, o viceversa).
    s_alt = n - s
    firma_alt = r.to_bytes(32, "big") + s_alt.to_bytes(32, "big")
    s_high = max(s, s_alt)
    assert s_high > n // 2
    firma_high = r.to_bytes(32, "big") + s_high.to_bytes(32, "big")
    assert cc.es256_verify(pub, firma_alt, mensaje) is True
    assert cc.es256_verify(pub, firma_high, mensaje) is True

    # r == 0, s == 0, r >= n, s >= n deben rechazarse.
    assert cc.es256_verify(pub, (0).to_bytes(32, "big") + s.to_bytes(32, "big"), mensaje) is False
    assert cc.es256_verify(pub, r.to_bytes(32, "big") + (0).to_bytes(32, "big"), mensaje) is False
    assert cc.es256_verify(pub, n.to_bytes(32, "big") + s.to_bytes(32, "big"), mensaje) is False
    assert cc.es256_verify(pub, r.to_bytes(32, "big") + n.to_bytes(32, "big"), mensaje) is False
    assert cc.es256_verify(pub, (n + 1).to_bytes(32, "big") + s.to_bytes(32, "big"), mensaje) is False
    assert cc.es256_verify(pub, r.to_bytes(32, "big") + (n + 1).to_bytes(32, "big"), mensaje) is False


@prueba
def test_canonical_json_b64url_y_sobre_aes_estrictos():
    esperar_error(ValueError, cc.canonical_json, {"v": float("nan")})
    esperar_error(ValueError, cc.canonical_json, {"v": float("inf")})
    esperar_error(ValueError, cc.canonical_json, {"v": float("-inf")})

    assert cc._b64url_decode("") == b""
    assert cc._b64url_decode(cc._b64url(b"hola")) == b"hola"
    for invalido in ("ab+c", "ab/c", "ab=c", "ab c", "ab\nc", "a", "ab$c", 123):
        esperar_error(ValueError, cc._b64url_decode, invalido)

    dek = cc.generate_dek()
    sobre = cc.aes_gcm_encrypt(dek, b"secreto", aad=b"ctx")
    for campo in ("v", "alg"):
        sin_campo = dict(sobre)
        sin_campo.pop(campo)
        esperar_error(ValueError, cc.aes_gcm_decrypt, dek, sin_campo, aad=b"ctx")
    con_v_malo = dict(sobre)
    con_v_malo["v"] = 2
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, con_v_malo, aad=b"ctx")
    con_v_bool = dict(sobre)
    con_v_bool["v"] = True
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, con_v_bool, aad=b"ctx")
    con_alg_malo = dict(sobre)
    con_alg_malo["alg"] = "AES-128-CBC"
    esperar_error(ValueError, cc.aes_gcm_decrypt, dek, con_alg_malo, aad=b"ctx")


def main():
    fallos = 0
    for fn in PRUEBAS:
        try:
            fn()
            print(f"OK     {fn.__name__}")
        except Exception as exc:
            fallos += 1
            print(f"FALLO  {fn.__name__}: {exc!r}")
    total = len(PRUEBAS)
    print(f"RESULTADO: {total - fallos}/{total} PASS")
    return 0 if fallos == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
