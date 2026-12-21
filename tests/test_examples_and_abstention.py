"""Pruebas offline de los 3 artefactos sintéticos, high-S ES256 y reglas de abstención."""

import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import crypto_core as cc
import lab_abstention_rules as lar
import verify_example as ve

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


@prueba
def test_01_valid_bundle_passes():
    ok, msg = ve.verificar_bundle_dir(RAIZ / "examples" / "01_valid_bundle")
    assert ok, msg


@prueba
def test_02_tampered_glucose_fails():
    ok, msg = ve.verificar_bundle_dir(RAIZ / "examples" / "02_tampered_bundle")
    assert not ok, "02_tampered_bundle no debe aprobar verificación"
    assert "hash canónico alterado en glucosa" in msg, msg


@prueba
def test_03_degraded_lab_abstention_passes():
    ok, msg = ve.verificar_abstencion_dir(RAIZ / "examples" / "03_degraded_lab_abstention")
    assert ok, msg


@prueba
def test_es256_high_s_accepted():
    # Confirma compatibilidad con firmas high-S emitidas por Cloud KMS / RFC 7515.
    p256_order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    msg = b"nutriplace-protocol-high-s-compat"
    raw = cc.es256_sign(priv, msg)
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    high_s = s if s > p256_order // 2 else p256_order - s
    raw_high_s = r.to_bytes(32, "big") + high_s.to_bytes(32, "big")
    assert high_s > p256_order // 2
    assert cc.es256_verify(pub, raw_high_s, msg) is True


@prueba
def test_lab_normalizer_no_false_zero():
    for vacio in (None, "", "-", "N/A", "pendiente"):
        res = lar.normalizar_resultado(vacio)
        assert res["valor"] is None, f"{vacio!r} no debe convertirse en cero: {res}"
    res_num = lar.normalizar_resultado("92,5")
    assert res_num["valor"] == 92.5 and res_num["operador"] == "=", res_num


def main() -> int:
    fallos = 0
    for fn in PRUEBAS:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except Exception as exc:
            fallos += 1
            print(f"FAIL {fn.__name__}: {exc}")
    print(f"RESUMEN: {len(PRUEBAS) - fallos}/{len(PRUEBAS)} PASS")
    return 1 if fallos else 0


if __name__ == "__main__":
    raise SystemExit(main())
