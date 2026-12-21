"""Núcleo criptográfico del Protocolo NutriPlace v1.0.

Primitivas compartidas por el registro clínico (Registro A), el registro de
auditoría de accesos (Registro B) y la portabilidad bajo llave del paciente:

- JSON canónico, SHA-256 y utilidades de tiempo UTC.
- Sal rotativa por ventana horaria (HMAC-SHA256).
- Llaves Ed25519 efímeras de demostración (NO APTAS PARA PRODUCCIÓN).
- Firmas Ed25519 y ES256 (ECDSA P-256 con SHA-256, firma cruda r||s).
- Agilidad criptográfica por `alg_version`.
- Exportación JWKS de llaves públicas.
- Cifrado autenticado AES-256-GCM.
- Shamir Secret Sharing sobre GF(256).

Única dependencia externa: cryptography>=42.
"""

import base64
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Hash inicial de toda cadena de eventos: 64 ceros.
GENESIS_HASH = "0" * 64

# Agilidad criptográfica: la versión del algoritmo viaja en cada evento y manifiesto.
ALG_ED25519_V1 = "ed25519-sha256-v1"
ALG_ES256_V1 = "es256-sha256-v1"
ALG_MLDSA_FUTURE = "ml-dsa-65-sha3-256-v2"
ALG_IMPLEMENTADOS = (ALG_ED25519_V1, ALG_ES256_V1)

PRIV_NAME = "clave-efimera-demo-NO-PRODUCCION.pem"
PUB_NAME = "clave-efimera-demo-NO-PRODUCCION.pub.pem"
AVISO_NAME = "LEEME-CLAVE-EFIMERA-NO-PRODUCCION.txt"
AVISO_NO_PRODUCCION = (
    "CLAVE EFÍMERA DE DEMOSTRACIÓN - NO APTA PARA PRODUCCIÓN\n"
    "Generada: {ts}\n"
    "Uso: solo pruebas locales con datos sintéticos. No protege datos reales.\n"
)

_AES_GCM_NONCE_BYTES = 12
_AES_GCM_TAG_BYTES = 16
_PATRON_UTC = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)
_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_PATRON_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
_GF_IRREDUCIBLE = 0x11B


# ---------------------------------------------------------------------------
# 1. JSON canónico, SHA-256 y tiempo UTC
# ---------------------------------------------------------------------------


def canonical_json(obj) -> bytes:
    """JSON canónico: UTF-8, claves ordenadas y sin espacios sobrantes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """SHA-256 en hexadecimal minúsculas de 64 caracteres."""
    return hashlib.sha256(bytes(data)).hexdigest()


def utc_now_iso() -> str:
    """Instante actual en UTC con formato YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(ts: str) -> datetime:
    """Convierte un timestamp UTC (sufijo Z) en datetime con zona UTC.

    Admite segundos enteros o una fracción de 1 a 6 dígitos, con relleno de
    ceros obligatorio según el patrón del esquema del Protocolo NutriPlace.
    """
    if not isinstance(ts, str) or not _PATRON_UTC.fullmatch(ts):
        raise ValueError(
            "timestamp_utc debe ser texto ISO 8601 UTC con relleno de ceros y terminado en Z"
        )
    base = ts[:-1]
    micro = 0
    if "." in base:
        base, frac = base.split(".", 1)
        if not (1 <= len(frac) <= 6) or not frac.isdigit():
            raise ValueError("la fracción de segundo debe tener de 1 a 6 dígitos")
        micro = int((frac + "000000")[:6])
    try:
        dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    except ValueError as exc:
        raise ValueError(f"timestamp_utc inválido: {ts!r}") from exc
    return dt.replace(tzinfo=timezone.utc, microsecond=micro)


def hour_bucket(ts: str) -> str:
    """Ventana horaria UTC en formato YYYY-MM-DDTHH."""
    return parse_utc(ts).strftime("%Y-%m-%dT%H")


# ---------------------------------------------------------------------------
# 2. Sal rotativa por ventana horaria
# ---------------------------------------------------------------------------


def hmac_hex(key: bytes, msg: bytes) -> str:
    """HMAC-SHA256 en hexadecimal minúsculas."""
    return hmac.new(bytes(key), bytes(msg), hashlib.sha256).hexdigest()


def salt_for_bucket(seed: bytes, bucket: str) -> bytes:
    """Deriva la sal rotativa de una ventana horaria a partir de una semilla.

    La sal cambia en cada bucket, de modo que un mismo identificador produce
    hashes de 64 hex distintos en ventanas distintas y no se puede enlazar
    entre ventanas.
    """
    if not isinstance(seed, (bytes, bytearray)) or not seed:
        raise ValueError("la semilla debe ser bytes no vacíos")
    if isinstance(bucket, (bytes, bytearray)):
        bucket_bytes = bytes(bucket)
    elif isinstance(bucket, str):
        bucket_bytes = bucket.encode("utf-8")
    else:
        raise TypeError("bucket debe ser texto o bytes")
    return hmac.new(bytes(seed), b"sal|" + bucket_bytes, hashlib.sha256).digest()


def hash_actor(seed: bytes, bucket: str, actor_id: str) -> str:
    """HMAC-SHA256 del identificador de un actor con la sal de su ventana."""
    if not isinstance(actor_id, str) or not actor_id:
        raise ValueError("actor_id debe ser texto no vacío")
    return hmac_hex(salt_for_bucket(seed, bucket), b"actor|" + actor_id.encode("utf-8"))


def hash_patient(seed: bytes, bucket: str, patient_id: str) -> str:
    """HMAC-SHA256 del identificador de un paciente con la sal de su ventana."""
    if not isinstance(patient_id, str) or not patient_id:
        raise ValueError("patient_id debe ser texto no vacío")
    return hmac_hex(salt_for_bucket(seed, bucket), b"paciente|" + patient_id.encode("utf-8"))


# ---------------------------------------------------------------------------
# 3. Llaves Ed25519 efímeras de demostración y firmas
# ---------------------------------------------------------------------------


def _leer_bytes(ruta_o_bytes) -> bytes:
    if isinstance(ruta_o_bytes, (bytes, bytearray)):
        return bytes(ruta_o_bytes)
    return Path(ruta_o_bytes).read_bytes()


def generate_ephemeral_keypair(out_dir) -> dict:
    """Genera un par Ed25519 efímero de demostración en `out_dir`.

    La llave privada se escribe con permiso 0o600 y junto a ella se deja un
    aviso en texto plano: NO APTA PARA PRODUCCIÓN.
    """
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = d / PRIV_NAME
    pub_path = d / PUB_NAME
    aviso_path = d / AVISO_NAME
    # Crear la llave privada con permiso 0o600 desde el primer momento.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, priv_pem)
    finally:
        os.close(fd)
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_pem)
    aviso_path.write_text(
        AVISO_NO_PRODUCCION.format(ts=utc_now_iso()), encoding="utf-8"
    )
    return {
        "privada": str(priv_path),
        "publica": str(pub_path),
        "aviso": str(aviso_path),
        "fingerprint": fingerprint(pub),
    }


def load_private_key(path):
    """Carga una llave privada PEM (PKCS8 sin cifrado)."""
    return serialization.load_pem_private_key(_leer_bytes(path), password=None)


def load_public_key(path):
    """Carga una llave pública PEM (SubjectPublicKeyInfo)."""
    return serialization.load_pem_public_key(_leer_bytes(path))


def fingerprint(pub) -> str:
    """Huella `sha256:<hex>` de una llave pública Ed25519 o ECDSA P-256."""
    if isinstance(pub, Ed25519PublicKey):
        raw = pub.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        raw = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    else:
        raise TypeError("fingerprint admite llaves públicas Ed25519 o ECDSA P-256")
    return "sha256:" + sha256_hex(raw)


def _es_p256_privada(k) -> bool:
    return isinstance(k, ec.EllipticCurvePrivateKey) and isinstance(
        k.curve, ec.SECP256R1
    )


def _es_p256_publica(k) -> bool:
    return isinstance(k, ec.EllipticCurvePublicKey) and isinstance(
        k.curve, ec.SECP256R1
    )


def es256_sign(priv, data: bytes) -> bytes:
    """Firma ES256 (ECDSA P-256 + SHA-256) con firma cruda r||s de 64 bytes.

    El formato crudo de 64 bytes (32 de r y 32 de s, big-endian) es compatible
    con JWS.
    """
    if not _es_p256_privada(priv):
        raise ValueError("ES256 requiere una llave privada ECDSA P-256")
    der = priv.sign(bytes(data), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def es256_verify(pub, firma: bytes, data: bytes) -> bool:
    """Verifica una firma ES256 en formato crudo r||s de 64 bytes.

    Valida estrictamente 1 <= r < n y 1 <= s < n para el orden de P-256.
    Acepta firmas válidas tanto low-S como high-S por compatibilidad con
    Google Cloud KMS, RFC 7515 y SMART Health Cards.
    """
    if not _es_p256_publica(pub):
        raise ValueError("ES256 requiere una llave pública ECDSA P-256")
    if not isinstance(firma, (bytes, bytearray)) or len(firma) != 64:
        return False
    firma = bytes(firma)
    r = int.from_bytes(firma[:32], "big")
    s = int.from_bytes(firma[32:], "big")
    if r < 1 or s < 1 or r >= _P256_ORDER or s >= _P256_ORDER:
        return False
    try:
        der = asym_utils.encode_dss_signature(r, s)
        pub.verify(der, bytes(data), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def sign(priv, data: bytes) -> bytes:
    """Firma con Ed25519 o, si la llave es P-256, con ES256."""
    if isinstance(priv, Ed25519PrivateKey):
        return priv.sign(bytes(data))
    if _es_p256_privada(priv):
        return es256_sign(priv, data)
    raise TypeError("tipo de llave privada no soportado")


def verify(pub, firma: bytes, data: bytes) -> bool:
    """Verifica una firma Ed25519 o ES256 según el tipo de llave pública."""
    if isinstance(pub, Ed25519PublicKey):
        try:
            pub.verify(bytes(firma), bytes(data))
            return True
        except (InvalidSignature, ValueError):
            return False
    if _es_p256_publica(pub):
        return es256_verify(pub, firma, data)
    raise TypeError("tipo de llave pública no soportado")


# ---------------------------------------------------------------------------
# 5. Agilidad criptográfica
# ---------------------------------------------------------------------------


class AlgoritmoNoImplementado(NotImplementedError):
    """El `alg_version` solicitado no está implementado en esta versión."""


def alg_implementado(alg_version) -> bool:
    """True solo si `alg_version` está implementado en este núcleo.

    `ml-dsa-65-sha3-256-v2` está reservado para la migración poscuántica y se
    rechaza de forma explícita: no está implementado y devuelve False.
    """
    return alg_version in ALG_IMPLEMENTADOS


def exigir_alg_implementado(alg_version) -> None:
    """Rechaza de forma explícita cualquier `alg_version` no implementado.

    `ml-dsa-65-sha3-256-v2` se rechaza con un mensaje específico en lugar de
    ignorarse o aceptarse.
    """
    if alg_version == ALG_MLDSA_FUTURE:
        raise AlgoritmoNoImplementado(
            f"alg_version {ALG_MLDSA_FUTURE!r} rechazado de forma explícita: "
            "reservado para la migración poscuántica y aún no implementado"
        )
    if alg_version not in ALG_IMPLEMENTADOS:
        raise AlgoritmoNoImplementado(
            f"alg_version {alg_version!r} no implementado"
        )


# ---------------------------------------------------------------------------
# 6. Exportación JWKS
# ---------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(texto) -> bytes:
    if not isinstance(texto, str) or not _PATRON_B64URL.fullmatch(texto):
        raise ValueError("valor base64url inválido")
    if len(texto) % 4 == 1:
        raise ValueError("valor base64url inválido")
    relleno = "=" * (-len(texto) % 4)
    try:
        return base64.b64decode(
            (texto + relleno).encode("ascii"),
            altchars=b"-_",
            validate=True,
        )
    except Exception as exc:
        raise ValueError("valor base64url inválido") from exc


def _como_publica(material):
    """Acepta una llave pública, privada, ruta PEM o bytes PEM."""
    if isinstance(material, (str, os.PathLike, bytes, bytearray)):
        datos = _leer_bytes(material)
        if b"PRIVATE KEY" in datos:
            return serialization.load_pem_private_key(datos, password=None).public_key()
        return serialization.load_pem_public_key(datos)
    if isinstance(material, (Ed25519PrivateKey, ec.EllipticCurvePrivateKey)):
        return material.public_key()
    return material


def _normalizar_entrada_jwks(entrada):
    alg = None
    kid = None
    use = "sig"
    if isinstance(entrada, dict):
        alg = entrada.get("alg", entrada.get("algorithm"))
        kid = entrada.get("kid")
        use = entrada.get("use", "sig")
        material = entrada.get(
            "clave",
            entrada.get("publica", entrada.get("public_key", entrada.get("key"))),
        )
        if material is None:
            raise ValueError("cada clave de export_jwks debe indicar 'clave' o 'publica'")
    else:
        material = entrada
    return _como_publica(material), alg, kid, use


def export_jwks(claves, issuer: str) -> dict:
    """Exporta un documento JWKS con llaves Ed25519 (OKP) y P-256 (EC).

    Cada entrada de `claves` puede ser una llave pública o privada, una ruta
    PEM o un diccionario con `clave`/`publica`, `kid` opcional y `use` (por
    defecto `sig`). Cada clave publicada lleva `kty`, `crv`, `alg` (`EdDSA` o
    `ES256`), `use` y `kid`; si no se indica `kid` se usa la huella de la llave.
    """
    if isinstance(claves, (dict, str, os.PathLike, bytes, bytearray)):
        claves = [claves]
    elif not isinstance(claves, (list, tuple)):
        raise TypeError("claves debe ser una lista de llaves")
    salida = []
    vistos = set()
    for entrada in claves:
        pub, alg_entrada, kid, use = _normalizar_entrada_jwks(entrada)
        if isinstance(pub, Ed25519PublicKey):
            alg_jwk = "EdDSA"
            if alg_entrada not in (None, "EdDSA", ALG_ED25519_V1):
                raise ValueError(
                    f"la llave Ed25519 no corresponde al algoritmo {alg_entrada!r}"
                )
            raw = pub.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw)}
        elif _es_p256_publica(pub):
            alg_jwk = "ES256"
            if alg_entrada not in (None, "ES256", ALG_ES256_V1):
                raise ValueError(
                    f"la llave P-256 no corresponde al algoritmo {alg_entrada!r}"
                )
            numeros = pub.public_numbers()
            jwk = {
                "kty": "EC",
                "crv": "P-256",
                "x": _b64url(numeros.x.to_bytes(32, "big")),
                "y": _b64url(numeros.y.to_bytes(32, "big")),
            }
        else:
            raise TypeError(
                "export_jwks admite llaves públicas Ed25519 o ECDSA P-256"
            )
        kid = kid or fingerprint(pub)
        if kid in vistos:
            raise ValueError(f"kid duplicado en JWKS: {kid!r}")
        vistos.add(kid)
        jwk["alg"] = alg_jwk
        jwk["use"] = use
        jwk["kid"] = kid
        salida.append(jwk)
    return {"issuer": issuer, "keys": salida}


# ---------------------------------------------------------------------------
# 7. Cifrado autenticado AES-256-GCM
# ---------------------------------------------------------------------------


def generate_dek() -> bytes:
    """Genera una DEK aleatoria de 32 bytes para AES-256-GCM."""
    return os.urandom(32)


def _validar_dek(key) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("la llave AES-256-GCM debe tener exactamente 32 bytes")
    return bytes(key)


def aes_gcm_encrypt(key, plaintext: bytes, aad: bytes = b"") -> dict:
    """Cifra `plaintext` con AES-256-GCM y devuelve un sobre serializable.

    El sobre es un diccionario JSON con `v`, `alg`, `nonce`, `ciphertext` y
    `tag` en base64url sin relleno. Los datos autenticados adicionales (`aad`)
    no se guardan en el sobre: quien descifra debe aportarlos de nuevo.
    """
    key = _validar_dek(key)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext debe ser bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError("aad debe ser bytes")
    nonce = os.urandom(_AES_GCM_NONCE_BYTES)
    cifrado = AESGCM(key).encrypt(nonce, bytes(plaintext), bytes(aad) or None)
    cuerpo = cifrado[:-_AES_GCM_TAG_BYTES]
    etiqueta = cifrado[-_AES_GCM_TAG_BYTES:]
    return {
        "v": 1,
        "alg": "AES-256-GCM",
        "nonce": _b64url(nonce),
        "ciphertext": _b64url(cuerpo),
        "tag": _b64url(etiqueta),
    }


def aes_gcm_decrypt(key, sobre, aad: bytes = b"") -> bytes:
    """Descifra un sobre AES-256-GCM y verifica su etiqueta de autenticación.

    Acepta el sobre como diccionario o como JSON en texto/bytes. Lanza
    ValueError si el sobre está alterado, la llave no corresponde o los datos
    autenticados adicionales no coinciden con los usados al cifrar.
    """
    key = _validar_dek(key)
    if isinstance(sobre, (bytes, bytearray, str)):
        try:
            sobre = json.loads(sobre)
        except Exception as exc:
            raise ValueError("el sobre cifrado no es JSON válido") from exc
    if not isinstance(sobre, dict):
        raise ValueError("el sobre cifrado debe ser un diccionario JSON")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError("aad debe ser bytes")
    v = sobre.get("v")
    if isinstance(v, bool) or v != 1:
        raise ValueError(f"versión de sobre no soportada o ausente: {v!r}")
    alg = sobre.get("alg")
    if alg != "AES-256-GCM":
        raise ValueError(f"algoritmo de sobre no soportado o ausente: {alg!r}")
    nonce = _b64url_decode(sobre.get("nonce"))
    cuerpo = _b64url_decode(sobre.get("ciphertext"))
    etiqueta = _b64url_decode(sobre.get("tag"))
    if len(nonce) != _AES_GCM_NONCE_BYTES:
        raise ValueError("sobre cifrado inválido: nonce con longitud incorrecta")
    if len(etiqueta) != _AES_GCM_TAG_BYTES:
        raise ValueError("sobre cifrado inválido: etiqueta con longitud incorrecta")
    try:
        return AESGCM(key).decrypt(
            nonce, cuerpo + etiqueta, bytes(aad) or None
        )
    except InvalidTag as exc:
        raise ValueError(
            "descifrado AES-256-GCM fallido: sobre alterado, llave incorrecta "
            "o datos autenticados adicionales distintos"
        ) from exc


# ---------------------------------------------------------------------------
# 8. Shamir Secret Sharing sobre GF(256)
# ---------------------------------------------------------------------------


def _gf_mul(a: int, b: int) -> int:
    """Multiplicación en GF(256) con el polinomio irreducible 0x11B."""
    resultado = 0
    a &= 0xFF
    b &= 0xFF
    while b:
        if b & 1:
            resultado ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= _GF_IRREDUCIBLE
    return resultado & 0xFF


def _gf_pow(a: int, exp: int) -> int:
    resultado = 1
    base = a & 0xFF
    while exp:
        if exp & 1:
            resultado = _gf_mul(resultado, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return resultado


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("no existe inverso de 0 en GF(256)")
    # En GF(256)*, a^255 = 1, por lo que a^(-1) = a^254.
    return _gf_pow(a, 254)


def _evaluar_polinomio(coeficientes, x: int) -> int:
    """Evalúa en `x` un polinomio de GF(256) (coeficientes[0] es el constante)."""
    resultado = 0
    for coef in reversed(coeficientes):
        resultado = _gf_mul(resultado, x) ^ coef
    return resultado & 0xFF


def shamir_split(secret: bytes, k: int = 2, n: int = 3) -> list:
    """Divide `secret` en `n` fragmentos con umbral `k` (por defecto 2 de 3).

    Cada fragmento es un diccionario JSON serializable con `v`, `x` (índice
    1..n), `k`, `n` y `y` (hex). Cualquier subconjunto de `k` fragmentos
    reconstruye el secreto exacto; con menos de `k` no se obtiene información.
    """
    if not isinstance(secret, (bytes, bytearray)):
        raise TypeError("secret debe ser bytes")
    secret = bytes(secret)
    if not secret:
        raise ValueError("secret no puede estar vacío")
    if isinstance(k, bool) or isinstance(n, bool):
        raise TypeError("k y n deben ser enteros")
    if not isinstance(k, int) or not isinstance(n, int):
        raise TypeError("k y n deben ser enteros")
    if k < 2:
        raise ValueError("el umbral k debe ser al menos 2")
    if n < k:
        raise ValueError("n debe ser mayor o igual que k")
    if n > 255:
        raise ValueError("n no puede superar 255")
    # Coeficientes aleatorios por byte: a_1 .. a_{k-1}.
    aleatorios = [os.urandom(len(secret)) for _ in range(k - 1)]
    fragmentos = []
    for x in range(1, n + 1):
        y = bytearray(len(secret))
        for i, byte_secreto in enumerate(secret):
            coeficientes = [byte_secreto] + [c[i] for c in aleatorios]
            y[i] = _evaluar_polinomio(coeficientes, x)
        fragmentos.append({
            "v": 1,
            "x": x,
            "k": k,
            "n": n,
            "y": bytes(y).hex(),
        })
    return fragmentos


def _normalizar_fragmento(fragmento):
    if isinstance(fragmento, dict):
        x = fragmento.get("x")
        y = fragmento.get("y")
        k_frag = fragmento.get("k")
    elif isinstance(fragmento, (tuple, list)) and len(fragmento) == 2:
        x, y = fragmento
        k_frag = None
    else:
        raise ValueError("fragmento Shamir inválido")
    if isinstance(y, str):
        try:
            y = bytes.fromhex(y)
        except ValueError as exc:
            raise ValueError("fragmento Shamir inválido: y no es hexadecimal") from exc
    elif isinstance(y, (bytes, bytearray)):
        y = bytes(y)
    else:
        raise ValueError("fragmento Shamir inválido: y debe ser bytes o hexadecimal")
    if isinstance(x, bool) or not isinstance(x, int) or not (1 <= x <= 255):
        raise ValueError("fragmento Shamir inválido: x debe estar entre 1 y 255")
    if not y:
        raise ValueError("fragmento Shamir inválido: y vacío")
    return x, y, k_frag


def shamir_combine(shares, k: int = 2) -> bytes:
    """Reconstruye el secreto a partir de al menos `k` fragmentos Shamir.

    Usa interpolación de Lagrange en x = 0 sobre GF(256). Con menos de `k`
    fragmentos falla de forma explícita con ValueError.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k < 2:
        raise ValueError("el umbral k debe ser un entero al menos 2")
    try:
        lista = list(shares)
    except TypeError as exc:
        raise ValueError("fragmentos Shamir inválidos") from exc
    if len(lista) < k:
        raise ValueError(
            f"fragmentos insuficientes: se requieren al menos {k} y se recibieron {len(lista)}"
        )
    fragmentos = [_normalizar_fragmento(f) for f in lista]
    xs = [f[0] for f in fragmentos]
    if len(set(xs)) != len(xs):
        raise ValueError("los fragmentos Shamir deben tener índices x distintos")
    longitudes = {len(f[1]) for f in fragmentos}
    if len(longitudes) != 1:
        raise ValueError("los fragmentos Shamir deben tener la misma longitud")
    for _, _, k_frag in fragmentos:
        if k_frag is not None and k_frag != k:
            raise ValueError("el umbral k no coincide con el declarado en los fragmentos")
    usados = fragmentos[:k]
    longitud = len(usados[0][1])
    secreto = bytearray(longitud)
    for i in range(longitud):
        valor = 0
        for j, (xj, yj, _) in enumerate(usados):
            # L_j(0) = prod_{m!=j} x_m / (x_j XOR x_m) en GF(256).
            numerador = 1
            denominador = 1
            for m, (xm, _, _) in enumerate(usados):
                if m == j:
                    continue
                numerador = _gf_mul(numerador, xm)
                denominador = _gf_mul(denominador, xj ^ xm)
            coeficiente = _gf_mul(numerador, _gf_inv(denominador))
            valor ^= _gf_mul(yj[i], coeficiente)
        secreto[i] = valor & 0xFF
    return bytes(secreto)
