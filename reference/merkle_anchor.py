"""Anclaje Merkle multi-shard del Registro B del Protocolo NutriPlace v1.0.

Agrupa los eventos de auditoría por shard `(institution_id, window_utc)`,
donde `window_utc` es la ventana horaria UTC `YYYY-MM-DDTHH`. Cada shard
tiene un árbol Merkle SHA-256 determinista con separación de dominio:

- hoja: `SHA-256(0x00 || bytes_de_la_hoja)`
- nodo: `SHA-256(0x01 || hijo_izquierdo || hijo_derecho)`

Cuando un nivel tiene una cantidad impar de nodos, el último nodo se duplica
para formar su propio par. El manifiesto de anclaje reúne la raíz de cada
shard y una raíz de anclaje sobre los descriptores de shard ordenados por
`(institution_id, window_utc)`.

Las pruebas de inclusión devuelven solo hashes hermanos (orden logarítmico)
y permiten verificar un evento sin conocer ni exponer las hojas de otras
instituciones. Cualquier alteración de un solo byte en hoja, prueba, raíz o
manifiesto invalida la verificación.

La firma de plataforma se calcula sobre el JSON canónico del manifiesto sin
`platform_signature`. Se admiten `es256-sha256-v1` (referencia portable) y
`ed25519-sha256-v1`; `ml-dsa-65-sha3-256-v2` se rechaza de forma explícita.
"""

import base64
import hashlib
import hmac
import re
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import crypto_core as cc
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PREFIJO_HOJA = b"\x00"
PREFIJO_NODO = b"\x01"

PATRON_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
PATRON_HEX64 = re.compile(r"^[0-9a-f]{64}$")
PATRON_HUELLA_PLATAFORMA = re.compile(r"^sha256:[0-9a-f]{64}$")
PATRON_VENTANA = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}$")
PATRON_BASE64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

ALG_VALORES_ESQUEMA = (
    cc.ALG_ED25519_V1,
    cc.ALG_ES256_V1,
    cc.ALG_MLDSA_FUTURE,
)

CAMPOS_MANIFIESTO = (
    "manifest_version",
    "anchor_id",
    "ledger_type",
    "alg_version",
    "created_at_utc",
    "leaf_domain_prefix",
    "node_domain_prefix",
    "shards",
    "anchor_root_sha256",
    "platform_key_id",
    "platform_key_fingerprint",
    "platform_signature",
)
CAMPOS_SHARD = ("institution_id", "window_utc", "leaf_count", "root_sha256")
CAMPOS_FIRMA = ("key_id", "algorithm", "signed_at_utc", "signature")


def _es_entero(valor):
    """Entero real; rechaza booleanos, que en Python son subtipo de int."""
    return isinstance(valor, int) and not isinstance(valor, bool)


class HashHermano(str):
    """Hash hermano en hexadecimal con la forma de la prueba que lo originó."""

    def __new__(cls, valor, *, posicion_duplicada=False, tamano=None, indice=None, forma=None):
        obj = super().__new__(cls, valor)
        obj.posicion_duplicada = bool(posicion_duplicada)
        obj.tamano_prueba = tamano
        obj.indice_prueba = indice
        obj.forma_prueba = forma
        return obj


class PruebaInclusion(list):
    """Lista JSON de hashes hermanos que conserva su tamaño, índice y forma."""

    def __init__(self, elementos, *, tamano, indice, forma):
        super().__init__(elementos)
        self.tamano = tamano
        self.indice = indice
        self.forma = tuple(forma)


def _forma_esperada(tamano, indice):
    """Deriva la forma exacta de la prueba para `(tamano, indice)`.

    Cada nivel se representa como `(es_derecha, posicion_duplicada)`. En un
    nivel con cantidad impar de nodos, el último nodo (índice par) se duplica
    como su propio hermano; esa duplicación solo es válida en esa posición.
    """
    forma = []
    nivel = tamano
    idx = indice
    while nivel > 1:
        es_derecha = (idx % 2) == 1
        posicion_duplicada = (not es_derecha) and (idx + 1 == nivel)
        forma.append((es_derecha, posicion_duplicada))
        idx //= 2
        nivel = (nivel + 1) // 2
    return tuple(forma)


def _cargar_publica(material):
    if isinstance(material, (str, bytes, bytearray, Path)):
        return cc.load_public_key(material)
    return material


def _alg_de_clave_publica(clave):
    if isinstance(clave, Ed25519PublicKey):
        return cc.ALG_ED25519_V1
    if isinstance(clave, ec.EllipticCurvePublicKey) and isinstance(
        clave.curve, ec.SECP256R1
    ):
        return cc.ALG_ES256_V1
    return None


def _alg_de_clave_privada(clave):
    if isinstance(clave, Ed25519PrivateKey):
        return cc.ALG_ED25519_V1
    if isinstance(clave, ec.EllipticCurvePrivateKey) and isinstance(
        clave.curve, ec.SECP256R1
    ):
        return cc.ALG_ES256_V1
    return None


def _exigir_alg_anclaje(alg_version):
    """Rechaza algoritmos no implementados; ml-dsa se rechaza explícitamente."""
    cc.exigir_alg_implementado(alg_version)
    if alg_version not in (cc.ALG_ED25519_V1, cc.ALG_ES256_V1):
        raise cc.AlgoritmoNoImplementado(
            "alg_version %r no admitido para el anclaje Merkle" % (alg_version,)
        )


# ---------------------------------------------------------------------------
# 1. Árbol Merkle determinista con separación de dominio
# ---------------------------------------------------------------------------


def hash_hoja(datos: bytes) -> bytes:
    """Hash de hoja: SHA-256(0x00 || datos)."""
    if not isinstance(datos, (bytes, bytearray)):
        raise TypeError("los datos de la hoja deben ser bytes")
    return hashlib.sha256(PREFIJO_HOJA + bytes(datos)).digest()


def hash_nodo(izquierda: bytes, derecha: bytes) -> bytes:
    """Hash de nodo interno: SHA-256(0x01 || izquierda || derecha)."""
    for valor in (izquierda, derecha):
        if not isinstance(valor, (bytes, bytearray)) or len(valor) != 32:
            raise ValueError("cada hijo del nodo Merkle debe ser un hash de 32 bytes")
    return hashlib.sha256(
        PREFIJO_NODO + bytes(izquierda) + bytes(derecha)
    ).digest()


def _niveles_merkle(hojas):
    if not isinstance(hojas, (list, tuple)) or not hojas:
        raise ValueError("el árbol Merkle requiere al menos una hoja")
    nivel = [hash_hoja(h) for h in hojas]
    niveles = [nivel]
    while len(nivel) > 1:
        siguiente = []
        for i in range(0, len(nivel), 2):
            izquierda = nivel[i]
            derecha = nivel[i + 1] if i + 1 < len(nivel) else nivel[i]
            siguiente.append(hash_nodo(izquierda, derecha))
        niveles.append(siguiente)
        nivel = siguiente
    return niveles


class ArbolMerkle:
    """Árbol Merkle determinista sobre una lista ordenada de hojas en bytes.

    Las hojas de un shard se asumen únicas: cada evento del Registro B lleva
    `seq` y `event_id` propios y el orden canónico del shard impide repetir
    una hoja. Por esa razón, fuera de la duplicación legítima del último nodo
    de un nivel impar, `verificar_inclusion` rechaza `hermano == actual`.
    """

    def __init__(self, hojas):
        self._hojas = [bytes(h) for h in hojas]
        self.niveles = _niveles_merkle(self._hojas)
        self.tamano = len(self._hojas)
        self.raiz = self.niveles[-1][0]

    @property
    def raiz_hex(self) -> str:
        return self.raiz.hex()

    def prueba_inclusion(self, indice: int) -> list:
        """Prueba de inclusión como hashes hermanos en hexadecimal (O(log n))."""
        if not _es_entero(indice) or indice < 0 or indice >= self.tamano:
            raise ValueError("índice de hoja fuera de rango")
        forma = _forma_esperada(self.tamano, indice)
        prueba = []
        idx = indice
        for nivel, (es_derecha, posicion_duplicada) in zip(
            self.niveles[:-1], forma
        ):
            if es_derecha:
                hermano = idx - 1
            elif posicion_duplicada:
                hermano = idx
            else:
                hermano = idx + 1
            if hermano < 0 or hermano >= len(nivel):
                raise ValueError("forma de prueba de inclusión inconsistente")
            prueba.append(
                HashHermano(
                    nivel[hermano].hex(),
                    posicion_duplicada=posicion_duplicada,
                    tamano=self.tamano,
                    indice=indice,
                    forma=forma,
                )
            )
            idx //= 2
        return PruebaInclusion(
            prueba, tamano=self.tamano, indice=indice, forma=forma
        )


def verificar_inclusion(
    hoja_datos: bytes,
    indice: int,
    tamano: int,
    prueba,
    raiz_sha256: str,
) -> bool:
    """Verifica una prueba de inclusión sin exponer otras hojas.

    Deriva la forma exacta esperada de la prueba a partir de `tamano` e
    `indice`: la longitud debe ser ceil(log2(tamano)), las posiciones
    duplicadas solo se admiten en el último nodo de un nivel impar y su hash
    debe coincidir con el nodo actual. Si la prueba conserva su tamaño, índice
    o forma de origen, deben coincidir con los declarados; una prueba truncada,
    con ruido o incompatible con el tamaño declarado se rechaza.

    Las hojas de un shard se asumen únicas, condición garantizada por `seq` y
    `event_id` en el Registro B. Por esa razón se rechaza `hermano == actual`
    fuera de la posición duplicada legítima de un nivel impar: un hermano
    idéntico al nodo actual solo sería posible con hojas repetidas.
    """
    if not isinstance(hoja_datos, (bytes, bytearray)):
        return False
    if not _es_entero(tamano) or tamano < 1:
        return False
    if not _es_entero(indice) or indice < 0 or indice >= tamano:
        return False
    if not isinstance(prueba, (list, tuple)):
        return False
    if not isinstance(raiz_sha256, str) or not PATRON_HEX64.fullmatch(raiz_sha256):
        return False
    forma = _forma_esperada(tamano, indice)
    if len(prueba) != len(forma):
        return False
    if isinstance(prueba, PruebaInclusion):
        if (
            prueba.tamano != tamano
            or prueba.indice != indice
            or tuple(prueba.forma) != forma
        ):
            return False

    actual = hash_hoja(hoja_datos)
    for hermano_hex, (es_derecha, posicion_duplicada) in zip(prueba, forma):
        if getattr(hermano_hex, "tamano_prueba", tamano) != tamano:
            return False
        if getattr(hermano_hex, "indice_prueba", indice) != indice:
            return False
        forma_origen = getattr(hermano_hex, "forma_prueba", None)
        if forma_origen is not None and tuple(forma_origen) != forma:
            return False
        if not isinstance(hermano_hex, str) or not PATRON_HEX64.fullmatch(hermano_hex):
            return False
        marca = getattr(hermano_hex, "posicion_duplicada", None)
        if marca is not None and bool(marca) != posicion_duplicada:
            return False
        hermano = bytes.fromhex(hermano_hex)
        if posicion_duplicada:
            # En un nivel impar el último nodo se duplica como su propio par.
            if not hmac.compare_digest(hermano, actual):
                return False
            actual = hash_nodo(actual, actual)
        else:
            # Las hojas del shard se asumen únicas (`seq` y `event_id` en el
            # Registro B lo garantizan); por eso se rechaza `hermano == actual`
            # fuera de la duplicación legítima del último nodo impar.
            if hmac.compare_digest(hermano, actual):
                return False
            if es_derecha:
                actual = hash_nodo(hermano, actual)
            else:
                actual = hash_nodo(actual, hermano)
    return hmac.compare_digest(actual.hex(), raiz_sha256)


# ---------------------------------------------------------------------------
# 2. Agrupación en shards del Registro B
# ---------------------------------------------------------------------------


def _ventana_de_evento(evento):
    if not isinstance(evento, dict):
        raise ValueError("cada evento del Registro B debe ser un objeto JSON")
    institucion = evento.get("institution_id")
    if not isinstance(institucion, str) or not (1 <= len(institucion) <= 120):
        raise ValueError(
            "el evento del Registro B requiere institution_id de 1 a 120 caracteres"
        )
    ts = evento.get("timestamp_utc")
    cc.parse_utc(ts)
    return institucion, cc.hour_bucket(ts)


def _clave_orden_evento(evento):
    seq = evento.get("seq")
    seq_ord = seq if _es_entero(seq) else -1
    return (seq_ord, cc.canonical_json(evento))


def agrupar_por_shard(eventos_auditoria):
    """Agrupa eventos del Registro B por (institution_id, window_utc).

    Devuelve un diccionario ordenado por `(institution_id, window_utc)` cuyos
    valores son listas ordenadas de forma determinista por `seq` y, ante
    empate, por JSON canónico.
    """
    grupos = {}
    for evento in eventos_auditoria:
        clave = _ventana_de_evento(evento)
        grupos.setdefault(clave, []).append(evento)
    resultado = {}
    for clave in sorted(grupos):
        resultado[clave] = sorted(grupos[clave], key=_clave_orden_evento)
    return resultado


def eventos_de_shard(eventos_auditoria, institution_id: str, window_utc: str) -> list:
    """Devuelve los eventos ordenados de un shard concreto."""
    if not isinstance(window_utc, str) or not PATRON_VENTANA.fullmatch(window_utc):
        raise ValueError("window_utc debe tener formato YYYY-MM-DDTHH")
    grupos = agrupar_por_shard(eventos_auditoria)
    return list(grupos.get((institution_id, window_utc), []))


def construir_prueba_inclusion(eventos_shard, indice: int) -> list:
    """Construye la prueba de inclusión de un evento dentro de su shard."""
    if not eventos_shard:
        raise ValueError("el shard no tiene eventos")
    hojas = [cc.canonical_json(ev) for ev in eventos_shard]
    return ArbolMerkle(hojas).prueba_inclusion(indice)


def verificar_inclusion_en_manifiesto(
    evento: dict, indice: int, prueba, manifiesto: dict
) -> bool:
    """Verifica que un evento pertenece a su shard del manifiesto de anclaje.

    Solo usa la raíz, el tamaño y el índice del shard; la prueba contiene
    únicamente hashes hermanos, nunca hojas de otras instituciones.
    """
    if not isinstance(manifiesto, dict):
        return False
    try:
        institucion, ventana = _ventana_de_evento(evento)
    except (ValueError, TypeError):
        return False
    shards = manifiesto.get("shards")
    if not isinstance(shards, list):
        return False
    for shard in shards:
        if not isinstance(shard, dict):
            continue
        if (
            shard.get("institution_id") == institucion
            and shard.get("window_utc") == ventana
        ):
            return verificar_inclusion(
                cc.canonical_json(evento),
                indice,
                shard.get("leaf_count"),
                prueba,
                shard.get("root_sha256"),
            )
    return False


# ---------------------------------------------------------------------------
# 3. Manifiesto de anclaje multi-shard firmado
# ---------------------------------------------------------------------------


def calcular_raiz_anclaje(shards) -> str:
    """Raíz Merkle de los descriptores de shard ordenados canónicamente."""
    if not isinstance(shards, list) or not shards:
        raise ValueError("se requiere al menos un shard para la raíz de anclaje")
    ordenados = sorted(
        shards, key=lambda s: (s["institution_id"], s["window_utc"])
    )
    hojas = []
    for shard in ordenados:
        descriptor = {
            "institution_id": shard["institution_id"],
            "window_utc": shard["window_utc"],
            "leaf_count": shard["leaf_count"],
            "root_sha256": shard["root_sha256"],
        }
        hojas.append(cc.canonical_json(descriptor))
    return ArbolMerkle(hojas).raiz_hex


def crear_manifiesto_anclaje(
    eventos_auditoria,
    clave_privada,
    *,
    clave_publica=None,
    alg_version=None,
    anchor_id=None,
    creado_en_utc=None,
    platform_key_id=None,
):
    """Construye y firma el manifiesto de anclaje Merkle multi-shard."""
    eventos = list(eventos_auditoria)
    if not eventos:
        raise ValueError("el anclaje Merkle requiere al menos un evento del Registro B")

    grupos = agrupar_por_shard(eventos)
    shards = []
    for (institucion, ventana), evs in grupos.items():
        hojas = [cc.canonical_json(ev) for ev in evs]
        arbol = ArbolMerkle(hojas)
        shards.append(
            {
                "institution_id": institucion,
                "window_utc": ventana,
                "leaf_count": len(evs),
                "root_sha256": arbol.raiz_hex,
            }
        )
    raiz_anclaje = calcular_raiz_anclaje(shards)

    algoritmo_clave = _alg_de_clave_privada(clave_privada)
    if algoritmo_clave is None:
        raise ValueError(
            "la llave privada debe ser Ed25519 o ECDSA P-256 para firmar el anclaje"
        )
    if alg_version is None:
        alg = algoritmo_clave
    else:
        _exigir_alg_anclaje(alg_version)
        if algoritmo_clave != alg_version:
            raise ValueError(
                "el tipo de llave privada (%s) no corresponde al alg_version "
                "declarado (%r)" % (algoritmo_clave, alg_version)
            )
        alg = alg_version

    publica = (
        _cargar_publica(clave_publica)
        if clave_publica is not None
        else clave_privada.public_key()
    )
    alg_publica = _alg_de_clave_publica(publica)
    if alg_publica != alg:
        raise ValueError(
            "el tipo de llave pública (%s) no corresponde al alg_version (%r)"
            % (alg_publica, alg)
        )

    if anchor_id is None:
        anchor_id = str(uuid.uuid4())
    elif not isinstance(anchor_id, str) or not PATRON_UUID.fullmatch(anchor_id):
        raise ValueError("anchor_id debe ser un UUID hexadecimal en minúsculas")
    creado = creado_en_utc if creado_en_utc is not None else cc.utc_now_iso()
    cc.parse_utc(creado)
    huella = cc.fingerprint(publica)
    key_id = platform_key_id if platform_key_id is not None else huella
    if not isinstance(key_id, str) or not (1 <= len(key_id) <= 200):
        raise ValueError("platform_key_id debe ser texto de 1 a 200 caracteres")

    manifiesto = {
        "manifest_version": 1,
        "anchor_id": anchor_id,
        "ledger_type": "audit",
        "alg_version": alg,
        "created_at_utc": creado,
        "leaf_domain_prefix": PREFIJO_HOJA.hex(),
        "node_domain_prefix": PREFIJO_NODO.hex(),
        "shards": shards,
        "anchor_root_sha256": raiz_anclaje,
        "platform_key_id": key_id,
        "platform_key_fingerprint": huella,
    }
    bytes_manifiesto = cc.canonical_json(manifiesto)
    firma = cc.sign(clave_privada, bytes_manifiesto)
    manifiesto["platform_signature"] = {
        "key_id": key_id,
        "algorithm": alg,
        "signed_at_utc": creado,
        "signature": base64.b64encode(firma).decode("ascii"),
    }
    return manifiesto


def validar_manifiesto_estructura(manifiesto) -> list:
    """Valida la estructura del manifiesto; devuelve lista de errores."""
    errores = []
    if not isinstance(manifiesto, dict):
        return ["el manifiesto no es un objeto JSON"]
    faltan = [c for c in CAMPOS_MANIFIESTO if c not in manifiesto]
    if faltan:
        errores.append("faltan campos obligatorios: " + ", ".join(faltan))
    extras = sorted(set(manifiesto) - set(CAMPOS_MANIFIESTO))
    if extras:
        errores.append("contiene campos extra no permitidos: " + ", ".join(extras))
    if errores:
        return errores

    if not _es_entero(manifiesto["manifest_version"]) or manifiesto["manifest_version"] < 1:
        errores.append("manifest_version debe ser un entero mayor o igual que 1")
    if not isinstance(manifiesto["anchor_id"], str) or not PATRON_UUID.fullmatch(
        manifiesto["anchor_id"]
    ):
        errores.append("anchor_id debe ser un UUID hexadecimal en minúsculas")
    if manifiesto["ledger_type"] != "audit":
        errores.append("ledger_type debe ser 'audit'")
    if manifiesto["alg_version"] not in ALG_VALORES_ESQUEMA:
        errores.append("alg_version inválido: %r" % (manifiesto["alg_version"],))
    try:
        cc.parse_utc(manifiesto["created_at_utc"])
    except (ValueError, TypeError):
        errores.append("created_at_utc debe ser un instante UTC válido")
    if manifiesto["leaf_domain_prefix"] != "00":
        errores.append("leaf_domain_prefix debe ser '00'")
    if manifiesto["node_domain_prefix"] != "01":
        errores.append("node_domain_prefix debe ser '01'")

    shards = manifiesto["shards"]
    if not isinstance(shards, list) or not shards:
        errores.append("shards debe ser una lista con al menos un shard")
    else:
        vistos = set()
        for i, shard in enumerate(shards):
            if not isinstance(shard, dict):
                errores.append("shards[%d] no es un objeto JSON" % i)
                continue
            f_alt = [c for c in CAMPOS_SHARD if c not in shard]
            if f_alt:
                errores.append(
                    "shards[%d] sin campos: %s" % (i, ", ".join(f_alt))
                )
                continue
            ex = sorted(set(shard) - set(CAMPOS_SHARD))
            if ex:
                errores.append(
                    "shards[%d] con campos extra: %s" % (i, ", ".join(ex))
                )
                continue
            inst = shard["institution_id"]
            if not isinstance(inst, str) or not (1 <= len(inst) <= 120):
                errores.append("shards[%d].institution_id inválido" % i)
            ven = shard["window_utc"]
            if not isinstance(ven, str) or not PATRON_VENTANA.fullmatch(ven):
                errores.append("shards[%d].window_utc inválido" % i)
            if not _es_entero(shard["leaf_count"]) or shard["leaf_count"] < 1:
                errores.append("shards[%d].leaf_count inválido" % i)
            raiz = shard["root_sha256"]
            if not isinstance(raiz, str) or not PATRON_HEX64.fullmatch(raiz):
                errores.append("shards[%d].root_sha256 inválido" % i)
            par = (inst, ven)
            if par in vistos:
                errores.append(
                    "shard duplicado para institution_id=%r, window_utc=%r" % par
                )
            vistos.add(par)

    raiz_anclaje = manifiesto["anchor_root_sha256"]
    if not isinstance(raiz_anclaje, str) or not PATRON_HEX64.fullmatch(raiz_anclaje):
        errores.append("anchor_root_sha256 debe ser hexadecimal de 64 caracteres")
    if not isinstance(manifiesto["platform_key_id"], str) or not (
        1 <= len(manifiesto["platform_key_id"]) <= 200
    ):
        errores.append("platform_key_id debe ser texto de 1 a 200 caracteres")
    huella = manifiesto["platform_key_fingerprint"]
    if not isinstance(huella, str) or not PATRON_HUELLA_PLATAFORMA.fullmatch(huella):
        errores.append("platform_key_fingerprint debe tener formato sha256:<64 hex>")

    firma = manifiesto["platform_signature"]
    if not isinstance(firma, dict):
        errores.append("platform_signature debe ser un objeto JSON")
    else:
        f_alt = [c for c in CAMPOS_FIRMA if c not in firma]
        if f_alt:
            errores.append(
                "platform_signature sin campos: " + ", ".join(f_alt)
            )
        ex = sorted(set(firma) - set(CAMPOS_FIRMA))
        if ex:
            errores.append(
                "platform_signature con campos extra: " + ", ".join(ex)
            )
        if not f_alt and not ex:
            if not isinstance(firma["key_id"], str) or not (
                1 <= len(firma["key_id"]) <= 200
            ):
                errores.append("platform_signature.key_id inválido")
            if firma["algorithm"] not in ALG_VALORES_ESQUEMA:
                errores.append("platform_signature.algorithm inválido")
            elif firma["algorithm"] != manifiesto["alg_version"]:
                errores.append(
                    "platform_signature.algorithm no coincide con alg_version"
                )
            try:
                cc.parse_utc(firma["signed_at_utc"])
            except (ValueError, TypeError):
                errores.append("platform_signature.signed_at_utc inválido")
            sig = firma["signature"]
            if (
                not isinstance(sig, str)
                or not (1 <= len(sig) <= 2000)
                or not PATRON_BASE64.fullmatch(sig)
            ):
                errores.append("platform_signature.signature no es base64 válido")
    return errores


def verificar_manifiesto_anclaje(manifiesto, clave_publica):
    """Verifica estructura, raíz de anclaje, huella y firma del manifiesto.

    Devuelve `(ok, mensaje)`. `ml-dsa-65-sha3-256-v2` se rechaza de forma
    explícita con un mensaje específico.
    """
    errores = validar_manifiesto_estructura(manifiesto)
    if errores:
        return (
            False,
            "manifiesto de anclaje inválido: " + "; ".join(errores),
        )
    alg = manifiesto["alg_version"]
    try:
        _exigir_alg_anclaje(alg)
    except cc.AlgoritmoNoImplementado as exc:
        return (False, str(exc))
    try:
        publica = _cargar_publica(clave_publica)
        huella = cc.fingerprint(publica)
    except Exception as exc:
        return (False, "clave pública de plataforma inválida: %s" % exc)
    alg_clave = _alg_de_clave_publica(publica)
    if alg_clave is None:
        return (False, "tipo de clave pública de plataforma no soportado")
    if alg_clave != alg:
        return (
            False,
            "el tipo de clave pública (%s) no corresponde al alg_version "
            "declarado en el manifiesto (%r)" % (alg_clave, alg),
        )
    if manifiesto["platform_key_fingerprint"] != huella:
        return (
            False,
            "platform_key_fingerprint no coincide con la clave pública",
        )
    firma = manifiesto["platform_signature"]
    if firma["key_id"] != manifiesto["platform_key_id"]:
        return (
            False,
            "platform_signature.key_id no coincide con platform_key_id",
        )
    try:
        bytes_firma = base64.b64decode(firma["signature"], validate=True)
    except Exception:
        return (False, "platform_signature.signature no se puede decodificar")
    sin_firma = {
        k: v for k, v in manifiesto.items() if k != "platform_signature"
    }
    try:
        valida = cc.verify(publica, bytes_firma, cc.canonical_json(sin_firma))
    except Exception as exc:
        return (False, "no se pudo verificar la firma del manifiesto: %s" % exc)
    if not valida:
        return (False, "firma de plataforma inválida en el manifiesto de anclaje")
    try:
        raiz_recalculada = calcular_raiz_anclaje(manifiesto["shards"])
    except Exception as exc:
        return (False, "no se pudo recalcular la raíz de anclaje: %s" % exc)
    if not hmac.compare_digest(
        raiz_recalculada, manifiesto["anchor_root_sha256"]
    ):
        return (
            False,
            "anchor_root_sha256 no coincide con las raíces de los shards",
        )
    return (
        True,
        "manifiesto de anclaje Merkle válido: %d shard(s), raíz %s"
        % (len(manifiesto["shards"]), manifiesto["anchor_root_sha256"]),
    )
