"""Verificador externo descargable del Protocolo NutriPlace v1.0.

Simula a un centro de salud tercero e independiente que recibe un enlace
shlink:/ del paciente y la clave pública de la plataforma publicada en
jwks.json. Verifica, en orden estricto y fallando ante la primera
manipulación:

1. Estado del enlace: no expirado, no revocado y código de acceso validado
   por el proveedor de entrega con comparación en tiempo constante.
2. Descifrado autenticado AES-256-GCM del paquete con la llave efímera que
   viaja en el fragmento del enlace.
3. Firma de plataforma es256-sha256-v1 contra la llave resuelta únicamente
   desde jwks.json por kid y con issuer validado.
4. Hashes canónicos y firmas clínicas del Provenance por cada recurso
   descifrado, sin necesitar la llave maestra del paciente. La Composition
   marcada como vista generada por la bóveda se acepta sin firma clínica.
5. Extracto opcional del registro: cadena de hashes, secuencia contigua y
   manifiestos de bloque firmados, con rechazo de alg_version no
   implementado, booleanos y rangos invertidos.

El verificador solo lee datos públicos del proveedor de entrega
(manifiesto, sobre cifrado y objeto de firma de plataforma) y el documento
jwks.json. No accede a llaves privadas ni a objetos internos del servidor y
no registra su propio acceso: la auditoría la emite el servidor al entregar.

Uso de línea de comandos:
    python3 verifier/external_clinic_verifier.py <shlink> --jwks jwks.json
        --proveedor-archivo <directorio-publico> [--passcode CODIGO]
        [--extracto-registro <directorio>] [--ahora EPOCH]

Devuelve VÁLIDO con código 0 o INVÁLIDO con código 1 y el motivo exacto.
Sin red y sin dependencias distintas de cryptography>=42.
"""

import argparse
import base64
import hmac
import json
import os
import re
import sys
import time
from pathlib import Path

_RAIZ_REF = Path(__file__).resolve().parents[1] / "reference"
if str(_RAIZ_REF) not in sys.path:
    sys.path.insert(0, str(_RAIZ_REF))

import crypto_core as cc
import patient_vault as pv
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VEREDICTO_VALIDO = "VÁLIDO"
VEREDICTO_INVALIDO = "INVÁLIDO"
CODIGO_VALIDO = 0
CODIGO_INVALIDO = 1

PATRON_HEX64 = re.compile(r"^[0-9a-f]{64}$")
PATRON_UTC = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)
PATRON_HUELLA_PLATAFORMA = re.compile(r"^sha256:[0-9a-f]{64}$")

CAMPOS_MANIFIESTO_BLOQUE = (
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
)
TIPOS_REGISTRO = ("clinical", "audit")


class VerificacionInvalida(ValueError):
    """Fallo determinista de la verificación externa."""


def _invalidar(motivo: str) -> None:
    raise VerificacionInvalida(motivo)


def _invalido(motivo: str) -> dict:
    return {
        "veredicto": VEREDICTO_INVALIDO,
        "codigo": CODIGO_INVALIDO,
        "motivo": motivo,
    }


def _es_entero(valor) -> bool:
    """Entero real; rechaza booleanos, que en Python son subtipo de int."""
    return isinstance(valor, int) and not isinstance(valor, bool)




def _b64url_decode(texto):
    if not isinstance(texto, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", texto):
        raise ValueError("valor base64url inválido")
    if len(texto) % 4 == 1:
        raise ValueError("valor base64url inválido")
    try:
        return base64.b64decode(
            (texto + "=" * (-len(texto) % 4)).encode("ascii"),
            altchars=b"-_",
            validate=True,
        )
    except Exception as exc:
        raise ValueError("valor base64url inválido") from exc


def _aad_enlace(manifiesto) -> bytes:
    """Datos autenticados adicionales del sobre del enlace.

    Se reconstruyen solo con campos públicos del manifiesto, igual que en la
    bóveda del paciente.
    """
    return cc.canonical_json(
        {
            "v": 1,
            "url": manifiesto["url"],
            "exp": manifiesto["exp"],
            "flag": manifiesto["flag"],
            "scope": list(manifiesto["scope"]),
        }
    )


def _cargar_jwks(fuente) -> dict:
    """Carga un documento JWKS desde un diccionario, ruta o bytes."""
    if isinstance(fuente, dict):
        return fuente
    try:
        if isinstance(fuente, (str, os.PathLike)):
            texto = Path(fuente).read_text(encoding="utf-8")
            documento = json.loads(texto)
        elif isinstance(fuente, (bytes, bytearray)):
            documento = json.loads(bytes(fuente).decode("utf-8"))
        else:
            _invalidar("documento JWKS inválido")
    except VerificacionInvalida:
        raise
    except Exception as exc:
        _invalidar("no se pudo leer el documento jwks.json: " + str(exc))
    if not isinstance(documento, dict):
        _invalidar("documento JWKS inválido")
    return documento


def _normalizar_ahora(ahora) -> int:
    if ahora is None:
        return int(time.time())
    if not _es_entero(ahora):
        _invalidar("ahora debe ser un entero epoch UTC")
    return ahora


def _motivo_rechazo(motivo) -> str:
    mapa = {
        "expired": "enlace expirado (expired)",
        "revoked": "enlace revocado (revoked)",
        "denied": "código de acceso denegado (denied)",
    }
    if isinstance(motivo, str) and motivo in mapa:
        return mapa[motivo]
    return "entrega rechazada por el proveedor: " + str(motivo)


def _llamar_proveedor(proveedor, metodo, *args, **kwargs):
    funcion = getattr(proveedor, metodo, None)
    if not callable(funcion):
        _invalidar("proveedor de entrega inválido: falta " + metodo)
    try:
        return funcion(*args, **kwargs)
    except VerificacionInvalida:
        raise
    except Exception as exc:
        _invalidar("el proveedor de entrega falló en " + metodo + ": " + str(exc))


def _verificar_entrega(respuesta, tipo: str) -> None:
    if not isinstance(respuesta, dict):
        _invalidar("respuesta inválida del proveedor al entregar " + tipo)
    if respuesta.get("entregado") is not True:
        _invalidar(_motivo_rechazo(respuesta.get("motivo")))


def _estado_vigente(manifiesto: dict, ahora_epoch: int) -> None:
    if manifiesto.get("revoked") is True:
        _invalidar("enlace revocado (revoked)")
    exp = manifiesto.get("exp")
    if exp != 0 and ahora_epoch >= exp:
        _invalidar("enlace expirado (expired)")


def _clave_de_jwk(jwk):
    """Construye una llave pública Ed25519 o P-256 desde un JWK público."""
    if not isinstance(jwk, dict):
        _invalidar("entrada JWKS inválida")
    if jwk.get("use") != "sig":
        _invalidar("la clave JWKS no tiene uso sig")
    kty = jwk.get("kty")
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        if jwk.get("alg") not in ("EdDSA", cc.ALG_ED25519_V1):
            _invalidar("la clave JWKS Ed25519 declara un alg no admitido")
        try:
            raw = _b64url_decode(jwk.get("x"))
        except ValueError as exc:
            _invalidar("coordenadas de clave JWKS inválidas: " + str(exc))
        if len(raw) != 32:
            _invalidar("coordenadas de clave JWKS inválidas")
        try:
            return Ed25519PublicKey.from_public_bytes(raw), cc.ALG_ED25519_V1
        except Exception as exc:
            _invalidar("clave pública JWKS inválida: " + str(exc))
    if kty == "EC" and jwk.get("crv") == "P-256":
        if jwk.get("alg") not in ("ES256", cc.ALG_ES256_V1):
            _invalidar("la clave JWKS P-256 declara un alg no admitido")
        try:
            x_bytes = _b64url_decode(jwk.get("x"))
            y_bytes = _b64url_decode(jwk.get("y"))
        except ValueError as exc:
            _invalidar("coordenadas de clave JWKS inválidas: " + str(exc))
        if len(x_bytes) != 32 or len(y_bytes) != 32:
            _invalidar("coordenadas de clave JWKS inválidas")
        try:
            numeros = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x_bytes, "big"),
                int.from_bytes(y_bytes, "big"),
                ec.SECP256R1(),
            )
            return numeros.public_key(), cc.ALG_ES256_V1
        except Exception as exc:
            _invalidar("clave pública JWKS inválida: " + str(exc))
    _invalidar("clave JWKS de tipo o curva no soportados")


def _resolver_clave_bloque_jwks(jwks: dict, key_id: str) -> tuple:
    """Resuelve una llave pública de bloque desde jwks.json por kid."""
    if not isinstance(jwks, dict):
        _invalidar("documento JWKS inválido")
    if jwks.get("issuer") != pv.ISSUER_PLATAFORMA:
        _invalidar("issuer del documento JWKS inválido")
    claves = jwks.get("keys")
    if not isinstance(claves, list) or not claves:
        _invalidar("el documento JWKS no contiene claves")
    if not isinstance(key_id, str) or not key_id:
        _invalidar("platform_key_id del manifiesto de bloque inválido")
    coincidencias = [
        clave
        for clave in claves
        if isinstance(clave, dict) and clave.get("kid") == key_id
    ]
    if len(coincidencias) != 1:
        _invalidar(
            "no hay una clave única en JWKS para el platform_key_id del bloque"
        )
    return _clave_de_jwk(coincidencias[0])


def _id_profesional_desde_provenance(provenance: dict) -> set:
    ids = set()
    for agent in provenance.get("agent", []) or []:
        if isinstance(agent, dict) and isinstance(agent.get("who"), dict):
            ref = agent["who"].get("reference")
            if isinstance(ref, str) and ref.startswith("Practitioner/"):
                pid = ref.split("/", 1)[1]
                if pid:
                    ids.add(pid)
                    ids.add(ref)
    for firma in provenance.get("signature", []) or []:
        if isinstance(firma, dict) and isinstance(firma.get("who"), dict):
            ref = firma["who"].get("reference")
            if isinstance(ref, str) and ref.startswith("Practitioner/"):
                pid = ref.split("/", 1)[1]
                if pid:
                    ids.add(pid)
                    ids.add(ref)
    return ids


def _es_composicion_vista_boveda(recurso: dict) -> bool:
    for ext in recurso.get("extension", []) or []:
        if (
            isinstance(ext, dict)
            and ext.get("url") == pv.EXT_VISTA_BOVEDA_PACIENTE
            and ext.get("valueBoolean") is True
        ):
            return True
    return False


def _paquete_requiere_firma_clinica(paquete: dict) -> bool:
    bundle = paquete.get("bundle")
    if not isinstance(bundle, dict) or not isinstance(bundle.get("entry"), list):
        return True
    for entrada in bundle["entry"]:
        if not isinstance(entrada, dict):
            continue
        recurso = entrada.get("resource")
        if not isinstance(recurso, dict):
            continue
        if recurso.get("resourceType") == "Provenance":
            continue
        if _es_composicion_vista_boveda(recurso):
            continue
        return True
    return False


def _resolver_clave_clinica(argumento, jwks: dict, paquete: dict, key_id_plataforma):
    """Obtiene la clave pública del profesional de forma explícita o desde JWKS."""
    if argumento is not None:
        if isinstance(argumento, dict):
            clave, _ = _clave_de_jwk(argumento)
            return clave
        if isinstance(argumento, (str, os.PathLike, bytes, bytearray)):
            try:
                return cc.load_public_key(argumento)
            except Exception as exc:
                _invalidar("clave pública del profesional inválida: " + str(exc))
        return argumento
    ids = set()
    bundle = paquete.get("bundle")
    if isinstance(bundle, dict) and isinstance(bundle.get("entry"), list):
        for entrada in bundle["entry"]:
            if not isinstance(entrada, dict):
                continue
            recurso = entrada.get("resource")
            if isinstance(recurso, dict) and recurso.get("resourceType") == "Provenance":
                ids.update(_id_profesional_desde_provenance(recurso))
    claves = jwks.get("keys") if isinstance(jwks, dict) else None
    otras = []
    if isinstance(claves, list):
        otras = [
            clave
            for clave in claves
            if isinstance(clave, dict)
            and clave.get("kid") != key_id_plataforma
        ]
    coincidencias = [clave for clave in otras if clave.get("kid") in ids]
    elegida = coincidencias[0] if len(coincidencias) == 1 else None
    if elegida is None:
        if not _paquete_requiere_firma_clinica(paquete):
            return None
        _invalidar(
            "no se pudo resolver la clave pública del profesional en jwks.json"
        )
    clave, _ = _clave_de_jwk(elegida)
    return clave


def _validar_manifiesto_bloque_estructura(manifiesto) -> str:
    if not isinstance(manifiesto, dict):
        return "el manifiesto no es un objeto JSON"
    faltan = [campo for campo in CAMPOS_MANIFIESTO_BLOQUE if campo not in manifiesto]
    if faltan:
        return "faltan campos obligatorios: " + ", ".join(faltan)
    extras = sorted(set(manifiesto) - set(CAMPOS_MANIFIESTO_BLOQUE))
    if extras:
        return "contiene campos extra no permitidos: " + ", ".join(extras)
    for campo in ("manifest_version", "block_id"):
        if not _es_entero(manifiesto[campo]) or manifiesto[campo] < 1:
            return campo + " debe ser un entero mayor o igual que 1"
    if manifiesto["ledger_type"] not in TIPOS_REGISTRO:
        return "ledger_type inválido: %r" % (manifiesto["ledger_type"],)
    try:
        cc.exigir_alg_implementado(manifiesto["alg_version"])
    except cc.AlgoritmoNoImplementado as exc:
        return str(exc)
    if (
        not isinstance(manifiesto["closed_at"], str)
        or not PATRON_UTC.fullmatch(manifiesto["closed_at"])
    ):
        return "closed_at debe ser un instante UTC con relleno de ceros"
    for campo in ("first_prev_event_hash", "last_event_hash", "events_sha256"):
        valor = manifiesto[campo]
        if not isinstance(valor, str) or not PATRON_HEX64.fullmatch(valor):
            return campo + " debe ser hexadecimal de 64 caracteres"
    previo = manifiesto["prev_manifest_sha256"]
    if previo is not None and (
        not isinstance(previo, str) or not PATRON_HEX64.fullmatch(previo)
    ):
        return "prev_manifest_sha256 debe ser null o hexadecimal de 64 caracteres"
    clave = manifiesto["platform_key_id"]
    if not isinstance(clave, str) or not (1 <= len(clave) <= 200):
        return "platform_key_id debe ser texto de 1 a 200 caracteres"
    huella = manifiesto["platform_key_fingerprint"]
    if not isinstance(huella, str) or not PATRON_HUELLA_PLATAFORMA.fullmatch(huella):
        return "platform_key_fingerprint debe tener formato sha256:<64 hex>"
    first_seq = manifiesto["first_seq"]
    last_seq = manifiesto["last_seq"]
    if not _es_entero(first_seq) or not _es_entero(last_seq):
        return "first_seq/last_seq inválidos: first_seq=%r, last_seq=%r" % (
            first_seq,
            last_seq,
        )
    if first_seq < 1 or last_seq < first_seq:
        return "rango invertido o inválido: first_seq=%d, last_seq=%d" % (
            first_seq,
            last_seq,
        )
    event_count = manifiesto["event_count"]
    if not _es_entero(event_count) or event_count != last_seq - first_seq + 1:
        return "event_count inconsistente: %r para el rango %d-%d" % (
            event_count,
            first_seq,
            last_seq,
        )
    return None


def _verificar_extracto_registro(extracto, jwks: dict, ledger_type=None) -> dict:
    """Verifica un extracto del registro: eventos y manifiestos de bloque."""
    if ledger_type is not None and ledger_type not in TIPOS_REGISTRO:
        _invalidar("ledger_type esperado inválido: %r" % (ledger_type,))
    directorio = Path(extracto)
    events_path = directorio / "events.jsonl"
    if not events_path.is_file():
        _invalidar("no existe events.jsonl en el extracto del registro")
    lineas = events_path.read_bytes().split(b"\n")
    if lineas and lineas[-1] == b"":
        lineas = lineas[:-1]
    if not lineas:
        _invalidar("events.jsonl está vacío")

    eventos = []
    prev_hash = cc.GENESIS_HASH
    prev_seq = 0
    for indice, linea in enumerate(lineas):
        try:
            evento = json.loads(linea.decode("utf-8"))
        except Exception as exc:
            _invalidar("línea %d no es JSON válido: %s" % (indice + 1, exc))
        if not isinstance(evento, dict):
            _invalidar("línea %d no es un objeto JSON" % (indice + 1))
        try:
            cc.exigir_alg_implementado(evento.get("alg_version"))
        except cc.AlgoritmoNoImplementado as exc:
            _invalidar("evento línea %d: %s" % (indice + 1, exc))
        seq = evento.get("seq")
        if not _es_entero(seq) or seq != prev_seq + 1:
            _invalidar(
                "seq no contiguo en línea %d: se esperaba %d y llegó %r"
                % (indice + 1, prev_seq + 1, seq)
            )
        if evento.get("prev_event_hash") != prev_hash:
            _invalidar(
                "cadena rota en seq %d: prev_event_hash no coincide" % seq
            )
        hash_declarado = evento.get("event_hash")
        evento_sin_hash = dict(evento)
        evento_sin_hash.pop("event_hash", None)
        if cc.sha256_hex(cc.canonical_json(evento_sin_hash)) != hash_declarado:
            _invalidar(
                "event_hash no coincide en seq %d (contenido alterado)" % seq
            )
        prev_hash = hash_declarado
        prev_seq = seq
        eventos.append(evento)

    blocks_dir = directorio / "blocks"
    bloques = (
        sorted(blocks_dir.glob("block-*.manifest.json"))
        if blocks_dir.is_dir()
        else []
    )
    if not bloques:
        _invalidar("no hay manifiestos de bloque en el extracto del registro")
    prev_manifest_sha = None
    cubiertos = 0
    tipo_carril = None
    for indice, ruta_manifiesto in enumerate(bloques, start=1):
        bytes_manifiesto = ruta_manifiesto.read_bytes()
        ruta_firma = ruta_manifiesto.with_name(
            ruta_manifiesto.name.replace(".manifest.json", ".manifest.sig")
        )
        if not ruta_firma.is_file():
            _invalidar("falta firma para %s" % ruta_manifiesto.name)
        try:
            manifiesto = json.loads(bytes_manifiesto.decode("utf-8"))
        except Exception as exc:
            _invalidar("manifiesto inválido %s: %s" % (ruta_manifiesto.name, exc))
        error_estructura = _validar_manifiesto_bloque_estructura(manifiesto)
        if error_estructura is not None:
            _invalidar(
                "manifiesto %s no cumple el esquema: %s"
                % (ruta_manifiesto.name, error_estructura)
            )
        alg_bloque = manifiesto["alg_version"]
        clave_publica, alg_clave = _resolver_clave_bloque_jwks(
            jwks, manifiesto["platform_key_id"]
        )
        if alg_clave != alg_bloque:
            _invalidar(
                "el tipo de clave del JWKS (%s) no corresponde al alg_version "
                "declarado en el manifiesto %s (%r)"
                % (alg_clave, ruta_manifiesto.name, alg_bloque)
            )
        if manifiesto["platform_key_fingerprint"] != cc.fingerprint(clave_publica):
            _invalidar(
                "platform_key_fingerprint no coincide con la clave pública en %s"
                % ruta_manifiesto.name
            )
        try:
            firma_valida = cc.verify(
                clave_publica, ruta_firma.read_bytes(), bytes(bytes_manifiesto)
            )
        except Exception as exc:
            _invalidar(
                "no se pudo verificar la firma de %s: %s"
                % (ruta_manifiesto.name, exc)
            )
        if not firma_valida:
            _invalidar("firma inválida en %s" % ruta_manifiesto.name)
        tipo_manifiesto = manifiesto["ledger_type"]
        if ledger_type is not None and tipo_manifiesto != ledger_type:
            _invalidar(
                "ledger_type del manifiesto no coincide con el carril en %s"
                % ruta_manifiesto.name
            )
        if tipo_carril is None:
            tipo_carril = tipo_manifiesto
        elif tipo_manifiesto != tipo_carril:
            _invalidar(
                "ledger_type inconsistente entre bloques del carril en %s"
                % ruta_manifiesto.name
            )
        block_id = manifiesto["block_id"]
        if block_id != indice:
            _invalidar(
                "block_id no contiguo en %s: se esperaba %d y llegó %r"
                % (ruta_manifiesto.name, indice, block_id)
            )
        if manifiesto["prev_manifest_sha256"] != prev_manifest_sha:
            _invalidar(
                "cadena de manifiestos rota en %s: prev_manifest_sha256 no coincide"
                % ruta_manifiesto.name
            )
        first_seq = manifiesto["first_seq"]
        last_seq = manifiesto["last_seq"]
        if first_seq != cubiertos + 1:
            _invalidar(
                "first_seq no contiguo en %s: se esperaba %d y llegó %d"
                % (ruta_manifiesto.name, cubiertos + 1, first_seq)
            )
        if last_seq > len(eventos):
            _invalidar(
                "el bloque %s referencia eventos inexistentes (last_seq=%d, eventos=%d)"
                % (ruta_manifiesto.name, last_seq, len(eventos))
            )
        for evento in eventos[first_seq - 1:last_seq]:
            if evento.get("alg_version") != alg_bloque:
                _invalidar(
                    "el alg_version del evento seq %s no coincide con la del bloque %s"
                    % (evento.get("seq"), ruta_manifiesto.name)
                )
        exactos = b"".join(
            linea + b"\n" for linea in lineas[first_seq - 1:last_seq]
        )
        if cc.sha256_hex(exactos) != manifiesto["events_sha256"]:
            _invalidar(
                "events_sha256 no coincide en %s (bloque alterado)"
                % ruta_manifiesto.name
            )
        if eventos[first_seq - 1].get("prev_event_hash") != manifiesto[
            "first_prev_event_hash"
        ]:
            _invalidar(
                "first_prev_event_hash no coincide en %s" % ruta_manifiesto.name
            )
        if eventos[last_seq - 1].get("event_hash") != manifiesto[
            "last_event_hash"
        ]:
            _invalidar(
                "last_event_hash no coincide en %s" % ruta_manifiesto.name
            )
        prev_manifest_sha = cc.sha256_hex(bytes_manifiesto)
        cubiertos = last_seq
    if cubiertos != len(eventos):
        _invalidar(
            "hay %d eventos sin bloque cerrado (cubiertos %d)"
            % (len(eventos) - cubiertos, cubiertos)
        )
    return {
        "valido": True,
        "eventos": len(eventos),
        "bloques": len(bloques),
        "ledger_type": tipo_carril,
    }


def _verificar_enlace_externo(
    enlace,
    jwks,
    proveedor,
    *,
    passcode=None,
    extracto_registro=None,
    ahora=None,
    clave_publica_profesional=None,
    ledger_type=None,
) -> dict:
    # a. Estado del enlace. La comprobación del código de acceso con
    # comparación en tiempo constante la realiza el proveedor de entrega
    # (servidor) y el receptor revalida exp y revoked con validar_manifiesto.
    try:
        datos_enlace = pv.parsear_enlace(enlace)
    except Exception as exc:
        _invalidar("enlace shlink inválido: " + str(exc))
    enlace_id = datos_enlace["id"]
    ahora_epoch = _normalizar_ahora(ahora)
    respuesta_manifiesto = _llamar_proveedor(
        proveedor,
        "obtener_manifiesto",
        enlace_id,
        passcode=passcode,
        ahora=ahora_epoch,
    )
    _verificar_entrega(respuesta_manifiesto, "manifiesto")
    manifiesto = respuesta_manifiesto.get("manifiesto")
    try:
        pv.validar_manifiesto(manifiesto)
    except Exception as exc:
        _invalidar("manifiesto inválido: " + str(exc))
    for campo in ("url", "exp", "flag", "scope"):
        if manifiesto.get(campo) != datos_enlace.get(campo):
            _invalidar(
                "el manifiesto publicado no coincide con el enlace en " + campo
            )
    _estado_vigente(manifiesto, ahora_epoch)
    if manifiesto["passcode_required"]:
        if not (isinstance(passcode, str) and passcode):
            _invalidar("código de acceso requerido para este enlace")
        if respuesta_manifiesto.get("passcode_verificado") is not True:
            _invalidar(
                "el proveedor de entrega no confirmó la verificación del "
                "código de acceso"
            )

    respuesta_sobre = _llamar_proveedor(
        proveedor,
        "obtener_sobre",
        enlace_id,
        passcode=passcode,
        ahora=ahora_epoch,
    )
    _verificar_entrega(respuesta_sobre, "sobre")
    manifiesto_fresco = respuesta_sobre.get("manifiesto")
    if manifiesto_fresco is not None:
        try:
            pv.validar_manifiesto(manifiesto_fresco)
        except Exception as exc:
            _invalidar("manifiesto fresco inválido: " + str(exc))
        for campo in ("url", "exp", "flag", "scope"):
            if manifiesto_fresco.get(campo) != datos_enlace.get(campo):
                _invalidar(
                    "el manifiesto fresco no coincide con el enlace en " + campo
                )
        manifiesto = manifiesto_fresco
    else:
        if "revoked" in respuesta_sobre:
            if not isinstance(respuesta_sobre["revoked"], bool):
                _invalidar("estado revoked fresco inválido")
            if respuesta_sobre["revoked"] is True:
                _invalidar("enlace revocado (revoked)")
        if "exp" in respuesta_sobre:
            exp_fresco = respuesta_sobre["exp"]
            if not _es_entero(exp_fresco) or exp_fresco < 0:
                _invalidar("exp fresco inválido")
            if exp_fresco != 0 and ahora_epoch >= exp_fresco:
                _invalidar("enlace expirado (expired)")
    try:
        pv.validar_manifiesto(manifiesto)
    except Exception as exc:
        _invalidar("manifiesto inválido: " + str(exc))
    _estado_vigente(manifiesto, ahora_epoch)
    if manifiesto["passcode_required"] and (
        respuesta_sobre.get("passcode_verificado") is not True
    ):
        _invalidar(
            "el proveedor de entrega no confirmó la verificación del "
            "código de acceso"
        )
    sobre = respuesta_sobre.get("sobre")
    if not isinstance(sobre, dict):
        _invalidar("sobre cifrado inválido")

    # b. Descifrado autenticado AES-256-GCM con la llave del enlace.
    try:
        plano = cc.aes_gcm_decrypt(
            datos_enlace["clave_efimera"], sobre, _aad_enlace(manifiesto)
        )
    except Exception as exc:
        _invalidar(
            "descifrado autenticado AES-256-GCM fallido: " + str(exc)
        )
    try:
        paquete = json.loads(plano.decode("utf-8"))
    except Exception:
        _invalidar("el paquete descifrado no es JSON UTF-8 válido")
    if not isinstance(paquete, dict):
        _invalidar("el paquete descifrado no es un objeto JSON")

    # c. Firma de plataforma verificada contra jwks.json.
    jwks_doc = _cargar_jwks(jwks)
    firma = _llamar_proveedor(proveedor, "obtener_firma_plataforma", enlace_id)
    if not isinstance(firma, dict):
        _invalidar("objeto de firma de plataforma inválido")
    alg_firma = firma.get("alg")
    try:
        cc.exigir_alg_implementado(alg_firma)
    except cc.AlgoritmoNoImplementado as exc:
        _invalidar("alg_version no soportado en la firma de plataforma: " + str(exc))
    if alg_firma != pv.ALG_FIRMA_PLATAFORMA:
        _invalidar(
            "alg_version no soportado para la firma de plataforma: %r"
            % (alg_firma,)
        )
    key_id = firma.get("key_id")
    try:
        clave_plataforma = pv.resolver_clave_publica_jwks(jwks_doc, key_id)
    except Exception as exc:
        _invalidar(
            "no se pudo resolver la clave pública de plataforma en jwks.json: "
            + str(exc)
        )
    huella_sobre = cc.sha256_hex(cc.canonical_json(sobre))
    huella_firmada = firma.get("payload_sha256")
    if not isinstance(huella_firmada, str) or not hmac.compare_digest(
        huella_sobre, huella_firmada
    ):
        _invalidar("la huella del sobre no coincide con la firmada")
    try:
        firma_valida = pv.verificar_firma_plataforma(
            manifiesto, firma, clave_plataforma
        )
    except Exception as exc:
        _invalidar("firma de plataforma inválida: " + str(exc))
    if firma_valida is not True:
        _invalidar("firma de plataforma inválida")
    hashes_firmados = firma.get("canonical_fhir_sha256")
    if (
        not isinstance(hashes_firmados, list)
        or not hashes_firmados
        or any(
            not isinstance(huella, str) or not PATRON_HEX64.fullmatch(huella)
            for huella in hashes_firmados
        )
    ):
        _invalidar("lista canonical_fhir_sha256 firmada inválida")

    # d. Hashes canónicos y firmas clínicas por recurso descifrado.
    clave_clinica = _resolver_clave_clinica(
        clave_publica_profesional, jwks_doc, paquete, key_id
    )
    try:
        verificacion = pv.verificar_paquete(
            paquete, clave_clinica, hashes_firmados=hashes_firmados
        )
    except Exception as exc:
        _invalidar("verificación del paquete descifrado falló: " + str(exc))

    # e. Extracto opcional del registro.
    resumen_extracto = None
    if extracto_registro is not None:
        try:
            resumen_extracto = _verificar_extracto_registro(
                extracto_registro, jwks_doc, ledger_type
            )
        except VerificacionInvalida as exc:
            _invalidar("extracto del registro inválido: " + str(exc))

    return {
        "veredicto": VEREDICTO_VALIDO,
        "codigo": CODIGO_VALIDO,
        "motivo": "verificación completa",
        "manifiesto": manifiesto,
        "verificacion": verificacion,
        "extracto_registro": resumen_extracto,
    }


def verificar_enlace_externo(
    enlace,
    jwks,
    proveedor,
    *,
    passcode=None,
    extracto_registro=None,
    ahora=None,
    clave_publica_profesional=None,
    ledger_type=None,
) -> dict:
    """Verifica externamente un enlace shlink:/ y devuelve un veredicto determinista.

    Parámetros:
    - enlace: cadena shlink:/ con la llave efímera en el fragmento.
    - jwks: documento jwks.json como diccionario, ruta o bytes.
    - proveedor: objeto con obtener_manifiesto, obtener_sobre y
      obtener_firma_plataforma; solo se leen datos públicos.
    - passcode: código de acceso opcional.
    - extracto_registro: ruta opcional a un directorio con events.jsonl y
      blocks/block-*.manifest.json mas .manifest.sig.
    - ahora: instante epoch UTC opcional para expiración determinista.
    - clave_publica_profesional: llave pública o ruta PEM opcional; si se
      omite se intenta resolver desde el mismo jwks.json.
    - ledger_type: carril esperado opcional del extracto (clinical o audit).
    """
    try:
        return _verificar_enlace_externo(
            enlace,
            jwks,
            proveedor,
            passcode=passcode,
            extracto_registro=extracto_registro,
            ahora=ahora,
            clave_publica_profesional=clave_publica_profesional,
            ledger_type=ledger_type,
        )
    except VerificacionInvalida as exc:
        return _invalido(str(exc))
    except Exception as exc:
        return _invalido("error de verificación: " + str(exc))


verificar_enlace = verificar_enlace_externo


class ProveedorEntregaArchivo:
    """Proveedor de entrega mínimo sobre una instantánea pública local.

    Lee únicamente manifiesto.json, sobre.json y firma.json de un directorio.
    No contiene llaves privadas ni objetos internos del servidor. La
    verificación de expiración y revocación la revalida el propio verificador.
    Si el manifiesto exige código de acceso, debe recibir un verificador de
    passcode (función que recibe el código y devuelve True solo si es válido);
    sin él, el proveedor deniega la entrega y falla en cerrado.
    """

    def __init__(self, directorio, *, verificador_passcode=None):
        if verificador_passcode is not None and not callable(verificador_passcode):
            raise TypeError("verificador_passcode debe ser una función")
        self._directorio = Path(directorio)
        self._verificador_passcode = verificador_passcode

    def _leer_json(self, nombre):
        ruta = self._directorio / nombre
        if not ruta.is_file():
            raise ValueError("falta " + nombre + " en la instantánea pública")
        try:
            return json.loads(ruta.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError("archivo inválido " + nombre) from exc

    def _passcode_autorizado(self, manifiesto, passcode) -> bool:
        if not isinstance(manifiesto, dict):
            return False
        if not manifiesto.get("passcode_required"):
            return True
        if self._verificador_passcode is None:
            return False
        if not isinstance(passcode, str) or not passcode:
            return False
        try:
            return self._verificador_passcode(passcode) is True
        except Exception:
            return False

    def obtener_manifiesto(self, enlace_id, *, passcode=None, ahora=None):
        try:
            manifiesto = self._leer_json("manifiesto.json")
        except ValueError:
            return {"entregado": False, "motivo": "denied"}
        if not self._passcode_autorizado(manifiesto, passcode):
            return {"entregado": False, "motivo": "denied"}
        return {
            "entregado": True,
            "motivo": "success",
            "passcode_verificado": bool(manifiesto.get("passcode_required")),
            "manifiesto": manifiesto,
        }

    def obtener_sobre(self, enlace_id, *, passcode=None, ahora=None):
        try:
            manifiesto = self._leer_json("manifiesto.json")
        except ValueError:
            return {"entregado": False, "motivo": "denied"}
        if not self._passcode_autorizado(manifiesto, passcode):
            return {"entregado": False, "motivo": "denied"}
        try:
            sobre = self._leer_json("sobre.json")
        except ValueError:
            return {"entregado": False, "motivo": "denied"}
        return {
            "entregado": True,
            "motivo": "success",
            "passcode_verificado": bool(manifiesto.get("passcode_required")),
            "sobre": sobre,
        }

    def obtener_firma_plataforma(self, enlace_id):
        return self._leer_json("firma.json")


def _verificador_desde_acceso(ruta_acceso):
    """Construye un verificador de passcode en tiempo constante desde acceso.json."""
    try:
        acceso = json.loads(Path(ruta_acceso).read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError("no se pudo leer --acceso-json: " + str(exc)) from exc
    if not isinstance(acceso, dict):
        raise ValueError("--acceso-json inválido")
    if acceso.get("algoritmo") != "pbkdf2_hmac_sha256":
        raise ValueError("algoritmo no soportado en --acceso-json")
    try:
        sal = bytes.fromhex(acceso["sal"])
        esperado = acceso["hash"]
        iteraciones = acceso["iteraciones"]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("campos inválidos en --acceso-json") from exc
    if (
        len(sal) != pv.LONGITUD_SAL_PASSCODE
        or not isinstance(esperado, str)
        or not PATRON_HEX64.fullmatch(esperado)
        or not _es_entero(iteraciones)
        or iteraciones < 1
    ):
        raise ValueError("parámetros PBKDF2 inválidos en --acceso-json")

    def _verificar(candidato):
        if not isinstance(candidato, str) or not candidato:
            return False
        calculado = pv._derivar_passcode(candidato, sal, iteraciones)
        return hmac.compare_digest(calculado, esperado)

    return _verificar


def _crear_parser():
    parser = argparse.ArgumentParser(
        prog="external_clinic_verifier",
        description="Verificador externo del Protocolo NutriPlace v1.0",
    )
    parser.add_argument("enlace", nargs="?", help="enlace shlink:/ con llave en #")
    parser.add_argument(
        "--enlace", dest="enlace_opcional", help="enlace shlink:/ alternativo"
    )
    parser.add_argument("--jwks", required=True, help="ruta al documento jwks.json")
    parser.add_argument(
        "--proveedor-archivo",
        help="directorio con manifiesto.json, sobre.json y firma.json públicos",
    )
    parser.add_argument(
        "--passcode",
        default=None,
        help=(
            "código de acceso opcional; en verificación offline sobre instantánea local "
            "(--proveedor-archivo) exige --acceso-json (fail-closed)"
        ),
    )
    parser.add_argument(
        "--acceso-json",
        dest="acceso_json",
        default=None,
        help=(
            "ruta a acceso.json (hash PBKDF2); obligatorio (fail-closed) cuando se usa "
            "--passcode en verificación offline con --proveedor-archivo"
        ),
    )
    parser.add_argument(
        "--extracto-registro", default=None, help="directorio del extracto del registro"
    )
    parser.add_argument(
        "--clave-publica-profesional",
        default=None,
        help="ruta PEM opcional de la llave pública del profesional",
    )
    parser.add_argument(
        "--ahora", type=int, default=None, help="instante epoch UTC opcional"
    )
    parser.add_argument(
        "--tipo-registro",
        dest="tipo_registro",
        choices=TIPOS_REGISTRO,
        default=None,
        help="carril esperado del extracto del registro",
    )
    return parser


def main(argv=None, proveedor=None, verificador_passcode=None) -> int:
    """Punto de entrada de línea de comandos; devuelve 0 o 1."""
    parser = _crear_parser()
    args = parser.parse_args(argv)
    enlace = args.enlace or args.enlace_opcional
    if not enlace:
        print(VEREDICTO_INVALIDO + ": falta el enlace shlink:/")
        return CODIGO_INVALIDO
    if proveedor is None:
        if not args.proveedor_archivo:
            print(VEREDICTO_INVALIDO + ": falta el proveedor de entrega")
            return CODIGO_INVALIDO
        if verificador_passcode is None and args.acceso_json:
            try:
                verificador_passcode = _verificador_desde_acceso(args.acceso_json)
            except ValueError as exc:
                print(VEREDICTO_INVALIDO + ": " + str(exc))
                return CODIGO_INVALIDO
        proveedor = ProveedorEntregaArchivo(
            args.proveedor_archivo,
            verificador_passcode=verificador_passcode,
        )
    resultado = verificar_enlace_externo(
        enlace,
        args.jwks,
        proveedor,
        passcode=args.passcode,
        extracto_registro=args.extracto_registro,
        ahora=args.ahora,
        clave_publica_profesional=args.clave_publica_profesional,
        ledger_type=args.tipo_registro,
    )
    if resultado["veredicto"] == VEREDICTO_VALIDO:
        print(VEREDICTO_VALIDO)
    else:
        print(VEREDICTO_INVALIDO + ": " + resultado["motivo"])
    return resultado["codigo"]


__all__ = [
    "VEREDICTO_VALIDO",
    "VEREDICTO_INVALIDO",
    "CODIGO_VALIDO",
    "CODIGO_INVALIDO",
    "VerificacionInvalida",
    "ProveedorEntregaArchivo",
    "verificar_enlace_externo",
    "verificar_enlace",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
