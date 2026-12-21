"""Doble registro de solo adición del Protocolo NutriPlace v1.0.

Dos carriles de eventos encadenados:
- Registro A (carril clínico): un registro por paciente; la secuencia `seq`
  es contigua desde 1 dentro de cada paciente.
- Registro B (carril de auditoría): un registro global de accesos minimizados.

Cada evento se encadena con `prev_event_hash` y `event_hash` (SHA-256 del
JSON canónico del evento sin `event_hash`; el primer `prev_event_hash` es
una cadena de 64 ceros). Los bloques agrupan rangos contiguos de eventos y se
sellan en manifiestos con los campos del esquema del Protocolo NutriPlace,
firmados por la plataforma en un archivo `.sig` separado.

Al reiniciarse tras un corte, los eventos aún sin manifiesto se recuperan como
bloque abierto y se sellan en el siguiente cierre. Los bloques ya sellados no
se reabren.
"""

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import crypto_core as cc
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PATRON_ID_PACIENTE = re.compile(r"^[0-9a-f]{64}$")
PATRON_CANONICAL_FHIR_SHA256 = re.compile(r"^[0-9a-f]{64}$")
LEDGER_TYPES = ("clinical", "audit")
PATRON_UTC = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)
PATRON_HEX64 = re.compile(r"^[0-9a-f]{64}$")
PATRON_HUELLA_PLATAFORMA = re.compile(r"^sha256:[0-9a-f]{64}$")


class EventoDuplicado(ValueError):
    """Intento de sellar en un carril una huella de origen ya registrada."""


CAMPOS_MANIFIESTO = (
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
ALG_VALORES_ESQUEMA = (
    cc.ALG_ED25519_V1,
    cc.ALG_ES256_V1,
    cc.ALG_MLDSA_FUTURE,
)


def _es_entero(valor):
    """Entero real; rechaza booleanos, que en Python son subtipo de int."""
    return isinstance(valor, int) and not isinstance(valor, bool)


def _cargar_publica(clave_publica):
    if isinstance(clave_publica, (str, bytes, bytearray, os.PathLike)):
        return cc.load_public_key(clave_publica)
    return clave_publica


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


def _validar_tipo_clave_alg(clave, alg_version, *, es_privada):
    tipo = (
        _alg_de_clave_privada(clave)
        if es_privada
        else _alg_de_clave_publica(clave)
    )
    if tipo is None:
        raise ValueError(
            "tipo de clave %s no soportado para el carril"
            % ("privada" if es_privada else "pública")
        )
    if tipo != alg_version:
        raise ValueError(
            "el tipo de clave %s (%s) no corresponde al alg_version declarado (%r)"
            % (
                "privada" if es_privada else "pública",
                tipo,
                alg_version,
            )
        )


def _validar_id_paciente(paciente_id):
    if not isinstance(paciente_id, str) or not PATRON_ID_PACIENTE.match(paciente_id):
        raise ValueError(
            "el identificador de paciente del carril clínico debe ser un hash "
            "hexadecimal de 64 caracteres en minúsculas"
        )
    return paciente_id


def _validar_evento_clinico(evento):
    """Validación estructural ligera de un evento del Registro A."""
    huella = evento.get("canonical_fhir_sha256")
    if not isinstance(huella, str) or not PATRON_CANONICAL_FHIR_SHA256.match(huella):
        raise ValueError(
            "el evento clínico requiere canonical_fhir_sha256 con 64 caracteres "
            "hexadecimales en minúsculas"
        )
    # Operación aditiva de importación histórica: no enmienda un evento previo
    # y exige motivo de cambio con la longitud mínima del esquema clínico.
    sha_origen = evento.get("source_record_sha256")
    if evento.get("operation") == "historical_import":
        if evento.get("supersedes_event_id") is not None:
            raise ValueError(
                "historical_import exige supersedes_event_id null: no sobrescribe "
                "ni enmienda un evento anterior"
            )
        motivo = evento.get("change_reason")
        if not isinstance(motivo, str) or not (10 <= len(motivo.strip()) <= 1000):
            raise ValueError(
                "historical_import exige change_reason de texto de 10 a 1000 "
                "caracteres no vacío"
            )
        if not isinstance(sha_origen, str) or not PATRON_HEX64.fullmatch(sha_origen):
            raise ValueError(
                "historical_import exige source_record_sha256 obligatorio y no nulo "
                "con 64 caracteres hexadecimales en minúsculas"
            )
    elif sha_origen is not None and (
        not isinstance(sha_origen, str) or not PATRON_HEX64.fullmatch(sha_origen)
    ):
        raise ValueError(
            "source_record_sha256 debe ser hexadecimal de 64 caracteres "
            "en minúsculas"
        )
    return evento


def _validar_manifiesto_estructura(manifiesto):
    """Valida el manifiesto contra la estructura de block-manifest.schema.json.

    Comprueba campos obligatorios, ausencia de campos extra, tipos, rangos y
    patrones sin dependencias externas. Devuelve None si es válido o un texto
    de error.
    """
    if not isinstance(manifiesto, dict):
        return "el manifiesto no es un objeto JSON"
    faltan = [campo for campo in CAMPOS_MANIFIESTO if campo not in manifiesto]
    if faltan:
        return "faltan campos obligatorios: %s" % ", ".join(faltan)
    extras = sorted(set(manifiesto) - set(CAMPOS_MANIFIESTO))
    if extras:
        return "contiene campos extra no permitidos: %s" % ", ".join(extras)

    for campo in (
        "manifest_version",
        "block_id",
        "first_seq",
        "last_seq",
        "event_count",
    ):
        valor = manifiesto[campo]
        if not _es_entero(valor) or valor < 1:
            return "%s debe ser un entero mayor o igual que 1" % campo
    if manifiesto["last_seq"] < manifiesto["first_seq"]:
        return "rango invertido o inválido: first_seq=%d, last_seq=%d" % (
            manifiesto["first_seq"],
            manifiesto["last_seq"],
        )
    esperado = manifiesto["last_seq"] - manifiesto["first_seq"] + 1
    if manifiesto["event_count"] != esperado:
        return "event_count inconsistente: %d para el rango %d-%d" % (
            manifiesto["event_count"],
            manifiesto["first_seq"],
            manifiesto["last_seq"],
        )
    if manifiesto["ledger_type"] not in LEDGER_TYPES:
        return "ledger_type inválido: %r" % (manifiesto["ledger_type"],)
    if (
        not isinstance(manifiesto["alg_version"], str)
        or manifiesto["alg_version"] not in ALG_VALORES_ESQUEMA
    ):
        return "alg_version inválido: %r" % (manifiesto["alg_version"],)
    if (
        not isinstance(manifiesto["closed_at"], str)
        or not PATRON_UTC.fullmatch(manifiesto["closed_at"])
    ):
        return "closed_at debe ser un instante UTC con relleno de ceros"
    for campo in ("first_prev_event_hash", "last_event_hash", "events_sha256"):
        valor = manifiesto[campo]
        if not isinstance(valor, str) or not PATRON_HEX64.fullmatch(valor):
            return "%s debe ser hexadecimal de 64 caracteres" % campo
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
    return None


class CarrilRegistro:
    """Carril de solo adición: `events.jsonl` encadenado y bloques sellados.

    Cada instancia administra un único carril (`clinical` o `audit`). La
    secuencia `seq` es contigua desde 1 dentro del carril; para el carril
    clínico, cada paciente tiene su propio directorio y su propia secuencia.
    """

    def __init__(
        self,
        dir_carril,
        clave_privada,
        clave_publica,
        *,
        ledger_type,
        alg_version=cc.ALG_ED25519_V1,
        tamano_bloque=50,
        platform_key_id=None,
    ):
        if ledger_type not in LEDGER_TYPES:
            raise ValueError(
                "ledger_type debe ser 'clinical' o 'audit'; recibido: %r" % (ledger_type,)
            )
        cc.exigir_alg_implementado(alg_version)
        if not _es_entero(tamano_bloque) or tamano_bloque < 1:
            raise ValueError("tamano_bloque debe ser un entero mayor o igual que 1")
        pub = _cargar_publica(clave_publica)
        _validar_tipo_clave_alg(clave_privada, alg_version, es_privada=True)
        _validar_tipo_clave_alg(pub, alg_version, es_privada=False)
        self.dir = Path(dir_carril)
        (self.dir / "blocks").mkdir(parents=True, exist_ok=True)
        self.events_path = self.dir / "events.jsonl"
        self.ledger_type = ledger_type
        self.alg_version = alg_version
        self.tamano_bloque = tamano_bloque
        self._priv = clave_privada
        self._pub = pub
        self._fingerprint = cc.fingerprint(self._pub)
        if platform_key_id is None:
            platform_key_id = self._fingerprint
        if not isinstance(platform_key_id, str) or not platform_key_id:
            raise ValueError("platform_key_id debe ser texto no vacío")
        self.platform_key_id = platform_key_id

        self._last_hash = cc.GENESIS_HASH
        self._last_seq = 0
        self._block_id = 0
        self._last_manifest_sha = None
        self._bloque_eventos = []
        self._bloque_lineas = []
        # Huellas de origen ya selladas en este carril: viven junto al
        # registro y se reconstruyen desde events.jsonl al reiniciar.
        self._source_records = {}
        self._recuperar()

    # ------------------------------------------------------------------
    # Recuperación tras corte o reinicio
    # ------------------------------------------------------------------

    def _recuperar(self):
        if not self.events_path.exists():
            self.events_path.write_bytes(b"")
            return
        lineas_crudas = self.events_path.read_bytes().split(b"\n")
        if lineas_crudas and lineas_crudas[-1] == b"":
            lineas_crudas = lineas_crudas[:-1]
        eventos_previos = []
        for numero, ln in enumerate(lineas_crudas, start=1):
            if not ln.strip():
                continue
            try:
                ev = json.loads(ln.decode("utf-8"))
            except Exception as exc:
                raise ValueError(
                    "events.jsonl inválido al recuperar el carril (línea %d): %s"
                    % (numero, exc)
                ) from exc
            if not isinstance(ev, dict):
                raise ValueError(
                    "events.jsonl inválido al recuperar el carril (línea %d): "
                    "no es un objeto JSON" % numero
                )
            eventos_previos.append((ln + b"\n", ev))
        for _, ev in eventos_previos:
            sha_origen = ev.get("source_record_sha256")
            if isinstance(sha_origen, str) and PATRON_HEX64.fullmatch(sha_origen):
                self._source_records.setdefault(
                    sha_origen,
                    {
                        "event_id": ev.get("event_id"),
                        "seq": ev.get("seq"),
                        "event_hash": ev.get("event_hash"),
                    },
                )
        if eventos_previos:
            ultimo = eventos_previos[-1][1]
            self._last_hash = ultimo["event_hash"]
            self._last_seq = ultimo["seq"]

        bloques = sorted((self.dir / "blocks").glob("block-*.manifest.json"))
        cubiertos = 0
        if bloques:
            ultimo_bloque = bloques[-1]
            self._last_manifest_sha = cc.sha256_hex(ultimo_bloque.read_bytes())
            self._block_id = _id_de_bloque(ultimo_bloque.name)
            try:
                manifiesto = json.loads(ultimo_bloque.read_bytes().decode("utf-8"))
            except Exception as exc:
                raise ValueError(
                    "manifiesto de bloque inválido al recuperar el carril: %s" % exc
                ) from exc
            cubiertos = int(manifiesto.get("last_seq", 0))

        # Eventos aún sin manifiesto vuelven a ser bloque abierto.
        for ln, ev in eventos_previos:
            sq = ev.get("seq")
            if _es_entero(sq) and sq > cubiertos:
                self._bloque_eventos.append(ev)
                self._bloque_lineas.append(ln)
        if len(self._bloque_eventos) >= self.tamano_bloque:
            self.cerrar_bloque()

    # ------------------------------------------------------------------
    # Escritura de solo adición
    # ------------------------------------------------------------------

    def buscar_source_record_sha256(self, sha):
        """Devuelve el evento sellado con esa huella de origen, o None."""
        if not isinstance(sha, str) or not PATRON_HEX64.fullmatch(sha):
            return None
        return self._source_records.get(sha)

    def append(self, evento):
        """Añade un evento al carril y devuelve la copia encadenada escrita."""
        if not isinstance(evento, dict):
            raise TypeError("el evento debe ser un diccionario")
        ev = dict(evento)
        if self.ledger_type == "clinical":
            _validar_evento_clinico(ev)
        sha_origen = ev.get("source_record_sha256")
        if sha_origen is not None:
            if not isinstance(sha_origen, str) or not PATRON_HEX64.fullmatch(sha_origen):
                raise ValueError(
                    "source_record_sha256 debe ser hexadecimal de 64 caracteres "
                    "en minúsculas"
                )
            if sha_origen in self._source_records:
                raise EventoDuplicado(
                    "source_record_sha256 duplicado en el carril: ya existe un "
                    "evento sellado con la huella %s" % sha_origen
                )
        ev.pop("event_hash", None)

        alg = ev.get("alg_version", self.alg_version)
        cc.exigir_alg_implementado(alg)
        if alg != self.alg_version:
            raise ValueError(
                "el alg_version del evento (%r) no coincide con el del carril (%r)"
                % (alg, self.alg_version)
            )
        ev["alg_version"] = alg

        event_id = ev.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("event_id debe ser texto no vacío")
        timestamp = ev.get("timestamp_utc")
        if not isinstance(timestamp, str):
            raise ValueError("timestamp_utc debe ser texto ISO 8601 UTC")
        cc.parse_utc(timestamp)

        ev["seq"] = self._last_seq + 1
        ev["prev_event_hash"] = self._last_hash
        ev["event_hash"] = cc.sha256_hex(cc.canonical_json(ev))
        linea = cc.canonical_json(ev) + b"\n"
        with open(self.events_path, "ab") as fh:
            fh.write(linea)
            fh.flush()
            os.fsync(fh.fileno())

        self._last_hash = ev["event_hash"]
        self._last_seq = ev["seq"]
        if sha_origen is not None:
            self._source_records[sha_origen] = {
                "event_id": ev["event_id"],
                "seq": ev["seq"],
                "event_hash": ev["event_hash"],
            }
        self._bloque_eventos.append(ev)
        self._bloque_lineas.append(linea)
        if len(self._bloque_eventos) >= self.tamano_bloque:
            self.cerrar_bloque()
        return ev

    def cerrar_bloque(self):
        """Sella el bloque abierto en un manifiesto firmado; None si está vacío."""
        if not self._bloque_eventos:
            return None
        self._block_id += 1
        eventos = self._bloque_eventos
        exactos = b"".join(self._bloque_lineas)
        manifiesto = {
            "manifest_version": 1,
            "ledger_type": self.ledger_type,
            "block_id": self._block_id,
            "alg_version": self.alg_version,
            "closed_at": cc.utc_now_iso(),
            "first_seq": eventos[0]["seq"],
            "last_seq": eventos[-1]["seq"],
            "event_count": len(eventos),
            "first_prev_event_hash": eventos[0]["prev_event_hash"],
            "last_event_hash": eventos[-1]["event_hash"],
            "events_sha256": cc.sha256_hex(exactos),
            "prev_manifest_sha256": self._last_manifest_sha,
            "platform_key_id": self.platform_key_id,
            "platform_key_fingerprint": self._fingerprint,
        }
        bytes_manifiesto = cc.canonical_json(manifiesto) + b"\n"
        firma = cc.sign(self._priv, bytes_manifiesto)
        base = "block-%04d.manifest" % self._block_id
        (self.dir / "blocks" / (base + ".json")).write_bytes(bytes_manifiesto)
        (self.dir / "blocks" / (base + ".sig")).write_bytes(firma)
        self._last_manifest_sha = cc.sha256_hex(bytes_manifiesto)
        self._bloque_eventos = []
        self._bloque_lineas = []
        return manifiesto

    def cerrar(self):
        """Cierra el bloque abierto, si existe."""
        return self.cerrar_bloque()


def _id_de_bloque(nombre_archivo):
    try:
        return int(nombre_archivo.split("-")[1].split(".")[0])
    except (IndexError, ValueError) as exc:
        raise ValueError(
            "nombre de manifiesto de bloque inválido: %r" % (nombre_archivo,)
        ) from exc


class RegistroDual:
    """Doble registro del Protocolo NutriPlace: carril clínico y carril de auditoría."""

    def __init__(
        self,
        dir_base,
        clave_privada,
        clave_publica,
        *,
        platform_key_id=None,
        alg_version=cc.ALG_ED25519_V1,
        tamano_bloque=50,
    ):
        self.dir = Path(dir_base)
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "clinical").mkdir(parents=True, exist_ok=True)
        self._priv = clave_privada
        self._pub = _cargar_publica(clave_publica)
        self._alg_version = alg_version
        self._tamano_bloque = tamano_bloque
        self._platform_key_id = platform_key_id or cc.fingerprint(self._pub)
        self.auditoria = CarrilRegistro(
            self.dir / "audit",
            self._priv,
            self._pub,
            ledger_type="audit",
            alg_version=self._alg_version,
            tamano_bloque=self._tamano_bloque,
            platform_key_id=self._platform_key_id,
        )
        self._clinicos = {}
        for sub in sorted((self.dir / "clinical").iterdir()):
            if sub.is_dir():
                paciente_id = _validar_id_paciente(sub.name)
                self._clinicos[paciente_id] = self._crear_carril_clinico(paciente_id)

    def _crear_carril_clinico(self, paciente_id):
        return CarrilRegistro(
            self.dir / "clinical" / paciente_id,
            self._priv,
            self._pub,
            ledger_type="clinical",
            alg_version=self._alg_version,
            tamano_bloque=self._tamano_bloque,
            platform_key_id=self._platform_key_id,
        )

    def carril_clinico(self, paciente_id):
        _validar_id_paciente(paciente_id)
        if paciente_id not in self._clinicos:
            self._clinicos[paciente_id] = self._crear_carril_clinico(paciente_id)
        return self._clinicos[paciente_id]

    def agregar_clinico(self, paciente_id, evento):
        """Añade un evento al Registro A del paciente indicado."""
        _validar_id_paciente(paciente_id)
        if not isinstance(evento, dict):
            raise TypeError("el evento debe ser un diccionario")
        if evento.get("patient_pseudonym_hash") != paciente_id:
            raise ValueError(
                "patient_pseudonym_hash del evento no coincide con el paciente del carril"
            )
        return self.carril_clinico(paciente_id).append(evento)

    def agregar_auditoria(self, evento):
        """Añade un evento al Registro B global de auditoría."""
        return self.auditoria.append(evento)

    def cerrar_clinico(self, paciente_id):
        _validar_id_paciente(paciente_id)
        carril = self._clinicos.get(paciente_id)
        if carril is None:
            return None
        return carril.cerrar()

    def cerrar(self):
        """Cierra los bloques abiertos del carril de auditoría y de cada paciente."""
        resultado = {"audit": self.auditoria.cerrar(), "clinical": {}}
        for paciente_id in sorted(self._clinicos):
            resultado["clinical"][paciente_id] = self._clinicos[paciente_id].cerrar()
        return resultado


# ----------------------------------------------------------------------
# Verificación
# ----------------------------------------------------------------------


def verificar_carril(dir_carril, clave_publica, ledger_type=None):
    """Verifica íntegramente un carril y devuelve `(ok, mensaje)`.

    Comprueba, fallando al primer indicio: secuencia contigua y cadena de
    hashes; `alg_version` implementado; firmas de los manifiestos;
    `prev_manifest_sha256`; `first_seq`/`last_seq`/`event_count` (sin
    booleanos ni rangos invertidos); `events_sha256`; coherencia del
    `alg_version` de cada evento con su bloque; y que no queden eventos sin
    bloque cerrado.
    """
    d = Path(dir_carril)
    events_path = d / "events.jsonl"
    if not events_path.is_file():
        return (False, "no existe events.jsonl en el carril")
    if ledger_type is not None and ledger_type not in LEDGER_TYPES:
        return (False, "ledger_type esperado inválido: %r" % (ledger_type,))
    try:
        pub = _cargar_publica(clave_publica)
        fingerprint = cc.fingerprint(pub)
    except Exception as exc:
        return (False, "clave pública de plataforma inválida: %s" % exc)
    tipo_clave_plataforma = _alg_de_clave_publica(pub)
    if tipo_clave_plataforma is None:
        return (False, "tipo de clave pública de plataforma no soportado")

    lineas = events_path.read_bytes().split(b"\n")
    if lineas and lineas[-1] == b"":
        lineas = lineas[:-1]
    if not lineas:
        return (False, "events.jsonl está vacío")

    eventos = []
    prev_hash = cc.GENESIS_HASH
    prev_seq = 0
    source_records_vistos = set()
    event_ids_vistos = set()
    for idx, ln in enumerate(lineas):
        try:
            ev = json.loads(ln.decode("utf-8"))
        except Exception as exc:
            return (False, "línea %d no es JSON válido: %s" % (idx + 1, exc))
        if not isinstance(ev, dict):
            return (False, "línea %d no es un objeto JSON" % (idx + 1))
        alg = ev.get("alg_version")
        try:
            cc.exigir_alg_implementado(alg)
        except cc.AlgoritmoNoImplementado as exc:
            return (False, "evento línea %d: %s" % (idx + 1, exc))
        event_id = ev.get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            return (
                False,
                "event_id ausente o inválido en línea %d" % (idx + 1),
            )
        if event_id in event_ids_vistos:
            return (
                False,
                "event_id duplicado en línea %d: %s" % (idx + 1, event_id),
            )
        event_ids_vistos.add(event_id)
        ts = ev.get("timestamp_utc")
        if not isinstance(ts, str):
            return (
                False,
                "timestamp_utc ausente o inválido en línea %d" % (idx + 1),
            )
        try:
            cc.parse_utc(ts)
        except ValueError:
            return (
                False,
                "timestamp_utc inválido en línea %d" % (idx + 1),
            )
        sq = ev.get("seq")
        if not _es_entero(sq) or sq != prev_seq + 1:
            return (
                False,
                "seq no contiguo en línea %d: se esperaba %d y llegó %r"
                % (idx + 1, prev_seq + 1, sq),
            )
        prev_ev_hash = ev.get("prev_event_hash")
        if not isinstance(prev_ev_hash, str) or not PATRON_HEX64.fullmatch(prev_ev_hash):
            return (
                False,
                "prev_event_hash inválido en línea %d" % (idx + 1),
            )
        if prev_ev_hash != prev_hash:
            return (False, "cadena rota en seq %d: prev_event_hash no coincide" % sq)
        hash_declarado = ev.get("event_hash")
        if not isinstance(hash_declarado, str) or not PATRON_HEX64.fullmatch(hash_declarado):
            return (
                False,
                "event_hash ausente o inválido en seq %d" % sq,
            )
        ev_sin_hash = dict(ev)
        ev_sin_hash.pop("event_hash", None)
        if cc.sha256_hex(cc.canonical_json(ev_sin_hash)) != hash_declarado:
            return (
                False,
                "event_hash no coincide en seq %d (contenido alterado)" % sq,
            )
        if ledger_type == "clinical":
            huella_fhir = ev.get("canonical_fhir_sha256")
            if not isinstance(huella_fhir, str) or not PATRON_CANONICAL_FHIR_SHA256.fullmatch(huella_fhir):
                return (
                    False,
                    "canonical_fhir_sha256 ausente o inválido en línea %d" % (idx + 1),
                )
        sha_origen = ev.get("source_record_sha256")
        if sha_origen is not None:
            if not isinstance(sha_origen, str) or not PATRON_HEX64.fullmatch(sha_origen):
                return (
                    False,
                    "source_record_sha256 inválido en línea %d" % (idx + 1),
                )
            if sha_origen in source_records_vistos:
                return (
                    False,
                    "source_record_sha256 duplicado en línea %d" % (idx + 1),
                )
            source_records_vistos.add(sha_origen)
        prev_hash = hash_declarado
        prev_seq = sq
        eventos.append(ev)

    blocks_dir = d / "blocks"
    bloques = (
        sorted(blocks_dir.glob("block-*.manifest.json"))
        if blocks_dir.is_dir()
        else []
    )
    if not bloques:
        return (False, "no hay manifiestos de bloque")
    prev_manifest_sha = None
    cubiertos = 0
    for indice, b in enumerate(bloques, start=1):
        bytes_manifiesto = b.read_bytes()
        sig_path = b.with_name(b.name.replace(".manifest.json", ".manifest.sig"))
        if not sig_path.is_file():
            return (False, "falta firma para %s" % b.name)
        try:
            manifiesto = json.loads(bytes_manifiesto.decode("utf-8"))
        except Exception as exc:
            return (False, "manifiesto inválido %s: %s" % (b.name, exc))
        if not isinstance(manifiesto, dict):
            return (False, "manifiesto inválido %s: no es objeto JSON" % b.name)

        alg_bloque = manifiesto.get("alg_version")
        try:
            cc.exigir_alg_implementado(alg_bloque)
        except cc.AlgoritmoNoImplementado as exc:
            return (False, "manifiesto %s: %s" % (b.name, exc))
        if tipo_clave_plataforma != alg_bloque:
            return (
                False,
                "el tipo de clave pública (%s) no corresponde al alg_version "
                "declarado en el manifiesto %s (%r)"
                % (tipo_clave_plataforma, b.name, alg_bloque),
            )

        if manifiesto.get("platform_key_fingerprint") != fingerprint:
            return (
                False,
                "platform_key_fingerprint no coincide con la clave pública en %s"
                % b.name,
            )
        platform_key_id = manifiesto.get("platform_key_id")
        if not isinstance(platform_key_id, str) or not platform_key_id:
            return (False, "platform_key_id ausente o inválido en %s" % b.name)

        try:
            firma_valida = cc.verify(pub, sig_path.read_bytes(), bytes_manifiesto)
        except Exception as exc:
            return (False, "no se pudo verificar la firma de %s: %s" % (b.name, exc))
        if not firma_valida:
            return (False, "firma inválida en %s" % b.name)

        tipo_manifiesto = manifiesto.get("ledger_type")
        if tipo_manifiesto not in LEDGER_TYPES:
            return (
                False,
                "ledger_type inválido en %s: %r" % (b.name, tipo_manifiesto),
            )
        if ledger_type is not None and tipo_manifiesto != ledger_type:
            return (
                False,
                "ledger_type del manifiesto no coincide con el carril en %s" % b.name,
            )
        version_manifiesto = manifiesto.get("manifest_version")
        if not _es_entero(version_manifiesto) or version_manifiesto < 1:
            return (False, "manifest_version inválido en %s" % b.name)
        block_id = manifiesto.get("block_id")
        if not _es_entero(block_id) or block_id != indice:
            return (
                False,
                "block_id no contiguo en %s: se esperaba %d y llegó %r"
                % (b.name, indice, block_id),
            )

        if manifiesto.get("prev_manifest_sha256") != prev_manifest_sha:
            return (
                False,
                "cadena de manifiestos rota en %s: prev_manifest_sha256 no coincide"
                % b.name,
            )

        first_seq = manifiesto.get("first_seq")
        last_seq = manifiesto.get("last_seq")
        if not _es_entero(first_seq) or not _es_entero(last_seq):
            return (
                False,
                "first_seq/last_seq inválidos en %s: first_seq=%r, last_seq=%r"
                % (b.name, first_seq, last_seq),
            )
        if first_seq < 1 or last_seq < first_seq:
            return (
                False,
                "rango invertido o inválido en %s: first_seq=%d, last_seq=%d"
                % (b.name, first_seq, last_seq),
            )
        if first_seq != cubiertos + 1:
            return (
                False,
                "first_seq no contiguo en %s: se esperaba %d y llegó %d"
                % (b.name, cubiertos + 1, first_seq),
            )
        event_count = manifiesto.get("event_count")
        if not _es_entero(event_count) or event_count != last_seq - first_seq + 1:
            return (
                False,
                "event_count inconsistente en %s: %r para el rango %d-%d"
                % (b.name, event_count, first_seq, last_seq),
            )
        if last_seq > len(eventos):
            return (
                False,
                "el bloque %s referencia eventos inexistentes (last_seq=%d, eventos=%d)"
                % (b.name, last_seq, len(eventos)),
            )

        for ev in eventos[first_seq - 1:last_seq]:
            if ev.get("alg_version") != alg_bloque:
                return (
                    False,
                    "el alg_version del evento seq %s no coincide con la del bloque %s"
                    % (ev.get("seq"), b.name),
                )

        exactos = b"".join(ln + b"\n" for ln in lineas[first_seq - 1:last_seq])
        if cc.sha256_hex(exactos) != manifiesto.get("events_sha256"):
            return (
                False,
                "events_sha256 no coincide en %s (bloque alterado)" % b.name,
            )
        if eventos[first_seq - 1].get("prev_event_hash") != manifiesto.get(
            "first_prev_event_hash"
        ):
            return (False, "first_prev_event_hash no coincide en %s" % b.name)
        if eventos[last_seq - 1].get("event_hash") != manifiesto.get(
            "last_event_hash"
        ):
            return (False, "last_event_hash no coincide en %s" % b.name)

        error_estructura = _validar_manifiesto_estructura(manifiesto)
        if error_estructura is not None:
            return (
                False,
                "manifiesto %s no cumple el esquema: %s" % (b.name, error_estructura),
            )

        prev_manifest_sha = cc.sha256_hex(bytes_manifiesto)
        cubiertos = last_seq

    if cubiertos != len(eventos):
        return (
            False,
            "hay %d eventos sin bloque cerrado (cubiertos %d)"
            % (len(eventos) - cubiertos, cubiertos),
        )
    return (
        True,
        "carril válido: %d eventos en %d bloques" % (len(eventos), len(bloques)),
    )


def verificar_registro(dir_base, clave_publica):
    """Verifica el carril de auditoría y todos los carriles clínicos del registro."""
    d = Path(dir_base)
    ok, mensaje = verificar_carril(d / "audit", clave_publica, "audit")
    if not ok:
        return (False, "carril de auditoría: %s" % mensaje)
    clinica = d / "clinical"
    pacientes = 0
    if clinica.is_dir():
        for sub in sorted(p for p in clinica.iterdir() if p.is_dir()):
            ok, mensaje = verificar_carril(sub, clave_publica, "clinical")
            if not ok:
                return (False, "carril clínico %s: %s" % (sub.name, mensaje))
            pacientes += 1
    return (
        True,
        "doble registro válido: carril de auditoría y %d carril(es) clínico(s)"
        % pacientes,
    )
