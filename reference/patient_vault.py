"""Bóveda del paciente y enlaces SMART Health Links del Protocolo NutriPlace v1.0.

Implementa la portabilidad bajo llave del paciente (secciones 7.3, 8, 9 y 10 de
la especificación):

- Bóveda local del paciente: DEK AES-256-GCM, almacén cifrado por recurso y
  recuperación con custodia dividida Shamir 2 de 3.
- Emisión de enlaces del lado del paciente (zero-knowledge): la bóveda
  descifra localmente, filtra el Bundle IPS por alcance, genera una llave
  efímera AES-256-GCM y entrega al servidor solo el sobre cifrado y los
  metadatos del manifiesto. La llave efímera viaja únicamente en el fragmento
  del enlace shlink:/ y nunca se persiste ni se envía al servidor.
- Servidor simulado local (sin red): publica el manifiesto, adjunta la firma
  de plataforma es256-sha256-v1 sobre {manifiesto, payload_sha256,
  canonical_fhir_sha256[]}, guarda el código de acceso solo como hash con sal y
  emite automáticamente el evento de auditoría en el Registro B.
- Modo break-glass: extracto mínimo de emergencia (alergias graves, medicación
  activa y condiciones críticas) con canal break_glass y propósito emergency.
- Revocación inmediata: tras revocar, el servidor deja de entregar el
  manifiesto y el sobre y registra el intento como revoked.

Sin red, sin datos reales y sin dependencias distintas de cryptography>=42.
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import crypto_core as cc
import fhir_nutrition_builder as fnb
from cryptography.hazmat.primitives.asymmetric import ec

# ---------------------------------------------------------------------------
# Constantes del Protocolo NutriPlace v1.0
# ---------------------------------------------------------------------------

PROTOCOLO = "Protocolo NutriPlace v1.0"
JWKS_ISSUER_URL = "https://nutriplace.io/.well-known/jwks.json"
ISSUER_PLATAFORMA = "https://nutriplace.io"
URL_BASE_ENLACE = "https://nutriplace.io/shl/"
MARCADOR_SIMULACION = "SIMULACION-LOCAL.txt"
TEXTO_MARCADOR_SIMULACION = (
    "Servidor simulado local del Protocolo NutriPlace. Sin red y sin datos reales.\n"
)

EXT_CANONICAL_FHIR_SHA256 = fnb.EXT_CANONICAL_FHIR_SHA256
EXT_VISTA_BOVEDA_PACIENTE = "urn:nutriplace:protocol:v1:vista-boveda-paciente"
ALG_FIRMA_PLATAFORMA = cc.ALG_ES256_V1
ITERACIONES_PASSCODE = 200_000
LONGITUD_SAL_PASSCODE = 16

CAMPOS_MANIFIESTO = (
    "url",
    "exp",
    "flag",
    "label",
    "scope",
    "revoked",
    "passcode_required",
    "jwks_issuer_url",
)

CAMPOS_EVENTO_AUDITORIA = (
    "seq",
    "event_id",
    "timestamp_utc",
    "actor_hash",
    "actor_role",
    "institution_id",
    "patient_hash_salted",
    "consent_hash",
    "purpose_of_use",
    "access_channel",
    "scope_accessed",
    "outcome",
    "prev_event_hash",
    "event_hash",
    "alg_version",
)

TIPOS_ESTRUCTURA = ("Composition", "Patient", "Practitioner")

# Cada tipo de recurso clínico pertenece a uno o más alcances de sección IPS.
ALCANCES_POR_TIPO = {
    "Observation": ("nutrition",),
    "NutritionOrder": ("nutrition",),
    "NutritionProduct": ("nutrition",),
    "CarePlan": ("nutrition",),
    "Procedure": ("nutrition",),
    "DiagnosticReport": ("laboratory",),
    "Encounter": ("general_medicine",),
    "AllergyIntolerance": ("allergies",),
    "Condition": ("conditions",),
    "MedicationStatement": ("medications",),
    "Consent": ("consents",),
}

ALCANCES_VALIDOS = (
    "full_ips",
    "nutrition",
    "laboratory",
    "general_medicine",
    "allergies",
    "conditions",
    "medications",
    "consents",
)
ALCANCE_EMERGENCIA = "break_glass"

PATRON_ALCANCE = re.compile(r"^[a-z][a-z0-9_]*$")
PATRON_URL = re.compile(r"^https://[^\s]+$")
PATRON_FLAG = re.compile(r"^[A-Z]*$")
PATRON_HEX64 = re.compile(r"^[0-9a-f]{64}$")
PATRON_ID_ENLACE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

ACTOR_RECEPTOR = "centro-receptor-simulado"
INSTITUCION_RECEPTOR = "institucion-receptora-simulada"
PROPOSITO_PORTABILIDAD = "portability"
PROPOSITO_EMERGENCIA = "emergency"


# ---------------------------------------------------------------------------
# 1. Utilidades internas de serialización, base64url y validación
# ---------------------------------------------------------------------------


def _escribir_json(ruta, objeto) -> None:
    Path(ruta).write_bytes(cc.canonical_json(objeto))


def _leer_json(ruta):
    return json.loads(Path(ruta).read_text(encoding="utf-8"))


def _b64url_encode(datos: bytes) -> str:
    return base64.urlsafe_b64encode(bytes(datos)).rstrip(b"=").decode("ascii")


def _b64url_decode(texto) -> bytes:
    if not isinstance(texto, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", texto):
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


def _referencia_recurso(recurso) -> str:
    tipo = recurso.get("resourceType") if isinstance(recurso, dict) else None
    rid = recurso.get("id") if isinstance(recurso, dict) else None
    if not isinstance(tipo, str) or not tipo:
        raise ValueError("el recurso FHIR carece de resourceType")
    if not isinstance(rid, str) or not rid:
        raise ValueError("el recurso FHIR carece de id")
    return tipo + "/" + rid


def _full_url_recurso(recurso: dict) -> str:
    semilla = (
        "urn:nutriplace:protocolo:v1:recurso/"
        + recurso["resourceType"]
        + "/"
        + recurso["id"]
    )
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, semilla))


def _aad_registro(paciente_id: str, referencia: str, huella: str) -> bytes:
    return cc.canonical_json(
        {
            "v": 1,
            "paciente": paciente_id,
            "referencia": referencia,
            "canonical_fhir_sha256": huella,
        }
    )


def _aad_enlace(metadatos) -> bytes:
    """Datos autenticados adicionales del sobre del enlace.

    Solo dependen de campos públicos del manifiesto, de modo que el receptor
    los reconstruye sin conocer secretos adicionales.
    """
    return cc.canonical_json(
        {
            "v": 1,
            "url": metadatos["url"],
            "exp": metadatos["exp"],
            "flag": metadatos["flag"],
            "scope": list(metadatos["scope"]),
        }
    )


def validar_manifiesto(manifiesto) -> None:
    """Valida el manifiesto del enlace según el esquema del Protocolo NutriPlace."""
    if not isinstance(manifiesto, dict):
        raise ValueError("el manifiesto debe ser un objeto JSON")
    if set(manifiesto.keys()) != set(CAMPOS_MANIFIESTO):
        raise ValueError(
            "el manifiesto debe tener exactamente los campos: "
            + ", ".join(CAMPOS_MANIFIESTO)
        )
    url = manifiesto["url"]
    if (
        not isinstance(url, str)
        or not (9 <= len(url) <= 500)
        or not PATRON_URL.fullmatch(url)
    ):
        raise ValueError("url del manifiesto inválida")
    exp = manifiesto["exp"]
    if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0:
        raise ValueError("exp del manifiesto debe ser un entero mayor o igual que 0")
    flag = manifiesto["flag"]
    if not isinstance(flag, str) or len(flag) > 8 or not PATRON_FLAG.fullmatch(flag):
        raise ValueError("flag del manifiesto inválido")
    label = manifiesto["label"]
    if not isinstance(label, str) or not (1 <= len(label) <= 200):
        raise ValueError("label del manifiesto debe tener de 1 a 200 caracteres")
    scope = manifiesto["scope"]
    if not isinstance(scope, list) or not (1 <= len(scope) <= 40):
        raise ValueError("scope del manifiesto debe ser una lista de 1 a 40 elementos")
    if len(set(scope)) != len(scope):
        raise ValueError("scope del manifiesto no admite duplicados")
    for item in scope:
        if (
            not isinstance(item, str)
            or not (2 <= len(item) <= 40)
            or not PATRON_ALCANCE.fullmatch(item)
        ):
            raise ValueError("elemento de scope inválido: " + repr(item))
    for campo in ("revoked", "passcode_required"):
        if not isinstance(manifiesto[campo], bool):
            raise ValueError(campo + " del manifiesto debe ser booleano")
    if manifiesto["jwks_issuer_url"] != JWKS_ISSUER_URL:
        raise ValueError(
            "jwks_issuer_url del manifiesto debe ser " + JWKS_ISSUER_URL
        )


def _validar_alcances(alcances) -> list:
    if not isinstance(alcances, (list, tuple)) or not alcances:
        raise ValueError("alcances debe ser una lista no vacía")
    if len(alcances) > 40:
        raise ValueError("alcances admite como máximo 40 elementos")
    vistos = []
    for alcance in alcances:
        if (
            not isinstance(alcance, str)
            or not (2 <= len(alcance) <= 40)
            or not PATRON_ALCANCE.fullmatch(alcance)
        ):
            raise ValueError("alcance inválido: " + repr(alcance))
        if alcance not in ALCANCES_VALIDOS:
            raise ValueError("alcance desconocido: " + repr(alcance))
        if alcance in vistos:
            raise ValueError("alcance duplicado: " + repr(alcance))
        vistos.append(alcance)
    return vistos


def _validar_sobre_cifrado(sobre) -> None:
    if not isinstance(sobre, dict):
        raise ValueError("el sobre cifrado debe ser un objeto JSON")
    if sobre.get("alg") != "AES-256-GCM":
        raise ValueError("el sobre del enlace debe usar AES-256-GCM")
    for campo in ("nonce", "ciphertext", "tag"):
        valor = sobre.get(campo)
        if not isinstance(valor, str) or not valor:
            raise ValueError("el sobre cifrado requiere " + campo)


def _validar_hashes(hashes) -> list:
    if not isinstance(hashes, (list, tuple)) or not hashes:
        raise ValueError("canonical_fhir_sha256 debe ser una lista no vacía")
    salida = []
    for huella in hashes:
        if not isinstance(huella, str) or not PATRON_HEX64.fullmatch(huella):
            raise ValueError("huella canónica inválida en canonical_fhir_sha256")
        salida.append(huella)
    return salida


def _derivar_passcode(passcode: str, sal: bytes, iteraciones: int) -> str:
    """Deriva el hash del código de acceso con PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac(
        "sha256", passcode.encode("utf-8"), sal, iteraciones, dklen=32
    ).hex()


def _validar_provenance_para_recurso(provenance, referencia, huella) -> None:
    """Valida que un Provenance externo corresponda al recurso y su huella.

    La bóveda no verifica la firma criptográfica (no posee la llave pública ni
    privada del profesional); exige que el Provenance esté presente, declare
    la huella canónica correcta y contenga una firma del profesional.
    """
    if not isinstance(provenance, dict) or provenance.get("resourceType") != "Provenance":
        raise ValueError("Provenance inválido para el recurso: " + referencia)
    if not isinstance(provenance.get("id"), str) or not provenance["id"]:
        raise ValueError("el Provenance carece de id para el recurso: " + referencia)
    objetivos = provenance.get("target")
    if not isinstance(objetivos, list) or not any(
        isinstance(objetivo, dict) and objetivo.get("reference") == referencia
        for objetivo in objetivos
    ):
        raise ValueError("el Provenance no referencia al recurso: " + referencia)
    extension = next(
        (
            ext
            for ext in provenance.get("extension", []) or []
            if isinstance(ext, dict) and ext.get("url") == EXT_CANONICAL_FHIR_SHA256
        ),
        None,
    )
    if extension is None or extension.get("valueString") != huella:
        raise ValueError(
            "el Provenance no declara la huella canónica del recurso: " + referencia
        )
    firmas = provenance.get("signature")
    if not isinstance(firmas, list) or not firmas or not isinstance(firmas[0], dict):
        raise ValueError("el Provenance carece de firma del profesional: " + referencia)
    try:
        firma = base64.b64decode(firmas[0].get("data"), validate=True)
    except Exception as exc:
        raise ValueError("firma del Provenance ilegible: " + referencia) from exc
    if not firma:
        raise ValueError("firma del Provenance vacía: " + referencia)


# ---------------------------------------------------------------------------
# 2. Bóveda local del paciente
# ---------------------------------------------------------------------------


class BovedaPaciente:
    """Bóveda local del paciente con DEK AES-256-GCM y custodia Shamir 2 de 3.

    La DEK nunca se persiste en disco: vive en memoria y solo puede
    reconstruirse con dos de los tres fragmentos de recuperación. El almacén
    local guarda un sobre cifrado por recurso FHIR, junto a su Provenance
    firmado externamente por el profesional; el índice solo contiene metadatos
    estructurales (referencia, tipo, alcance y huella canónica), sin texto
    clínico. La bóveda nunca recibe ni almacena la llave privada del
    profesional ni firma como él en ninguna ruta.
    """

    def __init__(self, dir_boveda, paciente_id, *, dek=None):
        if not isinstance(paciente_id, str) or not paciente_id:
            raise ValueError("paciente_id debe ser texto no vacío")
        self.dir = Path(dir_boveda)
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "almacen").mkdir(exist_ok=True)
        self.paciente_id = paciente_id
        self._meta_path = self.dir / "boveda.json"
        self._indice_path = self.dir / "indice.json"

        if self._meta_path.exists():
            meta = _leer_json(self._meta_path)
            if meta.get("paciente") != paciente_id:
                raise ValueError("la bóveda pertenece a otro paciente")
            if dek is None:
                raise ValueError(
                    "la bóveda ya existe: se requiere la DEK recuperada para abrirla"
                )
            dek = self._validar_dek(dek)
            if not self._verificar_llave(dek):
                raise ValueError("la llave no corresponde a la bóveda")
            if self._indice_path.exists():
                self._indice = _leer_json(self._indice_path)
            else:
                self._indice = self._indice_vacio()
        else:
            dek = cc.generate_dek() if dek is None else self._validar_dek(dek)
            self._indice = self._indice_vacio()
            _escribir_json(
                self._meta_path,
                {
                    "version": 1,
                    "protocolo": PROTOCOLO,
                    "paciente": paciente_id,
                    "verificador_llave": self._verificador(dek),
                    "creado_en": cc.utc_now_iso(),
                },
            )
            _escribir_json(self._indice_path, self._indice)

        self._dek = bytes(dek)

    @staticmethod
    def _validar_dek(dek) -> bytes:
        if not isinstance(dek, (bytes, bytearray)) or len(dek) != 32:
            raise ValueError("la DEK AES-256-GCM debe tener exactamente 32 bytes")
        return bytes(dek)

    @staticmethod
    def _verificador(dek: bytes) -> str:
        return cc.sha256_hex(("verificador|" + bytes(dek).hex()).encode("utf-8"))

    @staticmethod
    def _indice_vacio() -> dict:
        return {
            "version": 1,
            "protocolo": PROTOCOLO,
            "bundle_id": None,
            "timestamp": None,
            "profesional_id": None,
            "registros": [],
        }

    def _verificar_llave(self, dek) -> bool:
        if not self._meta_path.exists():
            return False
        meta = _leer_json(self._meta_path)
        esperado = meta.get("verificador_llave")
        if not isinstance(esperado, str):
            return False
        return hmac.compare_digest(self._verificador(dek), esperado)

    @classmethod
    def abrir_con_fragmentos(cls, dir_boveda, paciente_id, fragmentos):
        """Abre una bóveda existente reconstruyendo su DEK desde fragmentos Shamir."""
        ruta_meta = Path(dir_boveda) / "boveda.json"
        if not ruta_meta.exists():
            raise ValueError("no existe una bóveda en el directorio indicado")
        meta = _leer_json(ruta_meta)
        if meta.get("paciente") != paciente_id:
            raise ValueError("la bóveda pertenece a otro paciente")
        if isinstance(fragmentos, dict):
            raise ValueError("se requieren al menos dos fragmentos de recuperación")
        try:
            lista = list(fragmentos)
        except TypeError as exc:
            raise ValueError("fragmentos de recuperación inválidos") from exc
        dek = cc.shamir_combine(lista, k=2)
        if not hmac.compare_digest(
            cls._verificador(dek), str(meta.get("verificador_llave"))
        ):
            raise ValueError("los fragmentos no reconstruyen la llave de la bóveda")
        return cls(dir_boveda, paciente_id, dek=dek)

    # -- Recuperación Shamir 2 de 3 -----------------------------------------

    def dividir_llave_recuperacion(self) -> list:
        """Divide la llave de recuperación en tres fragmentos Shamir (2 de 3)."""
        return cc.shamir_split(self._dek, k=2, n=3)

    def reconstruir_llave(self, fragmentos) -> bytes:
        """Reconstruye la DEK desde al menos dos fragmentos; con uno falla."""
        if isinstance(fragmentos, dict):
            raise ValueError("se requieren al menos dos fragmentos de recuperación")
        try:
            lista = list(fragmentos)
        except TypeError as exc:
            raise ValueError("fragmentos de recuperación inválidos") from exc
        return cc.shamir_combine(lista, k=2)

    def verificar_llave(self, llave) -> bool:
        """Comprueba con comparación en tiempo constante si la llave es la de la bóveda."""
        if not isinstance(llave, (bytes, bytearray)) or len(llave) != 32:
            return False
        return self._verificar_llave(llave)

    # -- Ingesta cifrada -----------------------------------------------------

    def guardar_bundle(self, bundle, profesional_id=None, *, fecha=None) -> dict:
        """Cifra cada recurso del Bundle IPS en el almacén local de la bóveda.

        Acepta únicamente recursos que ya ingresan con su Provenance firmado
        externamente por el profesional (por ejemplo, mediante
        fhir_nutrition_builder.construir_provenance). Si a un recurso le falta su
        Provenance, o
        el Provenance no declara la huella canónica o la firma del profesional,
        se rechaza el Bundle. La bóveda no genera ni re-firma Provenance, y
        guarda recurso y Provenance dentro del mismo sobre cifrado
        AES-256-GCM con la DEK del paciente.
        """
        if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
            raise ValueError("se esperaba un Bundle FHIR")
        entradas = bundle.get("entry")
        if not isinstance(entradas, list) or not entradas:
            raise ValueError("el Bundle debe contener al menos una entrada")

        recursos_entrada = []
        provenances_entrada = []
        for entrada in entradas:
            if not isinstance(entrada, dict) or not isinstance(
                entrada.get("resource"), dict
            ):
                raise ValueError("cada entrada del Bundle debe contener un recurso")
            recurso = entrada["resource"]
            tipo = recurso.get("resourceType")
            if not isinstance(tipo, str) or not tipo:
                raise ValueError("el recurso FHIR carece de resourceType")
            if tipo == "Provenance":
                provenances_entrada.append(recurso)
                continue
            _referencia_recurso(recurso)
            recursos_entrada.append((entrada, recurso))

        if not recursos_entrada:
            raise ValueError("el Bundle no contiene recursos clínicos que cifrar")

        if profesional_id is None:
            for _, recurso in recursos_entrada:
                if recurso["resourceType"] == "Practitioner":
                    profesional_id = recurso.get("id")
                    break
        if not isinstance(profesional_id, str) or not profesional_id:
            raise ValueError("se requiere profesional_id o un Practitioner en el Bundle")

        ts = fecha or bundle.get("timestamp") or cc.utc_now_iso()
        try:
            cc.parse_utc(ts)
        except ValueError as exc:
            raise ValueError("timestamp del Bundle inválido") from exc

        referencias_existentes = {
            registro["referencia"] for registro in self._indice["registros"]
        }
        nuevos = []
        for entrada, recurso in recursos_entrada:
            ref = _referencia_recurso(recurso)
            if ref in referencias_existentes:
                raise ValueError("el recurso ya existe en la bóveda: " + ref)
            canonical = fnb.json_canonico_recurso(recurso)
            huella = cc.sha256_hex(canonical)
            coincidentes = [
                provenance
                for provenance in provenances_entrada
                if isinstance(provenance, dict)
                and any(
                    isinstance(objetivo, dict)
                    and objetivo.get("reference") == ref
                    for objetivo in provenance.get("target", []) or []
                )
            ]
            if not coincidentes:
                raise ValueError(
                    "falta el Provenance firmado por el profesional para el recurso: "
                    + ref
                )
            if len(coincidentes) != 1:
                raise ValueError(
                    "cada recurso debe tener exactamente un Provenance firmado: " + ref
                )
            provenance = coincidentes[0]
            _validar_provenance_para_recurso(provenance, ref, huella)
            nuevos.append((entrada, recurso, ref, huella, provenance))

        base_numero = len(self._indice["registros"])
        for posicion, (entrada, recurso, ref, huella, provenance) in enumerate(nuevos):
            plano = {
                "recurso": recurso,
                "provenance": provenance,
                "canonical_fhir_sha256": huella,
            }
            sobre = cc.aes_gcm_encrypt(
                self._dek,
                cc.canonical_json(plano),
                _aad_registro(self.paciente_id, ref, huella),
            )
            archivo_rel = "almacen/registro-%04d.json" % (base_numero + posicion + 1)
            _escribir_json(self.dir / archivo_rel, sobre)
            tipo = recurso["resourceType"]
            full_url = entrada.get("fullUrl")
            if not isinstance(full_url, str) or not full_url:
                full_url = _full_url_recurso(recurso)
            registro = {
                "referencia": ref,
                "tipo": tipo,
                "id": recurso["id"],
                "full_url": full_url,
                "es_estructura": tipo in TIPOS_ESTRUCTURA,
                "alcances": list(ALCANCES_POR_TIPO.get(tipo, ())),
                "canonical_fhir_sha256": huella,
                "archivo": archivo_rel,
                "provenance_id": provenance["id"],
            }
            self._indice["registros"].append(registro)

        self._indice["bundle_id"] = bundle.get("id")
        self._indice["timestamp"] = ts
        self._indice["profesional_id"] = profesional_id
        _escribir_json(self._indice_path, self._indice)
        return {
            "guardados": len(nuevos),
            "bundle_id": bundle.get("id"),
            "timestamp": ts,
        }

    def listar_recursos(self) -> list:
        """Devuelve los metadatos estructurales del almacén, sin descifrar nada."""
        return copy.deepcopy(self._indice["registros"])

    def verificar_almacen_sin_texto_plano(self, muestras) -> bool:
        """Comprueba que ninguna muestra clínica aparece en claro en la bóveda.

        Recorre todos los archivos persistidos del directorio de la bóveda y
        lanza ValueError si encuentra alguna de las muestras en texto plano.
        """
        if not isinstance(muestras, (list, tuple, set)):
            raise ValueError("muestras debe ser una lista de textos clínicos")
        normalizadas = [
            m for m in muestras if isinstance(m, str) and len(m) >= 4
        ]
        if not normalizadas:
            raise ValueError("se requiere al menos una muestra de texto clínico")
        filtraciones = []
        for ruta in sorted(self.dir.rglob("*")):
            if not ruta.is_file():
                continue
            datos = ruta.read_bytes()
            for muestra in normalizadas:
                if muestra.encode("utf-8") in datos:
                    filtraciones.append(
                        (str(ruta.relative_to(self.dir)), muestra)
                    )
        if filtraciones:
            raise ValueError(
                "texto plano clínico detectado en el almacén de la bóveda: "
                + repr(filtraciones[:3])
            )
        return True

    def _descifrar_registro(self, registro) -> dict:
        sobre = _leer_json(self.dir / registro["archivo"])
        aad = _aad_registro(
            self.paciente_id,
            registro["referencia"],
            registro["canonical_fhir_sha256"],
        )
        plano = cc.aes_gcm_decrypt(self._dek, sobre, aad)
        datos = json.loads(plano.decode("utf-8"))
        recurso = datos.get("recurso")
        provenance = datos.get("provenance")
        if not isinstance(recurso, dict) or not isinstance(provenance, dict):
            raise ValueError("registro cifrado incompleto en la bóveda")
        huella = cc.sha256_hex(fnb.json_canonico_recurso(recurso))
        if huella != registro["canonical_fhir_sha256"]:
            raise ValueError(
                "la huella canónica del recurso no coincide con la del índice"
            )
        extension = next(
            (
                ext
                for ext in provenance.get("extension", [])
                if isinstance(ext, dict)
                and ext.get("url") == EXT_CANONICAL_FHIR_SHA256
            ),
            None,
        )
        if extension is None or extension.get("valueString") != huella:
            raise ValueError(
                "el Provenance no declara la huella canónica del recurso"
            )
        return datos

    # -- Emisión del enlace (lado del paciente) ------------------------------

    def emitir_enlace(
        self,
        servidor,
        *,
        alcances=None,
        emergencia=False,
        etiqueta="Extracto sintético del Protocolo NutriPlace",
        exp=None,
        flag="",
        passcode=None,
    ) -> dict:
        """Emite un enlace SMART Health Link sin revelar la DEK ni el contenido.

        Descifra localmente con la DEK, filtra el Bundle IPS por alcance (o
        arma el extracto mínimo de emergencia), cifra el paquete con una llave
        efímera AES-256-GCM y entrega al servidor solo el sobre cifrado y los
        metadatos del manifiesto. La llave efímera viaja únicamente en el
        fragmento del enlace shlink:/.
        """
        if not hasattr(servidor, "publicar"):
            raise TypeError("servidor debe exponer publicar(...)")
        if emergencia:
            if alcances:
                raise ValueError("en modo emergencia no se indican alcances")
            alcances_manifiesto = [ALCANCE_EMERGENCIA]
            alcances_para_paquete = None
        else:
            alcances = _validar_alcances(alcances)
            alcances_manifiesto = list(alcances)
            alcances_para_paquete = alcances

        if exp is None:
            exp = int(time.time()) + 3600
        if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0:
            raise ValueError("exp debe ser un entero epoch UTC mayor o igual que 0")
        if passcode is not None:
            if not isinstance(passcode, str) or not passcode:
                raise ValueError("passcode debe ser texto no vacío o None")

        enlace_id = str(uuid.uuid4())
        url = URL_BASE_ENLACE + enlace_id
        manifiesto = {
            "url": url,
            "exp": exp,
            "flag": flag,
            "label": etiqueta,
            "scope": alcances_manifiesto,
            "revoked": False,
            "passcode_required": passcode is not None,
            "jwks_issuer_url": JWKS_ISSUER_URL,
        }
        validar_manifiesto(manifiesto)

        paquete, hashes = self._construir_paquete(
            alcances_para_paquete, bool(emergencia)
        )
        # Llave efímera nueva por enlace; solo se usa aquí y en el fragmento.
        clave_efimera = cc.generate_dek()
        sobre = cc.aes_gcm_encrypt(
            clave_efimera, cc.canonical_json(paquete), _aad_enlace(manifiesto)
        )
        recibo = servidor.publicar(
            enlace_id=enlace_id,
            manifiesto=manifiesto,
            sobre=sobre,
            canonical_fhir_sha256=hashes,
            passcode=passcode,
            emergencia=bool(emergencia),
            paciente_id=self.paciente_id,
        )

        payload_publico = {
            "v": 1,
            "id": enlace_id,
            "url": url,
            "exp": exp,
            "flag": flag,
            "scope": list(alcances_manifiesto),
        }
        enlace = (
            "shlink:/"
            + _b64url_encode(cc.canonical_json(payload_publico))
            + "#"
            + _b64url_encode(clave_efimera)
        )
        return {
            "enlace": enlace,
            "enlace_id": enlace_id,
            "manifiesto": copy.deepcopy(manifiesto),
            "sobre": copy.deepcopy(sobre),
            "firma_plataforma": copy.deepcopy(recibo["firma_plataforma"]),
            "canonical_fhir_sha256": list(hashes),
            "payload_sha256": recibo["payload_sha256"],
        }

    def _construir_paquete(self, alcances, emergencia: bool):
        registros = self._indice["registros"]
        if not registros:
            raise ValueError("la bóveda está vacía: no hay recursos para exportar")

        pares = []
        if emergencia:
            # El extracto de emergencia exige evaluar el contenido ya descifrado.
            for registro in registros:
                if registro["es_estructura"]:
                    pares.append((registro, self._descifrar_registro(registro)))
            for registro in registros:
                if registro["es_estructura"]:
                    continue
                datos = self._descifrar_registro(registro)
                if _es_recurso_emergencia(datos["recurso"]):
                    pares.append((registro, datos))
            alcances_paquete = [ALCANCE_EMERGENCIA]
        else:
            for registro in registros:
                if _incluido_por_alcance(registro, alcances):
                    pares.append((registro, self._descifrar_registro(registro)))
            alcances_paquete = list(alcances)

        if not pares:
            raise ValueError("ningún recurso de la bóveda coincide con el alcance")

        incluidas_refs = {registro["referencia"] for registro, _ in pares}
        ts_generacion = cc.utc_now_iso()
        ts_bundle = self._indice.get("timestamp") or ts_generacion

        algun_filtrado = len(pares) < len(registros)
        preparados = {}
        for registro, datos in pares:
            ref = registro["referencia"]
            recurso = copy.deepcopy(datos["recurso"])
            provenance = copy.deepcopy(datos["provenance"])
            huella = registro["canonical_fhir_sha256"]
            vista_boveda = False
            if registro["tipo"] == "Composition" and (
                algun_filtrado
                or _composicion_tiene_referencias_filtradas(recurso, incluidas_refs)
            ):
                recortada = _recortar_composicion(recurso, incluidas_refs)
                huella_recortada = cc.sha256_hex(fnb.json_canonico_recurso(recortada))
                if huella_recortada != huella:
                    # La Composition cambia al filtrar por alcance: se marca
                    # como vista generada por la bóveda del paciente, sin
                    # firma del profesional y sin poseer su llave privada.
                    recurso = _marcar_vista_boveda_composicion(recortada)
                    huella = cc.sha256_hex(fnb.json_canonico_recurso(recurso))
                    provenance = None
                    vista_boveda = True
            preparados[ref] = (recurso, provenance, huella, vista_boveda)

        entradas = []
        recursos_resumen = []
        hashes = []
        for registro, _ in pares:
            ref = registro["referencia"]
            recurso, provenance, huella, vista_boveda = preparados[ref]
            entradas.append({"fullUrl": registro["full_url"], "resource": recurso})
            hashes.append(huella)
            item_resumen = {
                "referencia": ref,
                "canonical_fhir_sha256": huella,
                "provenance_id": provenance["id"] if provenance is not None else None,
            }
            if vista_boveda:
                item_resumen["vista_boveda_paciente"] = True
            recursos_resumen.append(item_resumen)
        for registro, _ in pares:
            ref = registro["referencia"]
            _, provenance, _, _ = preparados[ref]
            if provenance is None:
                continue
            entradas.append(
                {"fullUrl": _full_url_recurso(provenance), "resource": provenance}
            )

        bundle_filtrado = {
            "resourceType": "Bundle",
            "id": str(self._indice.get("bundle_id") or "bundle-ips") + "-extracto",
            "meta": {"profile": [fnb.PERFIL_BUNDLE_IPS]},
            "type": "document",
            "timestamp": ts_bundle,
            "entry": entradas,
        }
        paquete = {
            "version": 1,
            "protocolo": PROTOCOLO,
            "generado_en": ts_generacion,
            "alcances": alcances_paquete,
            "modo_emergencia": bool(emergencia),
            "bundle": bundle_filtrado,
            "recursos": recursos_resumen,
        }
        return paquete, hashes


# ---------------------------------------------------------------------------
# 3. Selección por alcance y modo break-glass
# ---------------------------------------------------------------------------


def _incluido_por_alcance(registro, alcances) -> bool:
    if registro.get("es_estructura"):
        return True
    if "full_ips" in alcances:
        return True
    return bool(set(registro.get("alcances", ())) & set(alcances))


def _marcar_vista_boveda_composicion(composicion: dict) -> dict:
    """Marca una Composition recortada como vista generada por la bóveda."""
    comp = copy.deepcopy(composicion)
    extensiones = comp.get("extension")
    if not isinstance(extensiones, list):
        extensiones = []
    extensiones = [
        ext
        for ext in extensiones
        if not (
            isinstance(ext, dict) and ext.get("url") == EXT_VISTA_BOVEDA_PACIENTE
        )
    ]
    extensiones.append(
        {"url": EXT_VISTA_BOVEDA_PACIENTE, "valueBoolean": True}
    )
    comp["extension"] = extensiones
    return comp


def _es_composicion_vista_boveda(recurso) -> bool:
    if not isinstance(recurso, dict) or recurso.get("resourceType") != "Composition":
        return False
    for ext in recurso.get("extension", []) or []:
        if (
            isinstance(ext, dict)
            and ext.get("url") == EXT_VISTA_BOVEDA_PACIENTE
            and ext.get("valueBoolean") is True
        ):
            return True
    return False


def _recortar_seccion(seccion, incluidas_refs):
    """Devuelve una sección recortada o None si no contiene entradas incluidas."""
    if not isinstance(seccion, dict):
        return None
    copia = copy.deepcopy(seccion)
    copia.pop("text", None)
    entradas = copia.get("entry")
    if isinstance(entradas, list):
        filtradas = [
            item
            for item in entradas
            if isinstance(item, dict)
            and item.get("reference") in incluidas_refs
        ]
        if filtradas:
            copia["entry"] = filtradas
        else:
            copia.pop("entry", None)
    elif "entry" in copia:
        copia.pop("entry", None)
    subsecciones = copia.get("section")
    if isinstance(subsecciones, list):
        nuevas_sub = []
        for sub in subsecciones:
            recortada = _recortar_seccion(sub, incluidas_refs)
            if recortada is not None:
                nuevas_sub.append(recortada)
        if nuevas_sub:
            copia["section"] = nuevas_sub
        else:
            copia.pop("section", None)
    elif "section" in copia:
        copia.pop("section", None)
    if "entry" not in copia and "section" not in copia:
        return None
    return copia


def _seccion_tiene_referencia_filtrada(seccion, incluidas_refs) -> bool:
    if not isinstance(seccion, dict):
        return False
    entradas = seccion.get("entry")
    if isinstance(entradas, list):
        for item in entradas:
            if not isinstance(item, dict) or item.get("reference") not in incluidas_refs:
                return True
    subsecciones = seccion.get("section")
    if isinstance(subsecciones, list):
        for sub in subsecciones:
            if _seccion_tiene_referencia_filtrada(sub, incluidas_refs):
                return True
    return False


def _composicion_tiene_referencias_filtradas(composicion, incluidas_refs) -> bool:
    secciones = composicion.get("section") if isinstance(composicion, dict) else None
    if not isinstance(secciones, list):
        return False
    return any(
        _seccion_tiene_referencia_filtrada(seccion, incluidas_refs)
        for seccion in secciones
    )


def _recortar_composicion(composicion, incluidas_refs) -> dict:
    """Recorta recursivamente la Composition a los recursos incluidos.

    Elimina las secciones, a cualquier profundidad, que no contengan ninguna
    entrada incluida; elimina las entradas no incluidas; y elimina los textos
    narrativos (text) propios y de las secciones para no filtrar contenido de
    otra especialidad. La Composition resultante se marca como vista generada
    por la bóveda del paciente.
    """
    comp = copy.deepcopy(composicion)
    comp.pop("text", None)
    secciones = comp.get("section")
    if isinstance(secciones, list):
        nuevas = []
        for seccion in secciones:
            recortada = _recortar_seccion(seccion, incluidas_refs)
            if recortada is not None:
                nuevas.append(recortada)
        comp["section"] = nuevas or [{"title": "Extracto del Protocolo NutriPlace"}]
    return _marcar_vista_boveda_composicion(comp)


def _codigos_codeable(valor) -> set:
    if not isinstance(valor, dict):
        return set()
    codigos = set()
    for item in valor.get("coding", []) or []:
        if isinstance(item, dict) and isinstance(item.get("code"), str):
            codigos.add(item["code"])
    return codigos


def _estado_clinico(recurso) -> set:
    return _codigos_codeable(recurso.get("clinicalStatus"))


def _es_alergia_grave(recurso) -> bool:
    if recurso.get("resourceType") != "AllergyIntolerance":
        return False
    estado = _estado_clinico(recurso)
    if estado and "active" not in estado:
        return False
    if recurso.get("criticality") == "high":
        return True
    for reaccion in recurso.get("reaction", []) or []:
        if isinstance(reaccion, dict) and reaccion.get("severity") in (
            "severe",
            "life-threatening",
        ):
            return True
    return False


def _es_medicacion_activa(recurso) -> bool:
    if recurso.get("resourceType") != "MedicationStatement":
        return False
    if recurso.get("status") != "active":
        return False
    for extension in recurso.get("extension", []) or []:
        if (
            isinstance(extension, dict)
            and extension.get("url") == fnb.EXT_TIPO_PRODUCTO
            and extension.get("valueCode") == "suplemento"
        ):
            return False
    return True


def _es_condicion_critica(recurso) -> bool:
    if recurso.get("resourceType") != "Condition":
        return False
    estado = _estado_clinico(recurso)
    if estado and not (estado & {"active", "recurrence", "relapse"}):
        return False
    if _codigos_codeable(recurso.get("severity")) & {"severe", "critical"}:
        return True
    for categoria in recurso.get("category", []) or []:
        if _codigos_codeable(categoria) & {"critical"}:
            return True
    return False


def _es_recurso_emergencia(recurso) -> bool:
    """Regla mínima break-glass: alergia grave, medicación activa o condición crítica."""
    return (
        _es_alergia_grave(recurso)
        or _es_medicacion_activa(recurso)
        or _es_condicion_critica(recurso)
    )


# ---------------------------------------------------------------------------
# 4. Servidor simulado local de enlaces (sin red)
# ---------------------------------------------------------------------------


class ServidorEnlacesSimulado:
    """Servidor simulado local del Protocolo NutriPlace, marcado y sin red.

    Recibe del paciente únicamente el sobre cifrado y los metadatos del
    manifiesto; nunca recibe la DEK, la llave efímera ni el contenido clínico.
    Publica el manifiesto con una firma de plataforma es256-sha256-v1 sobre el
    objeto canónico {manifiesto, payload_sha256, canonical_fhir_sha256[]}, y al
    atender solicitudes de manifiesto o sobre comprueba revocación, expiración
    y código de acceso, emitiendo siempre el evento en el Registro B.
    """

    def __init__(
        self,
        dir_servidor,
        *,
        registro_auditoria,
        paciente_id,
        semilla_sal=None,
        llave_plataforma=None,
    ):
        if not isinstance(paciente_id, str) or not paciente_id:
            raise ValueError("paciente_id debe ser texto no vacío")
        if registro_auditoria is None:
            raise ValueError("se requiere el carril de auditoría del doble registro")
        self.dir = Path(dir_servidor)
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "enlaces").mkdir(exist_ok=True)
        (self.dir / MARCADOR_SIMULACION).write_text(
            TEXTO_MARCADOR_SIMULACION, encoding="utf-8"
        )
        self._registro = registro_auditoria
        self._paciente_id = paciente_id
        self._semilla_sal = (
            bytes(semilla_sal) if semilla_sal is not None else os.urandom(32)
        )
        if not self._semilla_sal:
            raise ValueError("semilla_sal no puede estar vacía")
        if llave_plataforma is None:
            llave_plataforma = ec.generate_private_key(ec.SECP256R1())
        if not (
            isinstance(llave_plataforma, ec.EllipticCurvePrivateKey)
            and isinstance(llave_plataforma.curve, ec.SECP256R1)
        ):
            raise ValueError("llave_plataforma debe ser una llave privada P-256")
        self._priv_plataforma = llave_plataforma
        self._pub_plataforma = llave_plataforma.public_key()
        self._kid = cc.fingerprint(self._pub_plataforma)
        carril = getattr(self._registro, "auditoria", self._registro)
        self._alg_auditoria = getattr(carril, "alg_version", cc.ALG_ED25519_V1)
        cc.exigir_alg_implementado(self._alg_auditoria)

    @property
    def clave_publica_plataforma(self):
        return self._pub_plataforma

    def jwks(self) -> dict:
        """Documento JWKS público con la llave de firma de plataforma."""
        return cc.export_jwks(
            [{"clave": self._pub_plataforma, "kid": self._kid}],
            issuer=ISSUER_PLATAFORMA,
        )

    def _dir_enlace(self, enlace_id) -> Path:
        if not isinstance(enlace_id, str) or not PATRON_ID_ENLACE.fullmatch(enlace_id):
            raise ValueError("identificador de enlace inválido")
        return self.dir / "enlaces" / enlace_id

    def _firmar_manifiesto(self, manifiesto, payload_sha256, hashes) -> dict:
        objeto = {
            "manifiesto": manifiesto,
            "payload_sha256": payload_sha256,
            "canonical_fhir_sha256": list(hashes),
        }
        firma_bytes = cc.es256_sign(
            self._priv_plataforma, cc.canonical_json(objeto)
        )
        return {
            "alg": ALG_FIRMA_PLATAFORMA,
            "key_id": self._kid,
            "payload_sha256": payload_sha256,
            "canonical_fhir_sha256": list(hashes),
            "valor": _b64url_encode(firma_bytes),
        }

    def publicar(
        self,
        *,
        enlace_id,
        manifiesto,
        sobre,
        canonical_fhir_sha256,
        passcode=None,
        emergencia=False,
        paciente_id=None,
    ) -> dict:
        """Publica el manifiesto y el sobre cifrado de un enlace."""
        validar_manifiesto(manifiesto)
        _validar_sobre_cifrado(sobre)
        hashes = _validar_hashes(canonical_fhir_sha256)
        if manifiesto["passcode_required"]:
            if not isinstance(passcode, str) or not passcode:
                raise ValueError(
                    "passcode_required exige un código de acceso no vacío"
                )
        elif passcode not in (None, ""):
            raise ValueError(
                "se recibió código de acceso para un enlace sin passcode_required"
            )
        directorio = self._dir_enlace(enlace_id)
        if directorio.exists():
            raise ValueError("ya existe un enlace con ese identificador")
        directorio.mkdir(parents=True)

        payload_sha256 = cc.sha256_hex(cc.canonical_json(sobre))
        firma = self._firmar_manifiesto(manifiesto, payload_sha256, hashes)
        if manifiesto["passcode_required"]:
            sal = os.urandom(LONGITUD_SAL_PASSCODE)
            acceso = {
                "passcode_required": True,
                "algoritmo": "pbkdf2_hmac_sha256",
                "iteraciones": ITERACIONES_PASSCODE,
                "sal": sal.hex(),
                "hash": _derivar_passcode(passcode, sal, ITERACIONES_PASSCODE),
            }
        else:
            acceso = {
                "passcode_required": False,
                "algoritmo": None,
                "iteraciones": None,
                "sal": None,
                "hash": None,
            }
        paciente_ref = paciente_id if isinstance(paciente_id, str) and paciente_id else self._paciente_id
        consentimiento_hash = cc.sha256_hex(
            ("consentimiento-enlace|" + enlace_id + "|" + paciente_ref).encode("utf-8")
        )
        control = {
            "enlace_id": enlace_id,
            "emergencia": bool(emergencia),
            "paciente_ref": paciente_ref,
            "consentimiento_hash": consentimiento_hash,
            "scope": list(manifiesto["scope"]),
        }
        _escribir_json(directorio / "manifiesto.json", manifiesto)
        _escribir_json(directorio / "sobre.json", sobre)
        _escribir_json(directorio / "firma.json", firma)
        _escribir_json(directorio / "acceso.json", acceso)
        _escribir_json(directorio / "control.json", control)
        return {
            "enlace_id": enlace_id,
            "payload_sha256": payload_sha256,
            "firma_plataforma": firma,
        }

    def obtener_firma_plataforma(self, enlace_id) -> dict:
        """Devuelve los metadatos públicos de firma del enlace publicado."""
        directorio = self._dir_enlace(enlace_id)
        ruta = directorio / "firma.json"
        if not ruta.exists():
            raise ValueError("enlace inexistente")
        return _leer_json(ruta)

    def revocar(self, enlace_id) -> dict:
        """Revoca un enlace de inmediato y re-firma su manifiesto actualizado."""
        directorio = self._dir_enlace(enlace_id)
        ruta_manifiesto = directorio / "manifiesto.json"
        if not ruta_manifiesto.exists():
            raise ValueError("enlace inexistente")
        manifiesto = _leer_json(ruta_manifiesto)
        firma = _leer_json(directorio / "firma.json")
        if not manifiesto.get("revoked"):
            manifiesto["revoked"] = True
            validar_manifiesto(manifiesto)
            _escribir_json(ruta_manifiesto, manifiesto)
            nueva_firma = self._firmar_manifiesto(
                manifiesto,
                firma["payload_sha256"],
                firma["canonical_fhir_sha256"],
            )
            _escribir_json(directorio / "firma.json", nueva_firma)
        return copy.deepcopy(manifiesto)

    def obtener_manifiesto(
        self,
        enlace_id,
        *,
        passcode=None,
        ahora=None,
        actor_id=ACTOR_RECEPTOR,
        institucion_id=INSTITUCION_RECEPTOR,
    ) -> dict:
        """Atiende una solicitud de manifiesto y audita siempre el intento."""
        return self._atender(
            enlace_id,
            "manifiesto",
            passcode=passcode,
            ahora=ahora,
            actor_id=actor_id,
            institucion_id=institucion_id,
        )

    def obtener_sobre(
        self,
        enlace_id,
        *,
        passcode=None,
        ahora=None,
        actor_id=ACTOR_RECEPTOR,
        institucion_id=INSTITUCION_RECEPTOR,
    ) -> dict:
        """Atiende una solicitud del sobre cifrado y audita siempre el intento."""
        return self._atender(
            enlace_id,
            "sobre",
            passcode=passcode,
            ahora=ahora,
            actor_id=actor_id,
            institucion_id=institucion_id,
        )

    def _atender(
        self,
        enlace_id,
        tipo_solicitud,
        *,
        passcode,
        ahora,
        actor_id,
        institucion_id,
    ) -> dict:
        directorio = self._dir_enlace(enlace_id)
        if not (directorio / "manifiesto.json").exists():
            raise ValueError("enlace inexistente")
        manifiesto = _leer_json(directorio / "manifiesto.json")
        control = _leer_json(directorio / "control.json")
        ts, epoch = self._instante(ahora)

        if manifiesto.get("revoked"):
            outcome = "revoked"
        elif manifiesto["exp"] != 0 and epoch >= manifiesto["exp"]:
            outcome = "expired"
        elif manifiesto["passcode_required"] and not self._passcode_valido(
            directorio, passcode
        ):
            outcome = "denied"
        else:
            outcome = "success"

        evento = self._emitir_evento_auditoria(
            control, outcome, ts, actor_id, institucion_id
        )
        respuesta = {
            "entregado": outcome == "success",
            "motivo": outcome,
            "evento_auditoria": evento,
        }
        if outcome == "success":
            respuesta["passcode_verificado"] = bool(manifiesto["passcode_required"])
            if tipo_solicitud == "manifiesto":
                respuesta["manifiesto"] = copy.deepcopy(manifiesto)
            else:
                respuesta["sobre"] = _leer_json(directorio / "sobre.json")
        return respuesta

    @staticmethod
    def _instante(ahora):
        if ahora is None:
            return cc.utc_now_iso(), int(time.time())
        if isinstance(ahora, bool) or not isinstance(ahora, int):
            raise TypeError("ahora debe ser un entero epoch UTC")
        ts = datetime.fromtimestamp(ahora, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        return ts, ahora

    @staticmethod
    def _passcode_valido(directorio: Path, passcode) -> bool:
        if not isinstance(passcode, str) or not passcode:
            return False
        acceso = _leer_json(directorio / "acceso.json")
        if not acceso.get("passcode_required"):
            return True
        if acceso.get("algoritmo") != "pbkdf2_hmac_sha256":
            return False
        try:
            sal = bytes.fromhex(acceso["sal"])
            esperado = acceso["hash"]
            iteraciones = acceso["iteraciones"]
        except (KeyError, TypeError, ValueError):
            return False
        if (
            len(sal) != LONGITUD_SAL_PASSCODE
            or not isinstance(esperado, str)
            or isinstance(iteraciones, bool)
            or not isinstance(iteraciones, int)
            or iteraciones < 1
        ):
            return False
        calculado = _derivar_passcode(passcode, sal, iteraciones)
        return hmac.compare_digest(calculado, esperado)

    def _emitir_evento_auditoria(
        self, control, outcome, ts, actor_id, institucion_id
    ) -> dict:
        es_emergencia = bool(control.get("emergencia"))
        bucket = cc.hour_bucket(ts)
        evento = {
            "event_id": str(uuid.uuid4()),
            "timestamp_utc": ts,
            "actor_hash": cc.hash_actor(self._semilla_sal, bucket, actor_id),
            "actor_role": (
                "emergency_responder" if es_emergencia else "external_recipient"
            ),
            "institution_id": institucion_id,
            "patient_hash_salted": cc.hash_patient(
                self._semilla_sal, bucket, control["paciente_ref"]
            ),
            "consent_hash": None if es_emergencia else control["consentimiento_hash"],
            "purpose_of_use": (
                PROPOSITO_EMERGENCIA if es_emergencia else PROPOSITO_PORTABILIDAD
            ),
            "access_channel": "break_glass" if es_emergencia else "shl_qr",
            "scope_accessed": list(control["scope"]),
            "outcome": outcome,
            "alg_version": self._alg_auditoria,
        }
        if hasattr(self._registro, "agregar_auditoria"):
            return self._registro.agregar_auditoria(evento)
        if hasattr(self._registro, "append"):
            return self._registro.append(evento)
        raise TypeError("registro de auditoría inválido")


# ---------------------------------------------------------------------------
# 5. Recepción, verificación de firma de plataforma y paquete descifrado
# ---------------------------------------------------------------------------


def parsear_enlace(enlace) -> dict:
    """Separa un enlace shlink:/ en metadatos públicos y llave efímera.

    La llave efímera vive exclusivamente en el fragmento posterior a '#'.
    """
    if not isinstance(enlace, str) or not enlace.startswith("shlink:/"):
        raise ValueError("enlace shlink inválido")
    if "#" not in enlace:
        raise ValueError("el enlace shlink no contiene llave en el fragmento")
    cabeza, fragmento = enlace.split("#", 1)
    if not fragmento:
        raise ValueError("el fragmento del enlace no contiene la llave efímera")
    try:
        clave_efimera = _b64url_decode(fragmento)
        payload = json.loads(
            _b64url_decode(cabeza[len("shlink:/") :]).decode("utf-8")
        )
    except Exception as exc:
        raise ValueError("enlace shlink inválido o mal formado") from exc
    if len(clave_efimera) != 32:
        raise ValueError("la llave efímera del enlace debe tener 32 bytes")
    if not isinstance(payload, dict):
        raise ValueError("metadatos públicos del enlace inválidos")
    for campo in ("id", "url", "exp", "flag", "scope"):
        if campo not in payload:
            raise ValueError("al enlace le falta el campo público " + campo)
    if not isinstance(payload["id"], str) or not PATRON_ID_ENLACE.fullmatch(
        payload["id"]
    ):
        raise ValueError("identificador de enlace inválido")
    if not isinstance(payload["scope"], list) or not payload["scope"]:
        raise ValueError("scope público del enlace inválido")
    resultado = dict(payload)
    resultado["clave_efimera"] = clave_efimera
    return resultado


def verificar_firma_plataforma(
    manifiesto, registro_firma, clave_publica_plataforma
) -> bool:
    """Verifica la firma es256-sha256-v1 del servidor sobre el objeto canónico."""
    if not isinstance(registro_firma, dict):
        return False
    if registro_firma.get("alg") != ALG_FIRMA_PLATAFORMA:
        return False
    try:
        firma = _b64url_decode(registro_firma.get("valor"))
    except ValueError:
        return False
    objeto = {
        "manifiesto": manifiesto,
        "payload_sha256": registro_firma.get("payload_sha256"),
        "canonical_fhir_sha256": registro_firma.get("canonical_fhir_sha256"),
    }
    return cc.es256_verify(
        clave_publica_plataforma, firma, cc.canonical_json(objeto)
    )


def resolver_clave_publica_jwks(jwks, key_id):
    """Resuelve la clave pública P-256 de firma desde un documento JWKS.

    Valida jwks["issuer"], exige una única entrada con kid == key_id y que
    sea una clave EC P-256 de firma (kty=EC, crv=P-256, alg=ES256, use=sig).
    No consulta atributos internos del servidor.
    """
    if not isinstance(jwks, dict):
        raise ValueError("documento JWKS inválido")
    if jwks.get("issuer") != ISSUER_PLATAFORMA:
        raise ValueError("issuer del documento JWKS inválido")
    claves = jwks.get("keys")
    if not isinstance(claves, list) or not claves:
        raise ValueError("el documento JWKS no contiene claves")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id de la firma de plataforma inválido")
    coincidencias = [
        clave
        for clave in claves
        if isinstance(clave, dict) and clave.get("kid") == key_id
    ]
    if len(coincidencias) != 1:
        raise ValueError("no hay una clave única en JWKS para el key_id indicado")
    jwk = coincidencias[0]
    if (
        jwk.get("kty") != "EC"
        or jwk.get("crv") != "P-256"
        or jwk.get("alg") not in ("ES256", ALG_FIRMA_PLATAFORMA)
        or jwk.get("use") != "sig"
    ):
        raise ValueError("la clave JWKS no corresponde a EC P-256 de firma")
    try:
        x_bytes = _b64url_decode(jwk.get("x"))
        y_bytes = _b64url_decode(jwk.get("y"))
    except ValueError as exc:
        raise ValueError("coordenadas de clave JWKS inválidas") from exc
    if len(x_bytes) != 32 or len(y_bytes) != 32:
        raise ValueError("coordenadas de clave JWKS inválidas")
    try:
        numeros = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x_bytes, "big"),
            int.from_bytes(y_bytes, "big"),
            ec.SECP256R1(),
        )
        return numeros.public_key()
    except ValueError as exc:
        raise ValueError("clave pública JWKS inválida") from exc


def verificar_paquete(paquete, clave_publica_profesional, *, hashes_firmados=None) -> dict:
    """Verifica hashes canónicos y firmas clínicas de un paquete descifrado.

    Comprueba, por cada recurso incluido, que su canonical_fhir_sha256 coincide
    con la huella recalculada y con la extensión canonical-fhir-sha256 de su
    Provenance, y que la firma del profesional cubre el JSON canónico del
    recurso. Una Composition marcada como vista generada por la bóveda del
    paciente se acepta sin firma del profesional, siempre que no traiga un
    Provenance clínico y que su huella esté en la lista firmada por la
    plataforma. Si se entrega hashes_firmados, exige la misma lista y orden.
    """
    if not isinstance(paquete, dict):
        raise ValueError("paquete inválido")
    bundle = paquete.get("bundle")
    recursos_resumen = paquete.get("recursos")
    if not isinstance(bundle, dict) or not isinstance(bundle.get("entry"), list):
        raise ValueError("el paquete no contiene un Bundle válido")
    if not isinstance(recursos_resumen, list):
        raise ValueError("el paquete no contiene la lista recursos")

    recursos_bundle = {}
    hashes_orden = []
    provenances = {}
    for entrada in bundle["entry"]:
        if not isinstance(entrada, dict) or not isinstance(
            entrada.get("resource"), dict
        ):
            raise ValueError("entrada del Bundle inválida")
        recurso = entrada["resource"]
        if recurso.get("resourceType") == "Provenance":
            for objetivo in recurso.get("target", []) or []:
                if isinstance(objetivo, dict):
                    provenances.setdefault(objetivo.get("reference"), []).append(
                        recurso
                    )
            continue
        ref = _referencia_recurso(recurso)
        if ref in recursos_bundle:
            raise ValueError("recurso duplicado en el Bundle: " + ref)
        recursos_bundle[ref] = recurso
        hashes_orden.append(
            cc.sha256_hex(fnb.json_canonico_recurso(recurso))
        )

    resumen = {}
    for item in recursos_resumen:
        if not isinstance(item, dict):
            raise ValueError("elemento de recursos inválido")
        ref = item.get("referencia")
        if ref in resumen:
            raise ValueError("recurso duplicado en recursos: " + repr(ref))
        resumen[ref] = item
    if set(resumen.keys()) != set(recursos_bundle.keys()):
        raise ValueError(
            "los recursos del resumen no coinciden con los del Bundle"
        )
    if len(hashes_orden) != len(recursos_resumen):
        raise ValueError("cantidad de recursos inconsistente en el paquete")

    indice = 0
    for entrada in bundle["entry"]:
        recurso = entrada["resource"]
        if recurso.get("resourceType") == "Provenance":
            continue
        ref = _referencia_recurso(recurso)
        huella = hashes_orden[indice]
        indice += 1
        if resumen[ref].get("canonical_fhir_sha256") != huella:
            raise ValueError(
                "la huella canónica del recurso no coincide con el resumen: " + ref
            )
        lista_prov = provenances.get(ref, [])
        if _es_composicion_vista_boveda(recurso):
            if lista_prov:
                raise ValueError(
                    "la Composition vista de la bóveda no debe llevar firma del "
                    "profesional: " + ref
                )
            if resumen[ref].get("provenance_id") is not None:
                raise ValueError(
                    "el resumen de la vista de la bóveda no debe declarar provenance_id: "
                    + ref
                )
            if resumen[ref].get("vista_boveda_paciente") is not True:
                raise ValueError(
                    "falta la marca de vista de la bóveda en el resumen: " + ref
                )
            continue
        if resumen[ref].get("vista_boveda_paciente") is not None:
            raise ValueError(
                "marca de vista de la bóveda inesperada en el resumen: " + ref
            )
        if len(lista_prov) != 1:
            raise ValueError(
                "cada recurso incluido debe tener exactamente un Provenance: " + ref
            )
        provenance = lista_prov[0]
        if provenance.get("id") != resumen[ref].get("provenance_id"):
            raise ValueError("el Provenance no coincide con el resumen: " + ref)
        extension = next(
            (
                ext
                for ext in provenance.get("extension", []) or []
                if isinstance(ext, dict)
                and ext.get("url") == EXT_CANONICAL_FHIR_SHA256
            ),
            None,
        )
        if extension is None or extension.get("valueString") != huella:
            raise ValueError(
                "la extensión canonical-fhir-sha256 no coincide: " + ref
            )
        firmas = provenance.get("signature")
        if not isinstance(firmas, list) or not firmas:
            raise ValueError("el Provenance carece de firma del profesional: " + ref)
        try:
            firma = base64.b64decode(firmas[0]["data"], validate=True)
        except Exception as exc:
            raise ValueError("firma del Provenance ilegible: " + ref) from exc
        canonical = fnb.json_canonico_recurso(recurso)
        if not cc.verify(clave_publica_profesional, firma, canonical):
            raise ValueError(
                "la firma del profesional no es válida para el recurso: " + ref
            )

    if hashes_firmados is not None:
        if list(hashes_firmados) != hashes_orden:
            raise ValueError(
                "la lista canonical_fhir_sha256 firmada no coincide con el paquete"
            )
    return {
        "recursos_verificados": len(recursos_bundle),
        "canonical_fhir_sha256": list(hashes_orden),
        "referencias": list(recursos_bundle.keys()),
    }


def recibir_enlace(
    enlace,
    servidor,
    clave_publica_profesional,
    *,
    passcode=None,
    ahora=None,
    actor_id=ACTOR_RECEPTOR,
    institucion_id=INSTITUCION_RECEPTOR,
) -> dict:
    """Flujo del centro receptor: pide manifiesto y sobre, verifica y descifra.

    El receptor obtiene la llave efímera solo del fragmento del enlace, verifica
    la firma de plataforma contra la clave pública publicada en JWKS, descifra
    el paquete y comprueba hashes canónicos y firmas clínicas del Provenance.
    """
    datos = parsear_enlace(enlace)
    enlace_id = datos["id"]
    respuesta_manifiesto = servidor.obtener_manifiesto(
        enlace_id,
        passcode=passcode,
        ahora=ahora,
        actor_id=actor_id,
        institucion_id=institucion_id,
    )
    eventos = [respuesta_manifiesto["evento_auditoria"]]
    if not respuesta_manifiesto["entregado"]:
        return {
            "entregado": False,
            "motivo": respuesta_manifiesto["motivo"],
            "eventos_auditoria": eventos,
        }
    manifiesto = respuesta_manifiesto["manifiesto"]
    validar_manifiesto(manifiesto)
    for campo in ("url", "exp", "flag", "scope"):
        if manifiesto.get(campo) != datos[campo]:
            raise ValueError(
                "el manifiesto publicado no coincide con el enlace en " + campo
            )
    if ahora is None:
        ahora_epoch = int(time.time())
    elif isinstance(ahora, bool) or not isinstance(ahora, int):
        raise TypeError("ahora debe ser un entero epoch UTC")
    else:
        ahora_epoch = ahora
    if manifiesto.get("revoked"):
        return {"entregado": False, "motivo": "revoked", "eventos_auditoria": eventos}
    if manifiesto["exp"] != 0 and ahora_epoch >= manifiesto["exp"]:
        return {"entregado": False, "motivo": "expired", "eventos_auditoria": eventos}

    respuesta_sobre = servidor.obtener_sobre(
        enlace_id,
        passcode=passcode,
        ahora=ahora,
        actor_id=actor_id,
        institucion_id=institucion_id,
    )
    eventos.append(respuesta_sobre["evento_auditoria"])
    if not respuesta_sobre["entregado"]:
        return {
            "entregado": False,
            "motivo": respuesta_sobre["motivo"],
            "eventos_auditoria": eventos,
        }
    sobre = respuesta_sobre["sobre"]
    if manifiesto.get("revoked"):
        return {"entregado": False, "motivo": "revoked", "eventos_auditoria": eventos}
    if manifiesto["exp"] != 0 and ahora_epoch >= manifiesto["exp"]:
        return {"entregado": False, "motivo": "expired", "eventos_auditoria": eventos}
    firma = servidor.obtener_firma_plataforma(enlace_id)
    key_id = firma.get("key_id") if isinstance(firma, dict) else None
    clave_plataforma = resolver_clave_publica_jwks(servidor.jwks(), key_id)
    if not verificar_firma_plataforma(manifiesto, firma, clave_plataforma):
        raise ValueError("firma de plataforma inválida")
    if cc.sha256_hex(cc.canonical_json(sobre)) != firma.get("payload_sha256"):
        raise ValueError("la huella del sobre no coincide con la firmada")
    plano = cc.aes_gcm_decrypt(
        datos["clave_efimera"], sobre, _aad_enlace(manifiesto)
    )
    paquete = json.loads(plano.decode("utf-8"))
    verificacion = verificar_paquete(
        paquete,
        clave_publica_profesional,
        hashes_firmados=firma.get("canonical_fhir_sha256"),
    )
    return {
        "entregado": True,
        "motivo": "success",
        "manifiesto": manifiesto,
        "paquete": paquete,
        "verificacion": verificacion,
        "firma_plataforma": firma,
        "eventos_auditoria": eventos,
    }


__all__ = [
    "PROTOCOLO",
    "JWKS_ISSUER_URL",
    "EXT_CANONICAL_FHIR_SHA256",
    "ALG_FIRMA_PLATAFORMA",
    "ALCANCES_VALIDOS",
    "ALCANCES_POR_TIPO",
    "EXT_VISTA_BOVEDA_PACIENTE",
    "CAMPOS_MANIFIESTO",
    "CAMPOS_EVENTO_AUDITORIA",
    "BovedaPaciente",
    "ServidorEnlacesSimulado",
    "validar_manifiesto",
    "parsear_enlace",
    "resolver_clave_publica_jwks",
    "verificar_firma_plataforma",
    "verificar_paquete",
    "recibir_enlace",
]
