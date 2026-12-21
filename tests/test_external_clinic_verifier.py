"""Pruebas del verificador externo del Protocolo NutriPlace v1.0.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_external_clinic_verifier.py

Sin red, sin datos reales y sin dependencias distintas de cryptography>=42.
"""

import base64
import contextlib
import copy
import hmac
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import crypto_core as cc
import external_clinic_verifier as ecv
import fhir_nutrition_builder as fnb
import patient_vault as pv
import worm_dual_ledger as wdl
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRUEBAS = []


def prueba(fn):
    PRUEBAS.append(fn)
    return fn


TS = "2026-12-21T15:00:00Z"
EXP_FUTURO = 1_900_000_000
EXP_PASADO = 1_700_000_000
AHORA_VALIDO = EXP_FUTURO - 10
PACIENTE_SINT = "paciente-sintetico-verificador-001"
PLATAFORMA_ID = "plataforma-sintetica-verificador-001"
PRIV_REGISTRO = Ed25519PrivateKey.generate()
PUB_REGISTRO = PRIV_REGISTRO.public_key()
PRIV_CLINICO = Ed25519PrivateKey.generate()
PUB_CLINICO = PRIV_CLINICO.public_key()
P256_PRIV = ec.generate_private_key(ec.SECP256R1())
SEMILLA_SAL = b"semilla-sintetica-verificador-001"


# ----------------------------------------------------------------------
# Utilidades de las pruebas
# ----------------------------------------------------------------------


def _b64url(datos):
    return base64.urlsafe_b64encode(bytes(datos)).rstrip(b"=").decode("ascii")


def _b64url_decode(texto):
    relleno = "=" * (-len(texto) % 4)
    return base64.urlsafe_b64decode(texto + relleno)


def _aad_enlace(manifiesto):
    return cc.canonical_json(
        {
            "v": 1,
            "url": manifiesto["url"],
            "exp": manifiesto["exp"],
            "flag": manifiesto["flag"],
            "scope": list(manifiesto["scope"]),
        }
    )


def _firmar_bundle(bundle, fecha=TS):
    """Firma el Bundle desde el constructor FHIR del Protocolo NutriPlace."""
    profesional_id = next(
        e["resource"]["id"]
        for e in bundle["entry"]
        if e["resource"]["resourceType"] == "Practitioner"
    )
    copia = copy.deepcopy(bundle)
    nuevas_provenances = []
    for entrada in copia["entry"]:
        recurso = entrada["resource"]
        if recurso["resourceType"] == "Provenance":
            continue
        ref = recurso["resourceType"] + "/" + recurso["id"]
        prov_id = "prov-" + cc.sha256_hex(("prov|" + ref).encode("utf-8"))[:16]
        provenance = fnb.construir_provenance(
            [recurso],
            profesional_id,
            fecha=fecha,
            resource_id=prov_id,
            llave_privada=PRIV_CLINICO,
        )
        nuevas_provenances.append({"resource": provenance})
    copia["entry"] = [
        entrada
        for entrada in copia["entry"]
        if entrada.get("resource", {}).get("resourceType") != "Provenance"
    ] + nuevas_provenances
    return copia


def _crear_escenario(tmp, *, alcances=("nutrition", "allergies"), exp=EXP_FUTURO, passcode=None):
    ficha = fnb.construir_ficha_nutricional(fecha=TS)
    boveda = pv.BovedaPaciente(Path(tmp) / "boveda", PACIENTE_SINT)
    boveda.guardar_bundle(_firmar_bundle(ficha["bundle"]), fecha=TS)
    registro = wdl.RegistroDual(
        Path(tmp) / "registro",
        PRIV_REGISTRO,
        PUB_REGISTRO,
        platform_key_id=PLATAFORMA_ID,
        alg_version=cc.ALG_ED25519_V1,
        tamano_bloque=50,
    )
    servidor = pv.ServidorEnlacesSimulado(
        Path(tmp) / "servidor",
        registro_auditoria=registro,
        paciente_id=PACIENTE_SINT,
        semilla_sal=SEMILLA_SAL,
        llave_plataforma=P256_PRIV,
    )
    emision = boveda.emitir_enlace(
        servidor,
        alcances=list(alcances),
        etiqueta="Enlace sintético del verificador externo",
        exp=exp,
        flag="L",
        passcode=passcode,
    )
    return {
        "ficha": ficha,
        "boveda": boveda,
        "registro": registro,
        "servidor": servidor,
        "emision": emision,
        "dir": Path(tmp),
    }


def _jwks_servidor(servidor):
    return copy.deepcopy(servidor.jwks())


def _escribir_jwks(directorio, documento, nombre="jwks.json"):
    ruta = Path(directorio) / nombre
    ruta.write_bytes(cc.canonical_json(documento))
    return ruta


def _eventos_auditoria(registro):
    ruta = registro.auditoria.events_path
    if not ruta.exists():
        return []
    return [
        json.loads(linea)
        for linea in ruta.read_text(encoding="utf-8").splitlines()
        if linea.strip()
    ]


def _descifrar_paquete(emision):
    datos = pv.parsear_enlace(emision["enlace"])
    plano = cc.aes_gcm_decrypt(
        datos["clave_efimera"],
        emision["sobre"],
        _aad_enlace(emision["manifiesto"]),
    )
    return json.loads(plano.decode("utf-8"))


def _re_empaquetar(emision, paquete, hashes=None):
    datos = pv.parsear_enlace(emision["enlace"])
    manifiesto = emision["manifiesto"]
    sobre = cc.aes_gcm_encrypt(
        datos["clave_efimera"],
        cc.canonical_json(paquete),
        _aad_enlace(manifiesto),
    )
    payload_sha = cc.sha256_hex(cc.canonical_json(sobre))
    lista = (
        list(emision["canonical_fhir_sha256"])
        if hashes is None
        else list(hashes)
    )
    objeto = {
        "manifiesto": manifiesto,
        "payload_sha256": payload_sha,
        "canonical_fhir_sha256": lista,
    }
    valor = cc.es256_sign(P256_PRIV, cc.canonical_json(objeto))
    firma = {
        "alg": pv.ALG_FIRMA_PLATAFORMA,
        "key_id": cc.fingerprint(P256_PRIV.public_key()),
        "payload_sha256": payload_sha,
        "canonical_fhir_sha256": lista,
        "valor": _b64url(valor),
    }
    return sobre, firma


def _alterar_sobre_un_byte(sobre):
    copia = copy.deepcopy(sobre)
    datos = bytearray(_b64url_decode(copia["ciphertext"]))
    datos[0] ^= 0x01
    copia["ciphertext"] = _b64url(bytes(datos))
    return copia


def _alterar_firma_plataforma(firma):
    copia = copy.deepcopy(firma)
    datos = bytearray(_b64url_decode(copia["valor"]))
    datos[0] ^= 0x01
    copia["valor"] = _b64url(bytes(datos))
    return copia


def _reemplazar_sobre(sobre_nuevo):
    def transformar(respuesta):
        copia = copy.deepcopy(respuesta)
        if copia.get("entregado") is True:
            copia["sobre"] = copy.deepcopy(sobre_nuevo)
        return copia

    return transformar


def _reemplazar_firma(firma_nueva):
    def transformar(_firma_original):
        return copy.deepcopy(firma_nueva)

    return transformar


def _verificar(
    escenario,
    *,
    jwks=None,
    proveedor=None,
    passcode=None,
    extracto_registro=None,
    ahora=None,
    clave_publica_profesional=PUB_CLINICO,
    ledger_type=None,
):
    if jwks is None:
        jwks = _jwks_servidor(escenario["servidor"])
    if proveedor is None:
        proveedor = escenario["servidor"]
    if ahora is None:
        ahora = AHORA_VALIDO
    return ecv.verificar_enlace_externo(
        escenario["emision"]["enlace"],
        jwks,
        proveedor,
        passcode=passcode,
        extracto_registro=extracto_registro,
        ahora=ahora,
        clave_publica_profesional=clave_publica_profesional,
        ledger_type=ledger_type,
    )


def _assert_valido(resultado):
    assert resultado["veredicto"] == ecv.VEREDICTO_VALIDO, resultado
    assert resultado["codigo"] == ecv.CODIGO_VALIDO, resultado
    assert resultado["motivo"] == "verificación completa", resultado


def _assert_invalido(resultado, *fragmentos):
    assert resultado["veredicto"] == ecv.VEREDICTO_INVALIDO, resultado
    assert resultado["codigo"] == ecv.CODIGO_INVALIDO, resultado
    motivo = resultado.get("motivo", "").lower()
    for fragmento in fragmentos:
        assert fragmento.lower() in motivo, (
            "el motivo %r no contiene %r" % (resultado.get("motivo"), fragmento)
        )


class ProveedorPublico:
    """Proxy que solo deja accesibles los tres métodos públicos del proveedor.

    Cualquier intento del verificador de leer atributos internos del servidor
    produce AttributeError. Las transformaciones opcionales simulan
    alteraciones en tránsito de los datos públicos entregados.
    """

    _METODOS = ("obtener_manifiesto", "obtener_sobre", "obtener_firma_plataforma")

    def __init__(self, interno, *, manifiesto=None, sobre=None, firma=None, llamadas=None):
        object.__setattr__(self, "_interno", interno)
        object.__setattr__(self, "_manifiesto", manifiesto)
        object.__setattr__(self, "_sobre", sobre)
        object.__setattr__(self, "_firma", firma)
        object.__setattr__(
            self, "_llamadas", llamadas if llamadas is not None else []
        )

    def __getattribute__(self, nombre):
        if nombre not in ProveedorPublico._METODOS:
            raise AttributeError(
                "solo se permiten métodos públicos del proveedor: " + str(nombre)
            )
        return object.__getattribute__(self, nombre)

    def obtener_manifiesto(self, enlace_id, *, passcode=None, ahora=None):
        object.__getattribute__(self, "_llamadas").append("obtener_manifiesto")
        interno = object.__getattribute__(self, "_interno")
        respuesta = interno.obtener_manifiesto(
            enlace_id, passcode=passcode, ahora=ahora
        )
        transformar = object.__getattribute__(self, "_manifiesto")
        return transformar(respuesta) if transformar is not None else respuesta

    def obtener_sobre(self, enlace_id, *, passcode=None, ahora=None):
        object.__getattribute__(self, "_llamadas").append("obtener_sobre")
        interno = object.__getattribute__(self, "_interno")
        respuesta = interno.obtener_sobre(
            enlace_id, passcode=passcode, ahora=ahora
        )
        transformar = object.__getattribute__(self, "_sobre")
        return transformar(respuesta) if transformar is not None else respuesta

    def obtener_firma_plataforma(self, enlace_id):
        object.__getattribute__(self, "_llamadas").append(
            "obtener_firma_plataforma"
        )
        interno = object.__getattribute__(self, "_interno")
        firma = interno.obtener_firma_plataforma(enlace_id)
        transformar = object.__getattribute__(self, "_firma")
        return transformar(firma) if transformar is not None else firma


# ----------------------------------------------------------------------
# 1. Enlace válido, solo métodos públicos y auditoría del servidor
# ----------------------------------------------------------------------


@prueba
def test_enlace_valido_devuelve_valido_y_codigo_0():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-") as tmp:
        escenario = _crear_escenario(tmp)
        ruta_jwks = _escribir_jwks(tmp, _jwks_servidor(escenario["servidor"]))
        llamadas = []
        proveedor = ProveedorPublico(escenario["servidor"], llamadas=llamadas)
        antes = len(_eventos_auditoria(escenario["registro"]))
        resultado = _verificar(
            escenario,
            jwks=str(ruta_jwks),
            proveedor=proveedor,
            ahora=AHORA_VALIDO,
        )
        _assert_valido(resultado)
        assert resultado["verificacion"]["recursos_verificados"] > 0
        assert resultado["extracto_registro"] is None
        assert llamadas == [
            "obtener_manifiesto",
            "obtener_sobre",
            "obtener_firma_plataforma",
        ]
        eventos = _eventos_auditoria(escenario["registro"])
        assert len(eventos) == antes + 2
        assert [evento["outcome"] for evento in eventos] == [
            "success",
            "success",
        ]


@prueba
def test_composicion_vista_boveda_sin_firma_clinica_se_acepta():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-vista-") as tmp:
        escenario = _crear_escenario(tmp, alcances=("nutrition", "allergies"))
        paquete = _descifrar_paquete(escenario["emision"])
        composicion = next(
            entrada["resource"]
            for entrada in paquete["bundle"]["entry"]
            if entrada["resource"]["resourceType"] == "Composition"
        )
        extensiones = [
            ext
            for ext in composicion.get("extension", [])
            if ext.get("url") == pv.EXT_VISTA_BOVEDA_PACIENTE
        ]
        assert len(extensiones) == 1
        assert extensiones[0].get("valueBoolean") is True
        ref_composicion = "Composition/" + composicion["id"]
        provs = [
            entrada["resource"]
            for entrada in paquete["bundle"]["entry"]
            if entrada["resource"]["resourceType"] == "Provenance"
            and any(
                objetivo.get("reference") == ref_composicion
                for objetivo in entrada["resource"].get("target", [])
            )
        ]
        assert provs == []
        _assert_valido(_verificar(escenario, ahora=AHORA_VALIDO))


# ----------------------------------------------------------------------
# 2. Estado del enlace: expiración, revocación, passcode y revalidación
# ----------------------------------------------------------------------


@prueba
def test_enlace_expirado_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-exp-") as tmp:
        escenario = _crear_escenario(tmp, exp=EXP_PASADO)
        resultado = _verificar(escenario, ahora=EXP_PASADO + 1)
        _assert_invalido(resultado, "expirado")
        eventos = _eventos_auditoria(escenario["registro"])
        assert len(eventos) == 1
        assert eventos[0]["outcome"] == "expired"


@prueba
def test_enlace_revocado_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-rev-") as tmp:
        escenario = _crear_escenario(tmp)
        escenario["servidor"].revocar(escenario["emision"]["enlace_id"])
        resultado = _verificar(escenario, ahora=AHORA_VALIDO)
        _assert_invalido(resultado, "revocado")
        eventos = _eventos_auditoria(escenario["registro"])
        assert len(eventos) == 1
        assert eventos[0]["outcome"] == "revoked"


@prueba
def test_passcode_incorrecto_invalido_y_correcto_valido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-codigo-") as tmp:
        escenario = _crear_escenario(
            tmp, passcode="clave-correcta-sintetica"
        )
        incorrecto = _verificar(
            escenario,
            passcode="clave-incorrecta-sintetica",
            ahora=AHORA_VALIDO,
        )
        _assert_invalido(incorrecto, "código de acceso", "denied")
        eventos = _eventos_auditoria(escenario["registro"])
        assert len(eventos) == 1
        assert eventos[0]["outcome"] == "denied"
        correcto = _verificar(
            escenario,
            passcode="clave-correcta-sintetica",
            ahora=AHORA_VALIDO,
        )
        _assert_valido(correcto)
        eventos = _eventos_auditoria(escenario["registro"])
        assert [evento["outcome"] for evento in eventos] == [
            "denied",
            "success",
            "success",
        ]


@prueba
def test_proveedor_archivo_falla_en_cerrado_sin_verificador_de_passcode():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-archivo-codigo-") as tmp:
        passcode_correcto = "clave-correcta-sintetica"
        escenario = _crear_escenario(tmp, passcode=passcode_correcto)
        jwks = _jwks_servidor(escenario["servidor"])
        profesional_id = escenario["ficha"]["profesional"]["id"]
        extra = cc.export_jwks(
            [{"clave": PUB_CLINICO, "kid": profesional_id}],
            issuer=pv.ISSUER_PLATAFORMA,
        )
        jwks["keys"] = list(jwks["keys"]) + list(extra["keys"])
        instantanea = Path(tmp) / "publico"
        instantanea.mkdir()
        (instantanea / "manifiesto.json").write_bytes(
            cc.canonical_json(escenario["emision"]["manifiesto"])
        )
        (instantanea / "sobre.json").write_bytes(
            cc.canonical_json(escenario["emision"]["sobre"])
        )
        (instantanea / "firma.json").write_bytes(
            cc.canonical_json(escenario["emision"]["firma_plataforma"])
        )
        enlace = escenario["emision"]["enlace"]

        # Sin verificador de passcode, el proveedor de archivo deniega aunque
        # el código entregado sea el correcto (falla en cerrado).
        proveedor_sin_verificador = ecv.ProveedorEntregaArchivo(instantanea)
        resultado = ecv.verificar_enlace_externo(
            enlace,
            jwks,
            proveedor_sin_verificador,
            passcode=passcode_correcto,
            ahora=AHORA_VALIDO,
            clave_publica_profesional=PUB_CLINICO,
        )
        _assert_invalido(resultado, "código de acceso", "denied")

        # Con verificador adecuado: passcode incorrecto INVÁLIDO; correcto VÁLIDO.
        def verificar_passcode(candidato):
            return hmac.compare_digest(candidato, passcode_correcto)

        proveedor_con_verificador = ecv.ProveedorEntregaArchivo(
            instantanea, verificador_passcode=verificar_passcode
        )
        incorrecto = ecv.verificar_enlace_externo(
            enlace,
            jwks,
            proveedor_con_verificador,
            passcode="clave-incorrecta-sintetica",
            ahora=AHORA_VALIDO,
            clave_publica_profesional=PUB_CLINICO,
        )
        _assert_invalido(incorrecto, "código de acceso", "denied")
        correcto = ecv.verificar_enlace_externo(
            enlace,
            jwks,
            proveedor_con_verificador,
            passcode=passcode_correcto,
            ahora=AHORA_VALIDO,
            clave_publica_profesional=PUB_CLINICO,
        )
        _assert_valido(correcto)


@prueba
def test_proveedor_sin_confirmacion_de_passcode_devuelve_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-sin-confirmacion-") as tmp:
        escenario = _crear_escenario(
            tmp, passcode="clave-correcta-sintetica"
        )

        def quitar_confirmacion(respuesta):
            copia = copy.deepcopy(respuesta)
            copia.pop("passcode_verificado", None)
            return copia

        proveedor = ProveedorPublico(
            escenario["servidor"], manifiesto=quitar_confirmacion
        )
        resultado = _verificar(
            escenario,
            proveedor=proveedor,
            passcode="clave-correcta-sintetica",
            ahora=AHORA_VALIDO,
        )
        _assert_invalido(resultado, "no confirmó", "código de acceso")


class _ProveedorFijo:
    def __init__(self, manifiesto):
        self._manifiesto = copy.deepcopy(manifiesto)

    def obtener_manifiesto(self, enlace_id, *, passcode=None, ahora=None):
        return {
            "entregado": True,
            "motivo": "success",
            "manifiesto": copy.deepcopy(self._manifiesto),
        }

    def obtener_sobre(self, enlace_id, *, passcode=None, ahora=None):
        raise AssertionError("no debía solicitarse el sobre con el enlace rechazado")

    def obtener_firma_plataforma(self, enlace_id):
        raise AssertionError("no debía solicitarse la firma con el enlace rechazado")


@prueba
def test_receptor_revalida_expiracion_y_revocacion_con_validar_manifiesto():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-local-exp-") as tmp:
        escenario = _crear_escenario(tmp, exp=EXP_PASADO)
        resultado = _verificar(
            escenario,
            proveedor=_ProveedorFijo(escenario["emision"]["manifiesto"]),
            ahora=EXP_PASADO + 5,
        )
        _assert_invalido(resultado, "expirado")
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-local-rev-") as tmp:
        escenario = _crear_escenario(tmp)
        manifiesto = copy.deepcopy(escenario["emision"]["manifiesto"])
        manifiesto["revoked"] = True
        resultado = _verificar(
            escenario,
            proveedor=_ProveedorFijo(manifiesto),
            ahora=AHORA_VALIDO,
        )
        _assert_invalido(resultado, "revocado")


# ----------------------------------------------------------------------
# 3. Sobre, firma de plataforma, JWKS y alg_version
# ----------------------------------------------------------------------


@prueba
def test_sobre_alterado_en_un_byte_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-sobre-") as tmp:
        escenario = _crear_escenario(tmp)

        def transformar(respuesta):
            copia = copy.deepcopy(respuesta)
            if copia.get("entregado") is True:
                copia["sobre"] = _alterar_sobre_un_byte(copia["sobre"])
            return copia

        proveedor = ProveedorPublico(escenario["servidor"], sobre=transformar)
        resultado = _verificar(
            escenario, proveedor=proveedor, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado, "descifrado", "AES-256-GCM")
        assert len(_eventos_auditoria(escenario["registro"])) == 2


@prueba
def test_firma_plataforma_alterada_es_invalida():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-firma-") as tmp:
        escenario = _crear_escenario(tmp)
        proveedor = ProveedorPublico(
            escenario["servidor"], firma=_alterar_firma_plataforma
        )
        resultado = _verificar(
            escenario, proveedor=proveedor, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado, "firma de plataforma inválida")
        assert len(_eventos_auditoria(escenario["registro"])) == 2


@prueba
def test_kid_sustituido_e_issuer_invalido_en_jwks_son_rechazados():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-jwks-") as tmp:
        escenario = _crear_escenario(tmp)
        jwks_kid = _jwks_servidor(escenario["servidor"])
        jwks_kid["keys"][0]["kid"] = "kid-sustituido-sintetico"
        resultado_kid = _verificar(
            escenario, jwks=jwks_kid, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado_kid, "jwks", "clave")
        jwks_issuer = _jwks_servidor(escenario["servidor"])
        jwks_issuer["issuer"] = "https://emisor-no-confiable.invalid"
        resultado_issuer = _verificar(
            escenario, jwks=jwks_issuer, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado_issuer, "issuer")


@prueba
def test_alg_version_ml_dsa_en_firma_de_plataforma_es_rechazado():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-alg-") as tmp:
        escenario = _crear_escenario(tmp)

        def cambiar_alg(firma):
            copia = copy.deepcopy(firma)
            copia["alg"] = cc.ALG_MLDSA_FUTURE
            return copia

        proveedor = ProveedorPublico(escenario["servidor"], firma=cambiar_alg)
        resultado = _verificar(
            escenario, proveedor=proveedor, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado, "alg_version", cc.ALG_MLDSA_FUTURE)


# ----------------------------------------------------------------------
# 4. Recursos descifrados: hash canónico y firma clínica del Provenance
# ----------------------------------------------------------------------


@prueba
def test_recurso_alterado_en_un_byte_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-recurso-") as tmp:
        escenario = _crear_escenario(tmp)
        paquete = _descifrar_paquete(escenario["emision"])
        alterado = False
        for entrada in paquete["bundle"]["entry"]:
            recurso = entrada["resource"]
            if recurso.get("resourceType") == "Observation":
                cantidad = recurso.get("valueQuantity")
                if isinstance(cantidad, dict) and isinstance(
                    cantidad.get("value"), (int, float)
                ):
                    cantidad["value"] = cantidad["value"] + 1
                else:
                    codigo = recurso.setdefault("code", {})
                    codigo["text"] = str(codigo.get("text", "")) + " X"
                alterado = True
                break
        assert alterado
        sobre, firma = _re_empaquetar(escenario["emision"], paquete)
        proveedor = ProveedorPublico(
            escenario["servidor"],
            sobre=_reemplazar_sobre(sobre),
            firma=_reemplazar_firma(firma),
        )
        resultado = _verificar(
            escenario, proveedor=proveedor, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado, "huella canónica")


@prueba
def test_provenance_con_firma_clinica_invalida_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-clinica-") as tmp:
        escenario = _crear_escenario(tmp)
        paquete = _descifrar_paquete(escenario["emision"])
        provenance = next(
            entrada["resource"]
            for entrada in paquete["bundle"]["entry"]
            if entrada["resource"]["resourceType"] == "Provenance"
        )
        firma_clinica = bytearray(
            base64.b64decode(provenance["signature"][0]["data"])
        )
        firma_clinica[0] ^= 0x01
        provenance["signature"][0]["data"] = base64.b64encode(
            bytes(firma_clinica)
        ).decode("ascii")
        sobre, firma = _re_empaquetar(escenario["emision"], paquete)
        proveedor = ProveedorPublico(
            escenario["servidor"],
            sobre=_reemplazar_sobre(sobre),
            firma=_reemplazar_firma(firma),
        )
        resultado = _verificar(
            escenario, proveedor=proveedor, ahora=AHORA_VALIDO
        )
        _assert_invalido(resultado, "firma del profesional")


# ----------------------------------------------------------------------
# 5. Extracto del registro: cadena, secuencia y manifiestos de bloque
# ----------------------------------------------------------------------


def _nuevo_extracto(directorio):
    carril = wdl.CarrilRegistro(
        Path(directorio),
        PRIV_REGISTRO,
        PUB_REGISTRO,
        ledger_type="audit",
        alg_version=cc.ALG_ED25519_V1,
        tamano_bloque=2,
        platform_key_id=PLATAFORMA_ID,
    )
    for indice in range(4):
        carril.append(
            {
                "event_id": "evento-sintetico-%04d" % indice,
                "timestamp_utc": "2026-12-21T15:%02d:00Z" % indice,
                "access_channel": "app",
                "outcome": "success",
                "alg_version": cc.ALG_ED25519_V1,
            }
        )
    carril.cerrar()
    return Path(directorio)


def _jwks_con_registro(servidor):
    documento = servidor.jwks()
    extra = cc.export_jwks(
        [{"clave": PUB_REGISTRO, "kid": PLATAFORMA_ID}],
        issuer=pv.ISSUER_PLATAFORMA,
    )
    return {
        "issuer": documento["issuer"],
        "keys": list(documento["keys"]) + list(extra["keys"]),
    }


def _verificar_con_extracto(escenario, extracto, **kwargs):
    jwks = kwargs.pop("jwks", None)
    if jwks is None:
        jwks = _jwks_con_registro(escenario["servidor"])
    return _verificar(
        escenario,
        jwks=jwks,
        extracto_registro=str(extracto),
        ahora=AHORA_VALIDO,
        ledger_type=kwargs.pop("ledger_type", "audit"),
        **kwargs,
    )


def _leer_lineas_events(extracto):
    ruta = Path(extracto) / "events.jsonl"
    lineas = ruta.read_bytes().split(b"\n")
    if lineas and lineas[-1] == b"":
        lineas = lineas[:-1]
    return ruta, lineas


def _modificar_evento(extracto, indice, cambios):
    ruta, lineas = _leer_lineas_events(extracto)
    evento = json.loads(lineas[indice].decode("utf-8"))
    evento.update(cambios)
    lineas[indice] = cc.canonical_json(evento)
    ruta.write_bytes(b"\n".join(lineas) + b"\n")


def _borrar_linea(extracto, indice):
    ruta, lineas = _leer_lineas_events(extracto)
    del lineas[indice]
    ruta.write_bytes(b"\n".join(lineas) + b"\n")


def _re_firmar_manifiesto(ruta_manifiesto, manifiesto):
    contenido = cc.canonical_json(manifiesto) + b"\n"
    ruta_manifiesto.write_bytes(contenido)
    ruta_firma = ruta_manifiesto.with_name(
        ruta_manifiesto.name.replace(".manifest.json", ".manifest.sig")
    )
    ruta_firma.write_bytes(cc.sign(PRIV_REGISTRO, contenido))


@prueba
def test_extracto_registro_cadena_valida_devuelve_valido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-extracto-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        ruta_jwks = _escribir_jwks(tmp, _jwks_con_registro(escenario["servidor"]))
        resultado = _verificar_con_extracto(
            escenario,
            extracto,
            jwks=str(ruta_jwks),
            ledger_type="audit",
        )
        _assert_valido(resultado)
        assert resultado["extracto_registro"]["eventos"] == 4
        assert resultado["extracto_registro"]["bloques"] == 2


@prueba
def test_extracto_registro_salto_de_seq_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-seq-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        _modificar_evento(extracto, 1, {"seq": 5})
        resultado = _verificar_con_extracto(escenario, extracto)
        _assert_invalido(resultado, "seq")


@prueba
def test_extracto_registro_borrado_linea_intermedia_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-borrado-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        _borrar_linea(extracto, 1)
        resultado = _verificar_con_extracto(escenario, extracto)
        _assert_invalido(resultado, "seq")


@prueba
def test_extracto_registro_manifiesto_alterado_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-manifiesto-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        ruta_manifiesto = extracto / "blocks" / "block-0001.manifest.json"
        manifiesto = json.loads(ruta_manifiesto.read_text(encoding="utf-8"))
        manifiesto["closed_at"] = "2020-01-01T00:00:00Z"
        ruta_manifiesto.write_bytes(cc.canonical_json(manifiesto) + b"\n")
        resultado = _verificar_con_extracto(escenario, extracto)
        _assert_invalido(resultado, "firma inválida")


@prueba
def test_extracto_registro_alg_no_implementado_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-ext-alg-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        ruta_manifiesto = extracto / "blocks" / "block-0001.manifest.json"
        manifiesto = json.loads(ruta_manifiesto.read_text(encoding="utf-8"))
        manifiesto["alg_version"] = cc.ALG_MLDSA_FUTURE
        _re_firmar_manifiesto(ruta_manifiesto, manifiesto)
        resultado = _verificar_con_extracto(escenario, extracto)
        _assert_invalido(resultado, "alg_version", cc.ALG_MLDSA_FUTURE)


@prueba
def test_extracto_registro_booleano_en_manifiesto_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-ext-bool-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        ruta_manifiesto = extracto / "blocks" / "block-0001.manifest.json"
        manifiesto = json.loads(ruta_manifiesto.read_text(encoding="utf-8"))
        manifiesto["first_seq"] = True
        _re_firmar_manifiesto(ruta_manifiesto, manifiesto)
        resultado = _verificar_con_extracto(escenario, extracto)
        _assert_invalido(resultado, "first_seq")


@prueba
def test_extracto_registro_rango_invertido_es_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-ext-rango-") as tmp:
        escenario = _crear_escenario(tmp)
        extracto = _nuevo_extracto(Path(tmp) / "extracto")
        ruta_manifiesto = extracto / "blocks" / "block-0001.manifest.json"
        manifiesto = json.loads(ruta_manifiesto.read_text(encoding="utf-8"))
        manifiesto["first_seq"] = 2
        manifiesto["last_seq"] = 1
        manifiesto["event_count"] = 0
        _re_firmar_manifiesto(ruta_manifiesto, manifiesto)
        resultado = _verificar_con_extracto(escenario, extracto)
        _assert_invalido(resultado, "rango invertido")


# ----------------------------------------------------------------------
# 6. Interfaz de línea de comandos
# ----------------------------------------------------------------------


@prueba
def test_cli_devuelve_codigo_0_para_valido_y_1_para_invalido():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-cli-") as tmp:
        escenario = _crear_escenario(tmp)
        jwks = _jwks_servidor(escenario["servidor"])
        profesional_id = escenario["ficha"]["profesional"]["id"]
        extra = cc.export_jwks(
            [{"clave": PUB_CLINICO, "kid": profesional_id}],
            issuer=pv.ISSUER_PLATAFORMA,
        )
        jwks["keys"] = list(jwks["keys"]) + list(extra["keys"])
        ruta_jwks = _escribir_jwks(tmp, jwks)
        enlace = escenario["emision"]["enlace"]

        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            codigo = ecv.main(
                [enlace, "--jwks", str(ruta_jwks), "--ahora", str(AHORA_VALIDO)],
                proveedor=escenario["servidor"],
            )
        assert codigo == 0, salida.getvalue()
        assert salida.getvalue().strip() == ecv.VEREDICTO_VALIDO

        # Instantánea pública para la ruta sin proveedor inyectado.
        instantanea = Path(tmp) / "publico"
        instantanea.mkdir()
        (instantanea / "manifiesto.json").write_bytes(
            cc.canonical_json(escenario["emision"]["manifiesto"])
        )
        (instantanea / "sobre.json").write_bytes(
            cc.canonical_json(escenario["emision"]["sobre"])
        )
        (instantanea / "firma.json").write_bytes(
            cc.canonical_json(escenario["emision"]["firma_plataforma"])
        )
        salida_archivo = io.StringIO()
        with contextlib.redirect_stdout(salida_archivo):
            codigo_archivo = ecv.main(
                [
                    enlace,
                    "--jwks",
                    str(ruta_jwks),
                    "--proveedor-archivo",
                    str(instantanea),
                    "--ahora",
                    str(AHORA_VALIDO),
                ]
            )
        assert codigo_archivo == 0, salida_archivo.getvalue()
        assert salida_archivo.getvalue().strip() == ecv.VEREDICTO_VALIDO

        def transformar(respuesta):
            copia = copy.deepcopy(respuesta)
            if copia.get("entregado") is True:
                copia["sobre"] = _alterar_sobre_un_byte(copia["sobre"])
            return copia

        proveedor_invalido = ProveedorPublico(
            escenario["servidor"], sobre=transformar
        )
        salida_invalida = io.StringIO()
        with contextlib.redirect_stdout(salida_invalida):
            codigo_invalido = ecv.main(
                [enlace, "--jwks", str(ruta_jwks), "--ahora", str(AHORA_VALIDO)],
                proveedor=proveedor_invalido,
            )
        assert codigo_invalido == 1
        texto = salida_invalida.getvalue().strip()
        assert texto.startswith(ecv.VEREDICTO_INVALIDO + ":")
        assert "AES-256-GCM" in texto


@prueba
def test_cli_passcode_acceso_json_rechazo_kid_distinto_y_revalidacion_fresca():
    with tempfile.TemporaryDirectory(prefix="protocolo-verificador-extra-") as tmp:
        passcode_ok = "codigo-cli-sintetico-123"
        escenario = _crear_escenario(tmp, passcode=passcode_ok)
        jwks = _jwks_servidor(escenario["servidor"])
        profesional_id = escenario["ficha"]["profesional"]["id"]
        extra = cc.export_jwks(
            [{"clave": PUB_CLINICO, "kid": profesional_id}],
            issuer=pv.ISSUER_PLATAFORMA,
        )
        jwks["keys"] = list(jwks["keys"]) + list(extra["keys"])
        ruta_jwks = _escribir_jwks(tmp, jwks)
        enlace = escenario["emision"]["enlace"]

        instantanea = Path(tmp) / "publico"
        instantanea.mkdir()
        (instantanea / "manifiesto.json").write_bytes(
            cc.canonical_json(escenario["emision"]["manifiesto"])
        )
        (instantanea / "sobre.json").write_bytes(
            cc.canonical_json(escenario["emision"]["sobre"])
        )
        (instantanea / "firma.json").write_bytes(
            cc.canonical_json(escenario["emision"]["firma_plataforma"])
        )
        ruta_acceso = (
            Path(tmp) / "servidor" / "enlaces" / escenario["emision"]["enlace_id"] / "acceso.json"
        )

        # CLI con --passcode y sin --acceso-json falla en cerrado.
        salida_cerrado = io.StringIO()
        with contextlib.redirect_stdout(salida_cerrado):
            cod_cerrado = ecv.main(
                [
                    enlace,
                    "--jwks",
                    str(ruta_jwks),
                    "--proveedor-archivo",
                    str(instantanea),
                    "--passcode",
                    passcode_ok,
                    "--ahora",
                    str(AHORA_VALIDO),
                ]
            )
        assert cod_cerrado == 1

        # CLI con --passcode incorrecto y --acceso-json falla.
        salida_malo = io.StringIO()
        with contextlib.redirect_stdout(salida_malo):
            cod_malo = ecv.main(
                [
                    enlace,
                    "--jwks",
                    str(ruta_jwks),
                    "--proveedor-archivo",
                    str(instantanea),
                    "--acceso-json",
                    str(ruta_acceso),
                    "--passcode",
                    "codigo-incorrecto",
                    "--ahora",
                    str(AHORA_VALIDO),
                ]
            )
        assert cod_malo == 1

        # CLI con --passcode correcto y --acceso-json pasa.
        salida_ok = io.StringIO()
        with contextlib.redirect_stdout(salida_ok):
            cod_ok = ecv.main(
                [
                    enlace,
                    "--jwks",
                    str(ruta_jwks),
                    "--proveedor-archivo",
                    str(instantanea),
                    "--acceso-json",
                    str(ruta_acceso),
                    "--passcode",
                    passcode_ok,
                    "--ahora",
                    str(AHORA_VALIDO),
                ]
            )
        assert cod_ok == 0, salida_ok.getvalue()

        # _resolver_clave_clinica ya no cae en fallback permisivo si kid no coincide.
        jwks_kid_distinto = _jwks_servidor(escenario["servidor"])
        extra_malo = cc.export_jwks(
            [{"clave": PUB_CLINICO, "kid": "otro-profesional-no-coincide"}],
            issuer=pv.ISSUER_PLATAFORMA,
        )
        jwks_kid_distinto["keys"] = list(jwks_kid_distinto["keys"]) + list(extra_malo["keys"])
        res_kid = _verificar(
            escenario,
            jwks=jwks_kid_distinto,
            passcode=passcode_ok,
            ahora=AHORA_VALIDO,
            clave_publica_profesional=None,
        )
        _assert_invalido(res_kid, "profesional")

        # Revalidación sobre metadatos frescos devueltos por obtener_sobre.
        def marcar_revocado_fresco(respuesta):
            copia = copy.deepcopy(respuesta)
            if copia.get("entregado") is True:
                copia["revoked"] = True
            return copia

        res_fresco_rev = _verificar(
            escenario,
            proveedor=ProveedorPublico(escenario["servidor"], sobre=marcar_revocado_fresco),
            passcode=passcode_ok,
            ahora=AHORA_VALIDO,
        )
        _assert_invalido(res_fresco_rev, "revocado")

        def marcar_expirado_fresco(respuesta):
            copia = copy.deepcopy(respuesta)
            if copia.get("entregado") is True:
                m = copy.deepcopy(escenario["emision"]["manifiesto"])
                m["exp"] = AHORA_VALIDO - 1
                copia["manifiesto"] = m
            return copia

        res_fresco_exp = _verificar(
            escenario,
            proveedor=ProveedorPublico(escenario["servidor"], sobre=marcar_expirado_fresco),
            passcode=passcode_ok,
            ahora=AHORA_VALIDO,
        )
        _assert_invalido(res_fresco_exp, "exp")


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
