"""Pruebas de la bóveda del paciente y enlaces SMART Health Links del Protocolo NutriPlace v1.0.

Ejecutar con:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/test_patient_vault.py

Sin red, sin datos reales y sin dependencias distintas de cryptography>=42.
"""

import base64
import copy
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "reference"))
sys.path.insert(0, str(RAIZ / "verifier"))

import crypto_core as cc
import fhir_nutrition_builder as fnb
import patient_vault as pv
import worm_dual_ledger as wdl
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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
            "se esperaba " + tipo.__name__ + " y se obtuvo "
            + type(exc).__name__ + ": " + str(exc)
        )
    raise AssertionError("se esperaba " + tipo.__name__ + " y no se lanzó error")


TS = "2026-12-21T15:00:00Z"
EXP_FUTURO = 1_900_000_000
EXP_PASADO = 1_700_000_000
PACIENTE_SINT = "paciente-sintetico-boveda-001"
PLATAFORMA_ID = "plataforma-sintetica-001"
PRIV_REGISTRO = Ed25519PrivateKey.generate()
PUB_REGISTRO = PRIV_REGISTRO.public_key()
PRIV_CLINICO = Ed25519PrivateKey.generate()
PUB_CLINICO = PRIV_CLINICO.public_key()
P256_PRIV = ec.generate_private_key(ec.SECP256R1())
SEMILLA_SAL = b"semilla-sintetica-de-auditoria-001"


# ----------------------------------------------------------------------
# Utilidades de las pruebas
# ----------------------------------------------------------------------


def _b64url(datos):
    return base64.urlsafe_b64encode(bytes(datos)).rstrip(b"=").decode("ascii")


def _representaciones(clave):
    return {
        clave.hex(),
        base64.b64encode(clave).decode("ascii"),
        base64.urlsafe_b64encode(clave).decode("ascii"),
        _b64url(clave),
    }


def _leer_archivos(dir_base):
    for ruta in sorted(Path(dir_base).rglob("*")):
        if ruta.is_file():
            yield ruta, ruta.read_bytes()


def _muestras_clinicas(bundle):
    muestras = set()

    def recorrer(valor):
        if isinstance(valor, dict):
            for clave, interno in valor.items():
                if (
                    clave in ("text", "display")
                    and isinstance(interno, str)
                    and len(interno) >= 12
                    and not interno.startswith("http")
                ):
                    muestras.add(interno)
                else:
                    recorrer(interno)
        elif isinstance(valor, list):
            for item in valor:
                recorrer(item)

    recorrer(bundle)
    return sorted(muestras)


def _aad_manifiesto(manifiesto):
    return cc.canonical_json(
        {
            "v": 1,
            "url": manifiesto["url"],
            "exp": manifiesto["exp"],
            "flag": manifiesto["flag"],
            "scope": list(manifiesto["scope"]),
        }
    )


def _assert_sin_texto_plano(dir_base, muestras, etiqueta):
    for ruta, datos in _leer_archivos(dir_base):
        for muestra in muestras:
            assert muestra.encode("utf-8") not in datos, (
                "texto plano clínico filtrado en " + etiqueta + ": "
                + ruta.name + " contiene " + muestra
            )


def _assert_sin_clave(dir_base, clave, etiqueta):
    representaciones = _representaciones(clave)
    for ruta, datos in _leer_archivos(dir_base):
        for forma in representaciones:
            assert forma.encode("ascii") not in datos, (
                "material de llave filtrado en " + etiqueta + ": " + ruta.name
            )


def _assert_sin_representaciones_en_texto(texto, clave, etiqueta):
    for forma in _representaciones(clave):
        assert forma not in texto, "material de llave filtrado en " + etiqueta


def _assert_evento_auditoria(evento, outcome, canal, proposito):
    assert set(evento.keys()) == set(pv.CAMPOS_EVENTO_AUDITORIA), sorted(evento.keys())
    assert evento["outcome"] == outcome, evento["outcome"]
    assert evento["access_channel"] == canal, evento["access_channel"]
    assert evento["purpose_of_use"] == proposito, evento["purpose_of_use"]
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        evento["event_id"],
    )
    assert re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
        evento["timestamp_utc"],
    )
    for campo in ("actor_hash", "patient_hash_salted", "prev_event_hash", "event_hash"):
        assert re.fullmatch(r"[0-9a-f]{64}", evento[campo]), campo
    if canal == "break_glass":
        assert evento["consent_hash"] is None
        assert evento["actor_role"] == "emergency_responder"
    else:
        assert re.fullmatch(r"[0-9a-f]{64}", evento["consent_hash"])
        assert evento["actor_role"] == "external_recipient"
    assert isinstance(evento["institution_id"], str) and evento["institution_id"]
    assert evento["scope_accessed"]
    assert len(set(evento["scope_accessed"])) == len(evento["scope_accessed"])
    assert evento["alg_version"] in cc.ALG_IMPLEMENTADOS


def _cadena_auditoria(registro):
    lineas = registro.auditoria.events_path.read_text(encoding="utf-8").splitlines()
    eventos = [json.loads(linea) for linea in lineas if linea.strip()]
    for indice, evento in enumerate(eventos):
        assert evento["seq"] == indice + 1
        if indice == 0:
            assert evento["prev_event_hash"] == cc.GENESIS_HASH
        else:
            assert evento["prev_event_hash"] == eventos[indice - 1]["event_hash"]
    return eventos


def _cerrar_y_verificar_auditoria(registro):
    registro.cerrar()
    ok, mensaje = wdl.verificar_carril(registro.auditoria.dir, PUB_REGISTRO, "audit")
    assert ok, mensaje
    return _cadena_auditoria(registro)


def _nuevo_registro(tmp):
    return wdl.RegistroDual(
        Path(tmp) / "registro",
        PRIV_REGISTRO,
        PUB_REGISTRO,
        platform_key_id=PLATAFORMA_ID,
        alg_version=cc.ALG_ED25519_V1,
        tamano_bloque=50,
    )


def _nuevo_servidor(tmp, registro):
    return pv.ServidorEnlacesSimulado(
        Path(tmp) / "servidor",
        registro_auditoria=registro,
        paciente_id=PACIENTE_SINT,
        semilla_sal=SEMILLA_SAL,
        llave_plataforma=P256_PRIV,
    )


def _refs_bundle(bundle):
    return [e["resource"]["resourceType"] + "/" + e["resource"]["id"] for e in bundle["entry"]]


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


# ----------------------------------------------------------------------
# 1. Bóveda cifrada, sin texto plano y recuperación Shamir 2 de 3
# ----------------------------------------------------------------------


@prueba
def test_boveda_almacen_cifrado_y_shamir_2_de_3():
    ficha = fnb.construir_ficha_nutricional(fecha=TS)
    muestras = _muestras_clinicas(ficha["bundle"])
    assert muestras
    assert any("proteína de leche" in m for m in muestras)
    assert any("Diagnóstico nutricional sintético" in m for m in muestras)

    with tempfile.TemporaryDirectory(prefix="protocolo-boveda-") as tmp:
        dir_boveda = Path(tmp) / "boveda"
        boveda = pv.BovedaPaciente(dir_boveda, PACIENTE_SINT)
        assert not hasattr(boveda, "_llave_profesional")
        assert not hasattr(boveda, "llave_publica_profesional")
        esperar_error(
            TypeError,
            pv.BovedaPaciente,
            Path(tmp) / "boveda-con-llave",
            PACIENTE_SINT,
            llave_profesional=PRIV_CLINICO,
        )
        # Sin Provenance firmado externamente, la bóveda rechaza el Bundle.
        esperar_error(ValueError, boveda.guardar_bundle, ficha["bundle"], fecha=TS)
        bundle_firmado = _firmar_bundle(ficha["bundle"])
        resultado = boveda.guardar_bundle(bundle_firmado, fecha=TS)
        esperados = [
            e for e in ficha["bundle"]["entry"]
            if e["resource"]["resourceType"] != "Provenance"
        ]
        assert resultado["guardados"] == len(esperados)
        assert resultado["timestamp"] == TS

        # El almacén persistido no contiene ninguna muestra clínica en claro.
        assert boveda.verificar_almacen_sin_texto_plano(muestras) is True
        registros = boveda.listar_recursos()
        assert len(registros) == len(esperados)
        for registro in registros:
            sobre = json.loads((dir_boveda / registro["archivo"]).read_text(encoding="utf-8"))
            assert sobre["alg"] == "AES-256-GCM"
            assert set(sobre.keys()) == {"v", "alg", "nonce", "ciphertext", "tag"}
            assert re.fullmatch(r"[0-9a-f]{64}", registro["canonical_fhir_sha256"])

        # Shamir 2 de 3: los tres pares reconstruyen la misma llave; uno falla.
        fragmentos = boveda.dividir_llave_recuperacion()
        assert len(fragmentos) == 3
        assert [f["x"] for f in fragmentos] == [1, 2, 3]
        assert all(f["k"] == 2 and f["n"] == 3 for f in fragmentos)
        llaves = []
        for i, j in ((0, 1), (0, 2), (1, 2)):
            llave = boveda.reconstruir_llave([fragmentos[i], fragmentos[j]])
            assert len(llave) == 32
            assert boveda.verificar_llave(llave) is True
            llaves.append(llave)
        assert llaves[0] == llaves[1] == llaves[2]
        for fragmento in fragmentos:
            esperar_error(ValueError, boveda.reconstruir_llave, [fragmento])
            esperar_error(ValueError, cc.shamir_combine, [fragmento], k=2)

        # Un fragmento alterado no coincide con el verificador de la bóveda.
        alterado = copy.deepcopy(fragmentos[0])
        bytes_y = bytearray.fromhex(alterado["y"])
        bytes_y[0] ^= 0xFF
        alterado["y"] = bytes(bytes_y).hex()
        esperar_error(
            ValueError,
            pv.BovedaPaciente.abrir_con_fragmentos,
            dir_boveda,
            PACIENTE_SINT,
            [alterado, fragmentos[1]],
        )

        # Cualquier par abre la bóveda y descifra el almacén persistido.
        reabierta = pv.BovedaPaciente.abrir_con_fragmentos(
            dir_boveda, PACIENTE_SINT, [fragmentos[0], fragmentos[2]]
        )
        assert reabierta.verificar_llave(llaves[0]) is True
        primero = reabierta.listar_recursos()[0]
        datos = reabierta._descifrar_registro(primero)
        assert isinstance(datos["recurso"].get("resourceType"), str)
        assert datos["recurso"]["resourceType"]
        assert datos["canonical_fhir_sha256"] == primero["canonical_fhir_sha256"]

        # La DEK y la llave efímera no se persisten en la bóveda.
        _assert_sin_clave(dir_boveda, llaves[0], "la bóveda")
        esperar_error(
            ValueError,
            pv.BovedaPaciente,
            dir_boveda,
            PACIENTE_SINT,
        )


# ----------------------------------------------------------------------
# 2. Enlace con alcance restringido, llave solo en el fragmento y firma
# ----------------------------------------------------------------------


@prueba
def test_enlace_alcance_restringido_firma_y_llave_en_fragmento():
    ficha = fnb.construir_ficha_nutricional(fecha=TS)
    muestras = _muestras_clinicas(ficha["bundle"])
    with tempfile.TemporaryDirectory(prefix="protocolo-enlace-") as tmp:
        dir_boveda = Path(tmp) / "boveda"
        boveda = pv.BovedaPaciente(dir_boveda, PACIENTE_SINT)
        boveda.guardar_bundle(_firmar_bundle(ficha["bundle"]), fecha=TS)
        registro = _nuevo_registro(tmp)
        servidor = _nuevo_servidor(tmp, registro)

        emision = boveda.emitir_enlace(
            servidor,
            alcances=["nutrition", "allergies"],
            etiqueta="Enlace sintetico de prueba",
            exp=EXP_FUTURO,
            flag="L",
        )
        manifiesto = emision["manifiesto"]
        sobre = emision["sobre"]
        enlace = emision["enlace"]
        pv.validar_manifiesto(manifiesto)
        assert set(manifiesto.keys()) == set(pv.CAMPOS_MANIFIESTO)
        assert manifiesto["scope"] == ["nutrition", "allergies"]
        assert manifiesto["passcode_required"] is False
        assert manifiesto["revoked"] is False
        assert manifiesto["flag"] == "L"
        assert manifiesto["jwks_issuer_url"] == pv.JWKS_ISSUER_URL

        # La llave efímera solo viaja en el fragmento posterior a '#'.
        assert enlace.startswith("shlink:/")
        assert "#" in enlace
        cabeza, fragmento = enlace.split("#", 1)
        datos_enlace = pv.parsear_enlace(enlace)
        clave_efimera = datos_enlace["clave_efimera"]
        assert len(clave_efimera) == 32
        assert fragmento == _b64url(clave_efimera)
        assert datos_enlace["id"] == emision["enlace_id"]
        _assert_sin_representaciones_en_texto(cabeza, clave_efimera, "cabecera shlink")
        _assert_sin_representaciones_en_texto(
            cc.canonical_json(manifiesto).decode("utf-8"),
            clave_efimera,
            "manifiesto",
        )
        _assert_sin_representaciones_en_texto(
            cc.canonical_json(sobre).decode("utf-8"),
            clave_efimera,
            "sobre cifrado",
        )
        _assert_sin_clave(Path(tmp) / "servidor", clave_efimera, "el servidor simulado")
        _assert_sin_clave(dir_boveda, clave_efimera, "la bóveda")

        # La DEK nunca toca el servidor ni cifra el sobre del enlace.
        fragmentos = boveda.dividir_llave_recuperacion()
        dek = boveda.reconstruir_llave([fragmentos[0], fragmentos[1]])
        _assert_sin_clave(Path(tmp) / "servidor", dek, "el servidor simulado")
        esperar_error(
            ValueError,
            cc.aes_gcm_decrypt,
            dek,
            sobre,
            _aad_manifiesto(manifiesto),
        )

        # Firma de plataforma es256-sha256-v1 verificable con la clave pública.
        firma = servidor.obtener_firma_plataforma(emision["enlace_id"])
        assert firma["alg"] == cc.ALG_ES256_V1 == "es256-sha256-v1"
        assert firma["key_id"] == cc.fingerprint(servidor.clave_publica_plataforma)
        assert firma["payload_sha256"] == cc.sha256_hex(cc.canonical_json(sobre))
        assert firma["canonical_fhir_sha256"] == emision["canonical_fhir_sha256"]
        assert pv.verificar_firma_plataforma(
            manifiesto, firma, servidor.clave_publica_plataforma
        ) is True
        manifiesto_alterado = copy.deepcopy(manifiesto)
        manifiesto_alterado["label"] = "Etiqueta alterada"
        assert pv.verificar_firma_plataforma(
            manifiesto_alterado, firma, servidor.clave_publica_plataforma
        ) is False
        jwks = servidor.jwks()
        assert len(jwks["keys"]) == 1
        assert jwks["keys"][0]["kid"] == firma["key_id"]
        assert jwks["keys"][0]["alg"] == "ES256"

        # Recepción: descifra y verifica alcance, hashes y firmas clínicas.
        recibido = pv.recibir_enlace(
            enlace,
            servidor,
            PUB_CLINICO,
            ahora=EXP_FUTURO - 10,
        )
        assert recibido["entregado"] is True
        assert recibido["motivo"] == "success"
        paquete = recibido["paquete"]
        bundle = paquete["bundle"]
        tipos = [e["resource"]["resourceType"] for e in bundle["entry"]]
        for tipo in (
            "Composition",
            "Patient",
            "Practitioner",
            "Observation",
            "NutritionOrder",
            "NutritionProduct",
            "CarePlan",
            "Procedure",
            "AllergyIntolerance",
            "Provenance",
        ):
            assert tipo in tipos, "falta " + tipo
        for fuera in (
            "Condition",
            "MedicationStatement",
            "Consent",
            "DiagnosticReport",
        ):
            assert fuera not in tipos, "recurso fuera de alcance incluido: " + fuera
        assert pv.ALCANCES_POR_TIPO["DiagnosticReport"] == ("laboratory",)
        assert pv.ALCANCES_POR_TIPO["Encounter"] == ("general_medicine",)
        assert "laboratory" in pv.ALCANCES_VALIDOS
        assert "general_medicine" in pv.ALCANCES_VALIDOS
        texto_paquete = json.dumps(paquete, ensure_ascii=False)
        assert "Diagnóstico nutricional sintético" not in texto_paquete
        assert "Medicamento sintético de ejemplo" not in texto_paquete
        assert "Suplemento nutricional sintético" not in texto_paquete

        # El almacén original conserva intactos recurso y Provenance firmado.
        for registro_boveda in boveda.listar_recursos():
            datos = boveda._descifrar_registro(registro_boveda)
            firma_original = base64.b64decode(
                datos["provenance"]["signature"][0]["data"]
            )
            assert cc.verify(
                PUB_CLINICO,
                firma_original,
                fnb.json_canonico_recurso(datos["recurso"]),
            )

        # Cada recurso clínico incluido conserva huella canónica y Provenance
        # original; la Composition recortada es una vista de la bóveda sin
        # firma del profesional.
        no_prov = [
            e["resource"] for e in bundle["entry"]
            if e["resource"]["resourceType"] != "Provenance"
        ]
        provs = [
            e["resource"] for e in bundle["entry"]
            if e["resource"]["resourceType"] == "Provenance"
        ]
        assert len(provs) == len(no_prov) - 1
        refs_incluidas = {r["resourceType"] + "/" + r["id"] for r in no_prov}
        resumen = {r["referencia"]: r for r in paquete["recursos"]}
        for recurso in no_prov:
            ref = recurso["resourceType"] + "/" + recurso["id"]
            huella = cc.sha256_hex(fnb.json_canonico_recurso(recurso))
            assert resumen[ref]["canonical_fhir_sha256"] == huella
            prov = [
                p for p in provs
                if any(t.get("reference") == ref for t in p.get("target", []))
            ]
            if recurso["resourceType"] == "Composition":
                assert pv._es_composicion_vista_boveda(recurso) is True
                ext_vista = [
                    e for e in recurso.get("extension", [])
                    if e["url"] == pv.EXT_VISTA_BOVEDA_PACIENTE
                ]
                assert len(ext_vista) == 1
                assert ext_vista[0]["valueBoolean"] is True
                assert prov == []
                assert resumen[ref]["provenance_id"] is None
                assert resumen[ref]["vista_boveda_paciente"] is True
                continue
            assert len(prov) == 1
            ext = [
                e for e in prov[0]["extension"]
                if e["url"] == "urn:nutriplace:protocol:v1:canonical-fhir-sha256"
            ]
            assert len(ext) == 1 and ext[0]["valueString"] == huella
            firma_clinica = base64.b64decode(prov[0]["signature"][0]["data"])
            assert cc.verify(
                PUB_CLINICO,
                firma_clinica,
                fnb.json_canonico_recurso(recurso),
            )
        assert recibido["verificacion"]["recursos_verificados"] == len(no_prov)
        assert recibido["verificacion"]["canonical_fhir_sha256"] == firma["canonical_fhir_sha256"]

        # Las secciones de la Composition solo referencian recursos incluidos.
        composicion = next(r for r in no_prov if r["resourceType"] == "Composition")
        for seccion in composicion.get("section", []):
            for item in seccion.get("entry", []):
                assert item["reference"] in refs_incluidas

        # Eventos success automáticos con canal shl_qr y propósito portability.
        assert len(recibido["eventos_auditoria"]) == 2
        for evento in recibido["eventos_auditoria"]:
            _assert_evento_auditoria(evento, "success", "shl_qr", "portability")
            assert evento["scope_accessed"] == ["nutrition", "allergies"]
        eventos = _cerrar_y_verificar_auditoria(registro)
        assert [e["outcome"] for e in eventos] == ["success", "success"]

        # El servidor tampoco ve el contenido clínico en claro.
        _assert_sin_texto_plano(Path(tmp) / "servidor", muestras, "el servidor simulado")


@prueba
def test_recorte_composicion_elimina_fuga_anidada_y_narrativa():
    composicion = fnb.construir_composition(
        "paciente-sintetico-001",
        "profesional-sintetico-001",
        fecha=TS,
        titulo="Resumen sintético de prueba",
        resource_id="comp-recorte-001",
        secciones=[
            {
                "title": "Nutrición",
                "text": "Narrativa nutricional sintética visible al paciente",
                "entry": [
                    {"reference": "Observation/o1"},
                    {"reference": "DiagnosticReport/d0"},
                ],
                "section": [
                    {
                        "title": "Laboratorio",
                        "text": "Texto clínico de laboratorio que no debe filtrarse",
                        "entry": [{"reference": "DiagnosticReport/d1"}],
                        "section": [
                            {
                                "title": "Subsección anidada",
                                "text": "Narrativa anidada sensible",
                                "entry": [{"reference": "Observation/o-no"}],
                            }
                        ],
                    },
                    {
                        "title": "Solo narrativa",
                        "text": "Narrativa de otra especialidad sin entradas",
                    },
                ],
            },
            {
                "title": "Laboratorio superior",
                "text": "Narrativa superior de laboratorio",
                "entry": [{"reference": "DiagnosticReport/d1"}],
            },
        ],
    )
    composicion["text"] = "Narrativa propia que no debe filtrarse"
    incluidas_refs = {"Observation/o1"}
    recortada = pv._recortar_composicion(composicion, incluidas_refs)
    texto = json.dumps(recortada, ensure_ascii=False)
    assert "Observation/o1" in texto
    for fuga in (
        "DiagnosticReport/d1",
        "DiagnosticReport/d0",
        "Observation/o-no",
        "Laboratorio",
        "laboratorio",
        "Narrativa propia",
        "Narrativa nutricional",
        "Texto clínico de laboratorio",
        "Narrativa anidada",
        "Narrativa de otra especialidad",
    ):
        assert fuga not in texto, fuga
    assert "text" not in recortada

    def _sin_texto(seccion):
        assert "text" not in seccion, seccion.get("title")
        for item in seccion.get("entry", []):
            assert item["reference"] in incluidas_refs
        for sub in seccion.get("section", []):
            _sin_texto(sub)

    assert recortada["section"]
    for seccion in recortada["section"]:
        _sin_texto(seccion)
    assert pv._es_composicion_vista_boveda(recortada) is True
    extensiones = [
        ext
        for ext in recortada.get("extension", [])
        if ext.get("url") == pv.EXT_VISTA_BOVEDA_PACIENTE
    ]
    assert len(extensiones) == 1
    assert extensiones[0].get("valueBoolean") is True


@prueba
def test_boveda_no_expone_funcion_de_firma_clinica():
    assert not hasattr(pv, "firmar_provenance_clinico")
    assert "firmar_provenance_clinico" not in pv.__all__
    for nombre in pv.__all__:
        assert nombre != "firmar_provenance_clinico"
    for nombre in dir(pv):
        if nombre.startswith("_"):
            continue
        atributo = getattr(pv, nombre)
        if callable(atributo) and not isinstance(atributo, type):
            minuscula = nombre.lower()
            assert "firmar" not in minuscula, nombre
            assert "provenance" not in minuscula, nombre


# ----------------------------------------------------------------------
# 3. Rechazos: código incorrecto, enlace expirado y enlace revocado
# ----------------------------------------------------------------------


@prueba
def test_rechazos_por_codigo_expiracion_y_revocacion_con_auditoria():
    ficha = fnb.construir_ficha_nutricional(fecha=TS)
    with tempfile.TemporaryDirectory(prefix="protocolo-rechazos-") as tmp:
        boveda = pv.BovedaPaciente(Path(tmp) / "boveda", PACIENTE_SINT)
        boveda.guardar_bundle(_firmar_bundle(ficha["bundle"]), fecha=TS)
        registro = _nuevo_registro(tmp)
        servidor = _nuevo_servidor(tmp, registro)

        # --- Código de acceso incorrecto (comparación en tiempo constante) ---
        passcode = "clave-acceso-sintetica-01"
        emision_codigo = boveda.emitir_enlace(
            servidor,
            alcances=["nutrition"],
            etiqueta="Enlace con codigo sintetico",
            exp=EXP_FUTURO,
            passcode=passcode,
        )
        assert emision_codigo["manifiesto"]["passcode_required"] is True
        id_codigo = emision_codigo["enlace_id"]
        dir_codigo = Path(tmp) / "servidor" / "enlaces" / id_codigo
        acceso = json.loads((dir_codigo / "acceso.json").read_text(encoding="utf-8"))
        assert acceso["passcode_required"] is True
        assert re.fullmatch(r"[0-9a-f]{32}", acceso["sal"])
        assert re.fullmatch(r"[0-9a-f]{64}", acceso["hash"])
        assert acceso["hash"] != cc.sha256_hex(passcode.encode("utf-8"))
        assert acceso["algoritmo"] == "pbkdf2_hmac_sha256"
        assert acceso["iteraciones"] == 200_000
        esperado_pbkdf2 = hashlib.pbkdf2_hmac(
            "sha256",
            passcode.encode("utf-8"),
            bytes.fromhex(acceso["sal"]),
            acceso["iteraciones"],
            dklen=32,
        ).hex()
        assert acceso["hash"] == esperado_pbkdf2
        assert acceso["hash"] != cc.hmac_hex(
            bytes.fromhex(acceso["sal"]), passcode.encode("utf-8")
        )
        for _, datos in _leer_archivos(Path(tmp) / "servidor"):
            assert passcode.encode("utf-8") not in datos, "passcode en claro en el servidor"

        rechazo_codigo = servidor.obtener_manifiesto(
            id_codigo, passcode="clave-equivocada", ahora=EXP_FUTURO - 10
        )
        assert rechazo_codigo["entregado"] is False
        assert rechazo_codigo["motivo"] == "denied"
        assert "manifiesto" not in rechazo_codigo
        _assert_evento_auditoria(
            rechazo_codigo["evento_auditoria"], "denied", "shl_qr", "portability"
        )

        sin_codigo = servidor.obtener_sobre(id_codigo, passcode=None, ahora=EXP_FUTURO - 10)
        assert sin_codigo["entregado"] is False
        assert sin_codigo["motivo"] == "denied"
        assert "sobre" not in sin_codigo
        _assert_evento_auditoria(
            sin_codigo["evento_auditoria"], "denied", "shl_qr", "portability"
        )

        correcto = servidor.obtener_manifiesto(
            id_codigo, passcode=passcode, ahora=EXP_FUTURO - 10
        )
        assert correcto["entregado"] is True
        assert correcto["motivo"] == "success"
        assert correcto["manifiesto"]["passcode_required"] is True
        _assert_evento_auditoria(
            correcto["evento_auditoria"], "success", "shl_qr", "portability"
        )

        # --- Enlace expirado ---
        emision_exp = boveda.emitir_enlace(
            servidor,
            alcances=["allergies"],
            etiqueta="Enlace expirado sintetico",
            exp=EXP_PASADO,
        )
        id_exp = emision_exp["enlace_id"]
        vigente = servidor.obtener_manifiesto(id_exp, ahora=EXP_PASADO - 1)
        assert vigente["entregado"] is True and vigente["motivo"] == "success"
        _assert_evento_auditoria(
            vigente["evento_auditoria"], "success", "shl_qr", "portability"
        )
        expirado_manifiesto = servidor.obtener_manifiesto(id_exp, ahora=EXP_PASADO + 5)
        assert expirado_manifiesto["entregado"] is False
        assert expirado_manifiesto["motivo"] == "expired"
        assert "manifiesto" not in expirado_manifiesto
        _assert_evento_auditoria(
            expirado_manifiesto["evento_auditoria"], "expired", "shl_qr", "portability"
        )
        expirado_sobre = servidor.obtener_sobre(id_exp, ahora=EXP_PASADO + 5)
        assert expirado_sobre["entregado"] is False
        assert expirado_sobre["motivo"] == "expired"
        assert "sobre" not in expirado_sobre
        _assert_evento_auditoria(
            expirado_sobre["evento_auditoria"], "expired", "shl_qr", "portability"
        )

        # --- Enlace revocado: deja de entregar manifiesto y sobre ---
        emision_rev = boveda.emitir_enlace(
            servidor,
            alcances=["nutrition"],
            etiqueta="Enlace a revocar sintetico",
            exp=EXP_FUTURO,
        )
        id_rev = emision_rev["enlace_id"]
        manifiesto_revocado = servidor.revocar(id_rev)
        assert manifiesto_revocado["revoked"] is True
        firma_revocada = servidor.obtener_firma_plataforma(id_rev)
        assert pv.verificar_firma_plataforma(
            manifiesto_revocado, firma_revocada, servidor.clave_publica_plataforma
        ) is True
        revocado_manifiesto = servidor.obtener_manifiesto(id_rev, ahora=EXP_FUTURO - 10)
        assert revocado_manifiesto["entregado"] is False
        assert revocado_manifiesto["motivo"] == "revoked"
        assert "manifiesto" not in revocado_manifiesto
        _assert_evento_auditoria(
            revocado_manifiesto["evento_auditoria"], "revoked", "shl_qr", "portability"
        )
        revocado_sobre = servidor.obtener_sobre(id_rev, ahora=EXP_FUTURO - 10)
        assert revocado_sobre["entregado"] is False
        assert revocado_sobre["motivo"] == "revoked"
        assert "sobre" not in revocado_sobre
        _assert_evento_auditoria(
            revocado_sobre["evento_auditoria"], "revoked", "shl_qr", "portability"
        )

        eventos = _cerrar_y_verificar_auditoria(registro)
        resultados = [e["outcome"] for e in eventos]
        assert resultados == [
            "denied",
            "denied",
            "success",
            "success",
            "expired",
            "expired",
            "revoked",
            "revoked",
        ], resultados
        for evento in eventos:
            assert evento["access_channel"] == "shl_qr"
            assert evento["purpose_of_use"] == "portability"


# ----------------------------------------------------------------------
# 4. Break-glass: extracto mínimo de emergencia y evento CRITICAL
# ----------------------------------------------------------------------


@prueba
def test_break_glass_extracto_minimo_y_evento_de_emergencia():
    paciente = fnb.construir_patient(fecha=TS)
    profesional = fnb.construir_practitioner(fecha=TS)
    observaciones = fnb.construir_observaciones_nutricionales(
        paciente["id"], profesional["id"], fecha=TS
    )
    alergia_grave = fnb.construir_allergy_intolerance(
        paciente["id"],
        profesional["id"],
        fecha=TS,
        resource_id="aler-grave-001",
        criticidad="high",
        texto="Alergia grave sintética a maní",
    )
    alergia_leve = fnb.construir_allergy_intolerance(
        paciente["id"],
        profesional["id"],
        fecha=TS,
        resource_id="aler-leve-001",
        criticidad="low",
        texto="Alergia leve sintética al polen",
    )
    med_activo = fnb.construir_medication_statement(
        paciente["id"],
        "medicamento",
        profesional_id=profesional["id"],
        fecha=TS,
        resource_id="med-activo-001",
        texto="Medicamento activo sintético",
        estado="active",
    )
    med_inactivo = fnb.construir_medication_statement(
        paciente["id"],
        "medicamento",
        profesional_id=profesional["id"],
        fecha=TS,
        resource_id="med-inactivo-001",
        texto="Medicamento inactivo sintético",
        estado="stopped",
    )
    suplemento_activo = fnb.construir_medication_statement(
        paciente["id"],
        "suplemento",
        profesional_id=profesional["id"],
        fecha=TS,
        resource_id="sup-activo-001",
        texto="Suplemento activo sintético",
        estado="active",
    )
    condicion_critica = fnb.construir_condition(
        paciente["id"],
        profesional["id"],
        fecha=TS,
        resource_id="cond-critica-001",
        texto="Condición crítica sintética",
    )
    condicion_critica["severity"] = {
        "coding": [
            {
                "system": "urn:nutriplace:protocolo:v1:CodeSystem:severidad-condicion",
                "code": "severe",
                "display": "Severe",
            }
        ]
    }
    condicion_leve = fnb.construir_condition(
        paciente["id"],
        profesional["id"],
        fecha=TS,
        resource_id="cond-leve-001",
        texto="Condición leve sintética",
    )
    bundle = fnb.construir_bundle_ips(
        paciente,
        profesional,
        observaciones,
        fecha=TS,
        alergias=[alergia_grave, alergia_leve],
        condiciones=[condicion_critica, condicion_leve],
        medicaciones=[med_activo, med_inactivo, suplemento_activo],
    )

    with tempfile.TemporaryDirectory(prefix="protocolo-emergencia-") as tmp:
        boveda = pv.BovedaPaciente(Path(tmp) / "boveda", PACIENTE_SINT)
        boveda.guardar_bundle(_firmar_bundle(bundle), fecha=TS)
        registro = _nuevo_registro(tmp)
        servidor = _nuevo_servidor(tmp, registro)

        emision = boveda.emitir_enlace(
            servidor,
            emergencia=True,
            etiqueta="Emergencia sintetica de prueba",
            exp=EXP_FUTURO,
        )
        assert emision["manifiesto"]["scope"] == ["break_glass"]
        recibido = pv.recibir_enlace(
            emision["enlace"],
            servidor,
            PUB_CLINICO,
            ahora=EXP_FUTURO - 10,
        )
        assert recibido["entregado"] is True
        paquete = recibido["paquete"]
        assert paquete["modo_emergencia"] is True
        assert paquete["alcances"] == ["break_glass"]
        refs = set(_refs_bundle(paquete["bundle"]))
        assert "AllergyIntolerance/aler-grave-001" in refs
        assert "AllergyIntolerance/aler-leve-001" not in refs
        assert "MedicationStatement/med-activo-001" in refs
        assert "MedicationStatement/med-inactivo-001" not in refs
        assert "MedicationStatement/sup-activo-001" not in refs
        assert "Condition/cond-critica-001" in refs
        assert "Condition/cond-leve-001" not in refs
        tipos = {e["resource"]["resourceType"] for e in paquete["bundle"]["entry"]}
        assert "Observation" not in tipos
        assert "NutritionOrder" not in tipos
        assert "CarePlan" not in tipos
        texto = json.dumps(paquete, ensure_ascii=False)
        assert "Alergia grave sintética a maní" in texto
        assert "Medicamento activo sintético" in texto
        assert "Condición crítica sintética" in texto
        assert "Alergia leve sintética al polen" not in texto
        assert "Medicamento inactivo sintético" not in texto
        assert "Suplemento activo sintético" not in texto
        assert "Condición leve sintética" not in texto

        assert len(recibido["eventos_auditoria"]) == 2
        for evento in recibido["eventos_auditoria"]:
            _assert_evento_auditoria(evento, "success", "break_glass", "emergency")
            assert evento["scope_accessed"] == ["break_glass"]

        # Un intento sobre un enlace de emergencia revocado también conserva
        # access_channel break_glass y purpose_of_use emergency.
        emision_rev = boveda.emitir_enlace(
            servidor, emergencia=True, etiqueta="Emergencia a revocar", exp=EXP_FUTURO
        )
        servidor.revocar(emision_rev["enlace_id"])
        rechazo = servidor.obtener_manifiesto(
            emision_rev["enlace_id"], ahora=EXP_FUTURO - 10
        )
        assert rechazo["entregado"] is False and rechazo["motivo"] == "revoked"
        _assert_evento_auditoria(
            rechazo["evento_auditoria"], "revoked", "break_glass", "emergency"
        )

        eventos = _cerrar_y_verificar_auditoria(registro)
        assert len(eventos) == 3
        for evento in eventos:
            assert evento["access_channel"] == "break_glass"
            assert evento["purpose_of_use"] == "emergency"
            assert evento["consent_hash"] is None


# ----------------------------------------------------------------------
# 5. El servidor nunca ve la DEK, la llave efímera ni el contenido
# ----------------------------------------------------------------------


@prueba
def test_servidor_nunca_ve_dek_ni_contenido_ni_llave_efimera():
    ficha = fnb.construir_ficha_nutricional(fecha=TS)
    muestras = _muestras_clinicas(ficha["bundle"])
    with tempfile.TemporaryDirectory(prefix="protocolo-ciego-") as tmp:
        dir_boveda = Path(tmp) / "boveda"
        boveda = pv.BovedaPaciente(dir_boveda, PACIENTE_SINT)
        boveda.guardar_bundle(_firmar_bundle(ficha["bundle"]), fecha=TS)
        registro = _nuevo_registro(tmp)
        servidor = _nuevo_servidor(tmp, registro)
        emision = boveda.emitir_enlace(
            servidor,
            alcances=["full_ips"],
            etiqueta="Enlace sintetico completo",
            exp=EXP_FUTURO,
        )
        recibido = pv.recibir_enlace(
            emision["enlace"],
            servidor,
            PUB_CLINICO,
            ahora=EXP_FUTURO - 10,
        )
        assert recibido["entregado"] is True
        assert recibido["paquete"]["alcances"] == ["full_ips"]

        # El sobre y el manifiesto no contienen llave, DEK ni texto clínico.
        clave_efimera = pv.parsear_enlace(emision["enlace"])["clave_efimera"]
        fragmentos = boveda.dividir_llave_recuperacion()
        dek = boveda.reconstruir_llave([fragmentos[0], fragmentos[2]])

        texto_sobre = cc.canonical_json(emision["sobre"]).decode("utf-8")
        texto_manifiesto = cc.canonical_json(emision["manifiesto"]).decode("utf-8")
        for etiqueta, texto in (("sobre", texto_sobre), ("manifiesto", texto_manifiesto)):
            _assert_sin_representaciones_en_texto(texto, clave_efimera, etiqueta)
            _assert_sin_representaciones_en_texto(texto, dek, etiqueta)
            for muestra in muestras:
                assert muestra not in texto, "texto clínico en " + etiqueta

        # Inventario exacto de archivos del servidor simulado.
        id_enlace = emision["enlace_id"]
        relativos = sorted(
            str(ruta.relative_to(Path(tmp) / "servidor"))
            for ruta, _ in _leer_archivos(Path(tmp) / "servidor")
        )
        assert relativos == sorted(
            [
                "SIMULACION-LOCAL.txt",
                "enlaces/" + id_enlace + "/acceso.json",
                "enlaces/" + id_enlace + "/control.json",
                "enlaces/" + id_enlace + "/firma.json",
                "enlaces/" + id_enlace + "/manifiesto.json",
                "enlaces/" + id_enlace + "/sobre.json",
            ]
        ), relativos
        marcador = (Path(tmp) / "servidor" / "SIMULACION-LOCAL.txt").read_text(
            encoding="utf-8"
        )
        assert "simulado local" in marcador and "Sin red" in marcador

        # El servidor no guarda texto clínico, DEK ni llave efímera.
        _assert_sin_texto_plano(Path(tmp) / "servidor", muestras, "el servidor simulado")
        _assert_sin_clave(Path(tmp) / "servidor", dek, "el servidor simulado")
        _assert_sin_clave(Path(tmp) / "servidor", clave_efimera, "el servidor simulado")

        # La bóveda tampoco persiste la llave efímera ni la DEK en claro.
        _assert_sin_texto_plano(dir_boveda, muestras, "la bóveda")
        _assert_sin_clave(dir_boveda, dek, "la bóveda")
        _assert_sin_clave(dir_boveda, clave_efimera, "la bóveda")

        # Sin la llave efímera del fragmento, el sobre no se puede abrir.
        esperar_error(
            ValueError,
            cc.aes_gcm_decrypt,
            dek,
            emision["sobre"],
            _aad_manifiesto(emision["manifiesto"]),
        )
        esperar_error(
            ValueError,
            cc.aes_gcm_decrypt,
            cc.generate_dek(),
            emision["sobre"],
            _aad_manifiesto(emision["manifiesto"]),
        )

        # El sobre guardado coincide con el publicado y no lleva campos extra.
        sobre_disco = json.loads(
            (Path(tmp) / "servidor" / "enlaces" / id_enlace / "sobre.json").read_text(
                encoding="utf-8"
            )
        )
        assert sobre_disco == emision["sobre"]
        assert set(sobre_disco.keys()) == {"v", "alg", "nonce", "ciphertext", "tag"}

        _cerrar_y_verificar_auditoria(registro)


@prueba
def test_full_ips_preserva_composicion_y_provenance_y_b64url_estricto():
    ficha = fnb.construir_ficha_nutricional(fecha=TS)
    with tempfile.TemporaryDirectory(prefix="protocolo-full-ips-") as tmp:
        boveda = pv.BovedaPaciente(Path(tmp) / "boveda", PACIENTE_SINT)
        boveda.guardar_bundle(_firmar_bundle(ficha["bundle"]), fecha=TS)
        registro = _nuevo_registro(tmp)
        servidor = _nuevo_servidor(tmp, registro)
        emision = boveda.emitir_enlace(
            servidor,
            alcances=["full_ips"],
            etiqueta="IPS completo con Composition firmada",
            exp=EXP_FUTURO,
        )
        recibido = pv.recibir_enlace(
            emision["enlace"],
            servidor,
            PUB_CLINICO,
            ahora=EXP_FUTURO - 10,
        )
        assert recibido["entregado"] is True
        paquete = recibido["paquete"]
        entradas = [e["resource"] for e in paquete["bundle"]["entry"]]
        comp = next(r for r in entradas if r["resourceType"] == "Composition")
        assert pv._es_composicion_vista_boveda(comp) is False
        provs_comp = [
            r
            for r in entradas
            if r["resourceType"] == "Provenance"
            and any(
                t.get("reference") == "Composition/" + comp["id"]
                for t in r.get("target", [])
            )
        ]
        assert len(provs_comp) == 1
        resumen_comp = next(
            x
            for x in paquete["recursos"]
            if x["referencia"] == "Composition/" + comp["id"]
        )
        assert resumen_comp["provenance_id"] == provs_comp[0]["id"]
        assert "vista_boveda_paciente" not in resumen_comp

    for invalido in ("", "ab+c", "ab/c", "ab=c", "ab c", "a"):
        esperar_error(ValueError, pv._b64url_decode, invalido)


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
