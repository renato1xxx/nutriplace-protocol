"""Detector de anomalías del carril de auditoría del Protocolo NutriPlace v1.0.

Reglas implementadas sobre los eventos del Registro B:
1. Volumen anómalo por actor en una misma ventana horaria UTC.
2. Acceso fuera de horario.
3. Ráfagas secuenciales por actor.
4. Accesos `break_glass`: alerta crítica inmediata.
5. Intentos sobre enlaces revocados o expirados.

Regla inmutable: el detector solo emite alertas para revisión humana
independiente; jamás bloquea la atención clínica ni sanciona de forma
automática. Cada alerta incluye la nota explícita de revisión humana.

Ventana fuera de horario: se evalúa sobre la hora UTC del campo
`timestamp_utc`. Perú usa UTC-5 todo el año (sin horario de verano), de modo
que la ventana por defecto 00:00-04:59 UTC equivale a 19:00-23:59 hora de Perú
del día anterior; por ejemplo, 03:00 UTC equivale a 22:00 hora de Perú del día
anterior. Para razonar en hora de Perú hay que desplazar la ventana
(00:00-05:00 hora de Perú = 05:00-10:00 UTC).

Separación de seudónimos: el `actor_hash` del Registro B rota cada hora por
`hour_bucket`, de modo que nunca coincide entre horas consecutivas. Las reglas
1 a 4 trabajan con esa rotación horaria. La vista agregada de extracción lenta
(regla 6, especificación §6.2) debe usar un seudónimo de ventana ampliada, por
ejemplo una rotación diaria separada: se aporta mediante el campo opcional
`seudonimo_extraccion` de la entrada o mediante un generador explícito
`generador_pseudonimo(evento, indice_ventana)`. Nunca se reutiliza el
`actor_hash` horario para enlazar horas distintas.
"""

import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import crypto_core as cc

NOTA_REVISION_HUMANA = (
    "Alerta para revisión humana independiente. El detector no bloquea la "
    "atención clínica, no sanciona ni decide de forma automática."
)

EQUIVALENCIA_HORA_PERU = (
    "Ventana evaluada en UTC. Perú es UTC-5 todo el año: 00:00-04:59 UTC "
    "equivale a 19:00-23:59 hora de Perú del día anterior; 03:00 UTC equivale "
    "a 22:00 hora de Perú del día anterior."
)

CANALES_BREAK_GLASS = ("break_glass",)
OUTCOMES_ENLACE_INVALIDO = ("revoked", "expired")
CAMPO_SEUDONIMO_EXTRACCION = "seudonimo_extraccion"


def _nueva_alerta(regla, severidad, **campos):
    alerta = {
        "regla": regla,
        "severidad": severidad,
        "requiere_revision_humana": True,
        "nota": NOTA_REVISION_HUMANA,
    }
    alerta.update(campos)
    return alerta


def cargar_eventos(carril_o_archivo):
    """Carga los eventos del carril de auditoría desde su directorio o JSONL."""
    ruta = Path(carril_o_archivo)
    if ruta.is_dir():
        ruta = ruta / "events.jsonl"
    eventos = []
    for ln in ruta.read_bytes().split(b"\n"):
        if ln.strip():
            eventos.append(json.loads(ln.decode("utf-8")))
    return eventos


def _en_ventana(hora, inicio, fin):
    if inicio < fin:
        return inicio <= hora < fin
    if inicio > fin:
        return hora >= inicio or hora < fin
    return False


def _es_entero_positivo(valor):
    return isinstance(valor, int) and not isinstance(valor, bool) and valor >= 1


def _formato_utc(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _seudonimo_ventana(ev, indice_ventana, generador_pseudonimo):
    if generador_pseudonimo is not None:
        if not callable(generador_pseudonimo):
            raise TypeError("generador_pseudonimo debe ser una función")
        valor = generador_pseudonimo(ev, indice_ventana)
    else:
        valor = ev.get(CAMPO_SEUDONIMO_EXTRACCION)
        if valor is None:
            valor = ev["actor_hash"]
    if not isinstance(valor, str) or not valor:
        raise ValueError("seudónimo de ventana ampliada inválido")
    return valor


def vista_agregada(eventos, intervalo_horas=1, *, generador_pseudonimo=None):
    """Vista agregada sin identidad de paciente (especificación §6.2).

    Devuelve conteos por ventana temporal UTC, seudónimo de actor e institución.
    No incluye la identidad ni la sal del paciente, ni event_id, consent_hash o
    scope_accessed: solo el mínimo necesario para detectar extracción lenta.

    El `actor_hash` del Registro B rota cada hora por `hour_bucket` y no
    coincide entre horas consecutivas; por eso esta vista no usa ese hash
    horario para enlazar ventanas. Opera sobre un seudónimo de ventana ampliada
    (por ejemplo una rotación diaria separada) entregado por
    `generador_pseudonimo(evento, indice_ventana)` o, si no hay generador, en el
    campo opcional `seudonimo_extraccion` de cada evento. Si no se aporta
    ninguno, usa el `actor_hash` del evento como respaldo, lo que solo agrupa
    dentro de la misma ventana horaria y no detecta extracción lenta entre
    horas distintas. El campo `actor_hash` de cada fila contiene el seudónimo
    de ventana ampliada utilizado para agrupar.
    """
    if not _es_entero_positivo(intervalo_horas) or intervalo_horas > 24:
        raise ValueError("intervalo_horas debe ser un entero entre 1 y 24")
    segundos = intervalo_horas * 3600
    conteos = defaultdict(int)
    for ev in eventos:
        dt = cc.parse_utc(ev["timestamp_utc"])
        indice = int(dt.timestamp()) // segundos
        seudonimo = _seudonimo_ventana(ev, indice, generador_pseudonimo)
        clave = (indice, seudonimo, ev["institution_id"])
        conteos[clave] += 1
    filas = []
    for (indice, actor_hash, institucion_id), conteo in sorted(conteos.items()):
        inicio = datetime.fromtimestamp(indice * segundos, tz=timezone.utc)
        fin = inicio + timedelta(seconds=segundos)
        filas.append(
            {
                "ventana_inicio_utc": _formato_utc(inicio),
                "ventana_fin_utc": _formato_utc(fin),
                "actor_hash": actor_hash,
                "institution_id": institucion_id,
                "conteo": conteo,
            }
        )
    return {"intervalo_horas": intervalo_horas, "conteos": filas}


def detectar_extraccion_lenta(
    eventos,
    umbral_extraccion_lenta=100,
    ventanas_extraccion_lenta=3,
    intervalo_horas=1,
    *,
    generador_pseudonimo=None,
):
    """Regla de extracción lenta sobre la vista agregada sin identidad.

    Alerta cuando el acumulado de un actor e institución en
    ventanas_extraccion_lenta ventanas UTC consecutivas supera el umbral
    configurable. El `actor_hash` horario del Registro B rota cada hora y no
    sirve para acumular entre horas: la vista debe operar sobre el seudónimo de
    ventana ampliada (rotación diaria separada en `seudonimo_extraccion` o
    `generador_pseudonimo(evento, indice_ventana)`). Solo emite alertas para
    revisión humana: nunca bloquea la atención clínica ni sanciona.
    """
    if (
        isinstance(umbral_extraccion_lenta, bool)
        or not isinstance(umbral_extraccion_lenta, (int, float))
        or umbral_extraccion_lenta <= 0
    ):
        raise ValueError("umbral_extraccion_lenta debe ser un número mayor que 0")
    if not _es_entero_positivo(ventanas_extraccion_lenta) or ventanas_extraccion_lenta < 2:
        raise ValueError("ventanas_extraccion_lenta debe ser un entero mayor o igual que 2")
    if not _es_entero_positivo(intervalo_horas) or intervalo_horas > 24:
        raise ValueError("intervalo_horas debe ser un entero entre 1 y 24")

    segundos = intervalo_horas * 3600
    vista = vista_agregada(
        eventos,
        intervalo_horas=intervalo_horas,
        generador_pseudonimo=generador_pseudonimo,
    )
    por_actor = defaultdict(dict)
    for fila in vista["conteos"]:
        inicio = cc.parse_utc(fila["ventana_inicio_utc"])
        indice = int(inicio.timestamp()) // segundos
        clave = (fila["actor_hash"], fila["institution_id"])
        por_actor[clave][indice] = por_actor[clave].get(indice, 0) + fila["conteo"]

    alertas = []
    k = ventanas_extraccion_lenta
    for (actor_hash, institucion_id), ventanas in sorted(por_actor.items()):
        indices = sorted(ventanas)
        i = 0
        while i + k - 1 < len(indices):
            bloque = indices[i:i + k]
            consecutivas = all(
                bloque[j + 1] == bloque[j] + 1 for j in range(k - 1)
            )
            if consecutivas:
                total = sum(ventanas[indice] for indice in bloque)
                if total > umbral_extraccion_lenta:
                    inicio = datetime.fromtimestamp(
                        bloque[0] * segundos, tz=timezone.utc
                    )
                    fin = datetime.fromtimestamp(
                        (bloque[-1] + 1) * segundos, tz=timezone.utc
                    )
                    alertas.append(
                        _nueva_alerta(
                            "extraccion_lenta",
                            "ALTA",
                            actor_hash=actor_hash,
                            institution_id=institucion_id,
                            ventana_inicio_utc=_formato_utc(inicio),
                            ventana_fin_utc=_formato_utc(fin),
                            ventanas_consecutivas=k,
                            intervalo_horas=intervalo_horas,
                            conteo_acumulado=total,
                            umbral=umbral_extraccion_lenta,
                        )
                    )
                    i += k
                    continue
            i += 1
    return alertas


def analizar(
    eventos,
    umbral_volumen=25,
    hora_inicio_utc=0,
    hora_fin_utc=5,
    umbral_rafaga=10,
    ventana_rafaga_seg=60,
    minimo_fuera_horario=3,
    umbral_extraccion_lenta=100,
    ventanas_extraccion_lenta=3,
    intervalo_horas_extraccion=1,
    generador_pseudonimo_extraccion=None,
):
    """Aplica las seis reglas y devuelve alertas para revisión humana.

    La ventana `(hora_inicio_utc, hora_fin_utc)` se evalúa en UTC sobre
    `timestamp_utc`, con fin exclusivo. En Perú (UTC-5, sin horario de verano)
    la ventana por defecto 00:00-04:59 UTC equivale a 19:00-23:59 hora de Perú
    del día anterior. La sexta regla usa la vista agregada sin identidad de
    paciente sobre un seudónimo de ventana ampliada (ver
    `generador_pseudonimo_extraccion` o el campo `seudonimo_extraccion`), no el
    `actor_hash` horario. Nunca bloquea ni sanciona: solo alerta.
    """
    if not (0 <= hora_inicio_utc <= 23 and 0 <= hora_fin_utc <= 23):
        raise ValueError("las horas de la ventana deben estar entre 0 y 23 UTC")
    alertas = []

    # 1. Volumen anómalo por actor en una misma hora UTC.
    por_bucket = defaultdict(list)
    for ev in eventos:
        bucket = cc.hour_bucket(ev["timestamp_utc"])
        por_bucket[(bucket, ev["actor_hash"])].append(ev)
    for (bucket, actor_hash), lista in sorted(por_bucket.items()):
        if len(lista) > umbral_volumen:
            alertas.append(
                _nueva_alerta(
                    "volumen_anomalo_por_actor",
                    "MEDIA",
                    actor_hash=actor_hash,
                    ventana_inicio_utc=bucket + ":00:00Z",
                    ventana_fin_utc=bucket + ":59:59Z",
                    conteo=len(lista),
                    umbral=umbral_volumen,
                )
            )

    # 2. Acceso fuera de horario (ventana evaluada en UTC; ver docstring).
    fuera = defaultdict(list)
    cruza_medianoche = hora_inicio_utc > hora_fin_utc
    for ev in eventos:
        dt = cc.parse_utc(ev["timestamp_utc"])
        if _en_ventana(dt.hour, hora_inicio_utc, hora_fin_utc):
            dia_inicio = dt.date()
            if cruza_medianoche and dt.hour < hora_fin_utc:
                dia_inicio = dia_inicio - timedelta(days=1)
            fuera[(dia_inicio, ev["actor_hash"])].append(ev)
    for (dia_inicio, actor_hash), lista in sorted(fuera.items()):
        if len(lista) >= minimo_fuera_horario:
            dia_fin = (
                dia_inicio + timedelta(days=1) if cruza_medianoche else dia_inicio
            )
            dia_iso = dia_inicio.isoformat()
            alertas.append(
                _nueva_alerta(
                    "acceso_fuera_de_horario",
                    "MEDIA",
                    actor_hash=actor_hash,
                    dia_utc=dia_iso,
                    zona_horaria="UTC",
                    ventana_inicio_utc="%sT%02d:00:00Z" % (dia_iso, hora_inicio_utc),
                    ventana_fin_utc="%sT%02d:00:00Z" % (dia_fin.isoformat(), hora_fin_utc),
                    equivalencia_hora_peru=EQUIVALENCIA_HORA_PERU,
                    conteo=len(lista),
                    umbral=minimo_fuera_horario,
                )
            )

    # 3. Ráfagas secuenciales por actor dentro de una ventana de segundos.
    por_actor = defaultdict(list)
    for ev in eventos:
        dt = cc.parse_utc(ev["timestamp_utc"])
        por_actor[ev["actor_hash"]].append((dt, ev.get("seq", 0), ev))
    for actor_hash, lista in sorted(por_actor.items()):
        lista.sort(key=lambda item: (item[0], item[1]))
        i = 0
        while i < len(lista):
            j = i
            while (
                j + 1 < len(lista)
                and (lista[j + 1][0] - lista[i][0]).total_seconds()
                <= ventana_rafaga_seg
            ):
                j += 1
            conteo = j - i + 1
            if conteo >= umbral_rafaga:
                alertas.append(
                    _nueva_alerta(
                        "rafaga_secuencial",
                        "ALTA",
                        actor_hash=actor_hash,
                        ventana_inicio_utc=lista[i][2]["timestamp_utc"],
                        ventana_fin_utc=lista[j][2]["timestamp_utc"],
                        conteo=conteo,
                        umbral=umbral_rafaga,
                        ventana_segundos=ventana_rafaga_seg,
                    )
                )
                i = j + 1
            else:
                i += 1

    # 4. Accesos break_glass: alerta crítica inmediata.
    for ev in eventos:
        if ev.get("access_channel") in CANALES_BREAK_GLASS:
            alertas.append(
                _nueva_alerta(
                    "acceso_break_glass",
                    "CRITICAL",
                    alerta_inmediata=True,
                    event_id=ev.get("event_id"),
                    seq=ev.get("seq"),
                    timestamp_utc=ev.get("timestamp_utc"),
                    actor_hash=ev.get("actor_hash"),
                    actor_role=ev.get("actor_role"),
                    purpose_of_use=ev.get("purpose_of_use"),
                    outcome=ev.get("outcome"),
                    scope_accessed=ev.get("scope_accessed"),
                )
            )

    # 5. Intentos sobre enlaces revocados o expirados.
    for ev in eventos:
        if ev.get("outcome") in OUTCOMES_ENLACE_INVALIDO:
            alertas.append(
                _nueva_alerta(
                    "intento_enlace_revocado_o_expirado",
                    "ALTA",
                    event_id=ev.get("event_id"),
                    seq=ev.get("seq"),
                    timestamp_utc=ev.get("timestamp_utc"),
                    actor_hash=ev.get("actor_hash"),
                    access_channel=ev.get("access_channel"),
                    outcome=ev.get("outcome"),
                )
            )

    # 6. Extracción lenta sobre la vista agregada sin identidad de paciente.
    alertas.extend(
        detectar_extraccion_lenta(
            eventos,
            umbral_extraccion_lenta=umbral_extraccion_lenta,
            ventanas_extraccion_lenta=ventanas_extraccion_lenta,
            intervalo_horas=intervalo_horas_extraccion,
            generador_pseudonimo=generador_pseudonimo_extraccion,
        )
    )

    return alertas


def analizar_carril(carril_o_archivo, **kwargs):
    """Carga el carril de auditoría y aplica el detector."""
    return analizar(cargar_eventos(carril_o_archivo), **kwargs)


def escribir_alertas(alertas, ruta):
    """Escribe las alertas en JSONL (una por línea) para revisión humana."""
    p = Path(ruta)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        for alerta in alertas:
            fh.write(
                json.dumps(alerta, ensure_ascii=False, sort_keys=True) + "\n"
            )
    return p
