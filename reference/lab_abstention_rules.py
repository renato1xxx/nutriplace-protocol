"""Normalización de fechas clínicas, resultados numéricos/cualitativos y catálogo LOINC + UCUM."""

from __future__ import annotations

import datetime as _dt
import difflib
import re
import unicodedata
from typing import Any

# Catálogo inicial LOINC + UCUM orientado a nutrición clínica en Perú.
PANEL_NUTRICION_LOINC: dict[str, dict[str, Any]] = {
    "glucosa": {
        "nombre": "Glucosa",
        "loinc": "2345-7",
        "ucum": "mg/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (20.0, 1000.0),
        "aliases": [
            "glucosa en ayunas",
            "glucosa basal",
            "glucosa serica",
            "glicemia basal",
            "glicemia en ayunas",
            "glicemia",
            "glucosa",
            "glucose",
        ],
        "unidades": {
            "mg/dl": ("mg/dL", 1.0),
            "mg%": ("mg/dL", 1.0),
            "mmol/l": ("mmol/L", 18.0182),
            "g/l": ("g/L", 100.0),
        },
    },
    "hba1c": {
        "nombre": "Hemoglobina glicosilada (HbA1c)",
        "loinc": "4548-4",
        "ucum": "%",
        "tipo_esperado": "numerico",
        "rango_plausible": (3.0, 20.0),
        "aliases": [
            "hemoglobina glicosilada a1c",
            "hemoglobina glicosilada",
            "hemoglobina glucosilada",
            "hb glicosilada",
            "hba1c",
            "hb a1c",
            "a1c",
        ],
        "unidades": {
            "%": ("%", 1.0),
        },
    },
    "colesterol_total": {
        "nombre": "Colesterol total",
        "loinc": "2093-3",
        "ucum": "mg/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (50.0, 800.0),
        "aliases": [
            "colesterol total",
            "col. total",
            "col total",
            "total cholesterol",
            "colesterol",
        ],
        "unidades": {
            "mg/dl": ("mg/dL", 1.0),
            "mmol/l": ("mmol/L", 38.67),
            "g/l": ("g/L", 100.0),
        },
    },
    "hdl": {
        "nombre": "Colesterol HDL",
        "loinc": "2085-9",
        "ucum": "mg/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (5.0, 150.0),
        "aliases": [
            "colesterol hdl",
            "hdl colesterol",
            "hdl-colesterol",
            "hdl-c",
            "c-hdl",
            "hdl",
        ],
        "unidades": {
            "mg/dl": ("mg/dL", 1.0),
            "mmol/l": ("mmol/L", 38.67),
        },
    },
    "ldl": {
        "nombre": "Colesterol LDL",
        "loinc": "2089-1",
        "ucum": "mg/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (10.0, 600.0),
        "aliases": [
            "colesterol ldl",
            "ldl colesterol",
            "ldl-colesterol",
            "ldl-c",
            "c-ldl",
            "ldl",
        ],
        "unidades": {
            "mg/dl": ("mg/dL", 1.0),
            "mmol/l": ("mmol/L", 38.67),
        },
    },
    "trigliceridos": {
        "nombre": "Triglicéridos",
        "loinc": "2571-8",
        "ucum": "mg/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (15.0, 5000.0),
        "aliases": [
            "trigliceridos",
            "triglycerides",
            "tg",
        ],
        "unidades": {
            "mg/dl": ("mg/dL", 1.0),
            "mmol/l": ("mmol/L", 88.57),
            "g/l": ("g/L", 100.0),
        },
    },
    "ferritina": {
        "nombre": "Ferritina",
        "loinc": "2276-4",
        "ucum": "ng/mL",
        "tipo_esperado": "numerico",
        "rango_plausible": (0.5, 5000.0),
        "aliases": [
            "ferritina serica",
            "ferritina",
            "ferritin",
        ],
        "unidades": {
            "ng/ml": ("ng/mL", 1.0),
            "ug/l": ("ug/L", 1.0),
            "ng/dl": ("ng/dL", 0.01),
        },
    },
    "vitamina_d": {
        "nombre": "Vitamina D (25-OH)",
        "loinc": "1989-3",
        "ucum": "ng/mL",
        "tipo_esperado": "numerico",
        "rango_plausible": (2.0, 250.0),
        "aliases": [
            "25-hidroxivitamina d",
            "vitamina d 25-oh",
            "25-oh vitamina d",
            "25 oh vitamina d",
            "25-oh-vitamina d",
            "25(oh) vitamina d",
            "25 oh vit d",
            "25(oh)d",
            "vitamina d",
            "calcidiol",
            "vit d",
        ],
        "unidades": {
            "ng/ml": ("ng/mL", 1.0),
            "ug/l": ("ug/L", 1.0),
            "nmol/l": ("nmol/L", 0.40064),
        },
    },
    "vitamina_b12": {
        "nombre": "Vitamina B12",
        "loinc": "2132-9",
        "ucum": "pg/mL",
        "tipo_esperado": "numerico",
        "rango_plausible": (50.0, 5000.0),
        "aliases": [
            "vitamina b12",
            "vitamina b-12",
            "vitamina b 12",
            "cianocobalamina",
            "cobalamina",
            "vit b12",
            "b12",
        ],
        "unidades": {
            "pg/ml": ("pg/mL", 1.0),
            "ng/l": ("ng/L", 1.0),
            "pmol/l": ("pmol/L", 1.355),
        },
    },
    "tsh": {
        "nombre": "TSH",
        "loinc": "3016-3",
        "ucum": "uIU/mL",
        "tipo_esperado": "numerico",
        "rango_plausible": (0.005, 150.0),
        "aliases": [
            "hormona estimulante de tiroides",
            "hormona tiroestimulante",
            "tsh ultrasensible",
            "tsh ultra sensible",
            "tirotropina",
            "tsh",
        ],
        "unidades": {
            "uiu/ml": ("uIU/mL", 1.0),
            "ulu/ml": ("uIU/mL", 1.0),
            "uui/ml": ("uIU/mL", 1.0),
            "miu/l": ("mIU/L", 1.0),
            "mlu/l": ("mIU/L", 1.0),
            "mui/l": ("mIU/L", 1.0),
        },
    },
    "creatinina": {
        "nombre": "Creatinina",
        "loinc": "2160-0",
        "ucum": "mg/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (0.1, 25.0),
        "aliases": [
            "creatinina serica",
            "creatinina",
            "creatinine",
        ],
        "unidades": {
            "mg/dl": ("mg/dL", 1.0),
            "mg/l": ("mg/L", 0.1),
            "umol/l": ("umol/L", 0.01131),
        },
    },
    "hemoglobina": {
        "nombre": "Hemoglobina",
        "loinc": "718-7",
        "ucum": "g/dL",
        "tipo_esperado": "numerico",
        "rango_plausible": (3.0, 25.0),
        "aliases": [
            "hemoglobina",
            "hgb",
            "hb",
        ],
        "unidades": {
            "g/dl": ("g/dL", 1.0),
            "g%": ("g/dL", 1.0),
            "g/l": ("g/L", 0.1),
        },
    },
    "ast_tgo": {
        "nombre": "AST / TGO",
        "loinc": "1920-8",
        "ucum": "U/L",
        "tipo_esperado": "numerico",
        "rango_plausible": (1.0, 5000.0),
        "aliases": [
            "aspartato aminotransferasa",
            "transaminasa oxalacetica",
            "ast (tgo)",
            "tgo (ast)",
            "ast/tgo",
            "tgo/ast",
            "ast",
            "tgo",
            "got",
        ],
        "unidades": {
            "u/l": ("U/L", 1.0),
            "ui/l": ("U/L", 1.0),
            "iu/l": ("U/L", 1.0),
        },
    },
    "alt_tgp": {
        "nombre": "ALT / TGP",
        "loinc": "1742-6",
        "ucum": "U/L",
        "tipo_esperado": "numerico",
        "rango_plausible": (1.0, 5000.0),
        "aliases": [
            "alanina aminotransferasa",
            "transaminasa piruvica",
            "alt (tgp)",
            "tgp (alt)",
            "alt/tgp",
            "tgp/alt",
            "alt",
            "tgp",
            "gpt",
        ],
        "unidades": {
            "u/l": ("U/L", 1.0),
            "ui/l": ("U/L", 1.0),
            "iu/l": ("U/L", 1.0),
        },
    },
}

# Panel complementario cualitativo frecuente en reportes de laboratorio peruanos.
PANEL_COMPLEMENTARIO_LOINC: dict[str, dict[str, Any]] = {
    "pcr_cualitativo": {
        "nombre": "PCR cualitativo",
        "loinc": "48421-2",
        "ucum": None,
        "tipo_esperado": "cualitativo",
        "rango_plausible": None,
        "aliases": [
            "proteina c reactiva cualitativa",
            "pcr cualitativo",
            "pcr cualitativa",
        ],
        "unidades": {},
    },
    "hbsag": {
        "nombre": "HBsAg (Antígeno de superficie Hepatitis B)",
        "loinc": "5195-3",
        "ucum": None,
        "tipo_esperado": "cualitativo",
        "rango_plausible": None,
        "aliases": [
            "antigeno de superficie hepatitis b",
            "hbsag",
        ],
        "unidades": {},
    },
    "vdrl": {
        "nombre": "VDRL",
        "loinc": "5292-8",
        "ucum": None,
        "tipo_esperado": "cualitativo",
        "rango_plausible": None,
        "aliases": [
            "vdrl / rpr",
            "vdrl",
            "rpr",
        ],
        "unidades": {},
    },
    "glucosa_orina": {
        "nombre": "Glucosa en orina",
        "loinc": "2349-9",
        "ucum": None,
        "tipo_esperado": "cualitativo",
        "rango_plausible": None,
        "aliases": [
            "glucosa en orina",
            "glucosa orina",
        ],
        "unidades": {},
    },
}

_MESES_ES: dict[str, int] = {
    "enero": 1,
    "ene": 1,
    "febrero": 2,
    "feb": 2,
    "marzo": 3,
    "mar": 3,
    "abril": 4,
    "abr": 4,
    "mayo": 5,
    "may": 5,
    "junio": 6,
    "jun": 6,
    "julio": 7,
    "jul": 7,
    "agosto": 8,
    "ago": 8,
    "septiembre": 9,
    "setiembre": 9,
    "sep": 9,
    "set": 9,
    "octubre": 10,
    "oct": 10,
    "noviembre": 11,
    "nov": 11,
    "diciembre": 12,
    "dic": 12,
}

_AUSENCIAS_NOT_PERFORMED = {
    "no procesado",
    "no procesada",
    "no realizado",
    "no realizada",
    "no efectuado",
    "no efectuada",
    "muestra insuficiente",
    "no aplica",
    "not performed",
    "not-performed",
    "rechazada",
    "rechazado",
}

_AUSENCIAS_UNKNOWN = {
    "",
    "-",
    "--",
    "—",
    "–",
    "n/a",
    "na",
    "s/d",
    "sin dato",
    "sin datos",
    "sin resultado",
    "no disponible",
    "pendiente",
    "en proceso",
    "ilegible",
    "no legible",
    "indeterminado",
    "unknown",
}

_CUALITATIVOS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\s*(?:no\s+reactivo|non[-\s]?reactive)\s*$", re.I), "No reactivo"),
    (re.compile(r"^\s*(?:reactivo|reactive)\s*$", re.I), "Reactivo"),
    (re.compile(r"^\s*(?:negativo|negative|neg\.?)\s*$", re.I), "Negativo"),
    (re.compile(r"^\s*(?:positivo|positive|pos\.?)\s*$", re.I), "Positivo"),
)

_RE_OPERADOR_Y_NUMERO = re.compile(
    r"^\s*(<=|>=|≤|≥|<|>)?\s*([+-]?\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d+)?|[+-]?\d+(?:[.,]\d+)?)\s*(.*?)\s*$"
)

_RE_FECHA_NUM = re.compile(r"\b(\d{1,2})\s*[/\-.]\s*(\d{1,2})\s*[/\-.]\s*(\d{4})\b")
_RE_FECHA_LARGA = re.compile(
    r"\b(\d{1,2})\s+(?:de\s+)?("
    + "|".join(sorted(_MESES_ES.keys(), key=len, reverse=True))
    + r")\.?\s+(?:de\s+|del\s+)?(\d{4})\b",
    re.I,
)

_RE_ETIQUETA_TOMA = re.compile(
    r"(?:fecha\s+de\s+toma(?:\s+de\s+muestra)?|f\.?\s*toma|toma\s+de\s+muestra|"
    r"fecha\s+de\s+muestra|fecha\s+muestra|fecha\s+de\s+recolecci[oó]n|"
    r"fecha\s+de\s+extracci[oó]n|muestra\s+tomada)",
    re.I,
)

_RE_ETIQUETA_EMISION = re.compile(
    r"(?:fecha\s+de\s+emisi[oó]n|f\.?\s*emisi[oó]n|fecha\s+emisi[oó]n|"
    r"fecha\s+de\s+reporte|f\.?\s*reporte|fecha\s+reporte|"
    r"fecha\s+de\s+validaci[oó]n|fecha\s+de\s+impresi[oó]n|emisi[oó]n)",
    re.I,
)

_RE_UNIDADES_EMBEBIDAS = re.compile(
    r"^(%|mg/dL|mg%|mmol/L|g/dL|g/L|ug/L|µg/L|μg/L|ng/mL|ng/dL|pg/mL|ng/L|"
    r"nmol/L|pmol/L|uIU/mL|µIU/mL|μIU/mL|uUI/mL|µUI/mL|mUI/L|mIU/L|"
    r"umol/L|µmol/L|μmol/L|mg/L|U/L|UI/L|IU/L)\b",
    re.I,
)


def quitar_tildes(texto: str) -> str:
    """Normaliza a ASCII sin diacríticos para comparaciones robustas."""
    nfkd = unicodedata.normalize("NFKD", texto)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch))


# Mapa conservador de confusiones ópticas frecuentes en OCR clínico.
_TABLA_OCR_CONFUSIONES = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "i": "l",
        "|": "l",
        "!": "l",
        "@": "a",
    }
)

# Abreviaturas clínicas cortas: PROHIBIDO aplicar matching difuso para evitar falsos cruces.
_ABREVIATURAS_PROHIBIDAS_FUZZY = frozenset(
    {
        "hdl",
        "ldl",
        "tgo",
        "tgp",
        "tsh",
        "alt",
        "ast",
        "got",
        "gpt",
        "hb",
        "hgb",
        "tg",
        "a1c",
        "alc",
        "b12",
        "bl2",
        "rpr",
        "pcr",
    }
)

_RE_UNIDADES_EXACTAS_FUZZY = re.compile(
    r"^(?:%|mg/dl|mg%|mmol/l|g/dl|g/l|ug/l|ng/ml|ng/dl|pg/ml|ng/l|"
    r"nmol/l|pmol/l|uiu/ml|ulu/ml|uui/ml|miu/l|mlu/l|mui/l|umol/l|mg/l|u/l|ui/l|iu/l)$",
    re.I,
)

# Palabras frecuentes de encabezados/tablas que nunca deben fuzzy-matchear biomarcadores.
_STOPWORDS_FUZZY = frozenset(
    {
        "examen",
        "resultado",
        "resultados",
        "unidad",
        "unidades",
        "valor",
        "valores",
        "referencia",
        "rango",
        "rangos",
        "paciente",
        "documento",
        "informe",
        "laboratorio",
        "clinico",
        "clinica",
        "fecha",
        "toma",
        "muestra",
        "emision",
        "reporte",
        "panel",
        "perfil",
        "basico",
        "metabolico",
        "control",
        "hormonal",
        "limites",
        "parcial",
        "pendiente",
        "pendientes",
        "procesado",
        "procesada",
        "realizado",
        "realizada",
        "positivo",
        "negativo",
        "reactivo",
        "normal",
        "alto",
        "bajo",
        "metodo",
        "observacion",
        "observaciones",
        "pagina",
        "doctor",
        "medico",
        "sintetico",
        "andino",
        "degradado",
        "baja",
        "resolucion",
        "total",
        "basal",
        "serica",
        "serico",
        "ayunas",
        "orina",
    }
)

DEFAULT_FUZZY_UMBRAL = 0.78
DEFAULT_FUZZY_MARGEN = 0.08
MIN_LEN_FUZZY = 4


def normalizar_confusiones_ocr(texto: str) -> str:
    """Normaliza tildes, mayúsculas y confusiones ópticas OCR (0→o, 1→l, i→l, |→l, @→a)."""
    base = quitar_tildes(texto.lower())
    base = base.translate(_TABLA_OCR_CONFUSIONES)
    base = re.sub(r"[^a-z0-9\s\-]", "", base)
    return re.sub(r"\s+", " ", base).strip()


def _es_abreviatura_prohibida_fuzzy(texto_norm: str) -> bool:
    """Evita fuzzy sobre abreviaturas clínicas de 3 letras y sus variantes con '-c'/'c-'."""
    compacto = re.sub(r"[\s\-]", "", texto_norm)
    if compacto in _ABREVIATURAS_PROHIBIDAS_FUZZY:
        return True
    partes = [p for p in re.split(r"[\s\-]+", texto_norm) if p]
    if len(partes) == 2:
        nucleos = [p for p in partes if p not in {"c", "k"}]
        if len(nucleos) == 1 and nucleos[0] in _ABREVIATURAS_PROHIBIDAS_FUZZY:
            return True
    return False


def buscar_alias_fuzzy(
    candidato: str,
    catalogo: dict[str, dict[str, Any]],
    *,
    umbral: float = DEFAULT_FUZZY_UMBRAL,
    margen_min: float = DEFAULT_FUZZY_MARGEN,
    min_len: int = MIN_LEN_FUZZY,
) -> dict[str, Any] | None:
    """Busca coincidencia difusa acotada para errores OCR de analitos (len >= 4).

    Reglas de seguridad clínica:
    - Prohibido aplicar fuzzy sobre abreviaturas de 3 letras (HDL, LDL, TGO, TGP, TSH, ALT, AST, etc.).
    - Exige ratio >= umbral (0.78) y margen >= margen_min (0.08) sobre el segundo biomarcador distinto.
    - Compara candidatos de 1 palabra contra aliases de 1 palabra, y de N palabras contra aliases de N palabras.
    - Siempre retorna alias_exacto=False y alias_fuzzy=True.
    """
    crudo_limpio = quitar_tildes((candidato or "").lower()).strip()
    if not crudo_limpio or _RE_UNIDADES_EXACTAS_FUZZY.match(crudo_limpio):
        return None
    if crudo_limpio in _STOPWORDS_FUZZY:
        return None

    # Rechazar tokens con caracteres no esperados o puramente numéricos/fechas.
    crudo_sin_punt = re.sub(r"[^a-z0-9\s\-]", "", crudo_limpio)
    if not crudo_sin_punt or len(re.sub(r"[^a-z]", "", crudo_sin_punt)) < 3:
        return None
    if re.fullmatch(r"[\d\s\-/.,:%]+", crudo_limpio):
        return None

    norm = normalizar_confusiones_ocr(crudo_limpio)
    compacto = re.sub(r"[\s\-]", "", norm)
    if len(compacto) < min_len:
        return None
    if _es_abreviatura_prohibida_fuzzy(crudo_sin_punt) or _es_abreviatura_prohibida_fuzzy(norm):
        return None

    n_palabras = len(norm.split())
    if n_palabras == 1 and norm in _STOPWORDS_FUZZY:
        return None

    # Mejor puntaje por clave de biomarcador (evita que dos aliases del mismo analito compitan entre sí).
    mejores_por_clave: dict[str, tuple[float, str]] = {}
    for clave, spec in catalogo.items():
        for alias in spec.get("aliases", []):
            alias_base = quitar_tildes(alias.lower()).strip()
            alias_norm = normalizar_confusiones_ocr(alias_base)
            alias_compacto = re.sub(r"[\s\-]", "", alias_norm)
            if len(alias_compacto) < min_len:
                continue
            if _es_abreviatura_prohibida_fuzzy(alias_base) or _es_abreviatura_prohibida_fuzzy(alias_norm):
                continue
            if len(alias_norm.split()) != n_palabras:
                continue

            ratio = difflib.SequenceMatcher(None, norm, alias_norm).ratio()
            actual = mejores_por_clave.get(clave)
            if actual is None or ratio > actual[0]:
                mejores_por_clave[clave] = (ratio, alias)

    if not mejores_por_clave:
        return None

    ranking = sorted(mejores_por_clave.items(), key=lambda kv: kv[1][0], reverse=True)
    best_clave, (best_score, best_alias) = ranking[0]
    second_score = ranking[1][1][0] if len(ranking) >= 2 else 0.0
    margen = best_score - second_score

    if best_score < umbral:
        return None
    if len(ranking) >= 2 and margen < margen_min:
        return None

    return {
        "clave": best_clave,
        "alias": best_alias,
        "score": round(best_score, 4),
        "segundo_score": round(second_score, 4),
        "margen": round(margen, 4),
        "alias_exacto": False,
        "alias_fuzzy": True,
    }


def normalizar_clave_unidad(unidad: str) -> str:
    """Normaliza símbolos Unicode y espaciado de una unidad de laboratorio."""
    limpia = unidad.strip()
    limpia = limpia.replace("µ", "u").replace("μ", "u").replace("Μ", "u")
    limpia = re.sub(r"\s*/\s*", "/", limpia)
    limpia = re.sub(r"\s+", "", limpia)
    return limpia.lower()


def normalizar_unidad(unidad_cruda: str | None, spec: dict[str, Any]) -> dict[str, Any]:
    """Evalúa y traduce la unidad cruda a código UCUM y factor de conversión."""
    ucum_canonico = spec.get("ucum")
    if not ucum_canonico:
        return {
            "unidad_cruda": unidad_cruda,
            "ucum": None,
            "factor_a_canonico": 1.0,
            "reconocida": True,
            "es_canonica": True,
            "ucum_canonico": None,
        }

    if not unidad_cruda or not unidad_cruda.strip():
        return {
            "unidad_cruda": None,
            "ucum": None,
            "factor_a_canonico": None,
            "reconocida": False,
            "es_canonica": False,
            "ucum_canonico": ucum_canonico,
        }

    clave = normalizar_clave_unidad(unidad_cruda)
    mapa = spec.get("unidades", {})
    if clave in mapa:
        ucum_encontrado, factor = mapa[clave]
        return {
            "unidad_cruda": unidad_cruda.strip(),
            "ucum": ucum_encontrado,
            "factor_a_canonico": float(factor),
            "reconocida": True,
            "es_canonica": ucum_encontrado == ucum_canonico,
            "ucum_canonico": ucum_canonico,
        }

    return {
        "unidad_cruda": unidad_cruda.strip(),
        "ucum": None,
        "factor_a_canonico": None,
        "reconocida": False,
        "es_canonica": False,
        "ucum_canonico": ucum_canonico,
    }


def _parsear_fecha_en_fragmento(fragmento: str) -> tuple[str | None, str | None]:
    m_larga = _RE_FECHA_LARGA.search(fragmento)
    m_num = _RE_FECHA_NUM.search(fragmento)

    candidatos: list[tuple[int, str, str]] = []
    if m_larga:
        dia, mes_txt, anio = int(m_larga.group(1)), quitar_tildes(m_larga.group(2).lower()), int(m_larga.group(3))
        mes = _MESES_ES.get(mes_txt)
        if mes:
            try:
                iso = _dt.date(anio, mes, dia).isoformat()
                candidatos.append((m_larga.start(), iso, m_larga.group(0)))
            except ValueError:
                pass
    if m_num:
        dia, mes, anio = int(m_num.group(1)), int(m_num.group(2)), int(m_num.group(3))
        try:
            iso = _dt.date(anio, mes, dia).isoformat()
            candidatos.append((m_num.start(), iso, m_num.group(0)))
        except ValueError:
            pass

    if not candidatos:
        return None, None
    candidatos.sort(key=lambda item: item[0])
    return candidatos[0][1], candidatos[0][2]


def extraer_fechas_clinicas(texto: str) -> dict[str, Any]:
    """Extrae fechas diferenciando fecha_toma_muestra de fecha_emision."""
    fecha_toma: str | None = None
    fecha_toma_cruda: str | None = None
    fecha_emision: str | None = None
    fecha_emision_cruda: str | None = None
    fechas_detectadas: list[dict[str, str]] = []

    if not texto:
        return {
            "fecha_toma_muestra": None,
            "fecha_emision": None,
            "fecha_toma_cruda": None,
            "fecha_emision_cruda": None,
            "fechas_detectadas": fechas_detectadas,
        }

    # Escaneo etiquetado sobre ventanas acotadas para no mezclar toma y emisión en la misma línea.
    for match in _RE_ETIQUETA_TOMA.finditer(texto):
        ventana = texto[match.end() : match.end() + 45]
        # Cortar si aparece la etiqueta de emisión antes de la fecha.
        corte = _RE_ETIQUETA_EMISION.search(ventana)
        if corte:
            ventana = ventana[: corte.start()]
        iso, cruda = _parsear_fecha_en_fragmento(ventana)
        if iso and not fecha_toma:
            fecha_toma, fecha_toma_cruda = iso, cruda

    for match in _RE_ETIQUETA_EMISION.finditer(texto):
        ventana = texto[match.end() : match.end() + 45]
        corte = _RE_ETIQUETA_TOMA.search(ventana)
        if corte:
            ventana = ventana[: corte.start()]
        iso, cruda = _parsear_fecha_en_fragmento(ventana)
        if iso and not fecha_emision:
            fecha_emision, fecha_emision_cruda = iso, cruda

    vistos: set[tuple[str, str]] = set()
    for regex in (_RE_FECHA_LARGA, _RE_FECHA_NUM):
        for m in regex.finditer(texto):
            iso, cruda = _parsear_fecha_en_fragmento(m.group(0))
            if iso and cruda and (iso, cruda) not in vistos:
                vistos.add((iso, cruda))
                fechas_detectadas.append({"iso": iso, "cruda": cruda})

    return {
        "fecha_toma_muestra": fecha_toma,
        "fecha_emision": fecha_emision,
        "fecha_toma_cruda": fecha_toma_cruda,
        "fecha_emision_cruda": fecha_emision_cruda,
        "fechas_detectadas": fechas_detectadas,
    }


def _parsear_numero_peruano(token: str) -> float | None:
    """Convierte formatos numéricos peruanos e internacionales a float."""
    s = token.strip().replace(" ", "")
    if not s:
        return None

    signo = ""
    if s[0] in "+-":
        signo, s = s[0], s[1:]
    if not s:
        return None

    tiene_coma = "," in s
    tiene_punto = "." in s

    if tiene_coma and tiene_punto:
        # El separador más a la derecha actúa como separador decimal.
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif tiene_coma:
        partes = s.split(",")
        if len(partes) > 2:
            # Múltiples comas => separadores de miles.
            if all(len(p) == 3 for p in partes[1:]):
                s = "".join(partes)
            else:
                return None
        else:
            entero, frac = partes
            if entero != "0" and len(frac) == 3 and 1 <= len(entero) <= 3:
                # Ejemplo: 1,234 => miles en notación peruana habitual.
                s = entero + frac
            else:
                # Ejemplo: 85,5 o 6,4 o 0,500 => coma decimal.
                s = f"{entero}.{frac}"
    elif tiene_punto:
        partes = s.split(".")
        if len(partes) > 2:
            if all(len(p) == 3 for p in partes[1:]):
                s = "".join(partes)
            else:
                return None

    try:
        return float(signo + s)
    except ValueError:
        return None


def normalizar_resultado(crudo: str | None) -> dict[str, Any]:
    """Normaliza un resultado clínico crudo respetando la regla «Sin dato» (nunca 0)."""
    texto_original = "" if crudo is None else str(crudo).strip()
    limpio = re.sub(r"\s+", " ", texto_original).strip()
    clave = quitar_tildes(limpio.lower()).strip(" :;.")

    if clave in _AUSENCIAS_NOT_PERFORMED:
        return {
            "tipo": "ausente",
            "valor": None,
            "valor_texto": None,
            "operador": None,
            "valor_crudo": texto_original,
            "unidad_embebida": None,
            "data_absent_reason": "not-performed",
        }

    if clave in _AUSENCIAS_UNKNOWN:
        return {
            "tipo": "ausente",
            "valor": None,
            "valor_texto": None,
            "operador": None,
            "valor_crudo": texto_original,
            "unidad_embebida": None,
            "data_absent_reason": "unknown",
        }

    # Cualitativos (evalúa 'No reactivo' antes de 'Reactivo').
    sin_tildes = quitar_tildes(limpio)
    for regex, etiqueta in _CUALITATIVOS:
        if regex.match(sin_tildes):
            return {
                "tipo": "cualitativo",
                "valor": None,
                "valor_texto": etiqueta,
                "operador": None,
                "valor_crudo": texto_original,
                "unidad_embebida": None,
                "data_absent_reason": None,
            }

    # Desigualdades y valores numéricos.
    m = _RE_OPERADOR_Y_NUMERO.match(limpio)
    if m:
        op_crudo, num_txt, resto = m.group(1), m.group(2), m.group(3).strip()
        mapa_op = {"≤": "<=", "≥": ">="}
        operador = mapa_op.get(op_crudo, op_crudo) if op_crudo else "="
        valor = _parsear_numero_peruano(num_txt)
        if valor is not None:
            unidad_emb: str | None = None
            if resto:
                m_u = _RE_UNIDADES_EMBEBIDAS.match(resto)
                if m_u:
                    unidad_emb = m_u.group(1)
            return {
                "tipo": "numerico",
                "valor": valor,
                "valor_texto": None,
                "operador": operador,
                "valor_crudo": texto_original,
                "unidad_embebida": unidad_emb,
                "data_absent_reason": None,
            }

    return {
        "tipo": "no_reconocido",
        "valor": None,
        "valor_texto": None,
        "operador": None,
        "valor_crudo": texto_original,
        "unidad_embebida": None,
        "data_absent_reason": "unknown",
    }
