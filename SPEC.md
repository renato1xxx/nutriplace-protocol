# Especificación del Protocolo NutriPlace v1.0

- Versión del documento: 1.0.
- Fecha: 21 de diciembre de 2026.
- Estado: propuesta normativa para revisión antes de implementar.
- Alcance: estándar técnico abierto de registro clínico inmutable, portable y controlado por el paciente, sobre el ecosistema NutriPlace.
- Módulo: `nutriplace-protocol/`. Los esquemas formales viven en `schema/`.

## 1. Propósito y alcance

El protocolo define cómo NutriPlace registra la historia clínica de una persona de modo que:

1. **No se sobrescriba ni se borre**: cada cambio es una versión nueva encadenada a la anterior.
2. **Sea verificable por terceros**: cualquier centro de salud puede comprobar la integridad y la autoría sin confiar en la buena fe de la plataforma.
3. **Le pertenezca al paciente**: el contenido clínico se cifra con una llave del paciente, que decide qué comparte, con qué alcance, por cuánto tiempo y con qué finalidad.
4. **Se integre sin caída** sobre el sistema en producción, como capa aditiva.

Fuera de alcance: sustituir la historia clínica operativa de la plataforma, definir el contenido clínico de cada especialidad, o reemplazar la firma digital acreditada donde la ley la exige.

## 2. Convenciones y glosario

| Término | Significado |
|---|---|
| Registro A | Registro clínico versionado del paciente (eventos de contenido). |
| Registro B | Registro de auditoría de accesos (eventos minimizados). |
| Evento | Unidad atómica e inmutable de un registro; se identifica con `event_id` y ocupa una posición `seq` contigua. |
| Manifiesto de bloque | Documento que sella un rango contiguo de eventos y encadena con el manifiesto anterior. |
| DEK | Llave simétrica de cifrado de datos del paciente (AES-256-GCM). |
| SHL | SMART Health Link: enlace portable que lleva la llave de descifrado en el fragmento del enlace. |
| IPS | Resumen Internacional del Paciente: contenedor portable agnóstico de especialidad. |
| JSON canónico | UTF-8, claves ordenadas, sin espacios sobrantes. |

**Reglas de cálculo.** `event_hash` es el SHA-256 del JSON canónico del evento **sin** el campo `event_hash`. `prev_event_hash` del primer evento de una cadena es una cadena de 64 ceros. `events_sha256` de un manifiesto es el SHA-256 de los bytes exactos de las líneas del bloque (cada línea es el JSON canónico del evento terminado en salto de línea). `prev_manifest_sha256` es el SHA-256 de los bytes exactos del manifiesto anterior, o `null` en el primer bloque.

## 3. Estándares de salud adoptados

### 3.1 HL7 FHIR R4 y perfil nacional

- **HL7 FHIR R4 (`v4.0.1`)** como modelo de recursos.
- **Perfil nacional `HL7.FHIR.PE.COREPE`** (Interoperabilidad de Historia Clínica, Perú), publicado por el Ministerio de Salud en `dyaku.minsa.gob.pe/guides`. La guía está en **versión 0.1 en desarrollo**: el protocolo debe fijar la versión exacta que adopta y volver a validarla en cada actualización. Incluye el artefacto `StructureDefinition-ConsentimientoRENHICE` (Autorización RENHICE).
- **Pendiente de verificación:** el nombre exacto del perfil de paciente (`PacientePe` en la nomenclatura usada por el proyecto) debe confirmarse contra la lista de artefactos de la guía antes de la puesta en operación.
- **RENHICE y Ley N.° 30024:** el protocolo se alinea con la Red Nacional de Interoperabilidad en Salud Electrónica; el identificador de colegiatura del profesional (Colegio de Nutricionistas del Perú, escalable a CMP y COP) se transporta en `Practitioner.identifier`.

### 3.2 Resumen Internacional del Paciente

- **IPS** según la guía de implementación de HL7 (`v2.0.1`, STU 2) y la norma **ISO 27269**, como contenedor universal portable, agnóstico de especialidad.
- El `Bundle` IPS es de tipo `document` y su `Composition` lleva el código LOINC `60591-5`.

### 3.3 Dominio de nutrición clínica (Módulo 1)

La columna de origen describe el tipo de dato clínico habitual en una plataforma de salud; la especificación es independiente de tablas, archivos o implementaciones concretas.

| Recurso FHIR R4 | Origen habitual en una plataforma clínica | Regla del protocolo |
|---|---|---|
| `Patient` (perfil nacional) | ficha del paciente | los campos libres de alergias, intolerancias, medicación y suplementación se normalizan en recursos separados |
| `Practitioner` | registro del profesional | identificador de colegiatura verificable y documento de identidad asociado cuando la jurisdicción lo exija |
| `Composition` (IPS) | resumen generado para intercambio o exportación | el protocolo lo **persiste** y lo versiona |
| `Observation` (antropometría y bioimpedancia) | mediciones de la atención | LOINC y UCUM; `dataAbsentReason` cuando no se midió |
| `Observation` (bioquímica) | resultados de laboratorio | perfil lipídico y glucosa con código |
| `AllergyIntolerance` | campos libres de alergias e intolerancias de la ficha | texto libre → recurso con código y estado clínico |
| `Condition` | diagnóstico médico de la ficha y de la historia clínica | CIE-10 |
| `MedicationStatement` | medicación y suplementación actuales de la ficha | separando medicamento de suplemento |
| `NutritionOrder` | plan nutricional y sus ítems | la orden vigente es la última versión publicada |
| `NutritionProduct` | productos o preparaciones nutricionales | recurso normalizado para productos y preparaciones |
| `CarePlan` | plan con objetivo, revisión y publicación | el plan vigente es la última versión publicada |
| `Procedure` | prescripción de ejercicio y consejería nutricional | el protocolo lo incorpora dentro del registro clínico versionado |
| `Provenance` | revisiones y cálculos del plan | un `Provenance` firmado **por cada cambio** |
| `Consent` | documentos de consentimiento | incluir explícitamente el propósito de intercambio externo |
| `AuditEvent` | eventos de auditoría y bitácora de lecturas | extender a las lecturas de todos los actores |

### 3.4 Escalabilidad multidisciplinaria (Módulos 2 a N)

Un módulo nuevo puede **añadir** tipos de recurso y perfiles (por ejemplo `Encounter` y `MedicationRequest` en medicina general, `DiagnosticReport` en laboratorio e imágenes, recursos de salud mental con marca de sensibilidad), pero **no puede alterar** la envoltura del evento, las reglas de encadenado, el modelo de tres llaves ni el formato del manifiesto de bloque. El campo `domain` del evento identifica el módulo: `nutrition`, `general_medicine`, `laboratory`, `mental_health`, `other`. El mismo contenedor IPS y el mismo registro admiten varias especialidades sin cambios estructurales.

### 3.5 Vocabularios

- **NCPT** (terminología del proceso de cuidado nutricional), **SNOMED CT**, **LOINC**, **UCUM** y **CIE-10**.
- Cada sistema de códigos se fija por versión en el registro de reglas; queda pendiente verificar las condiciones de licencia de SNOMED CT para el uso previsto en Perú.

### 3.6 Regla «Sin dato»

Cuando una medición no se realizó, el recurso lleva `dataAbsentReason` y **nunca** un valor cero como sustituto. Cada `Observation` del perfil lleva exactamente uno de los dos: `valueQuantity` o `dataAbsentReason`. Además, cada observación declara el **origen del valor**: medido por el profesional, referido por el paciente o calculado por una regla (`clinical_rule_ref`). Un valor que pone el profesional no es un dato del paciente.

## 4. Modelo de datos del protocolo

Los siete esquemas de `schema/` son JSON Schema Draft 2020-12, con `additionalProperties: false` en la envoltura de cada evento y manifiesto.

### 4.1 Evento de registro clínico (Registro A)

`schema/clinical-record-event.schema.json`. Campos obligatorios:

| Campo | Tipo | Regla |
|---|---|---|
| `seq` | entero ≥ 1 | contiguo dentro del registro del paciente |
| `event_id` | UUID | único |
| `timestamp_utc` | ISO 8601 UTC | fracción de segundo opcional, de 1 a 6 dígitos |
| `patient_pseudonym_hash` | 64 hex | HMAC-SHA256 del identificador del paciente |
| `domain` | enumeración | `nutrition`, `general_medicine`, `laboratory`, `mental_health`, `other` |
| `operation` | enumeración | `create`, `amend`, `entered_in_error`, `historical_import` |
| `supersedes_event_id` | UUID o `null` | obligatorio en `amend` y `entered_in_error`; `null` en `create` y en `historical_import` |
| `change_reason` | texto o `null` | obligatorio, de 10 a 1000 caracteres, en `amend`, `entered_in_error` y `historical_import` |
| `source_record_sha256` | 64 hex o `null` | opcional; en `historical_import` es la huella de la línea de origen y el carril clínico rechaza una segunda inserción con la misma huella |
| `fhir_resource_type` | texto | nombre del recurso FHIR |
| `fhir_profile` | texto o `null` | URL canónica del perfil |
| `payload_sha256` | 64 hex | SHA-256 de los bytes exactos del sobre cifrado |
| `canonical_fhir_sha256` | 64 hex | SHA-256 del JSON canónico del recurso FHIR en texto plano; cubierto por la firma del profesional en el `Provenance` y por el evento firmado |
| `encrypted_payload_ref` | referencia opaca | URI con esquema; nunca una ruta local |
| `clinical_rule_ref` | objeto o `null` | `rule_id` y `rule_version` obligatorios cuando aplica una regla o fórmula |
| `ai_review_attestation` | objeto | ver 5.4 |
| `clinician_signature` | objeto | `key_id`, `algorithm`, `signed_at_utc`, `signature` |
| `prev_event_hash`, `event_hash` | 64 hex | encadenado |
| `alg_version` | enumeración | `ed25519-sha256-v1`, `es256-sha256-v1`, `ml-dsa-65-sha3-256-v2` |

El contenido clínico (el recurso FHIR) viaja **cifrado** y su identidad lógica vive dentro del sobre; el registro solo guarda metadatos estructurales. La firma `clinician_signature` cubre los bytes del JSON canónico del **evento** excluyendo los campos `clinician_signature` y `event_hash`; la firma del recurso `Provenance` dentro del sobre cubre el recurso FHIR canónico objetivo; la firma de plataforma cubre el manifiesto del bloque.

**Doble huella del recurso.** `payload_sha256` acredita la integridad del sobre cifrado en el almacén. `canonical_fhir_sha256` acredita la integridad del **recurso clínico en texto plano** y permite verificar un extracto descifrado sin la llave maestra del paciente: cuando el paciente genera un enlace portable con alcance parcial, el centro receptor no recibe el sobre original y debe poder comprobar autoría e integridad clínica sobre lo que descifra. Dentro del sobre, el `Provenance` lleva una extensión con `url` `urn:nutriplace:protocol:v1:canonical-fhir-sha256` y `valueString` igual a esa huella, y la firma de `Provenance` cubre los bytes del JSON canónico del recurso objetivo.

### 4.2 Evento de auditoría de acceso (Registro B)

`schema/access-audit-event.schema.json`. Campos obligatorios: `seq`, `event_id`, `timestamp_utc`, `actor_hash`, `actor_role`, `institution_id`, `patient_hash_salted`, `consent_hash`, `purpose_of_use`, `access_channel`, `scope_accessed`, `outcome`, `prev_event_hash`, `event_hash`, `alg_version`.

- `actor_hash` y `patient_hash_salted` son HMAC-SHA256 con **sal rotativa por ventana horaria**; no contienen nombres, documentos ni diagnósticos.
- `access_channel` es `app`, `shl_qr`, `break_glass` o `api`.
- `consent_hash` es obligatorio en `app`, `shl_qr` y `api`; en `break_glass` es `null` y `purpose_of_use` debe ser `emergency`.
- **Severidad derivada:** un acceso `break_glass` es de severidad `CRITICAL` por definición; el detector lo alerta de inmediato.

### 4.3 Manifiesto de bloque

`schema/block-manifest.schema.json`: `manifest_version`, `ledger_type` (`clinical` o `audit`), `block_id`, `alg_version`, `closed_at`, `first_seq`, `last_seq`, `event_count`, `first_prev_event_hash`, `last_event_hash`, `events_sha256`, `prev_manifest_sha256`, `platform_key_id`, `platform_key_fingerprint`. La firma de plataforma va en un archivo separado. El verificador comprueba que `event_count = last_seq − first_seq + 1`, que `first_seq` continúa al bloque anterior y que el `alg_version` de cada evento coincide con el del bloque.

### 4.4 Manifiesto de enlace portable

`schema/shl-manifest.schema.json`: `url`, `exp`, `flag`, `label`, `scope`, `revoked`, `passcode_required`, `jwks_issuer_url` (URI HTTPS del conjunto JWKS del emisor, con formato `https://<dominio-emisor>/.well-known/jwks.json`; ejemplo normativo RFC 2606: `https://issuer.example/.well-known/jwks.json`). `flag` sigue la especificación de SMART Health Links; `passcode_required` es la fuente normativa interna del protocolo. Los valores de `scope` son identificadores de módulo o de sección IPS (por ejemplo `full_ips`, `nutrition`, `allergies`).

### 4.5 Paquete IPS de nutrición

`schema/fhir-nutrition-ips-bundle.schema.json`: perfil mínimo validable del `Bundle` IPS con `Composition`, `Patient`, `Practitioner` y al menos una `Observation`; cada `Observation` lleva `valueQuantity` o `dataAbsentReason`, nunca ambos.

## 5. Procedimientos de actualización e inmutabilidad por versión

### 5.1 Regla de no sobrescritura

Nunca se sobrescribe ni se borra un registro clínico. Toda corrección es un evento nuevo:

- `create`: primera versión de un recurso.
- `amend`: versión corregida; exige `supersedes_event_id` y `change_reason`.
- `entered_in_error`: marca una versión anterior como errónea; exige `supersedes_event_id` y `change_reason`. El evento erróneo **permanece** en la cadena.

La versión vigente de un recurso es la última de su cadena de `supersedes_event_id`. La identidad lógica del recurso vive en el sobre cifrado.

### 5.2 Secuencia y referencias

`seq` es contiguo desde 1 dentro de cada registro; `prev_event_hash` apunta al `event_hash` del evento anterior. No se admiten saltos, reordenamientos ni borrado de líneas intermedias.

### 5.3 Trazabilidad de cálculos

Toda evaluación o cálculo clínico guarda `clinical_rule_ref` con el identificador y la versión de la regla o fórmula aplicada, y opcionalmente su huella. El registro de reglas se versiona y se firma con la llave de plataforma; cualquier módulo de cálculo clínico versionado es candidato natural para ese registro.

### 5.4 Asistencia de IA y revisión humana

`ai_review_attestation` declara si intervino un modelo y exige la identificación de la persona que revisó y decidió:

- Si `ai_used` es `true`, son obligatorios `model_ref`, `human_reviewer_hash`, `human_review_timestamp_utc` y `decision` (`approved`, `modified` o `rejected`).
- Si `ai_used` es `false`, los cuatro campos son `null`.

**Regla:** los modelos proponen, los clínicos deciden. Ninguna salida de IA entra al Registro A sin revisión y firma humana. Los borradores de IA viven en un almacén separado, no firmado. En muchas plataformas los resultados de IA se escriben directamente en el plan clínico y los adjuntos de documentos clínicos se guardan sin cifrar: el protocolo exige separar esos flujos y minimizar y cifrar los adjuntos.

## 6. Arquitectura de doble registro

### 6.1 Registro A — registro clínico versionado del paciente

Un registro por paciente. Cada evento guarda metadatos estructurales mínimos y una referencia al sobre cifrado. El contenido clínico se cifra con la DEK del paciente (AES-256-GCM). Los bloques se sellan con manifiestos co-firmados por la plataforma.

### 6.2 Registro B — auditoría de accesos

Un registro por institución y plataforma. Cada acceso es un evento minimizado, encadenado y de solo adición, con `consent_hash` y sal rotativa por ventana horaria. Debe apoyarse en una bitácora de lecturas minimizada, encadenada y de solo inserción que cubra las lecturas de **todos los actores**, incluidos los accesos propios del paciente y del equipo tratante.

**Tensión conocida:** la sal rotativa impide enlazar eventos entre ventanas. La detección de extracción lenta exige una segunda vista agregada, con ventana controlada y sin identidad (conteos por actor, institución e intervalo). La verificación de accesos por el propio paciente se resuelve con un informe firmado por la plataforma, emitido bajo consentimiento o bajo el procedimiento de custodia. El diseño operativo de esa vista se especifica como extensión del perfil de auditoría en cada despliegue.

### 6.3 Encadenado, sellado y verificación

El verificador comprueba, en orden y fallando al primer indicio: secuencia contigua; `prev_event_hash` y `event_hash` de cada evento; `alg_version` implementado; firma de cada manifiesto; `prev_manifest_sha256`; `first_seq`, `last_seq` y `event_count` (sin booleanos ni rangos invertidos); `events_sha256`; y que no queden eventos sin bloque.

## 7. Modelo de tres llaves

### 7.1 Llave 1 — profesional de salud

Firma el evento clínico y el `Provenance` del recurso FHIR dentro del sobre. La clave pública del profesional debe poder verificarse fuera de la plataforma: el protocolo prevé un directorio de llaves de colegiatura (CNP, escalable a CMP y COP) con verificación fuera de banda. **Pendiente:** definir quién publica ese directorio y con qué garantías.

### 7.2 Llave 2 — plataforma

Co-firma los manifiestos de bloque y los paquetes portables (IPS y tarjetas de salud). Su clave pública se publica en `https://<dominio-emisor>/.well-known/jwks.json`, con `kid`, `kty`, `alg` y `use: sig`. El documento JWKS público DEBE contener únicamente claves asimétricas de verificación; reemplaza cualquier JWKS simétrico (`kty: oct`, `HS256`) y prohíbe exponer material secreto o simétrico.

### 7.3 Llave 3 — paciente

Llave simétrica por paciente (DEK, AES-256-GCM) que cifra su historia. El paciente comparte extractos o su historia mediante **SMART Health Links** (`shlink:/` más código QR), donde la llave de descifrado viaja en el fragmento del enlace y **nunca se persiste en claro en el servidor**. El paciente controla alcance (qué módulos o recursos), finalidad, expiración, código de acceso opcional y revocación inmediata. El servidor nunca ve la DEK ni la llave del enlace: el filtrado y el cifrado del extracto ocurren en la bóveda local del paciente.

**Seguridad en cliente:** la DEK y los fragmentos de recuperación nunca deben guardarse en almacenamiento accesible a scripts de la página (por ejemplo, almacenamiento web persistente del navegador). En aplicaciones móviles nativas o híbridas se exige Keychain o Keystore protegido por hardware; en clientes web, llaves WebCrypto no extraíbles o credenciales ligadas al dispositivo (Passkeys).

### 7.4 Nota legal para Perú

La firma criptográfica del protocolo acredita **integridad y procedencia** (qué se firmó, quién y cuándo). **No es**, por sí sola, la firma digital regulada por la **Ley N.° 27269** (Ley de Firmas y Certificados Digitales, modificada por la Ley N.° 27310), cuya acreditación ante **INDECOPI** y cuyo uso con **DNIe** otorgan la validez y eficacia jurídica de la firma manuscrita. Donde la ley exija firma digital acreditada (por ejemplo, ciertos consentimientos o certificados), el protocolo debe **transportarla además** y referenciarla por su huella dentro del sobre cifrado. **Pendiente:** revisión legal de qué actos clínicos la exigen.

## 8. Portabilidad bajo llave del paciente

1. La **bóveda local del paciente** (nunca el servidor de NutriPlace) descifra con su DEK, filtra el `Bundle` IPS por `scope`, genera una **llave efímera** AES-256-GCM y cifra localmente el paquete exportable.
2. La bóveda entrega al servidor únicamente el **sobre cifrado** y los metadatos del manifiesto: `url`, `exp`, `flag`, `label`, `scope`, `revoked`, `passcode_required` y `jwks_issuer_url`. Si hay código de acceso, el servidor guarda solo su hash con sal.
3. La llave efímera viaja **únicamente en el enlace** (`shlink:/…#clave`) o en el fragmento del visor, y jamás toca el servidor ni sus registros.
4. El centro receptor pide el manifiesto y el sobre. La pasarela comprueba expiración, revocación y código de acceso (comparación en tiempo constante) y **emite automáticamente** el evento en el Registro B con `access_channel: shl_qr`: `outcome: success` si entrega, o `outcome` de rechazo (`expired`, `revoked` o `denied`) si rechaza. Nunca se depende de que el receptor reporte su propio acceso.
5. El centro receptor descifra con la llave del enlace, verifica la firma de plataforma vía JWKS, la firma clínica del `Provenance` y, si se incluye un extracto del registro, la cadena de hashes.
6. El paquete descifrado conserva, por cada recurso incluido, el `canonical_fhir_sha256` y la firma del profesional sobre ese recurso, de modo que la autoría e integridad clínica se comprueban sin la DEK maestra del paciente.

**Firma de plataforma del enlace.** El servidor publica el manifiesto y una firma `es256-sha256-v1` sobre el objeto canónico `{manifiesto, payload_sha256, canonical_fhir_sha256[]}`, donde `payload_sha256` es la huella del sobre cifrado y la lista contiene la huella canónica de cada recurso incluido. La plataforma firma huellas, nunca contenido; el centro receptor comprueba esa firma contra `https://<dominio-emisor>/.well-known/jwks.json`.

**Extracto de la `Composition`.** Al filtrar por alcance, la `Composition` del extracto puede diferir de la firmada por el profesional. En ese caso se marca como vista generada por la bóveda del paciente: no lleva firma del profesional y su integridad se apoya en el cifrado AES-256-GCM del sobre y en la firma de plataforma sobre el manifiesto y las huellas canónicas. Los recursos clínicos incluidos conservan intactos su `Provenance` original y su `canonical_fhir_sha256`. La bóveda del paciente nunca posee la llave privada del profesional.

**Límite:** la revocación corta el acceso futuro; no puede recuperar copias ya descargadas por un receptor autorizado.

## 9. Resiliencia clínica

### 9.1 Recuperación con custodia dividida

La llave maestra del paciente se divide con **Shamir Secret Sharing 2 de 3**: fragmento 1 en el dispositivo o Passkey del paciente; fragmento 2 en una copia física o contacto de confianza; fragmento 3 en custodia cifrada bajo un HSM o servicio KMS compatible con separación estricta de funciones. Cualquier par reconstruye la llave; un solo fragmento no. La plataforma sola nunca puede descifrar y el paciente nunca pierde su historia.

### 9.2 Break-Glass de emergencia

Un subconjunto mínimo del IPS (alergias graves, medicación activa, condiciones críticas) es accesible mediante un QR o código dedicado. Cada acceso emite obligatoriamente un evento en el Registro B con `access_channel: break_glass` y `purpose_of_use: emergency`, de severidad `CRITICAL`, que el detector alerta de inmediato y que se notifica al paciente con posterioridad.

## 10. Agilidad criptográfica

| `alg_version` | Uso previsto | Estado |
|---|---|---|
| `ed25519-sha256-v1` | registro interno y verificación local rápida | implementado en el verificador de referencia |
| `es256-sha256-v1` | ECDSA P-256, compatible con JWS de SMART Health Cards y con HSM / KMS estándar | implementado en el verificador de referencia, con firma cruda `r\|\|s` de 64 bytes |
| `ml-dsa-65-sha3-256-v2` | migración poscuántica | reservado; el verificador actual lo **rechaza de forma explícita** en eventos y manifiestos |

Reglas: el verificador rechaza cualquier `alg_version` no implementado; el `alg_version` de cada evento debe coincidir con el de su bloque; la migración se hace por versión declarada, nunca ignorando el campo.

**Compatibilidad de verificación ES256 (`es256-sha256-v1`).** La firma cruda `r||s` de 64 bytes codifica dos enteros big-endian de 32 bytes. Los verificadores **DEBEN** validar que `1 <= r < n` y `1 <= s < n` (donde `n` es el orden del grupo de la curva P-256) y **DEBEN** aceptar firmas ES256 estándar tanto en forma `low-S` como `high-S`, garantizando interoperabilidad plena con RFC 7515 (JWS), SMART Health Cards y HSMs estándar. La normalización a `low-S` es opcional y solo aplica del lado del emisor al firmar.

**Resolución adoptada.** Las firmas de plataforma portables y `/.well-known/jwks.json` usan `es256-sha256-v1` (ECDSA P-256 con SHA-256 en un HSM / KMS compatible), por interoperabilidad estricta con lectores externos de SMART Health Cards. `ed25519-sha256-v1` se mantiene para verificación interna y local. `ml-dsa-65-sha3-256-v2` queda reservado para la transición poscuántica y el verificador lo rechaza de forma explícita. El riesgo a largo plazo de curvas clásicas P-256 y Ed25519 frente a estándares poscuánticos se gestiona mediante migración versionada por `alg_version`.

## 11. Cumplimiento normativo y política operativa

### 11.1 Ley N.° 29733 y su Reglamento

- **Minimización:** los registros solo guardan metadatos estructurales y hashes; ningún nombre, documento ni diagnóstico en texto plano.
- **Consentimiento granular y auditable:** cada acceso referencia `consent_hash`; el propósito de intercambio externo es un consentimiento explícito.
- **Derechos ARCO:** el acceso se satisface con el enlace portable; la rectificación con `amend` y `entered_in_error`; la oposición con la revocación del consentimiento; la supresión, con **destrucción criptográfica** del sobre (la DEK o el sobre se destruye y el evento queda como lápida con su huella).
- **Retención clínica:** en Perú la historia clínica está sujeta a plazos mínimos obligatorios de conservación (normativa del Ministerio de Salud y Ley N.° 30024). La destrucción criptográfica solo procede cuando la cancelación sea legalmente viable o haya vencido el plazo legal de retención. **Pendiente:** revisión legal del plazo aplicable.
- **Custodia de la semilla de auditoría:** resguardo externo con llave dividida, desbloqueable solo por mandato judicial o procedimiento formal de auditoría.
- **Ataques lentos:** mitigación con la segunda vista agregada descrita en 6.2.

### 11.2 Contrapresión y modo cerrado

En producción, la cola de eventos es un bus de mensajes durable con entrega al menos una vez, ordenamiento por clave y cola de mensajes muertos. Si el nodo de solo adición deja de confirmar escrituras por más de N segundos o la cola supera su umbral, un disyuntor en **modo cerrado** detiene la respuesta clínica con un error explícito de «auditoría no disponible», en lugar de servir consultas sin registro. La cola en memoria es solo para demostración.

### 11.3 Separación de la IA

Ningún resultado de IA entra al Registro A sin revisión y firma humana. Los registros de IA con texto clínico deben minimizarse, cifrarse y no vincularse al identificador del paciente en claro.

## 12. Diagramas

### 12.1 Arquitectura de referencia agnóstica (sin caída)

```text
+----------------------------------+
| Cliente / Servidor clínico       |
| (operacion y escritura normal)   |
+----------------+-----------------+
                 | misma transaccion ACID
                 v
+----------------------------------+
| Tabla outbox transaccional       |
| (metadatos y referencias opacas) |
+----------------+-----------------+
                 | lectura con lease (sin bloqueo de BD)
                 v
+----------------------------------+
| Publicador asincrono             |
| (entrega al menos una vez)       |
+----------------+-----------------+
                 |
                 v
+----------------------------------+     fallo persistente
| Bus de mensajes durable          +------------------------> +--------------------+
| (ordenado por clave de registro) |                          | Cola mensajes      |
+----------------+-----------------+                          | muertos (DLQ)      |
                 |                                            +--------------------+
                 v
+----------------------------------+
| Servicio sellador independiente  |
| (sin acceso a la BD clinica)     |
+--+-------------+-------------+---+
   |             |             |
   | firma       | escritura   | verificacion externa
   v             v             v
+--------+  +---------+  +--------------------+
| HSM /  |  | Almacen |  | Publicador JWKS    |
| KMS    |  | WORM    |  | /.well-known/      |
| P-256  |  | (no sob.|  | jwks.json          |
+--------+  | sin bor)|  +--------------------+
            +----+----+
                 | tarea programada
                 v
            +--------------------+
            | Anclaje Merkle     |
            | periodico firmado  |
            +--------------------+

  [Disyuntor en modo cerrado]: si el publicador o el sellador dejan de
  confirmar mas alla del umbral N, el servidor clinico detiene escrituras
  con error explicito "auditoria no disponible".
```

El cliente o servidor clínico confirma cada operación y su evento en una sola transacción sobre una tabla `outbox` local; la respuesta clínica no espera al sellado remoto. Un publicador asíncrono drena la bandeja hacia un bus de mensajes durable con entrega al menos una vez y ordenamiento por clave de registro (con DLQ para errores persistentes). Un servicio sellador independiente —sin credenciales ni acceso de red a la base de datos clínica— valida, deduplica, encadena, solicita la firma de plataforma a un HSM/KMS compatible con ECDSA P-256 y escribe de forma inmutable en almacenamiento WORM. De forma desacoplada, un publicador expone únicamente las claves públicas en `/.well-known/jwks.json` y un proceso periódico emite manifiestos de anclaje Merkle firmados sobre el almacenamiento WORM.

### 12.2 Tres llaves y verificación externa

```mermaid
flowchart TD
    L1[Llave 1: profesional de salud] -->|firma del evento clínico| E[Evento del Registro A]
    L3[Llave 3: paciente, DEK AES-256-GCM] -->|cifra el contenido clínico| E
    E --> M[Manifiesto de bloque y paquete IPS]
    L2[Llave 2: plataforma] -->|co-firma| M
    M --> J[JWKS público de la plataforma]
    J --> R[Centro receptor: verifica firmas y cadena]
    L3 -->|llave en el enlace del paciente| R
```

### 12.3 Portabilidad por SMART Health Link

```mermaid
sequenceDiagram
    participant V as Bóveda local del paciente
    participant N as NutriPlace (servidor y pasarela)
    participant R as Centro receptor
    V->>V: descifra con su DEK, filtra el Bundle por scope y genera la llave efímera
    V->>V: cifra el paquete con AES-256-GCM
    V->>N: sube solo el sobre cifrado y los metadatos del manifiesto
    N-->>V: confirma la publicación del manifiesto
    V-->>R: entrega shlink:/...#llave (la llave viaja solo en el enlace)
    R->>N: pide el manifiesto y el sobre cifrado
    N->>N: comprueba expiración, revocación y código de acceso
    N->>N: emite el AuditEvent en el Registro B, también si rechaza
    N-->>R: entrega manifiesto y sobre
    R->>R: descifra con la llave del enlace
    R->>N: consulta el JWKS público
    R->>R: verifica firma de plataforma, firma clínica y cadena
```

## 13. Guía de adopción en una plataforma clínica existente

Esta sección describe cómo adoptar el protocolo sobre una plataforma clínica que ya está en operación, sin suspender el servicio y sin reemplazar su historia clínica operativa. Es agnóstica de implementación: no presupone motor de base de datos, proveedor de nube ni estructura de código.

**Principio rector.** El protocolo es una capa aditiva. La plataforma sigue respondiendo igual; cada escritura clínica añade, en la misma transacción, el evento que después se sella fuera del camino de la respuesta.

**Secuencia de adopción.**

1. **Un solo camino de escritura.** Toda escritura que deba quedar registrada pasa por un punto único que, en la misma transacción de base de datos, encola el evento en una bandeja de salida durable. Si la bandeja no acepta el evento, la transacción se revierte: no existe estado clínico confirmado sin evento encolado.
2. **Sellado fuera del camino crítico.** Un proceso independiente consume la bandeja y sella los eventos en un almacén inmutable con firma de plataforma. La respuesta clínica nunca espera al sellado.
3. **Modo cerrado por diseño.** Si la bandeja deja de drenar o el sellado deja de confirmar, la plataforma deja de servir con un error explícito de «auditoría no disponible» en lugar de operar sin registro. Los umbrales se calibran en un entorno de pruebas antes de producción.
4. **Mapeo a FHIR R4.** Los datos existentes se normalizan a los recursos y perfiles de §3; los campos de texto libre se convierten en recursos codificados y se aplica la regla «Sin dato» de §3.6.
5. **Las tres llaves.** El profesional firma con una clave verificable fuera de la plataforma; la plataforma publica su clave pública en un JWKS; el paciente custodia su llave de cifrado y decide qué comparte (§7).
6. **Auditoría de todos los accesos.** El Registro B cubre a todos los actores, incluidas las lecturas propias, y no solo a los terceros (§6.2).
7. **Custodia en el cliente.** La llave de cifrado del paciente y los fragmentos de recuperación nunca se guardan en almacenamiento accesible al script de la página: se usan el almacén nativo del sistema operativo, llaves no extraíbles o credenciales ligadas al dispositivo (§7.3).
8. **Separación de la IA.** Ninguna salida de modelo entra al Registro A sin revisión y firma humana (§5.4).
9. **Historia legada.** La historia previa se incorpora por lotes con los tres niveles de conformidad, la cuarentena y la idempotencia de §16, sin contaminar el Registro A.

**Compuertas antes de producción.**

- Entorno de pruebas aislado, con datos sintéticos y esquema reproducible desde cero.
- Verificación de que ninguna política de acceso heredada permite escribir o borrar registros clínicos ajenos.
- Confirmación del nivel de protección de la llave de firma de plataforma.
- Revisión legal del plazo de retención y de los actos que exigen firma digital acreditada (§7.4 y §11.1).

**No objetivos de la adopción.** Sustituir la historia clínica operativa, cambiar el contenido clínico de cada especialidad o alterar la respuesta clínica mientras la bandeja y el sellado estén sanos.

## 14. Límites y no objetivos

- La firma acredita integridad y procedencia; no acredita la veracidad del contenido clínico.
- La revocación de un enlace no recupera copias ya descargadas.
- El protocolo no exime a la plataforma de sus obligaciones como responsable del tratamiento.
- El perfil nacional está en versión de desarrollo; la adopción debe fijar versión y fecha.
- El directorio de llaves de los profesionales y el registro de reglas requieren decisiones de gobernanza.
- La destrucción criptográfica y la retención legal de la historia clínica requieren revisión legal.

## 15. Control de cambios

La especificación se versiona con número mayor y menor. Cada cambio registra motivo y fecha. Los esquemas de `schema/` se versionan con la especificación; `alg_version` es independiente y gobierna la criptografía, no el formato.

## 16. Escalabilidad a millones de registros y adopción multi-motor

Esta sección es **aditiva** sobre §1 a §15: no renumera secciones ni cambia las reglas ya verificadas. Define cómo el Registro B se ancla para volúmenes de millones de eventos y cómo se incorpora historia clínica de motores legados sin contaminar el Registro A ni duplicar registros.

### 16.1 Anclaje Merkle multi-shard del Registro B

Los eventos del Registro B se agrupan en **shards** por la pareja `(institution_id, window_utc)`, donde `window_utc` es la ventana horaria UTC de formato `YYYY-MM-DDTHH` derivada de `timestamp_utc`. Cada shard contiene los eventos de una institución en una ventana, ordenados de forma determinista por `seq` y, ante empate, por su JSON canónico.

El árbol Merkle de cada shard usa SHA-256 con **separación de dominio**:

- Hoja: `SHA-256(0x00 || bytes_del_evento)`, donde los bytes del evento son su JSON canónico.
- Nodo interno: `SHA-256(0x01 || hijo_izquierdo || hijo_derecho)`.
- Si un nivel tiene una cantidad impar de nodos, el último nodo se duplica para formar su propio par.

El manifiesto de anclaje vive en `schema/merkle-anchor-manifest.schema.json` (JSON Schema Draft 2020-12, `additionalProperties: false`). Declara `ledger_type: audit`, `alg_version`, la lista de `shards` con `institution_id`, `window_utc`, `leaf_count` y `root_sha256`, y `anchor_root_sha256`, que es la raíz Merkle de los descriptores de shard ordenados por `(institution_id, window_utc)`. La firma de plataforma (`platform_signature`) se calcula sobre el JSON canónico del manifiesto **sin** `platform_signature`: `es256-sha256-v1` es el algoritmo de referencia portable y `ed25519-sha256-v1` se admite para verificación interna; `ml-dsa-65-sha3-256-v2` queda reservado y el verificador lo rechaza de forma explícita.

Las pruebas de inclusión son listas de hashes hermanos en hexadecimal, de longitud exactamente `ceil(log2(leaf_count))` (orden logarítmico). Permiten verificar un evento contra la raíz de su shard sin conocer ni exponer las hojas de otras instituciones: la prueba no contiene contenido de otros eventos. Un solo byte alterado en la hoja, en la prueba, en la raíz del shard, en `anchor_root_sha256` o en la firma invalida la verificación.

### 16.2 Adopción multi-motor y tres niveles de conformidad

El registro normalizado de importación vive en `schema/bulk-import-record.schema.json` (Draft 2020-12, `additionalProperties: false`) y admite los motores `oracle`, `sqlserver`, `informix`, `postgres`, `his_proprietary`, `pdf_archive` y `fhir_bulk`, con origen `ndjson` o `fhir_bulk`. Los tres niveles de conformidad son:

| Nivel | Contenido normalizado | Regla obligatoria |
|---|---|---|
| 1 | `DocumentReference` legado o PDF convertido a `DocumentReference` con adjunto `application/pdf` | conserva la fecha clínica en `date`; no usa `dataAbsentReason` ni `clinical_rule_ref` |
| 2 | `Bundle` IPS de tipo `document` | cada `Observation` lleva exactamente `valueQuantity` o `dataAbsentReason`; el cero nunca sustituye un dato ausente (regla §3.6) |
| 3 | `Bundle` con recursos clínicos codificados | códigos LOINC, UCUM y CIE-10 presentes y `clinical_rule_ref` obligatorio |

Cada registro declara `source_engine`, `source_format`, `source_record_id`, `source_record_sha256`, `conformity_level`, `patient_pseudonym_hash`, `domain`, `clinical_date_utc`, `fhir_resource`, `canonical_fhir_sha256`, `clinical_rule_ref`, `data_absent_reason_used` y `terminology` (`loinc`, `ucum`, `icd10`).

### 16.3 Lectura en flujo, cuarentena e idempotencia

El migrador lee NDJSON y FHIR Bulk Data **línea a línea**, sin cargar el lote completo en memoria. Cada línea se valida y normaliza por completo antes de tocar el Registro A. Los registros corruptos (JSON inválido, campos faltantes, nivel o motor no admitido, recurso incompatible) se aíslan en una **zona de cuarentena** en disco con número de línea, huella de la línea, motivo e instante; nunca se encadenan ni contaminan el Registro A.

La idempotencia se garantiza por `source_record_sha256`, el SHA-256 de los bytes exactos de la línea de origen sin salto de línea. Un índice de solo adición registra cada huella sellada: reejecutar el mismo lote —incluso desde otra instancia del migrador— produce **cero duplicados** y contabiliza los registros como duplicados. El estado de deduplicación vive junto al registro: cada evento `historical_import` conserva `source_record_sha256` en el carril clínico y el doble registro rechaza con un error específico una segunda inserción con la misma huella en ese carril, con independencia del directorio de trabajo del migrador.

### 16.4 Sellado como `historical_import`

`schema/clinical-record-event.schema.json` amplía la enumeración de `operation` con `historical_import`. Esta operación exige `supersedes_event_id: null` y `change_reason` obligatorio (texto de 10 a 1000 caracteres); no sobrescribe ni enmienda un evento previo y se encadena en el Registro A con las mismas reglas de `seq`, `prev_event_hash` y `event_hash`. El doble registro valida la operación de forma aditiva, sin cambiar el comportamiento de `create`, `amend` ni `entered_in_error`.

El `timestamp_utc` del evento es el instante de sellado; la **fecha clínica original** no se pierde: viaja en el recurso FHIR normalizado (`DocumentReference.date`, `Bundle.timestamp`, `Observation.effectiveDateTime` y `Condition.recordedDate`) y se conserva además en `clinical_date_utc` del registro de importación. El recurso normalizado se cifra en un sobre AES-256-GCM; el evento guarda `payload_sha256` del sobre y `canonical_fhir_sha256` del recurso en texto plano, ambos verificables con las reglas de §4.1.
