# Auditoría de seguridad de una API en producción

> Caso real, publicado con autorización del cliente. Todo está **anonimizado**: dominio, rutas, IDs y datos son inventados. Ninguna respuesta de este documento es una respuesta real de la API.

|                  |                                                                        |
| ---------------- | ---------------------------------------------------------------------- |
| **Cliente**      | Empresa de desarrollo de software, LATAM (anónima)                     |
| **Sistema**      | API REST (FastAPI) de una plataforma web con IA, **en producción**     |
| **Tipo**         | Caja negra → caja gris (código facilitado tras los primeros hallazgos) |
| **Fechas**       | 13 – 17 de noviembre de 2025                                           |
| **Modalidad**    | Freelance, con autorización del cliente                                 |
| **Herramientas** | Fuzzing de rutas, Burp Suite, curl, jq                                 |
| **Resultado**    | 5 hallazgos: 2 críticos, 1 alto, 1 medio, 1 informativo                |

---

## 1. Resumen ejecutivo

La API no tenía una capa de autorización común: **solo un grupo de endpoints comprobaba el token de sesión** y el resto aceptaba peticiones anónimas. Por eso, cualquier persona en Internet podía:

- **Leer, modificar y borrar los datos personales** de cualquier usuario (documento de identidad, email, resultados) solo con cambiar un ID en la URL.
- **Crear, modificar y borrar** registros de equipos, incluida la carga masiva por CSV.
- **Usar gratis el servicio de IA de pago** del cliente, sin límites de uso ni de tamaño de fichero.

Las tres se corrigen con la misma medida: **aplicar a todos los endpoints la validación de token que ya existía** en una parte de la API y añadir comprobaciones de propiedad y límites de uso.

---

## 2. Metodología

### 2.1 Fase de caja negra

1. **Descubrimiento de rutas por fuzzing** sobre la API para mapear los endpoints principales.
2. **Documentación OpenAPI expuesta.** Entre las rutas apareció `/docs` (Swagger UI, que FastAPI genera automáticamente) con el **mapa completo de la API**: endpoints, métodos y esquemas de los datos. Desde ahí, el resto de la enumeración fue directa.
3. **Prueba de control de acceso endpoint por endpoint**, con Burp Suite y curl: para cada ruta, petición **sin token** → ¿la acepta?
4. **Pruebas de escritura con un registro propio.** Para probar PUT y DELETE sin tocar datos reales, **creé un registro de prueba** y limité todas las operaciones de escritura a ese registro.

### 2.2 Fase de caja gris

Tras reportar los primeros hallazgos, el cliente me dio acceso al código del backend. Lo usé para:

- Encontrar la **causa raíz**: la validación de token estaba implementada, pero **endpoint por endpoint y solo en algunos**.
- **Afinar la severidad**: el código confirmó que uno de los hallazgos tenía menos impacto del que parecía desde fuera (ver H-04).
- Proponer **correcciones que reutilizaban el código existente**, para que el cliente las pudiera aplicar sin rediseñar nada.

---

## 3. Hallazgos

| ID | Hallazgo | OWASP API Top 10 (2023) | Severidad | CVSS 3.1 (estimado) |
|---|---|---|---|---|
| H-01 | Acceso, modificación y borrado de usuarios por ID sin autenticación | API1 — Broken Object Level Authorization | **Crítica** | 9.8 |
| H-02 | CRUD completo de equipos sin autenticación | API5 — Broken Function Level Authorization | **Crítica** | 9.8 |
| H-03 | Servicio de IA de pago expuesto sin autenticación ni límites | API4 — Unrestricted Resource Consumption | **Alta** (crítica por negocio) | 7.5 |
| H-04 | Endpoints de configuración y evaluación del agente de IA sin autenticación | API5 — Broken Function Level Authorization | **Media** | 6.5 |
| H-05 | Documentación OpenAPI accesible en producción | API8 — Security Misconfiguration | **Informativa** | — |

### H-01 — Acceso a datos personales de cualquier usuario por ID (BOLA)

**Descripción.** `GET`, `PUT` y `DELETE` sobre `/api/participants/{id}` funcionan **sin token**. El ID es el número de documento del usuario (secuencial y predecible), así que se pueden recorrer.

**Evidencia** (datos inventados, sobre el registro de prueba):

```bash
curl -s "https://api.cliente.example/api/participants/90000001" | jq .
```
```json
{
  "status": 200,
  "message": "Participant retrieved successfully",
  "content": {
    "name": "Registro De Prueba",
    "document_id": "90000001",
    "email": "prueba@ejemplo.test",
    "attempts": 1,
    "is_completed": false
  }
}
```

```bash
curl -s -X PUT "https://api.cliente.example/api/participants/90000001" \
  -H "Content-Type: application/json" \
  -d '{"name":"Registro Modificado","email":"modificado@ejemplo.test"}'
```
```json
{"status":200,"message":"Participant updated successfully", "...": "..."}
```

**Impacto.** Cualquiera puede leer **documento de identidad, email y resultados** de todos los usuarios, además de modificarlos o borrarlos. Es un riesgo legal (protección de datos), operativo y de reputación.

**CVSS** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8

### H-02 — CRUD de equipos sin autenticación

**Descripción.** El producto solo necesita que el usuario **cree** su equipo (`POST /api/teams`). Pero la API expone sin token **todas** las operaciones: listar, modificar, borrar y carga masiva por CSV.

**Impacto.** Listado completo de equipos y de sus miembros, creación de registros falsos (también en masa por CSV), modificación y borrado de datos reales.

**CVSS** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8

### H-03 — Servicio de IA de pago como proxy público

**Descripción.** `POST /api/speech-to-text` recibe un audio y devuelve su transcripción, generada por un **proveedor externo de IA de pago**. No pide autenticación, no limita el tamaño del fichero y no limita la frecuencia de las peticiones.

**Evidencia** (respuesta inventada):

```bash
curl -s -X POST "https://api.cliente.example/api/speech-to-text" \
  -F "audio_file=@prueba.wav;type=audio/wav"
```
```json
{"status":200,"message":"Audio transcribed successfully","content":"esto es una prueba, uno, dos."}
```

**Impacto.** Cualquiera puede usar el modelo de IA **a costa del cliente**: riesgo de facturas inesperadas, agotamiento de la cuota y DoS por ficheros grandes o ráfagas de peticiones.

**Sobre la severidad.** CVSS da 7.5 (alta) porque **no mide el impacto económico**. En el informe al cliente la clasifiqué como **crítica por impacto de negocio**: un abuso automatizado se traduce directamente en dinero. Las dos cifras son coherentes, cada una mide una cosa distinta.

**CVSS** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` → 7.5

### H-04 — Endpoints del agente de IA sin autenticación

**Descripción.** Los endpoints que **leen y cambian las instrucciones** del agente de IA y que **generan evaluaciones en PDF** de cualquier equipo responden sin token.

**Por qué es media y no crítica.** Desde fuera parecía permitir un *prompt injection* persistente: cambiar las instrucciones del agente para todos los usuarios. **El código mostró que no**: el agente carga sus instrucciones de un fichero interno del backend, así que el endpoint de cambio **no tiene efecto real**. Se mantiene el riesgo de **leer evaluaciones de otros equipos** (nombres y resultados) y de abusar del servicio, pero el impacto es limitado.

**CVSS** `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` → 6.5

### H-05 — Documentación OpenAPI en producción

**Descripción.** `/docs` y `/openapi.json` son públicos en producción.

**Impacto.** No es una vulnerabilidad por sí mismo, pero **aceleró toda la auditoría**: dio el mapa completo de la API en segundos. Si se desactiva, un atacante tiene que trabajar mucho más.

---

## 4. Remediación propuesta

**Causa raíz común (H-01 a H-04):** no había una autorización centralizada. La validación del token existía (en el router de usuarios), pero cada endpoint tenía que acordarse de llamarla.

| Hallazgo | Corrección |
|---|---|
| H-01, H-02, H-04 | **Exigir el token en todos los endpoints** reutilizando la validación que ya existía, aplicada como dependencia del router entero (no endpoint por endpoint). Dejar público solo `POST /api/teams`. Añadir **control por roles** y **comprobación de propiedad** (el usuario solo accede a sus propios registros). |
| H-01 | No devolver campos sensibles (documento de identidad) si la operación no los necesita. No usar el documento de identidad como ID público. |
| H-03 | Como el producto no tiene login para este paso: **CAPTCHA invisible + token de sesión de un solo uso** emitido por el backend, más **límite de tamaño y tipo MIME** del audio y **rate limiting**. |
| H-05 | Desactivar `/docs` y `/openapi.json` en producción (`FastAPI(docs_url=None, redoc_url=None, openapi_url=None)`). |
| Todos | **Registro de actividad** de las operaciones sobre usuarios y equipos. Aplicar las correcciones primero en un entorno de pruebas. |

Ejemplo de la idea principal (aplicar la autenticación a nivel de router, no endpoint por endpoint):

```python
from fastapi import APIRouter, Depends

router = APIRouter(
    prefix="/api/participants",
    dependencies=[Depends(require_valid_token)],   # la validación que ya existía
)

@router.get("/{participant_id}")
def get_participant(participant_id: str, user = Depends(current_user)):
    participant = repo.get(participant_id)
    if participant is None or not user.can_access(participant):   # propiedad / rol
        raise HTTPException(status_code=404)
    return participant
```

---

## 5. Otros hallazgos (no de seguridad)

- **Flujo del agente sin audio:** si la grabación falla o la transcripción llega vacía, el agente sigue haciendo preguntas como si hubiera una presentación válida. Lo reporté aparte, con una propuesta de validación en el frontend.

---

## 6. Lecciones aprendidas

- **Lo más común es lo más grave.** No hizo falta ningún exploit complejo: el fallo más crítico era una autorización que faltaba. Es el patrón número 1 del OWASP API Top 10 por algo.
- **El código cambia la severidad.** Desde fuera, H-04 parecía crítico. Con el código se vio que no lo era. Ajustar la severidad con evidencias es parte del trabajo.
- **Probar escrituras en producción exige cuidado.** Crear un registro propio y limitar PUT y DELETE a él evitó tocar datos reales. Lo ideal habría sido un **entorno de pruebas** y el **alcance y la autorización acordados por escrito antes de empezar**. Lo haría así la próxima vez.
- **Revisión crítica de mi propia propuesta.** Releyendo la corrección de H-03, el ejemplo guardaba los tokens usados **en memoria del proceso**. Eso falla con varios workers y, además, el limpiador borraba tokens usados **antes de que caducaran**, lo que permitía reutilizarlos. En producción usaría un almacén compartido (Redis o base de datos) con un TTL igual a la caducidad del token.

---

*Autor: Jorge Armando Escobar — [jorgearmandoescobar.com](https://jorgearmandoescobar.com) · [github.com/jorgearma](https://github.com/jorgearma)*
