# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Antonio López Muñoz
- **Repositorio:** https://github.com/acidkrs/reportaudit-lab (antes `acidkrs/supply_chain`)
- **Sistema operativo y versión de Python usados:** Ubuntu 22.04.1 LTS (WSL2), Python 3.10.12 en local; Python 3.11 y 3.12 en GitHub Actions

> La guía pide anotar los resultados al terminar cada prueba, cuando todavía se tiene a mano la salida del comando.
> Así se puede volver al informe o al commit que dio lugar a cada anotación.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41–42 | Inyección SQL: la consulta se construye concatenando el nombre del cliente | `request.args.get("cliente")` en `servicio.py:41` (endpoint `/reportes`) | `cursor.execute(query)` en `reporte_auditoria.py:42` |
| 2 | `convertir_a_pdf` | 50–51 | Inyección de comandos: el nombre del archivo se concatena en una orden de shell | `request.args.get("archivo")` en `servicio.py:53` (endpoint `/convertir`) | `os.system(comando)` en `reporte_auditoria.py:51` |
| 3 | `cargar_configuracion` | 33 | Deserialización insegura: `yaml.Loader` puede construir objetos Python arbitrarios | Archivo `config.yaml` leído al arrancar (`servicio.py:23`) | `yaml.load(f, Loader=yaml.Loader)` en `reporte_auditoria.py:33` |
| 4 | `hash_password_legacy` | 57 | Hash débil: MD5 sin sal para contraseñas | Contraseña recibida como parámetro | `hashlib.md5(...)` en `reporte_auditoria.py:57` |
| 5 | Módulo (constantes) y `notificar_cliente` | 21–22 y 62 | Credenciales escritas en el código (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`) y parte de la clave impresa en el log | El propio código fuente (cualquiera con acceso al repositorio o a la release) | Historial de Git, paquete publicado y `print(...)` en `reporte_auditoria.py:62` |

**Impacto en el negocio.** Estas son las consecuencias que tendría cada hallazgo para ReportAudit y sus clientes.

1. **SQL.** Una consulta a `/reportes` podría devolver informes e importes de otros clientes. Un cliente tendría acceso a datos de auditoría ajenos.
2. **Comandos.** El servicio pasaba el nombre del archivo a una orden de shell. Una petición a `/convertir` podía llegar a ejecutar órdenes con los permisos de la cuenta del servicio.
3. **YAML.** Quien pudiera modificar `config.yaml` podría hacer que el servicio ejecutara código la próxima vez que arrancase.
4. **MD5.** Si se filtrara la base de datos, el uso de MD5 sin sal dejaría especialmente expuestas las contraseñas más fáciles de adivinar.
5. **Credenciales.** Con la clave de la API o la contraseña SMTP, alguien podría enviar notificaciones o correos a los clientes haciéndose pasar por ReportAudit. Bastaba con tener acceso a una copia que aún las incluyera.

---

## Matriz de detección (se completa a lo largo del laboratorio)

El símbolo ✓ indica que encontré el hallazgo en la salida de la herramienta. Cuando aparece ✗, la herramienta pasó por ese código y no lo señaló.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✗ | ✓ `pythonsecurity:S3649` | ✓ `py/sql-injection` | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✗ | ✓ `pythonsecurity:S2076` | ✓ `py/command-line-injection` | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ `avoid-pyyaml-load` | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ `python:S4790` | ✓ `python:S4790` | ✓ `python:S4790` | ✓ `py/weak-sensitive-data-hashing` | ✓ `insecure-hash-algorithm-md5`, `md5-used-as-password` | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ (solo `py/clear-text-logging-sensitive-data` en la línea 62, por imprimir parte de la clave) | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ `python:S2068` | ✓ `python:S2068`, `secrets:S7552` | ✓ `python:S2068`, `secrets:S7552` | ✗ | ✗ | ✗ |

> Para comparar las herramientas usé el código del commit de importación (`e7bc6e4`). En SonarQube Cloud consulté `issues/search`, donde las incidencias ya figuraban como *Closed/Fixed*. Para CodeQL revisé *Security → Code scanning*. En local ejecuté `semgrep --config=p/python --config=p/secrets app` y `trivy fs --scanners secret app`.
>
> Repetí la prueba del IDE el 20 de diciembre de 2026 sobre ese mismo commit. Sin conexión no aparecieron las inyecciones entre archivos (H1 y H2). En *Connected Mode* apareció la regla `secrets:S7552` para la contraseña SMTP. Las incidencias de flujo de datos procedían del servidor, donde ya estaban cerradas.
>
> Gitleaks aparece más adelante, en la parte O. Su regla `generic-api-key` fue la única que encontró la clave de API (H5). Para detectar también la contraseña SMTP (H6) tuve que añadir `reportaudit-hardcoded-credential`.

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

De los seis hallazgos que había anotado a mano, vi cuatro en SonarQube Cloud (H1, H2, H4 y H6) y dos en el IDE (H4 y H6). CodeQL siguió el parámetro de la petición de un archivo al otro y señaló las dos inyecciones, además del MD5. Hubo dos casos en los que dependí de una sola herramienta. Semgrep fue la única que avisó de `yaml.load`. Para la clave de API tuve que llegar hasta la prueba con Gitleaks, porque tampoco había aparecido en Trivy.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (`flask==3.1.3`, `pyyaml==6.0.3`) |
| Componentes Python en el SBOM | 9 (2 directas y 7 transitivas) |
| Otros componentes que aparecen en el SBOM y de dónde salen | Syft recorrió todo el directorio. Además de los paquetes Python, recogió las acciones `actions/checkout`, `github/codeql-action/*` y `SonarSource/sonarqube-scan-action` (más adelante, también `actions/setup-python`), junto con `cadena-suministro.yml` y `requirements.txt`. |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | Alta | 3.0.3 | No en esta configuración. El servicio arranca con `debug=False` (`servicio.py:64`), así que el depurador interactivo queda desactivado. | Actualizar (PR #21) y documentar en el VEX |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Media | 3.0.6 | No en esta configuración. Los endpoints leen `request.args` y no procesan formularios *multipart*. | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Media | 3.0.6 | No en esta configuración. El caso afecta a `safe_join` en Windows. El servicio se ejecuta en Linux y no llama a esa función. | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-27199 / GHSA-29vq-49wr-vm6x | Media | 3.1.6 | No en esta configuración. El caso afecta a nombres de dispositivo de Windows en `safe_join`. ReportAudit se ejecuta en Linux y no usa esa función. | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Media | 3.1.4 | No en esta configuración. El fallo afecta a `safe_join` en Windows. ReportAudit se ejecuta en Linux y no usa esa función. | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-21860 / GHSA-87hc-h4r5-73f7 | Media | 3.1.5 | No en esta configuración. El fallo afecta a `safe_join` en Windows. ReportAudit se ejecuta en Linux y no usa esa función. | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Media | 3.1.9 | No en esta configuración. El fallo afecta a `safe_join` en Windows. ReportAudit se ejecuta en Linux y no usa esa función. | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Media | 3.1.3 | No en esta configuración. El servicio devuelve JSON con `jsonify`. No renderiza plantillas ni usa `xmlattr`. | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Media | 3.1.4 | No en esta configuración. El servicio no usa el filtro `xmlattr`. | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Media | 3.1.5 | No en esta configuración. El servicio no utiliza el *sandbox* de Jinja2 ni acepta plantillas de los usuarios. | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Media | 3.1.5 | No en esta configuración. El servicio no utiliza el *sandbox* de Jinja2. | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Media | 3.1.6 | No en esta configuración. El servicio no utiliza el *sandbox* de Jinja2. | Actualizar (PR #21) |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Baja | 3.1.3 | No en esta configuración. ReportAudit no usa la sesión de Flask (`session`). | Actualizar (PR #21) |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

Comparé los identificadores GHSA uno a uno. Grype y Dependabot coincidieron en los 13 avisos: siete de Werkzeug, cinco de Jinja2 y uno de Flask. Dependabot lee `requirements.txt` en GitHub y mantiene las alertas al día. Para obtener el resultado de Grype tuve que generar el SBOM y ejecutar el análisis en local. Al fusionar el PR #21, las 13 alertas de Dependabot pasaron a *fixed*. La grafía de `Jinja2` o `jinja2` variaba según el aviso.

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

En el VEX dejé CVE-2024-34069 de Werkzeug 3.0.1 como `not_affected`, con la justificación `vulnerable_code_not_in_execute_path`. El fallo afecta al depurador interactivo y ReportAudit arranca con `debug=False`. Al ejecutar `grype sbom:docs/evidencias/sbom.cyclonedx.json --vex docs/evidencias/reportaudit.openvex.json`, el recuento bajó de 13 a 12 y el aviso que desapareció fue precisamente ese. [Documento VEX](evidencias/reportaudit.openvex.json)

---

## Parte L y M — Antes y después

**Hook de Semgrep bloqueando un commit con MD5:** [captura](evidencias/capturas/01-semgrep-commit-bloqueado.png) · [salida](evidencias/capturas/01-semgrep-commit-bloqueado.txt)

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 1 (`python:S4502`, CSRF en `servicio.py:25`, abierta) |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 ([antes](evidencias/grype-antes.txt)) | 0 ([después](evidencias/grype-despues.txt)) |
| Alertas abiertas de Dependabot | 13 | 0 |

> Al comparar las primeras salidas de «antes» y «después» vi que eran idénticas. Había generado `grype-despues.txt`, `trivy-despues.txt` y `sbom-despues.cyclonedx.json` con las dependencias antiguas, entre ellas Werkzeug 3.0.1. El 20 de diciembre de 2026 repetí la prueba desde `main`, ya con Werkzeug 3.1.9, Jinja2 3.1.6 y Flask 3.1.3. Esta vez, tanto Grype como Trivy dieron cero vulnerabilidades.

---

## Preguntas de comprobación (Sección 7 de la guía)

### Pregunta 1

> ¿Qué vive en Windows, qué vive en Ubuntu (WSL2) y qué vive en GitHub en este laboratorio? ¿Por qué el proyecto se trabaja en Ubuntu?

**Respuesta:**

En Windows usé VS Code, conectado a WSL, y el navegador para consultar GitHub y SonarQube Cloud. El repositorio lo cloné en Ubuntu. Allí tenía el entorno virtual, `gh`, el hook de Semgrep y las herramientas de `tools/` (Syft, Grype, Trivy y Gitleaks). En GitHub quedaron el repositorio remoto, Dependabot, los ajustes de seguridad, las releases y sus atestaciones. Los análisis de CodeQL, SonarQube Cloud, pip-audit, Gitleaks y Scorecard se lanzaban desde Actions. Trabajar en WSL2 me permitió usar comandos y rutas de Linux como en los runners `ubuntu-latest` de CI.

### Pregunta 2

> Explica la diferencia entre una dependencia directa y una transitiva, con un ejemplo tomado de tu `sbom.cyclonedx.json` y del `# via` de `requirements.txt`.

**Respuesta:**

Flask es una dependencia directa porque la declaré en `requirements.in`. En `requirements.txt` figura con `# via -r requirements.in`. Werkzeug llegó al instalar Flask, y por eso lleva `# via flask`. El primer SBOM incluía tanto `pkg:pypi/flask@3.0.0` como `pkg:pypi/werkzeug@3.0.1`. Para saber por qué estaba instalado cada paquete consulté el comentario `# via`. Solo había declarado dos dependencias, pero el SBOM recogía nueve componentes Python. De los 13 avisos de Grype, 12 correspondían a paquetes transitivos.

### Pregunta 3

> ¿Qué son un *source* y un *sink*? Señala un ejemplo real que atraviese `servicio.py` y `reporte_auditoria.py`.

**Respuesta:**

En `servicio.py:41`, `/reportes` lee el parámetro `cliente` con `request.args.get("cliente", "")`. Ese es el *source*, el punto por el que entra el nombre que envía el usuario. Al seguir la llamada a `buscar_reportes_cliente(cliente)` llegué a `reporte_auditoria.py:41–42`. La primera línea incorporaba el nombre al texto de la consulta y la siguiente llamaba a `cursor.execute(query)`. Esa llamada es el *sink*. Para entender el aviso de CodeQL tuve que leer los dos archivos.

### Pregunta 4

> ¿Por qué el cliente `o'brien_ltd` hacía fallar la consulta original, y por qué eso demuestra que existía una inyección SQL?

**Respuesta:**

El cliente `o'brien_ltd` existía y tenía un informe. Al buscarlo, SQLite devolvía un error de sintaxis porque el apóstrofo de su nombre cerraba la cadena que la función había montado a mano. Así comprobé que un dato de la petición podía cambiar la consulta que recibía SQLite. En el PR #22 dejé un `?` en la consulta y pasé el nombre por separado. La misma búsqueda devolvió entonces el informe del cliente.

### Pregunta 5

> ¿Qué aporta el hook de Semgrep que no aportan SonarQube Cloud y CodeQL? ¿Y por qué el hook solo no basta?

**Respuesta:**

Con el hook vi el aviso de MD5 al intentar hacer el commit, sin esperar a subir la rama ni a que terminara el análisis del PR. Esa comprobación depende de que el hook esté instalado y se ejecute en el equipo de quien hace el cambio. Por ejemplo, edité el PR #37 desde el navegador y ahí el hook local no intervino. Además, las reglas que utilicé en Semgrep no señalaron H1 ni H2. Los checks obligatorios de GitHub cubren también los cambios que entran por esa vía.

### Pregunta 6

> SonarQube Cloud, CodeQL, Semgrep y Trivy no detectaron exactamente lo mismo. ¿Es un error de alguna herramienta? Justifica con tu matriz de detección.

**Respuesta:**

Los resultados cambian según qué se busque y con qué reglas. SonarQube Cloud y CodeQL pudieron seguir el nombre del cliente y el del archivo hasta la operación que los usaba. Con las reglas de Semgrep encontré la llamada a `yaml.load` y el uso de MD5. Para los secretos, la diferencia se ve incluso dentro del mismo archivo. Trivy no avisó de ninguna de las dos credenciales. Gitleaks reconoció la clave de API con una regla por defecto y la contraseña SMTP con la regla que añadí en la parte O. SonarQube Cloud también había señalado esa contraseña.

### Pregunta 7

> ¿Por qué tu Pull Request de código no cerró las alertas de Dependabot, ni el PR de Dependabot cerró las de CodeQL?

**Respuesta:**

El PR #22 corrigió las funciones de `app/reporte_auditoria.py`. Al fusionarlo se cerraron las alertas de CodeQL, pero el servicio aún instalaba las mismas versiones de sus dependencias. El PR #21 cambió `requirements.in` y `requirements.txt`. Fue esa actualización la que cerró las alertas de Dependabot. Ninguno de esos dos archivos contenía la consulta SQL que había que corregir en el PR #22.

### Pregunta 8

> ¿Qué diferencia hay entre borrar un secreto del código y corregir de verdad el problema?

**Respuesta:**

Al borrar el valor del archivo, la versión nueva deja de mostrarlo. El valor antiguo sigue en el commit `e7bc6e4`, en las copias anteriores del repositorio y en el paquete de `v1.0.0`. Para impedir que siguiera utilizándose había que revocarlo o rotarlo. En el PR #33 cambié el código para que leyera las credenciales del entorno. La regla de Gitleaks, el check obligatorio y la protección de los pushes ayudan a detectar futuras exposiciones.

### Pregunta 9

> ¿Qué problema resuelve un documento VEX que «ignorar la alerta» no resuelve? Explica el VEX que redactaste.

**Respuesta:**

Con el VEX dejé por escrito por qué el aviso de CVE-2024-34069 tenía un resultado distinto en ReportAudit. La versión `werkzeug@3.0.1` era la afectada, pero el fallo estaba en el depurador interactivo. El servicio arrancaba con `debug=False` y escuchaba en `127.0.0.1`. Registré `not_affected` y el motivo `vulnerable_code_not_in_execute_path` en formato OpenVEX. Así otra persona puede revisar la decisión, y Grype puede aplicarla con `--vex` al analizar el mismo SBOM. Más adelante actualicé Werkzeug a 3.1.9.

### Pregunta 10

> ¿Qué comprueba el instalador de herramientas antes de ejecutar un binario, y qué no puede garantizar, a la luz del caso Trivy de 2026?

**Respuesta:**

Para instalar Trivy, `scripts/instalar_herramientas.py` descarga la versión 0.74.0 y el `checksums.txt` de esa publicación. Antes de instalarla calcula el SHA-256 de la descarga y lo compara con el valor publicado. Si difieren, se detiene. La duda que plantea el incidente de Trivy de 2026 es de dónde proceden ambos archivos. Si alguien controla el canal de publicación y sustituye los dos, las huellas pueden coincidir. Fijar la versión evita instalar una actualización inesperada, pero sigue importando qué versión se eligió. Para comprobar qué workflow publicó un artefacto están las firmas y las atestaciones, como las que verifico en la parte R.

### Pregunta 11

> ¿Por qué el código actual de ReportAudit está limpio para Gitleaks y su historial no? ¿Qué medida cierra realmente el riesgo?

**Respuesta:**

Después del PR #33, `gitleaks dir` encuentra en el archivo las lecturas de variables de entorno. Al ejecutar `gitleaks git`, el análisis llega también al commit `e7bc6e4`, donde las líneas 21 y 22 todavía contienen los valores originales. `.gitleaksignore` permite reconocer esos hallazgos en futuras ejecuciones. Aunque se limpiara el historial del repositorio, seguirían existiendo copias y una release anterior. Para que las credenciales expuestas dejaran de funcionar había que rotarlas.

### Pregunta 12

> ¿Por qué no se exigió pip-audit desde la Parte G? Explica la idea de *ratchet* con tu propio repositorio.

**Respuesta:**

En la parte G aún tenía 13 avisos de dependencias. Si hubiera exigido que pasara pip-audit desde el primer día, también habría bloqueado PR que no tocaban esas librerías. Primero actualicé las dependencias en el PR #21, comprobé que el recuento había bajado a cero y, en el PR #25, hice obligatoria la comprobación en `main`. Ese orden es lo que la guía llama *ratchet*. Lo probé en el PR #26 al volver a una versión vulnerable de Werkzeug. Falló *SCA - pip-audit* y la rama quedó sin fusionar.

### Pregunta 13

> ¿Qué diferencia hay entre una alerta de Dependabot y el check obligatorio `SCA - pip-audit`?

**Respuesta:**

Dependabot puede avisarme de una vulnerabilidad en `main` aunque lleve días sin cambiar el repositorio. Basta con que se publique un aviso para una versión que el proyecto ya usa. En cambio, `SCA - pip-audit` se ejecuta al abrir o actualizar un PR. Si detecta una dependencia vulnerable y el check es obligatorio, GitHub impide fusionarlo. En el PR #26 pude comprobar ese segundo caso.

### Pregunta 14

> ¿Por qué un investigador debe usar el canal privado y no un Issue? ¿Qué papel cumple `SECURITY.md`?

**Respuesta:**

Usaría *Report a vulnerability* para que el informante y los mantenedores puedan discutir los detalles y preparar la corrección en privado. En el simulacro quedó el borrador `GHSA-cv2r-gqcr-j692`, sin publicar y sin solicitar CVE. En `SECURITY.md` el investigador encuentra el canal, las condiciones de *safe harbour*, las instrucciones para verificar las releases y el soporte de la rama 1.x hasta el 31 de octubre de 2031. También sabe cuándo esperar noticias: tres días hábiles para el acuse de recibo, diez para la valoración inicial y un objetivo de 90 días para corregir y publicar el aviso. En el expediente relacioné la política y el canal de contacto con el anexo I, parte II, puntos 5 y 6 del CRA.

### Pregunta 15

> ¿Qué demuestra `gh attestation verify` sobre `reportaudit-1.0.0.tar.gz`, y qué no demuestra? ¿Por qué no basta con `SHA256SUMS`?

**Respuesta:**

Con `gh attestation verify` comprobé que la huella de `reportaudit-1.0.0.tar.gz` coincidía con la de la atestación firmada con Sigstore. El certificado identificaba el workflow `publicar-version.yml` y la etiqueta `v1.0.0`, y la firma constaba en el registro de transparencia. Eso vincula el paquete con su compilación. Saber si el código se revisó o si tenía vulnerabilidades requiere otras pruebas. Con `SHA256SUMS` pude comparar los archivos descargados con sus huellas, pero quien sustituyera el paquete podría cambiar también ese fichero. Al repetir la verificación de la atestación con una copia alterada, obtuve `HTTP 404`: no había ninguna atestación para la nueva huella.

### Pregunta 16

> Scorecard da un 0 en *Maintained* a ReportAudit. ¿Es un problema de seguridad? ¿Qué te enseña sobre leer métricas?

**Respuesta:**

Al abrir el detalle de *Maintained* encontré el motivo del cero: *«project was created within the last 90 days»*. Scorecard tenía menos de tres meses de actividad para valorar el mantenimiento del proyecto. En *Branch-Protection* aparecía otro caso distinto. El resultado era −1 porque el token del workflow no podía consultar esa configuración. La protección de `main` sí estaba activa y había podido comprobarla con el PR #26. Para interpretar ambas cifras tuve que consultar el motivo que daba la herramienta.

### Pregunta 17

> Compara tu expediente de evidencias (Parte T) con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora existe de verdad, y cuál sigue sin existir?

**Respuesta:**

En B5 anoté qué evidencia esperaba encontrar para seis requisitos del anexo I. Al terminar el laboratorio volví a esa lista y busqué un archivo, un PR o un resultado que pudiera enseñar en cada caso.

| Requisito (B5) | Evidencia que imaginé | ¿Existe ahora? | Evidencia real en ReportAudit |
|---|---|---|---|
| I.2.a Sin vulnerabilidades explotables conocidas | Informes de CI (SonarQube, pip-audit) y comprobación al publicar | En parte | En `main` se exigen SonarQube Cloud, CodeQL, pip-audit y Gitleaks. Guardé los informes de Grype y Trivy de antes y después, además del VEX. Queda una comprobación pendiente: `publicar-version.yml` da por hecho que el commit etiquetado pasó los checks y no vuelve a ejecutar pip-audit. |
| I.2.b Configuración segura por defecto | Refuerzo de la configuración y pruebas con pytest | Sí, con cobertura parcial de pruebas | Los PR #22 y #33 recogen los cambios. La aplicación usa `yaml.safe_load`, lee las credenciales del entorno y escucha en `127.0.0.1` con `debug=False`. Las cuatro pruebas de CI comprueban los nombres de archivo y las sales de PBKDF2. Quedan sin prueba automática la consulta parametrizada y `safe_load`. |
| II.1 Identificar componentes (SBOM) | SBOM CycloneDX generado con Syft para cada versión | Sí | Cada release incluye el SBOM CycloneDX. También puedo verificar con Sigstore que ese SBOM corresponde al paquete descargado, algo que no había previsto en B5. |
| II.2, II.7–8 Corregir sin demora mediante actualizaciones | Proceso de parcheado, publicación de la versión y aviso | En parte | El PR #21 redujo de 13 a 0 las alertas de Dependabot y el PR #26 permitió comprobar el bloqueo de pip-audit. La versión `v1.0.1` incluye la corrección de las credenciales y tiene una atestación firmada. El aviso del simulacro sigue en borrador. |
| II.5 Política de divulgación coordinada | `SECURITY.md`, un canal privado y constancia de los informes recibidos | Sí | `SECURITY.md` indica los plazos y el período de soporte. Activé el canal privado y quedó el borrador `GHSA-cv2r-gqcr-j692` como registro del simulacro. |
| I.2.j Minimizar la superficie de ataque | Revisión de endpoints y permisos, análisis con SonarQube y ZAP e informe de revisión | En su mayor parte, pendiente | El servicio escucha en `127.0.0.1`, los workflows limitan por defecto el permiso a `contents: read` y Scorecard dio un 10 en *Token-Permissions*. Pasé SonarQube Cloud, donde sigue abierta `python:S4502` (CSRF). Quedan pendientes ZAP y el informe de revisión de endpoints. |

**Lo que no había previsto en B5.** Ahora puedo comprobar la procedencia de un paquete con la atestación SLSA y contrastar sus huellas con `SHA256SUMS`. También quedaron el VEX, el escaneo del historial con Gitleaks, los checks obligatorios de `main` y el seguimiento periódico con Scorecard.

**Lo que queda pendiente.** Además de pasar ZAP y documentar la revisión de la superficie de ataque, faltan la evaluación de riesgos, la documentación técnica completa del anexo VII, la declaración UE de conformidad y el marcado CE.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 |
| #5 | Remediate the findings of the security audit | PR #22 (y PR #33 para H5–H6) |
| #6 | Upgrade the vulnerable dependencies | PR #21 |
| #7 | Publish the audit log and the before/after evidence | PR #23 |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #24 |
| #9 | Make SCA and secret scanning required checks on main | PR #25 (PR #26 de prueba, bloqueado) |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR #29 |
| #11 | Release v1.0.0 with an SBOM and signed provenance | PR #30 → release `v1.0.0` (sustituida por `v1.0.1`) |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR #31 |
| #13 | Build the CRA evidence index | PR #32 (actualizado en #35 y #36) |

---

## Bloque final — Publicar y demostrar (partes O–T)

### O. Secretos en el historial (Gitleaks)

**Credenciales localizadas en el historial (`gitleaks git`, secretos ocultos con `--redact`):** [captura](evidencias/capturas/05-gitleaks-historial.png) · [salida](evidencias/capturas/05-gitleaks-historial.txt)

| Escaneo | Comando | N.º de hallazgos | Commits en los que aparecen |
|---|---|---|---|
| Copia de trabajo antes del PR #33, con las reglas por defecto | `gitleaks dir app` | 1 | La regla `generic-api-key` señaló `NOTIFICATION_API_KEY` en la línea 21. `SMTP_PASSWORD` no apareció en este escaneo. |
| Historial con las reglas por defecto | `gitleaks git .` | 2 | `e7bc6e4` (clave de API) y `35c7cb0` (`sonar.projectKey`, falso positivo) |
| Historial con la regla propia | `gitleaks git . -c .gitleaks.toml` | 3 | `e7bc6e4` (líneas 21 y 22, regla `reportaudit-hardcoded-credential`) y `35c7cb0` (falso positivo) |
| Historial con la regla propia después de aplicar `.gitleaksignore` | `gitleaks git . -c .gitleaks.toml` | 0 | — (los 3 hallazgos están registrados en `.gitleaksignore`) |

**Interpretación de los resultados**

- ¿Por qué un secreto puede dejar de aparecer en el código actual y seguir apareciendo al escanear el historial?
  - *Respuesta:* Al pasar `gitleaks dir` después del PR #33, el archivo ya leía las credenciales del entorno. Con `gitleaks git` pude volver a la versión que se había subido en `e7bc6e4`. Cualquier copia de aquella versión conserva los valores que tenía entonces.
- De las medidas aplicadas en la parte M, ¿cuál impide que alguien siga usando la credencial expuesta? ¿Qué medida sería insuficiente por sí sola?
  - *Respuesta:* La rotación impide que alguien siga usando el valor expuesto. El cambio a variables de entorno del PR #33 evita incluirlo en los paquetes nuevos. Añadir la huella a `.gitleaksignore` solo cambia qué hallazgos muestra el escáner. La copia de `v1.0.0` sigue conteniendo el valor anterior.

### P. Comprobaciones obligatorias en `main`

**PR de prueba #26 con *SCA - pip-audit* en rojo, cerrado sin fusionar:** [captura](evidencias/capturas/02-pr26-sca-en-rojo.png) · [salida](evidencias/capturas/02-pr26-sca-en-rojo.txt)

| Comprobación | ¿Es obligatoria para fusionar en `main`? | Resultado en el PR de prueba (`test/puerta-sca`) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | ✗ Falló |
| SAST - CodeQL | Sí | ✓ Pasó |
| SCA - pip-audit | Sí | ✗ Falló (versión vulnerable de `werkzeug`) — PR #26 cerrado sin fusionar |
| Secretos - Gitleaks | Sí | ✓ Pasó |

### Q. Divulgación coordinada (simulacro)

- **Usuario de GitHub que envió el informe:** `himlary`
- **Identificador del borrador del aviso (`GHSA-…`):** GHSA-cv2r-gqcr-j692 (borrador, sin CVE solicitado)
- **Severidad y vector CVSS:** Media — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **CWE:** CWE-89 (SQL Injection)
- **Versiones afectadas:** `< 1.0.0`
- **Versión corregida:** `1.0.0`

### R. Verificación de la versión 1.0.0

**Verificación correcta de `v1.0.1`:** [captura](evidencias/capturas/03-release-verificacion-correcta.png) · [salida](evidencias/capturas/03-release-verificacion-correcta.txt)  
**Verificación fallida de una copia alterada:** [captura](evidencias/capturas/04-release-verificacion-fallida.png) · [salida](evidencias/capturas/04-release-verificacion-fallida.txt)

| Comprobación | Comando | Resultado observado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | `reportaudit-1.0.0.tar.gz: OK` y `reportaudit-sbom.cdx.json: OK` |
| Procedencia del artefacto (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo acidkrs/supply_chain` | Verificación correcta (código de salida 0) |
| Atestación del SBOM asociado al artefacto | `gh attestation verify reportaudit-1.0.0.tar.gz --repo acidkrs/supply_chain --predicate-type https://cyclonedx.org/bom` | Verificación correcta: 1 atestación con `predicateType` `https://cyclonedx.org/bom` |
| Verificación de una copia alterada | `gh attestation verify alterado.tar.gz --repo acidkrs/supply_chain` | Falla: `HTTP 404: Not Found`. Ninguna atestación corresponde al nuevo SHA-256 |

> Cuando hice esta prueba, el repositorio aún se llamaba `acidkrs/supply_chain`. Después pasó a `acidkrs/reportaudit-lab`. Los certificados de `v1.0.0` y `v1.0.1` conservan el nombre que tenía el repositorio al firmar esas versiones. La verificación funcionó con `--repo acidkrs/supply_chain`. Al usar `--repo acidkrs/reportaudit-lab` obtuve `expected SourceRepositoryURI to be https://github.com/acidkrs/reportaudit-lab`.

### S. Evaluación de madurez con OpenSSF Scorecard

| Comprobación | Puntuación (0–10) | ¿Qué explica esta puntuación? |
|---|---|---|
| Puntuación global | 7,1 | Resultado publicado por Scorecard v5.5.0 el 20 de diciembre de 2026. Dos de los puntos que redujeron la nota fueron la antigüedad del repositorio y la forma de fijar las dependencias. |
| Code-Review | 10 | Los cambios en `main` pasaron por un PR revisado. |
| SAST | 10 | El workflow ejecuta CodeQL y SonarQube Cloud en los PR hacia `main` y en los pushes a esa rama. |
| Signed-Releases | 8 | La release `v1.0.0` incluye una atestación Sigstore |
| Pinned-Dependencies | 0 | Los workflows usan etiquetas como `@v4` para las acciones. Scorecard esperaba el SHA del commit. En `requirements.txt` tampoco se incluyeron las huellas de los paquetes. |
| Branch-Protection | ? | El `GITHUB_TOKEN` del workflow carecía de permisos para leer la configuración clásica de protección de ramas. Scorecard dejó esta comprobación sin evaluar. |

### T. Expediente de evidencias

[Consultar el expediente de evidencias](cra/expediente-evidencias.md).

**Comparación con la respuesta B5 de la Práctica 2**

- ¿Qué evidencia mencionaste en B5 que ahora puedes respaldar con un archivo, un informe o un enlace del repositorio?
  - Para cinco de los seis requisitos encontré al menos una evidencia. En I.2.a están los informes de CI y los checks obligatorios. Para I.2.b están los PR de configuración y las pruebas. El requisito II.1 se puede revisar con el SBOM atestado. Para II.2 y II.7–8 están Dependabot, el PR #21 y la versión `v1.0.1`. En II.5 se pueden consultar `SECURITY.md` y el canal privado. En la tabla de la pregunta 17 indico hasta dónde llega cada evidencia.
- ¿Qué evidencia sigue pendiente?
  - De lo que había propuesto en B5, me quedan el análisis con ZAP y el informe sobre la superficie de ataque (I.2.j). También falta comprobar las dependencias en el propio workflow de publicación. El aviso del simulacro sigue en borrador.
  - El expediente tampoco incluye la evaluación de riesgos, la documentación técnica del anexo VII, la declaración UE de conformidad ni el marcado CE.
