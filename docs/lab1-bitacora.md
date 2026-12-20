# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Antonio López Muñoz
- **Repositorio:** https://github.com/acidkrs/reportaudit-lab (antes `acidkrs/supply_chain`)
- **Sistema operativo y versión de Python usados:** Ubuntu 22.04.1 LTS (WSL2), Python 3.10.12 en local; Python 3.11 y 3.12 en GitHub Actions

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41–42 | Inyección SQL: la consulta se construye concatenando el nombre del cliente | `request.args.get("cliente")` en `servicio.py:41` (endpoint `/reportes`) | `cursor.execute(query)` en `reporte_auditoria.py:42` |
| 2 | `convertir_a_pdf` | 50–51 | Inyección de comandos: el nombre del archivo se concatena en una orden de shell | `request.args.get("archivo")` en `servicio.py:53` (endpoint `/convertir`) | `os.system(comando)` en `reporte_auditoria.py:51` |
| 3 | `cargar_configuracion` | 33 | Deserialización insegura: `yaml.Loader` puede construir objetos Python arbitrarios | Archivo `config.yaml` leído al arrancar (`servicio.py:23`) | `yaml.load(f, Loader=yaml.Loader)` en `reporte_auditoria.py:33` |
| 4 | `hash_password_legacy` | 57 | Hash débil: MD5 sin sal para contraseñas | Contraseña recibida como parámetro | `hashlib.md5(...)` en `reporte_auditoria.py:57` |
| 5 | Módulo (constantes) y `notificar_cliente` | 21–22 y 62 | Credenciales escritas en el código (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`) y parte de la clave impresa en el log | El propio código fuente (cualquiera con acceso al repositorio o a la release) | Historial de Git, paquete publicado y `print(...)` en `reporte_auditoria.py:62` |

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

1. **SQL:** cualquiera que llame a `/reportes` podría leer los reportes y montos de **todos** los clientes (`' OR '1'='1`), una fuga de datos confidenciales de auditoría.
2. **Comandos:** un nombre de archivo como `x; rm -rf ~` ejecutaría órdenes en el servidor con los permisos del servicio: compromiso completo de la máquina.
3. **YAML:** quien pudiera modificar `config.yaml` ejecutaría código al arrancar el servicio, convirtiendo un cambio de configuración en ejecución remota.
4. **MD5:** si se filtrara la base de datos, las contraseñas del sistema legado se recuperarían en segundos con tablas precalculadas.
5. **Credenciales:** quien lea el repositorio o descargue la release podría enviar notificaciones y correos en nombre de ReportAudit (suplantación ante los clientes).

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✗ | ✓ `pythonsecurity:S3649` | ✓ `py/sql-injection` | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✗ | ✓ `pythonsecurity:S2076` | ✓ `py/command-line-injection` | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ `avoid-pyyaml-load` | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ `python:S4790` | ✓ `python:S4790` | ✓ `python:S4790` | ✓ `py/weak-sensitive-data-hashing` | ✓ `insecure-hash-algorithm-md5`, `md5-used-as-password` | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ (solo `py/clear-text-logging-sensitive-data` en la línea 62, por imprimir parte de la clave) | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ `python:S2068` | ✓ `python:S2068`, `secrets:S7552` | ✓ `python:S2068`, `secrets:S7552` | ✗ | ✗ | ✗ |

> Columnas SonarQube Cloud, CodeQL, Semgrep y Trivy medidas sobre el código original (commit de importación `e7bc6e4`): incidencias de SonarQube Cloud (API `issues/search`, todas en estado *Closed/Fixed*), alertas de CodeQL en Security → Code scanning, `semgrep --config=p/python --config=p/secrets app` y `trivy fs --scanners secret app`. SonarQube for IDE (columnas D y E) se comprobó el 2026-12-20 sobre el mismo código `e7bc6e4`. Sin conexión no hace análisis de flujo de datos, así que no ve las inyecciones. En Connected Mode añade la regla de secretos `secrets:S7552`, pero las incidencias de *taint* (H1, H2) las descarga del servidor, y allí ya figuran como corregidas. **H5 (clave de API) solo la detectó Gitleaks**, con la regla por defecto `generic-api-key`. H6 la detectaron SonarQube Cloud y la regla propia de Gitleaks `reportaudit-hardcoded-credential` (parte O).

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

Ninguna herramienta lo detectó todo. SonarQube for IDE, en local, solo vio el MD5 y la contraseña SMTP (H4, H6): es una primera barrera útil, pero insuficiente. SonarQube Cloud fue la más completa (H1, H2, H4 y H6), pero no detectó el YAML inseguro (H3) ni la clave de API (H5). CodeQL sigue el flujo de datos entre `servicio.py` y `reporte_auditoria.py` y encontró las inyecciones (H1, H2) y el MD5, pero no el YAML. Semgrep, que busca patrones, encontró el YAML y el MD5 (H3, H4), pero no las inyecciones. Trivy no encontró ninguna credencial, y H5 solo apareció con Gitleaks. H3 solo lo detectó Semgrep y H5 solo Gitleaks: quitar cualquiera de las dos herramientas habría dejado un hallazgo sin detectar. Hace falta combinar técnicas (flujo de datos, patrones y secretos) y revisión manual.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (`flask==3.1.3`, `pyyaml==6.0.3`) |
| Componentes Python en el SBOM | 9 (2 directas y 7 transitivas) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | GitHub Actions del workflow (`actions/checkout`, `github/codeql-action/*`, `SonarSource/sonarqube-scan-action` y, después, `actions/setup-python`) y los propios archivos `cadena-suministro.yml` y `requirements.txt`: Syft analiza todo el directorio, no solo el código Python |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | Alta | 3.0.3 | No: solo afecta al depurador interactivo y el servicio arranca con `debug=False` (`servicio.py:64`) | Actualizar (PR #21) y documentar en el VEX |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Media | 3.0.6 | No: los endpoints solo leen `request.args`; no se procesan formularios *multipart* | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Media | 3.0.6 | No: `safe_join` solo falla en Windows, ReportAudit no lo usa y se ejecuta en Linux | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-27199 / GHSA-29vq-49wr-vm6x | Media | 3.1.6 | No: nombres de dispositivo de Windows en `safe_join`; no se usa y el servicio corre en Linux | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Media | 3.1.4 | No: mismo motivo (`safe_join`, solo Windows) | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-21860 / GHSA-87hc-h4r5-73f7 | Media | 3.1.5 | No: mismo motivo (`safe_join`, solo Windows) | Actualizar (PR #21) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Media | 3.1.9 | No: mismo motivo (`safe_join`, solo Windows) | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Media | 3.1.3 | No: el servicio responde con `jsonify` y no renderiza plantillas ni usa el filtro `xmlattr` | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Media | 3.1.4 | No: mismo motivo (`xmlattr` no se usa) | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Media | 3.1.5 | No: requiere plantillas controladas por el atacante y el *sandbox*, que no se usan | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Media | 3.1.5 | No: mismo motivo (*sandbox* no usado) | Actualizar (PR #21) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Media | 3.1.6 | No: mismo motivo (*sandbox* no usado) | Actualizar (PR #21) |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Baja | 3.1.3 | No: el servicio no usa la sesión de Flask (`session`) | Actualizar (PR #21) |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

Coinciden: Dependabot abrió 13 alertas con los mismos 13 GHSA que lista Grype (7 de werkzeug, 5 de jinja2 y 1 de flask), y las 13 pasaron a *fixed* al fusionar el PR #21. Las diferencias son de forma: Dependabot lee `requirements.txt` en GitHub y avisa de forma continua, mientras que Grype analiza el SBOM en local en el momento en que se ejecuta. Dependabot además muestra el nombre del paquete con mayúsculas o minúsculas según el aviso (`Jinja2`/`jinja2`).

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

[docs/evidencias/reportaudit.openvex.json](evidencias/reportaudit.openvex.json): CVE-2024-34069 (werkzeug 3.0.1) es `not_affected` / `vulnerable_code_not_in_execute_path`, porque solo afecta al depurador interactivo y ReportAudit arranca con `debug=False`. Comprobación: `grype sbom:docs/evidencias/sbom.cyclonedx.json --vex docs/evidencias/reportaudit.openvex.json` pasa de 13 a 12 vulnerabilidades y deja de mostrar esa.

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

> El primer `grype-despues.txt`, `trivy-despues.txt` y `sbom-despues.cyclonedx.json` se generaron por error con las dependencias antiguas (werkzeug 3.0.1) y eran idénticos a los de «antes». Se regeneraron el 2026-12-20 desde `main` (werkzeug 3.1.9, jinja2 3.1.6, flask 3.1.3): Grype y Trivy dan 0 vulnerabilidades.

---

## Preguntas de comprobación (Sección 7 de la guía)

### Pregunta 1

> ¿Qué vive en Windows, qué vive en Ubuntu (WSL2) y qué vive en GitHub en este laboratorio? ¿Por qué el proyecto se trabaja en Ubuntu?

**Respuesta:**

En Windows están el editor (VS Code, conectado a WSL) y el navegador para GitHub y SonarQube Cloud. En Ubuntu (WSL2) están el clon del repositorio, el entorno virtual de Python, las herramientas de `tools/` (Syft, Grype, Trivy, Gitleaks), el hook de Semgrep con pre-commit y `gh`. En GitHub están el repositorio remoto, Actions (CodeQL, SonarQube Cloud, pip-audit, Gitleaks y Scorecard), Dependabot, la configuración de seguridad, las releases y las atestaciones. Se trabaja en Ubuntu porque es el mismo sistema que usan los *runners* `ubuntu-latest` de CI: los binarios, las rutas, los permisos y los finales de línea se comportan igual en local y en el pipeline.

### Pregunta 2

> Explica la diferencia entre una dependencia directa y una transitiva, con un ejemplo tomado de tu `sbom.cyclonedx.json` y del `# via` de `requirements.txt`.

**Respuesta:**

Una dependencia directa es la que el equipo decide usar y declara en `requirements.in`; una transitiva llega porque la necesita otra dependencia. `flask` es directa: en `requirements.txt` aparece `# via -r requirements.in`. `werkzeug` es transitiva: `# via flask`. En `sbom.cyclonedx.json` las dos aparecen al mismo nivel (`pkg:pypi/flask@3.0.0` y `pkg:pypi/werkzeug@3.0.1`) y el SBOM no indica quién trajo a quién: esa relación la da `# via`. 2 dependencias directas se convierten en 9 componentes Python: el iceberg. Además, 12 de las 13 vulnerabilidades estaban en transitivas.

### Pregunta 3

> ¿Qué son un *source* y un *sink*? Señala un ejemplo real que atraviese `servicio.py` y `reporte_auditoria.py`.

**Respuesta:**

Un *source* es el punto por donde entra un dato que controla el usuario, y un *sink* es la operación peligrosa si ese dato llega sin validar. Ejemplo: `cliente = request.args.get("cliente", "")` en `servicio.py:41` (*source*) pasa a `buscar_reportes_cliente(cliente)`, que en `reporte_auditoria.py:41` lo concatena en la consulta y la ejecuta con `cursor.execute(query)` en la línea 42 (*sink*). CodeQL lo detecta precisamente porque sigue ese flujo entre los dos archivos.

### Pregunta 4

> ¿Por qué el cliente `o'brien_ltd` hacía fallar la consulta original, y por qué eso demuestra que existía una inyección SQL?

**Respuesta:**

La consulta se construía como `... WHERE cliente = '` + nombre + `'`. El apóstrofo de `o'brien_ltd` cerraba la cadena SQL antes de tiempo (`'o'brien_ltd'`) y SQLite devolvía un error de sintaxis. Eso demuestra que el dato del usuario se interpretaba como **código SQL** y no como un valor: si un apóstrofo rompe la consulta, un texto como `' OR '1'='1` la reescribe. La corrección (PR #22) usa un parámetro `?`, de modo que el nombre llega siempre como dato.

### Pregunta 5

> ¿Qué aporta el hook de Semgrep que no aportan SonarQube Cloud y CodeQL? ¿Y por qué el hook solo no basta?

**Respuesta:**

Se ejecuta en mi máquina **antes** de crear el commit: el problema no llega al historial ni al repositorio remoto y la respuesta tarda segundos, no minutos. Pero no basta: se puede saltar con `git commit --no-verify`, solo funciona si cada persona lo instala, y no se ejecuta en commits hechos desde la web de GitHub (el PR #37 se editó desde el navegador). Además, sus reglas no detectaron las inyecciones H1 y H2. Por eso los checks obligatorios en el servidor son la barrera real.

### Pregunta 6

> SonarQube Cloud, CodeQL, Semgrep y Trivy no detectaron exactamente lo mismo. ¿Es un error de alguna herramienta? Justifica con tu matriz de detección.

**Respuesta:**

No. Cada una usa una técnica distinta y la matriz lo refleja. SonarQube Cloud combina análisis de flujo (*taint*) con reglas de secretos: encontró H1, H2, H4 y la contraseña SMTP (H6), pero no `yaml.load` ni la clave de API. CodeQL también hace análisis de flujo de datos y encontró H1, H2 y H4, pero no el patrón `yaml.load`. Semgrep busca patrones sintácticos y encontró H3 y H4, pero no las inyecciones, que necesitan seguir el dato entre archivos. Trivy está orientado a dependencias y secretos con reglas genéricas, y no reconoció las credenciales. Gitleaks solo encontró H6 con una regla propia. Son limitaciones de diseño, no fallos, y justifican la defensa en profundidad.

### Pregunta 7

> ¿Por qué tu Pull Request de código no cerró las alertas de Dependabot, ni el PR de Dependabot cerró las de CodeQL?

**Respuesta:**

Miran cosas distintas. Las alertas de CodeQL se refieren a **nuestro código** (`app/`) y se cerraron al fusionar el PR #22, que cambió `reporte_auditoria.py`. Las de Dependabot se refieren a **versiones de dependencias** en `requirements.txt` y se cerraron con el PR #21, que solo tocó `requirements.in` y `requirements.txt`. Cambiar el código no cambia las versiones instaladas, y actualizar una librería no corrige una consulta mal construida.

### Pregunta 8

> ¿Qué diferencia hay entre borrar un secreto del código y corregir de verdad el problema?

**Respuesta:**

Borrarlo solo cambia la versión actual del archivo: el valor sigue en el commit `e7bc6e4`, en cada clon y *fork* y en el paquete de la release `v1.0.0`. Corregirlo de verdad requiere: **rotar o revocar** la credencial para que el valor filtrado deje de servir, sacarla del código (variables de entorno, PR #33) y evitar que se repita (regla de Gitleaks como check obligatorio y *push protection*).

### Pregunta 9

> ¿Qué problema resuelve un documento VEX que «ignorar la alerta» no resuelve? Explica el VEX que redactaste.

**Respuesta:**

Ignorar una alerta la oculta sin dejar constancia de quién decidió, por qué ni para qué versión. Un VEX es una declaración estándar y legible por máquinas (OpenVEX) que dice qué producto, qué vulnerabilidad, qué estado y con qué justificación. Las herramientas la entienden (`grype --vex`), se puede compartir con clientes y auditores, y se revisa cuando cambia el producto. Mi VEX declara CVE-2024-34069 en `werkzeug@3.0.1` como `not_affected` con `vulnerable_code_not_in_execute_path`: la vulnerabilidad está en el depurador de Werkzeug y ReportAudit arranca con `debug=False` y solo escucha en `127.0.0.1`. Aun así, werkzeug se actualizó a 3.1.9.

### Pregunta 10

> ¿Qué comprueba el instalador de herramientas antes de ejecutar un binario, y qué no puede garantizar, a la luz del caso Trivy de 2026?

**Respuesta:**

`scripts/instalar_herramientas.py` descarga una versión **exacta** (Trivy 0.74.0, nunca «la última») y el `checksums.txt` de esa misma release. Calcula el SHA-256 del archivo y, si no coincide con el publicado, se detiene sin instalar. Esto garantiza **integridad**: lo que llega es lo que el proyecto publicó. No garantiza **autenticidad**: el archivo y su checksum salen del mismo sitio. Si el canal de publicación del proyecto está comprometido, como en el incidente de Trivy de 2026, el atacante publica un binario malicioso con su checksum correcto y la comprobación pasa. Fijar la versión solo protege si esa versión es anterior al compromiso. Para más garantía hay que verificar firmas o atestaciones ligadas al workflow que construyó el binario, lo mismo que hacemos con `gh attestation verify` en nuestras releases.

### Pregunta 11

> ¿Por qué el código actual de ReportAudit está limpio para Gitleaks y su historial no? ¿Qué medida cierra realmente el riesgo?

**Respuesta:**

`gitleaks dir` analiza los archivos tal como están ahora, y desde el PR #33 las credenciales se leen del entorno. `gitleaks git` recorre todos los commits, y en `e7bc6e4` las líneas 21 y 22 siguen conteniendo los valores. `.gitleaksignore` solo silencia esos hallazgos conocidos para que el check no falle siempre, y reescribir el historial ya no serviría porque el repositorio es público y existen clones y una release. La única medida que cierra el riesgo es **rotar** las dos credenciales.

### Pregunta 12

> ¿Por qué no se exigió pip-audit desde la Parte G? Explica la idea de *ratchet* con tu propio repositorio.

**Respuesta:**

En la Parte G el repositorio tenía 13 vulnerabilidades conocidas en sus dependencias. Exigir pip-audit en ese momento habría puesto en rojo todos los PR, incluso los que no tocaban dependencias, y el equipo habría acabado desactivando la comprobación. El *ratchet* (trinquete) consiste en primero reducir la deuda (PR #21: de 13 a 0) y después fijar ese nivel como mínimo obligatorio (PR #25, check requerido en `main`). A partir de ahí el nivel solo puede mejorar. El PR #26 lo demostró: bajar werkzeug a una versión vulnerable puso *SCA - pip-audit* en rojo y el PR no se pudo fusionar.

### Pregunta 13

> ¿Qué diferencia hay entre una alerta de Dependabot y el check obligatorio `SCA - pip-audit`?

**Respuesta:**

Dependabot es **asíncrono e informativo**: vigila lo que ya está en `main` y avisa cuando se publica un aviso nuevo para una dependencia existente, aunque nadie haya tocado el código, pero no bloquea nada. El check pip-audit es **síncrono y bloqueante**: se ejecuta en cada PR e impide fusionar un cambio que introduce una dependencia vulnerable. Son complementarios: el check evita que entre una vulnerabilidad conocida, y Dependabot detecta las que se descubren después.

### Pregunta 14

> ¿Por qué un investigador debe usar el canal privado y no un Issue? ¿Qué papel cumple `SECURITY.md`?

**Respuesta:**

Un Issue es público: describiría cómo atacar el servicio a todo el mundo antes de que exista una corrección. El canal privado (*Report a vulnerability*) crea un borrador de aviso visible solo para los mantenedores y el informante. Eso permite corregir en privado, solicitar un CVE y publicar el aviso junto con la versión corregida, como en el simulacro GHSA-cv2r-gqcr-j692. `SECURITY.md` es el punto de entrada: indica dónde y cómo informar, los plazos de respuesta (3, 10 y 90 días), las versiones con soporte (1.x hasta el 2031-10-31), el *safe harbour* y cómo verificar las releases. Cubre los requisitos de política de divulgación y contacto del CRA (anexo I, parte II, puntos 5 y 6).

### Pregunta 15

> ¿Qué demuestra `gh attestation verify` sobre `reportaudit-1.0.0.tar.gz`, y qué no demuestra? ¿Por qué no basta con `SHA256SUMS`?

**Respuesta:**

**Demuestra** que el SHA-256 del archivo coincide con una atestación firmada con Sigstore. El certificado de esa firma se emitió al workflow `publicar-version.yml` del repositorio en la etiqueta `v1.0.0` y quedó registrado en el log de transparencia. Es decir, el archivo lo construyó nuestro pipeline a partir de ese código. **No demuestra** que el código sea seguro, que las dependencias o las acciones usadas en el build no estuvieran comprometidas, ni que alguien revisara el contenido. `SHA256SUMS` solo prueba integridad respecto a un archivo que está junto al paquete: quien pueda sustituir el paquete puede sustituir también `SHA256SUMS`, y este no contiene ninguna identidad. La copia alterada pasó de «verificada» a `HTTP 404`, porque no existe ninguna atestación para su hash.

### Pregunta 16

> Scorecard da un 0 en *Maintained* a ReportAudit. ¿Es un problema de seguridad? ¿Qué te enseña sobre leer métricas?

**Respuesta:**

No. El motivo que da Scorecard es *«project was created within the last 90 days»*: el repositorio es nuevo y no tiene historial de actividad suficiente, no una vulnerabilidad. Lo mismo pasa con *Branch-Protection* (-1), que no se pudo evaluar por los permisos del token aunque `main` sí está protegida. Una métrica es una señal automática, no un veredicto: hay que leer el motivo de cada puntuación antes de sacar conclusiones, y no conviene «arreglar» el número sin arreglar lo que mide.

### Pregunta 17

> Compara tu expediente de evidencias (Parte T) con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora existe de verdad, y cuál sigue sin existir?

**Respuesta:**

En B5 (Práctica 2) relacioné seis requisitos del anexo I con una práctica, una herramienta y la evidencia que esperaba poder enseñar. Comparado con el expediente:

| Requisito (B5) | Evidencia que imaginé | ¿Existe ahora? | Evidencia real en ReportAudit |
|---|---|---|---|
| I.2.a Sin vulnerabilidades explotables conocidas | Informes de CI (SonarQube, pip-audit) y *gate* de release | ✓ En parte | Checks obligatorios en `main` (SonarQube Cloud, CodeQL, pip-audit, Gitleaks), informes de Grype y Trivy antes/después y VEX. **Falta el *gate* en la propia release:** `publicar-version.yml` no vuelve a ejecutar pip-audit y confía en que la etiqueta apunte a un commit que ya pasó los checks. |
| I.2.b Configuración segura por defecto | *Hardening* + tests con pytest | ✓ | PR #22 y #33 (`yaml.safe_load`, credenciales en el entorno, `debug=False`, escucha en `127.0.0.1`) y 4 tests en CI que comprueban el rechazo de nombres de archivo maliciosos y las sales de PBKDF2. No hay tests para la consulta parametrizada ni para `safe_load`. |
| II.1 Identificar componentes (SBOM) | SBOM CycloneDX con Syft por versión | ✓ Y más | SBOM CycloneDX generado en cada release y **atestado con Sigstore**, vinculado al paquete publicado (no lo había previsto en B5). |
| II.2, II.7–8 Corregir sin demora mediante actualizaciones | Pipeline de parcheado y release; release/advisory | ✓ En parte | Dependabot + PR #21 (13 → 0 alertas), puerta SCA probada en el PR #26 y release `v1.0.1` firmada con la corrección de las credenciales. El aviso sigue en **borrador**: no se ha publicado. |
| II.5 Política de divulgación coordinada | `SECURITY.md` + canal privado; política y registros | ✓ | `SECURITY.md` con plazos y período de soporte, *private vulnerability reporting* activado y el borrador GHSA-cv2r-gqcr-j692 del simulacro. |
| I.2.j Minimizar la superficie de ataque | Revisión de endpoints y privilegios; SonarQube / ZAP; informe de revisión | ✗ En su mayor parte | Solo hay indicios parciales: SonarQube Cloud, `permissions: contents: read` en los workflows (Scorecard *Token-Permissions* 10) y el servicio limitado a `127.0.0.1`. **No se ejecutó ZAP ni existe un informe de revisión de endpoints**, y SonarQube mantiene abierta `python:S4502` (CSRF). |

**Lo que no imaginé y ahora existe:** la procedencia firmada (SLSA) y `SHA256SUMS` en cada release, el VEX, el escaneo del historial con Gitleaks, la protección de `main` con checks obligatorios y la evaluación periódica con Scorecard.

**Lo que sigue sin existir:** además del análisis dinámico (ZAP) y del informe de superficie de ataque, faltan la evaluación de riesgos documentada, la documentación técnica completa del anexo VII, la declaración UE de conformidad y el marcado CE.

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
| Código actual con las reglas por defecto | `gitleaks dir app` | 1 | n/a (código actual): `NOTIFICATION_API_KEY`, línea 21, regla `generic-api-key`. `SMTP_PASSWORD` no se detecta |
| Historial con las reglas por defecto | `gitleaks git .` | 2 | `e7bc6e4` (clave de API) y `35c7cb0` (`sonar.projectKey`, falso positivo) |
| Historial con la regla propia | `gitleaks git . -c .gitleaks.toml` | 3 | `e7bc6e4` (líneas 21 y 22, regla `reportaudit-hardcoded-credential`) y `35c7cb0` (falso positivo) |
| Historial con la regla propia después de aplicar `.gitleaksignore` | `gitleaks git . -c .gitleaks.toml` | 0 | — (los 3 hallazgos están registrados en `.gitleaksignore`) |

**Interpretación de los resultados**

- ¿Por qué un secreto puede dejar de aparecer en el código actual y seguir apareciendo al escanear el historial?
  - *Respuesta:* `gitleaks dir` solo analiza los archivos tal como están ahora, mientras que `gitleaks git` recorre cada commit. Borrar el secreto en un commit nuevo no cambia los anteriores: sigue en el historial y en cualquier clon o release creados antes.
- De las medidas aplicadas en la parte M, ¿cuál impide que alguien siga usando la credencial expuesta? ¿Qué medida sería insuficiente por sí sola?
  - *Respuesta:* solo la rotación invalida la credencial. Pasarla a variables de entorno (PR #33) o añadirla a `.gitleaksignore` no basta por sí solo, porque el valor antiguo sigue en el historial y en la release `v1.0.0`.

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

> El repositorio se renombró de `acidkrs/supply_chain` a `acidkrs/reportaudit-lab` después de esta verificación. Las atestaciones de 1.0.0 y 1.0.1 conservan el nombre anterior en su certificado: `--repo acidkrs/supply_chain` las verifica y `--repo acidkrs/reportaudit-lab` falla con `expected SourceRepositoryURI to be https://github.com/acidkrs/reportaudit-lab`.

### S. Evaluación de madurez con OpenSSF Scorecard

| Comprobación | Puntuación (0–10) | ¿Qué explica esta puntuación? |
|---|---|---|
| Puntuación global | 7,1 | Resultado de Scorecard v5.5.0 publicado el 2026-12-20. Las prácticas de proceso están cubiertas y lo que baja la nota es el fijado de dependencias y la madurez del proyecto |
| Code-Review | 10 | Todos los cambios entraron por PR con revisión, gracias a la protección de `main` |
| SAST | 10 | CodeQL y SonarQube Cloud se ejecutan en todos los commits |
| Signed-Releases | 8 | La release `v1.0.0` incluye una atestación Sigstore |
| Pinned-Dependencies | 0 | Las acciones de los workflows se referencian por etiqueta (`@v4`) y no por SHA, y `requirements.txt` no incluye hashes |
| Branch-Protection | ? | No evaluada: el `GITHUB_TOKEN` del workflow no puede leer la protección clásica de ramas (hace falta un token con más permisos) |

### T. Expediente de evidencias

[Consultar el expediente de evidencias](cra/expediente-evidencias.md).

**Comparación con la respuesta B5 de la Práctica 2**

- ¿Qué evidencia mencionaste en B5 que ahora puedes respaldar con un archivo, un informe o un enlace del repositorio?
  - Cinco de los seis requisitos de B5 tienen ahora evidencia enlazable en el expediente: informes de CI y checks obligatorios (I.2.a), PR de *hardening* y tests (I.2.b), SBOM atestado (II.1), Dependabot, PR #21 y la release `v1.0.1` (II.2, II.7–8) y `SECURITY.md` con el canal privado (II.5). Detalle en la pregunta 17.
- ¿Qué evidencia sigue pendiente?
  - Del propio B5: el análisis dinámico con ZAP y el informe de revisión de la superficie de ataque (I.2.j), el *gate* de seguridad dentro del workflow de release y la publicación del aviso.
  - Fuera de B5: la evaluación de riesgos, la documentación técnica del anexo VII, la declaración UE de conformidad y el marcado CE.

