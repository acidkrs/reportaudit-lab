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
| 1 |  |  |  |  |  |
| 2 |  |  |  |  |  |
| 3 |  |  |  |  |  |
| 4 |  |  |  |  |  |
| 5 |  |  |  |  |  |

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` |  |  |  |  |  |  | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` |  |  |  |  |  |  | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` |  |  |  |  |  |  | n/a |
| H4 Hash MD5 en `hash_password_legacy` |  |  |  |  |  |  | n/a |
| H5 Clave de API escrita en el código |  |  |  |  |  |  |  |
| H6 Contraseña SMTP escrita en el código |  |  |  |  |  |  |  |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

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
|  |  |  |  |  |  |  |  |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` |  |  |
| Alertas abiertas de CodeQL (Security → Code scanning) |  |  |
| Vulnerabilidades en SonarQube Cloud (rama main) |  |  |
| Security Hotspots por revisar en SonarQube Cloud |  |  |
| Vulnerabilidades de Grype sobre el SBOM |  |  |
| Alertas abiertas de Dependabot |  |  |

---

## Preguntas de comprobación (Sección 7 de la guía)

1.
2.
3.
4.
5.
6.
7.
8.
9.
10.
11.
12.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | |
| #3 | Block insecure commits with a Semgrep pre-commit hook | |
| #4 | Enable Dependabot alerts and security updates | |
| #5 | Remediate the findings of the security audit | |
| #6 | Upgrade the vulnerable dependencies | |
| #7 | Publish the audit log and the before/after evidence | |
| #8 | Detect ReportAudit credentials in the whole Git history | |
| #9 | Make SCA and secret scanning required checks on main | |
| #10 | Publish a security policy and a private vulnerability reporting channel | |
| #11 | Release v1.0.0 with an SBOM and signed provenance | |

---

## Bloque final — Publicar y demostrar (partes O–T)

### O. Secretos en el historial (Gitleaks)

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
- ¿Qué evidencia sigue pendiente?

