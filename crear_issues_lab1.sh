#!/bin/bash
set -euo pipefail

M="Lab 1 - Secure supply chain"
API="repos/{owner}/{repo}"
BITACORA="docs/lab1-bitacora.md"
TITULO_BACKLOG="## Backlog del laboratorio (Issues)"

# 1. Buscar el milestone y crearlo solo si hace falta.
echo "🚀 1. Preparando el milestone..."

milestones=$(
    gh api --paginate "$API/milestones?state=all&per_page=100" \
        --jq '.[] | [.number, .title] | @tsv'
)

numero_milestone=$(
    awk -F '\t' -v titulo="$M" '$2 == titulo { print $1; exit }' \
        <<< "$milestones"
)

if [[ -z "$numero_milestone" ]]; then
    numero_milestone=$(
        gh api -X POST "$API/milestones" \
            -f title="$M" \
            -f description="Laboratorio 1 de Calidad de Software: Partes G a T" \
            --jq '.number'
    )
    echo "Milestone creado: $M (#$numero_milestone)"
else
    echo "Usando el milestone existente: $M (#$numero_milestone)"
fi

# 2. Crear o actualizar las etiquetas mediante la API.
echo "🏷️ 2. Preparando las etiquetas..."

ruta_labels="$API/labels"

etiquetas_existentes=$(
    gh api --paginate "$ruta_labels?per_page=100" --jq '.[].name'
)

preparar_etiqueta() {
    local nombre="$1"
    local color="$2"
    local descripcion="$3"

    if grep -Fxiq -- "$nombre" <<< "$etiquetas_existentes"; then
        gh api -X PATCH "$ruta_labels/$nombre" \
            -f color="$color" \
            -f description="$descripcion" \
            --jq '.name'
    else
        gh api -X POST "$ruta_labels" \
            -f name="$nombre" \
            -f color="$color" \
            -f description="$descripcion" \
            --jq '.name'
    fi
}

preparar_etiqueta "security"     "B60205" "Security finding or control"
preparar_etiqueta "ci"           "1D76DB" "Pipeline and automation"
preparar_etiqueta "dependencies" "0366D6" "Third-party dependencies"
preparar_etiqueta "supply-chain" "5319E7" "SBOM, provenance and releases"

# Varios issues usan la etiqueta predeterminada "documentation".
# Si el repositorio ya la tiene, conservamos su configuración.
if ! grep -Fxiq -- "documentation" <<< "$etiquetas_existentes"; then
    preparar_etiqueta "documentation" "0075CA" "Improvements or additions to documentation"
fi

# 3. Preparar la creación de issues.
echo "🤖 3. Comprobando qué issues existen..."

ruta_issues="$API/issues?milestone=$numero_milestone&state=all&per_page=100"

titulos_existentes=$(
    gh api --paginate "$ruta_issues" \
        --jq '.[] | select(.pull_request == null) | .title'
)

nuevo() {
    local titulo="$1"
    local etiquetas="$2"
    local cuerpo="$3"
    local etiqueta
    local -a lista_etiquetas=()
    local -a argumentos=()

    if grep -Fxq -- "$titulo" <<< "$titulos_existentes"; then
        echo "Ya existe: $titulo"
        return 0
    fi

    IFS=',' read -r -a lista_etiquetas <<< "$etiquetas"

    for etiqueta in "${lista_etiquetas[@]}"; do
        argumentos+=(--label "$etiqueta")
    done

    gh issue create \
        --milestone "$M" \
        --assignee "@me" \
        --title "$titulo" \
        --body "$cuerpo" \
        "${argumentos[@]}"
}

# 4. Crear los 13 issues del laboratorio.
echo "📝 4. Creando los issues de auditoría..."

nuevo \
    "Adopt an international pull request template" \
    "documentation" \
    "Lab 1, step G.4. Done when .github/PULL_REQUEST_TEMPLATE.md is in main and new pull requests open with it. Closed by its PR."

nuevo \
    "Run SAST (SonarQube Cloud and CodeQL) on every pull request" \
    "ci,security" \
    "Lab 1, steps G.5 to G.8. Done when both analyses run on every PR to main and are required checks. Closed by its PR."

nuevo \
    "Block insecure commits with a Semgrep pre-commit hook" \
    "ci,security" \
    "Lab 1, part H. Done when the hook configuration is in main and a blocked commit is documented. Closed by its PR."

nuevo \
    "Enable Dependabot alerts and security updates" \
    "ci,dependencies" \
    "Lab 1, part I. Done when dependabot.yml is in main, alerts and security updates are on and the first alert is analysed. Closed manually after step I.3."

nuevo \
    "Remediate the findings of the security audit" \
    "security" \
    "Lab 1, part M. Done when every SAST and secret finding is fixed in the code and the credential rotation is declared. Keep exploit details out of public issues until the fix is merged (coordinated disclosure). Closed by its PR."

nuevo \
    "Upgrade the vulnerable dependencies" \
    "dependencies,security" \
    "Lab 1, step M.5. Done when the Dependabot security update is merged and its alerts are closed. Closed by the linked Dependabot PR."

nuevo \
    "Publish the audit log and the before/after evidence" \
    "documentation" \
    "Lab 1, part N. Done when the lab log and every evidence file are in main. Closed by its PR."

nuevo \
    "Detect ReportAudit credentials in the whole Git history" \
    "ci,security" \
    "Lab 1, part O. Done when a custom Gitleaks rule finds them and the rotated ones are baselined. Closed by its PR."

nuevo \
    "Make SCA and secret scanning required checks on main" \
    "ci,security" \
    "Lab 1, part P. Done when pip-audit and Gitleaks are required checks, push protection is on and a failing gate is documented. Closed manually after step P.4."

nuevo \
    "Publish a security policy and a private vulnerability reporting channel" \
    "documentation,security" \
    "Lab 1, part Q. Done when SECURITY.md is in main, private reporting is on and the disclosure drill is documented. Closed manually after step Q.3."

nuevo \
    "Release v1.0.0 with an SBOM and signed provenance" \
    "supply-chain" \
    "Lab 1, part R. Done when release v1.0.0 exists and its attestations verify. Closed manually after step R.3."

nuevo \
    "Measure supply-chain maturity with OpenSSF Scorecard" \
    "ci,supply-chain" \
    "Lab 1, part S. Done when Scorecard runs on main and its results are interpreted in the lab log. Closed by its PR."

nuevo \
    "Build the CRA evidence index" \
    "documentation,supply-chain" \
    "Lab 1, part T. Done when every row of the evidence index links to a verifiable piece of evidence. Closed by its PR."

# 5. Mostrar los issues y exportar la tabla a la bitácora.
echo "📊 5. Preparando el backlog..."

issues=$(
    gh api --paginate "$ruta_issues" \
        --jq '.[] | select(.pull_request == null) | [.number, .title] | @tsv' |
        sort -n
)

if [[ -z "$issues" ]]; then
    echo "No se han recuperado issues del milestone #$numero_milestone." >&2
    exit 1
fi

printf '%s\n' "$issues"

mkdir -p "$(dirname "$BITACORA")"

if [[ -f "$BITACORA" ]] && grep -Fxq -- "$TITULO_BACKLOG" "$BITACORA"; then
    echo "La sección del backlog ya existe en $BITACORA. Se conserva la tabla con sus evidencias."
else
    {
        printf '\n%s\n\n' "$TITULO_BACKLOG"
        printf '%s\n' '| Issue | Título | PR o evidencia de cierre |'
        printf '%s\n' '|---|---|---|'

        while IFS=$'\t' read -r numero titulo; do
            printf '| #%s | %s | |\n' "$numero" "$titulo"
        done <<< "$issues"
    } >> "$BITACORA"

    echo "✅ Backlog guardado en $BITACORA"
fi