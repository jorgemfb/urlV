# urlV

CLI en Python para analizar la confianza básica de una URL. Combina señales locales
como SSL, WHOIS, redirecciones, cabeceras, contenido y DNS con fuentes externas
opcionales como Google Safe Browsing, VirusTotal, Shodan, ZoomEye, URLhaus,
OpenPhish, PhishTank y un dataset local de Project Sonar.

## Instalación

```bash
python -m venv .venv
./.venv/bin/pip install -r requirements.txt
cp .env.example .env
```

Rellena `.env` solo con las claves que quieras usar. Los checks sin clave se
omiten y se muestran como no concluyentes.

## Uso

```bash
./.venv/bin/python main.py example.com
./.venv/bin/python main.py example.com --verbose
./.venv/bin/python main.py example.com --output json --output-dir /tmp/urlv-report
./.venv/bin/python main.py example.com --output html --output-dir /tmp/urlv-report
./.venv/bin/python main.py --query --limit 5
./.venv/bin/python main.py --safe-tips
```

Los análisis nuevos se guardan en `trust_analysis.db`, que es un artefacto local
ignorado por Git.

## Variables de entorno

- `GOOGLE_SAFE_BROWSING_API_KEY`: activa Google Safe Browsing.
- `VIRUSTOTAL_API_KEY`: activa VirusTotal cuando el score queda en zona media o
  cuando se usa `--virustotal`.
- `SHODAN_API_KEY`: activa consulta por IP en Shodan.
- `ZOOMEYE_API_KEY`: activa consulta por IP en ZoomEye.

## Seguridad de secretos

Este repositorio tuvo una clave de Google Safe Browsing expuesta en un archivo
local de pruebas. Esa clave debe considerarse comprometida: revócala o regénérala
en Google Cloud antes de volver a usar el proyecto. No guardes claves reales en
archivos versionados; usa `.env`, que está ignorado por Git.

## Cómo se calcula el score v2

El resultado incluye `score_version: 2` y un `score_breakdown` por componente.
Los campos clásicos (`score`, `max`, `percentage`, `rating`, `verdict`) se
mantienen para compatibilidad.

El score base usa señales locales y solo penaliza evidencias aplicables:

- SSL: hasta 25 puntos por TLS válido y vigente.
- Dominio/WHOIS: hasta 20 puntos por antigüedad conocida; si WHOIS no devuelve
  fecha de creación, la edad se marca como no concluyente y se omite del máximo.
- Headers: hasta 15 puntos por cabeceras de seguridad. Las cookies solo suman o
  restan contra un máximo adicional si realmente hay `Set-Cookie`.
- Contenido: hasta 10 puntos. Una página que carga sin patrones sospechosos
  recibe base positiva aunque no tenga textos corporativos clásicos.
- Reputación: hasta 10 puntos. Parte de una base positiva y resta por señales
  fuertes como TLDs de abuso, longitud extrema o demasiados subdominios.
- DNS/Email: máximo dinámico. DNSSEC, SPF y DMARC puntúan; DKIM es informativo
  porque sus selectores no son descubribles de forma fiable sin contexto.
- Redirecciones: hasta 8 puntos. Cadenas cortas son normales; se penalizan
  cadenas largas, degradación de HTTPS a HTTP o saltos opacos entre dominios.

Las fuentes externas se muestran separadas. Una coincidencia crítica en
blacklists, Google Safe Browsing o VirusTotal fuerza `verdict: PELIGROSA`,
aunque el score base sea alto. La ausencia de API key no baja el score base.

## Estructura

- `main.py`: wrapper compatible para ejecutar la CLI.
- `urlv/cli.py`: argumentos, carga de `.env` y flujo principal.
- `urlv/analyzer.py`: orquestación del análisis y checks.
- `urlv/scoring.py`: cálculo de score y veredicto.
- `urlv/storage.py`: persistencia SQLite.
- `urlv/render.py`: salida Rich y exportación JSON/HTML.
- `urlv/dictionaries/`: traducciones de países y amenazas.

## Validación

```bash
./.venv/bin/python -m compileall main.py urlv
./.venv/bin/python -m unittest
```
