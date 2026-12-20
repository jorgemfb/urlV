# urlV

CLI en Python para analizar la confianza básica de una URL o una IP. Combina señales locales
como SSL, WHOIS, redirecciones, cabeceras, contenido y DNS con fuentes externas
opcionales como Google Safe Browsing, VirusTotal, urlscan.io, Shodan, Censys,
Netlas, URLhaus, OpenPhish, PhishTank, StevenBlack hosts, Spamhaus DBL y un
dataset local de Project Sonar. Para IPs añade geolocalizacion, reputacion de
abuso, exposicion de servicios y una clasificacion conservadora de actividad.

## Instalación

```bash
python -m venv .venv
./.venv/bin/pip install -e .          # añade ".[dev]" para pytest y ruff
cp .env.example .env
```

Esto instala el comando `urlv` dentro del venv. Las dependencias se definen solo
en `pyproject.toml`. `main.py` sigue funcionando como envoltorio: si existe
`.venv`, se relanza con su Python.

Rellena `.env` solo con las claves que quieras usar. Los checks sin clave se
omiten y se muestran como no concluyentes.

## Uso

```bash
./.venv/bin/urlv example.com
./.venv/bin/urlv example.com --verbose
./.venv/bin/urlv example.com --offline
./.venv/bin/urlv --scan 8.8.8.8
./.venv/bin/urlv --scan 8.8.8.8 --offline
./.venv/bin/urlv --scan 8.8.8.8 --scan-dir ./scan
./.venv/bin/urlv example.com --output json --output-dir /tmp/urlv-report
./.venv/bin/urlv example.com --output html --output-dir /tmp/urlv-report
./.venv/bin/urlv --query --limit 5
./.venv/bin/urlv --safe-tips
```

Los análisis nuevos se guardan en `trust_analysis.db`, que es un artefacto local
ignorado por Git.

`--scan IP` analiza una direccion IP sin cambiar el flujo de analisis de URLs.
Primero hace una auditoria propia pasiva con las herramientas locales
disponibles (`whois`, `dig`), que consultan registros y DNS sin tocar la IP.
Con `--active` añade sondeos directos (`ping`, `tracepath`/`traceroute`, `nmap`
top-20): envian trafico al objetivo y le revelan tu direccion, asi que usalo
solo con autorizacion.
Luego usa el log que haya en la carpeta `scan/` del proyecto, o la ruta indicada
con `--scan-dir`, buscando actividad de esa IP en logs tipo access/error/auth.
Los logs se dejan en su sitio, de modo que puedes escanear varias IPs sobre la
misma evidencia. Con `--archive` los logs revisados se mueven a
`scan/archive/<timestamp>/`, preservando subcarpetas; no lo uses sobre
directorios de logs vivos (p. ej. `/var/log`). La carpeta `scan/` contiene datos
operativos reales y esta ignorada por Git.
La intencion real no se atribuye de forma absoluta: se reporta como inferencia
con confianza, senales, resumen operativo, resumen informativo y conclusiones.

Cada ejecucion de `--scan` guarda sus conclusiones en SQLite, tabla
`ip_scan_conclusions`, dentro de `trust_analysis.db`. El JSON completo queda en
`raw_data` para auditoria local.

`--offline` omite APIs y feeds externos como Google Safe Browsing, URLhaus,
OpenPhish, PhishTank, StevenBlack hosts, Spamhaus DBL, urlscan.io, VirusTotal,
Shodan, Censys, Netlas, AbuseIPDB y geolocalizacion IP. Los checks omitidos se
marcan como no concluyentes y no penalizan el score base.

## Códigos de salida

- `0`: análisis completado (o `--query`, `--safe-tips`).
- `2`: URL o IP no válida, o argumentos incorrectos.
- `3`: el veredicto es `PELIGROSA`.

## Variables de entorno

- `GOOGLE_SAFE_BROWSING_API_KEY`: activa Google Safe Browsing.
- `URLHAUS_AUTH_KEY`: activa URLhaus con la API autenticada de abuse.ch.
- `VIRUSTOTAL_API_KEY`: activa VirusTotal en todos los análisis online.
- `URLSCAN_API_KEY`: activa búsqueda histórica en urlscan.io Search API. No
  envía escaneos nuevos.
- `SHODAN_API_KEY`: activa consulta por IP en Shodan.
- `CENSYS_API_TOKEN`: activa consulta de host por IP en Censys Platform API.
- `CENSYS_ORGANIZATION_ID`: opcional; se envía como `X-Organization-ID`.
- `NETLAS_API_KEY`: activa consulta de host en Netlas Host Info API.
- `ABUSEIPDB_API_KEY`: activa reputacion de abuso por IP en AbuseIPDB. Sin
  ella, un `--scan` nunca califica una IP como confiable: queda `NO CONCLUYENTE`.
- `IP_API_KEY`: opcional; usa el endpoint HTTPS de pago de ip-api.com. Sin ella
  la geolocalizacion viaja por HTTP en claro y el resultado lleva
  `authenticated_transport: false`.
- `URLV_HOME`: opcional; directorio para `.env`, `trust_analysis.db`, `.cache/`
  y `scan/`. Por defecto es el checkout del proyecto o, si urlV esta instalado
  con pip, `~/.local/share/urlv`.
- `PHISHTANK_ENABLED=1`: activa PhishTank. Por defecto queda apagado para no
  reportarlo como fuente omitida si no se usa.
- `SPAMHAUS_DBL_ENABLED=1`: activa consultas DNS a Spamhaus DBL. Déjalo en `0`
  salvo que aceptes sus condiciones de uso/fair use.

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
- Dominio/WHOIS: hasta 20 puntos por antigüedad conocida (se toma la fecha de
  creación más antigua). Si WHOIS falla o no da fecha, se consulta RDAP por
  HTTPS (bootstrap de IANA, cacheado una semana; no en `--offline`). Si tampoco
  hay fecha, la edad se marca como no concluyente y se omite del máximo.
- Headers: hasta 15 puntos por cabeceras de seguridad. Las cookies solo suman o
  restan contra un máximo adicional si realmente hay `Set-Cookie`.
- Contenido: hasta 10 puntos. Una página que carga sin patrones sospechosos
  recibe base positiva aunque no tenga textos corporativos clásicos. Busca
  frases de ingeniería social en inglés y español, y marca como peligroso un
  formulario de contraseña que envía a otro dominio o sin HTTPS.
- Reputación: hasta 10 puntos. Parte de una base positiva y resta por señales
  fuertes: TLDs de abuso actuales, marcas suplantadas fuera de su dominio
  (`paypal.com.algo.xyz`), punycode/IDN, IP como host, palabras de phishing en
  el nombre, longitud extrema o demasiados subdominios.
- DNS/Email: máximo dinámico. DNSSEC, SPF y DMARC puntúan; DKIM es informativo
  porque sus selectores no son descubribles de forma fiable sin contexto.
- Redirecciones: hasta 8 puntos. Cadenas cortas son normales; se penalizan
  cadenas largas, degradación de HTTPS a HTTP o saltos opacos entre dominios.

Las fuentes externas se muestran separadas. Una coincidencia crítica en
blacklists, Google Safe Browsing, URLhaus, urlscan.io o VirusTotal fuerza
`verdict: PELIGROSA`, aunque el score base sea alto. La ausencia de API key no
baja el score base.

StevenBlack hosts y Spamhaus DBL se tratan como señales de reputación con
severidad `warning`: se muestran en `blacklist_hits`, pero no fuerzan por sí
solas `verdict: PELIGROSA`.

Estados del JSON:

- `ok`: check ejecutado sin señales negativas relevantes.
- `warning`: señal mejorable o sospecha débil que requiere revisión.
- `danger`: evidencia fuerte dentro de un check ejecutado.
- `detected`: normalización de una coincidencia en fuente de reputación.
- `skipped`: check omitido por falta de clave, modo offline, fallo de red o
  dataset local no disponible.
- `not_found`: fuente consultada sin coincidencias.
- `error`: fallo técnico en una señal base que sí forma parte del análisis.

## Estructura

- `main.py`: wrapper compatible para ejecutar la CLI.
- `urlv/cli.py`: argumentos, carga de `.env` y flujo principal.
- `urlv/analyzer.py`: orquestación del análisis y checks.
- `urlv/scoring.py`: cálculo de score y veredicto.
- `urlv/storage.py`: persistencia SQLite.
- `urlv/render.py`: salida Rich y exportación JSON/HTML.
- `urlv/paths.py`: ubicación de los datos locales.
- `urlv/dictionaries/`: traducciones de países y amenazas.

## Validación

```bash
./.venv/bin/python -m compileall main.py urlv
./.venv/bin/python -m unittest
```
