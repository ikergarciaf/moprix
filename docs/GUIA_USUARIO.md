# Guía de uso de moprix

moprix es una herramienta ligera de terminal para la fase inicial de reconocimiento de una auditoría de seguridad autorizada. Recopila observaciones; no explota vulnerabilidades ni certifica que un sistema sea seguro.

## Requisitos

- Python 3.10 o superior.
- Windows, Linux o macOS.
- Conectividad de red con el objetivo autorizado.
- Permiso explícito para realizar la auditoría.

## Instalación desde el código fuente

### Windows (PowerShell)

```powershell
git clone https://github.com/ikergarciaf/moprix.git
cd moprix
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
moprix --help
```

Si PowerShell bloquea la activación, permite la ejecución solo en el proceso actual:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS

```bash
git clone https://github.com/ikergarciaf/moprix.git
cd moprix
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
moprix --help
```

## Formas de uso

### Modo directo

```bash
moprix example.com
moprix 192.0.2.10
```

Al indicar un objetivo sin subcomando se ejecuta el perfil rápido. Escanea los puertos TCP comunes configurados y realiza comprobaciones web/TLS cuando identifica un servicio adecuado. No enumera subdominios.

### Modo interactivo

```bash
moprix
```

Elige el tipo de reconocimiento e introduce el objetivo. Utiliza la herramienta únicamente sobre sistemas propios o con autorización explícita.

### Comandos específicos

```bash
moprix ports example.com
moprix headers https://example.com
moprix web https://example.com
moprix crawl https://example.com --max-pages 30 --max-depth 2 --max-requests 40 --delay 1
moprix tls example.com --port 8443
moprix subdomains example.com
moprix all example.com --include-subdomains -o informe.pdf
moprix all example.com --profile deep -o informe-profundo.pdf
```

El comando `crawl` descubre enlaces del mismo origen, títulos, nombres de parámetros, formularios y recursos enlazados. Analiza `robots.txt` y las URL de sitemap del mismo origen, respeta las exclusiones de robots cuando `robots.txt` está disponible, no sigue redirecciones ni envía formularios y registra los recursos enlazados sin descargarlos. Sus límites predeterminados son 30 páginas, profundidad 2, 40 peticiones y un segundo entre peticiones. Puedes ajustarlos con `--max-pages`, `--max-depth`, `--max-requests` y `--delay` (mínimo 0,5 segundos). No realiza fuerza bruta de directorios.

El comando `web` realiza una comprobación GET con un Origin de prueba y una petición OPTIONS para revisar atributos de cookies, comportamiento CORS y métodos anunciados. No sigue redirecciones ni envía formularios o modifica datos. Que un método aparezca anunciado no significa por sí solo que exista una vulnerabilidad.

El perfil `deep` amplía el escaneo TCP a los puertos 1–1024 además de los puertos habituales y ejecuta el crawler web con límites configurables si detecta un servicio web. Puedes ajustar el crawler con `--max-pages`, `--max-depth`, `--max-requests` y `--delay`. El descubrimiento de subdominios sigue requiriendo `--include-subdomains`.

## Inventario de activos

A partir de un informe JSON guardado, ejecuta moprix inventory informe.json -o inventario.csv o -o inventario.json. El inventario recoge el objetivo, subdominios descubiertos, direcciones IP y servicios TCP observados. No implica que los subdominios se hayan sometido a un escaneo de puertos.

### Monitorización programada

Los scripts incluidos combinan los informes JSON y la comparación de análisis para crear un flujo periódico de seguimiento de DNS/TLS y cambios de exposición. Cada ejecución guarda un análisis JSON con fecha, lo compara con la referencia anterior y genera un PDF de cambios. La primera ejecución establece la referencia y no genera comparación.

Linux / macOS:

```bash
bash scripts/moprix-monitor.sh example.com ./moprix-monitor/example-com 80,443,8080
```

Para ejecutarlo entre semana a las 08:00, añade una entrada en `crontab -e` (sustituye las rutas por rutas absolutas):

```cron
0 8 * * 1-5 /bin/bash /ruta/absoluta/moprix/scripts/moprix-monitor.sh example.com /ruta/absoluta/moprix-monitor/example-com
```

Windows PowerShell:

```powershell
.\scripts\moprix-monitor.ps1 -Target example.com -OutputDirectory C:\moprix-monitor\example-com
```

Crea una tarea en el Programador de tareas de Windows que ejecute `powershell.exe` con argumentos similares a estos:

```text
-NoProfile -File "C:\moprix\scripts\moprix-monitor.ps1" -Target "example.com" -OutputDirectory "C:\moprix-monitor\example-com"
```

Puedes añadir una lista de puertos TCP como tercer argumento del script para incluir puertos no habituales (por ejemplo, `80,443,8080`). Los scripts activan explícitamente el descubrimiento de subdominios mediante wordlist para poder comparar cambios DNS. Esto genera consultas DNS para las entradas incluidas; utilízalos únicamente cuando el dominio raíz y los subdominios descubiertos estén cubiertos por autorización escrita. Ejecutan el perfil estándar, por lo que la cobertura TCP se limita a los puertos comunes de moprix. Mantén el directorio de resultados en privado, ya que los informes pueden contener detalles de infraestructura. Una diferencia detectada es una observación que debe revisarse, no necesariamente una vulnerabilidad.

## Comparar análisis

Guarda dos análisis en formato JSON y ejecuta `moprix compare anterior.json actual.json -o diferencias.pdf`. El comando compara puertos, subdominios, páginas, formularios, parámetros, recursos, tecnologías, hallazgos HTTP y metadatos TLS. Solo compara módulos presentes y válidos en ambos informes. Comprueba que el alcance y las opciones de ambos análisis sean equivalentes antes de interpretar los cambios.

## Informes

Puedes regenerar un informe desde un análisis JSON guardado, sin volver a escanear: `moprix report analisis.json -o informe.pdf`. También admite HTML, Markdown y JSON.


Para exportar un PDF ejecutivo, técnico o combinado utiliza `--report-mode executive`, `--report-mode technical` o `--report-mode full` (predeterminado). Por ejemplo: `moprix all example.com --report-mode executive -o resumen.pdf`.

Utiliza `-o` para guardar un informe. Se admiten las extensiones `.pdf`, `.html`, `.json` y `.md`. El PDF es el formato recomendado para entregar resultados e incluye resumen ejecutivo, hallazgos, evidencias, recomendaciones y limitaciones. El HTML se puede abrir localmente en un navegador. Utiliza `--json` para imprimir JSON por la salida estándar y procesarlo mediante scripts.

## Límites importantes de interpretación

- El escaneo TCP connect no es un escaneo SYN y no comprueba UDP. El perfil predeterminado revisa los puertos TCP comunes; utiliza `-p` para definir el alcance exacto o `--profile deep` para ampliar el rango TCP.
- Si un dominio resuelve a varias direcciones IPv4/IPv6, moprix comprueba los puertos seleccionados en cada dirección y registra la IP asociada a cada puerto abierto.
- Los banners y las firmas tecnológicas son indicios, no pruebas; pueden ocultarse o falsificarse.
- Las calificaciones de cabeceras son orientativas y no constituyen una auditoría completa de seguridad de aplicaciones.
- El informe TLS muestra el protocolo negociado, no todas las versiones que podría admitir el servidor.
- La búsqueda de subdominios mediante wordlist genera consultas DNS y debe limitarse al alcance autorizado.
- moprix no explota vulnerabilidades, no realiza ataques de credenciales, no valida CVE ni ejecuta pruebas intrusivas.

moprix no proporciona anonimato: se identifica mediante su User-Agent y el servidor puede registrar la IP de origen y las peticiones. Verifica manualmente las observaciones y conserva la autorización escrita y los límites de alcance de cada auditoría.
