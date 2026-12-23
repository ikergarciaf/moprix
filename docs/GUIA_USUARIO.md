# Guía de uso de moprix

moprix es una herramienta ligera de terminal para la fase inicial de reconocimiento de una auditoría de seguridad autorizada. Recopila observaciones; no explota vulnerabilidades ni certifica que un sistema sea seguro.

## Requisitos

- Python 3.11 o superior.
- Windows, Linux o macOS.
- Conectividad de red con el objetivo autorizado.
- Permiso explícito para realizar la auditoría.

## Instalación recomendada para empezar

### Windows

1. Descarga `moprix.exe` y `moprix.exe.sha256` desde [la última versión publicada](https://github.com/ikergarciaf/moprix/releases/latest).
2. Guarda los dos archivos en la misma carpeta.
3. Abre PowerShell en esa carpeta y ejecuta:

```powershell
$expected = (Get-Content .\moprix.exe.sha256 -Raw).Trim().Split()[0]
$actual = (Get-FileHash .\moprix.exe -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "La verificación SHA-256 no coincide. No ejecutes el archivo." }
.\moprix.exe
```

No necesitas instalar Python ni Git. El ejecutable es para Windows x64 y no está firmado digitalmente; comprueba el hash antes de utilizarlo.

### Kali Linux / Debian

```bash
sudo apt update
sudo apt install -y git python3 python3-venv pipx
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.2"
```

Si el comando no aparece, vuelve a abrir la terminal. Después ejecuta `moprix` para abrir el menú interactivo.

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

## Inicio rápido y lectura de resultados

Para una primera comprobación autorizada, basta con ejecutar:

```bash
moprix example.com -o resultados/analisis.zip
```

El comando directo utiliza el perfil rápido. La terminal presenta primero un resumen priorizado y después el detalle de cada módulo. En las fases con contador de progreso muestra también el tiempo transcurrido y, al cerrarse, el tiempo empleado en esa fase. Este indicador solo aparece en terminales interactivas. El archivo ZIP reúne un PDF completo, un HTML independiente, un JSON con los datos originales y un Markdown, además de un manifiesto y una guía de contenido. Si no existe el directorio de destino, moprix lo crea automáticamente. Si solo necesitas un formato, puedes indicar su extensión, por ejemplo `-o resultados/analisis.pdf`.

Al terminar, interpreta el resumen de esta forma:

- **Critical / High / Medium / Low / Info:** prioridad orientativa asignada a las observaciones registradas.
- **Successful checks:** comprobaciones que el módulo pudo confirmar como satisfactorias; no equivale al número total de pruebas posibles.
- **Priority findings:** primeros hallazgos ordenados por severidad. El detalle completo aparece en las secciones posteriores y en el informe.
- **Skipped / unavailable:** módulos que no se ejecutaron o que no pudieron obtener datos. No deben interpretarse como resultados negativos.

La severidad orienta la prioridad, pero no demuestra explotabilidad. La confianza indica cuánto se apoya el hallazgo en una observación directa; no mide la posibilidad de explotarlo ni el impacto de negocio. Todos los hallazgos requieren validación manual antes de considerarse vulnerabilidades confirmadas. Revisa siempre la evidencia, el contexto y la recomendación antes de comunicar un riesgo.

Para automatización, `--json` envía exclusivamente los datos JSON a stdout. Los mensajes de estado se escriben en stderr. Puedes guardar un informe estructurado con `-o analisis.json` y generar después un PDF sin repetir el escaneo. Los informes PDF en español traducen también el contenido ya maquetado de tablas y bloques, no solo los títulos. El informe HTML presenta un único resumen ejecutivo priorizado:

```bash
moprix example.com -o analisis.json
moprix report analisis.json -o resultados/informe.pdf --report-mode full
moprix report analisis.json -o resultados/informes.zip
moprix report analisis.json -o resultados/resumen.html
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

El menú ofrece dos opciones: análisis rápido, recomendado para empezar, y análisis completo estándar. Después introduce el dominio, IP o URL y, si lo deseas, el nombre del archivo de informe. Utiliza la herramienta únicamente sobre sistemas propios o con autorización explícita.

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

## Comparación de análisis

Al comparar dos informes JSON, moprix revisa los cambios de inventario y muestra advertencias si el alcance TCP, el tiempo de espera o los límites del crawler no coinciden. Cuando cambia la lista de puertos, solo compara los puertos que se analizaron en ambos escaneos. Si no hay puertos comunes, no calcula altas ni bajas de puertos. Los informes antiguos que no guardan esta información se marcan como comparaciones con alcance no verificable.

## Perfiles de análisis reutilizables

Además de los perfiles integrados `standard` y `deep`, puedes guardar tus propios ajustes en un archivo JSON y reutilizarlos:

```bash
moprix all example.com --profile-file ./profiles/external-web.json -o informe.pdf
```

Ejemplo de archivo:

```json
{
  "name": "External web review",
  "profile": "deep",
  "ports": "80,443,8080",
  "timeout": 2.0,
  "threads": 50,
  "max_pages": 40,
  "max_depth": 3,
  "max_requests": 60,
  "delay": 1.0,
  "crawl_timeout": 5.0,
  "include_subdomains": false
}
```

El archivo admite ajustes de puertos TCP, tiempos de espera, concurrencia, crawler y descubrimiento de subdominios. Los parámetros indicados explícitamente en la línea de comandos prevalecen sobre los del archivo. Los perfiles no guardan credenciales ni autorizaciones: confirma siempre el alcance antes de ejecutar el análisis.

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

Utiliza `-o` para guardar un informe. Se admiten las extensiones `.pdf`, `.html`, `.json`, `.md` y `.zip`. El PDF es el formato recomendado para entregar resultados e incluye resumen ejecutivo, hallazgos, evidencias, recomendaciones y limitaciones. El HTML se puede abrir localmente en un navegador. Utiliza `--json` para imprimir JSON por la salida estándar y procesarlo mediante scripts.

## Límites importantes de interpretación

- moprix utiliza escaneo TCP connect, no SYN, y no realiza escaneo UDP.
- Si un dominio resuelve a varias direcciones IPv4/IPv6 únicas, moprix comprueba los puertos TCP seleccionados en cada dirección y registra la IP asociada a cada puerto abierto. La cobertura se limita a la lista de puertos seleccionada.
- Los banners y las firmas tecnológicas son indicios, no pruebas; pueden ocultarse o falsificarse.
- Las calificaciones de cabeceras son orientativas y no constituyen una auditoría completa de seguridad de aplicaciones.
- El informe TLS muestra el protocolo negociado, no todas las versiones que podría admitir el servidor.
- La búsqueda de subdominios mediante wordlist genera consultas DNS y debe limitarse al alcance autorizado.
- moprix no explota vulnerabilidades, no realiza ataques de credenciales, no valida CVE ni ejecuta pruebas intrusivas.

moprix no proporciona anonimato: se identifica mediante su User-Agent y el servidor puede registrar la IP de origen y las peticiones. Verifica manualmente las observaciones y conserva la autorización escrita y los límites de alcance de cada auditoría.
