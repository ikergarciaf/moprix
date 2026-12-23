# moprix

<p align="center">
  <img src="docs/logo.svg" alt="moprix — herramienta de reconocimiento de red autorizado" width="760">
</p>

<p align="center">
  <a href="https://github.com/ikergarciaf/moprix/actions/workflows/ci.yml"><img src="https://github.com/ikergarciaf/moprix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/Licencia-MIT-22c55e" alt="Licencia MIT">
  <img src="https://img.shields.io/badge/Informes-PDF%20%7C%20HTML-0f766e" alt="PDF and HTML reports">
</p>

[English](README.md) · **Español** · [Guía de uso](docs/GUIA_USUARIO.md) · [User guide](docs/USER_GUIDE.md) · [Proceso de publicación](docs/RELEASING.md)

moprix es una herramienta ligera de terminal para la fase inicial de reconocimiento de una auditoría de seguridad **autorizada**. Permite identificar servicios TCP expuestos, revisar cabeceras de seguridad web, detectar indicios tecnológicos a partir de respuestas HTTP, inspeccionar certificados TLS, descubrir páginas web del mismo origen y enumerar subdominios de forma opcional.

Está desarrollada en Python. El reconocimiento de red utiliza la biblioteca estándar; ReportLab se instala como dependencia para generar los informes PDF.

> [!IMPORTANT]
> Utiliza moprix únicamente contra sistemas propios o para los que tengas permiso explícito. La CLI no verifica la autorización ni aplica límites de alcance: el operador es responsable de obtener los permisos y respetar el alcance acordado.

## Funcionalidades

| Capacidad | Qué hace |
|---|---|
| Descubrimiento TCP | Escaneo TCP connect sobre cada IP única resuelta, etiquetas de servicio y banners prudentes; no escanea UDP |
| IPv4 / IPv6 | Resuelve nombres y admite objetivos IPv4 e IPv6 |
| Auditoría HTTP | Revisa cabeceras de seguridad y explica directivas ausentes o débiles |
| Configuración web | Comprueba atributos de cookies, comportamiento CORS y métodos HTTP anunciados mediante OPTIONS |
| Descubrimiento web | Crawler del mismo origen con límites, respeto a robots.txt, formularios no enviados, enlaces y recursos observados |
| Indicios tecnológicos | Analiza cabeceras observables y una muestra limitada de HTML |
| Inspección TLS | Examina metadatos del certificado, confianza, protocolo y cifrado negociados |
| Descubrimiento DNS | Enumeración opcional de subdominios mediante wordlist y filtrado comodín básico |
| Comparación de análisis | Compara informes JSON, tiene en cuenta la cobertura TCP y advierte de cambios de alcance |
| Perfiles reutilizables | Carga perfiles JSON validados y permite sobrescribir ajustes desde la CLI |
| Confianza de hallazgos | Distingue la confianza de la evidencia de la severidad y exige validación manual |
| Inventario de activos | Exporta hosts, IP y servicios TCP a JSON o CSV desde un informe |
| Informes | PDF profesional, HTML independiente, JSON y Markdown |

La terminal muestra un resumen priorizado, comprobaciones satisfactorias y tiempos por fase antes del detalle por módulos. Los informes HTML incorporan un resumen ejecutivo y una tabla de hallazgos ordenada por severidad; el PDF ofrece modalidades ejecutiva, técnica y completa. Los hallazgos incluyen confianza de la evidencia y requieren validación manual: la confianza indica hasta qué punto se ha observado directamente una condición, no si es explotable. La salida JSON sigue siendo adecuada para automatizaciones. La severidad sirve para priorizar y no demuestra explotabilidad.

moprix está orientada al reconocimiento inicial: **no** es un framework de explotación, un escáner de vulnerabilidades ni un sustituto de Nmap.

## Instalación

La forma recomendada depende del sistema. No necesitas clonar el repositorio para utilizar la versión publicada.

### Windows — opción más sencilla

1. Abre [Releases](https://github.com/ikergarciaf/moprix/releases/latest).
2. Descarga `moprix.exe` y `moprix.exe.sha256`.
3. Guarda ambos archivos en la misma carpeta.
4. Abre PowerShell en esa carpeta y verifica el archivo antes de ejecutarlo:

```powershell
$expected = (Get-Content .\moprix.exe.sha256 -Raw).Trim().Split()[0]
$actual = (Get-FileHash .\moprix.exe -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "La verificación SHA-256 no coincide. No ejecutes el archivo." }
.\moprix.exe --version
.\moprix.exe
```

El ejecutable es para Windows x64 y no está firmado digitalmente. Windows puede mostrar una advertencia; verifica siempre el hash y sigue las políticas de seguridad de tu organización. No necesitas instalar Python ni Git para utilizar este ejecutable.

### Kali Linux / Debian — instalación recomendada

Abre una terminal y ejecuta:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv pipx
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

Si `moprix` no aparece inmediatamente, cierra y vuelve a abrir la terminal. Después inicia el menú con:

```bash
moprix
```

Para empezar, elige **Quick scan / Análisis rápido** e introduce únicamente un dominio, IP o URL que tengas autorización para analizar.

### Instalación desde código fuente (usuarios avanzados)

### Instalación estable recomendada (pipx)

Para instalar una versión reproducible, utiliza una etiqueta de release en lugar de la rama `main`. La versión publicada actualmente es `v0.15.1`:

```bash
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

Cuando se publique una versión nueva, sustituye la etiqueta por su número. Para actualizar una instalación de pipx a una versión concreta, reinstálala con la nueva etiqueta:

```bash
pipx uninstall moprix
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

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

### Ejecutable independiente para Windows

En cada versión publicada, podrás descargar `moprix.exe` y `moprix.exe.sha256` desde [GitHub Releases](https://github.com/ikergarciaf/moprix/releases). Verifica el SHA-256 comparando `(Get-FileHash moprix.exe -Algorithm SHA256).Hash` con el contenido de `moprix.exe.sha256` antes de ejecutarlo. El ejecutable es para Windows x64 y no está firmado digitalmente; aplica las políticas de ejecución de tu organización.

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

### Instalación con pipx en Kali / Debian

```bash
sudo apt update
sudo apt install -y git python3 python3-venv pipx
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

Si el comando `moprix` no aparece tras `pipx ensurepath`, cierra y vuelve a abrir la terminal.

## Formas de uso

moprix ofrece tres formas de trabajar, según el nivel de control que necesites.

### 1. Modo directo — empezar rápidamente

Indica un dominio, dirección IP o URL. moprix selecciona automáticamente el perfil rápido:

```bash
moprix example.com
moprix 192.0.2.10
moprix https://example.com:8443
```

El perfil rápido comprueba puertos TCP comunes en cada IP única devuelta por DNS (solo TCP connect; no escanea UDP), audita cabeceras HTTP y recopila indicios tecnológicos cuando identifica un servicio web. Inspecciona TLS en puertos TLS reconocidos. No enumera subdominios por defecto.

### 2. Modo interactivo

Ejecuta el comando sin argumentos desde una terminal:

```bash
moprix
```

El menú se limita a dos opciones: análisis rápido (recomendado para empezar) y análisis completo estándar. Introduce el objetivo y, si quieres, la ruta del informe. Los módulos especializados siguen disponibles como comandos para usuarios que necesiten más control.

### 3. Comandos avanzados

Utiliza comandos específicos para ejecutar un módulo o controlar sus opciones:

```bash
# Escaneo TCP
moprix ports example.com

# Seleccionar puertos y guardar JSON
moprix ports example.com -p 22,80,443,8000-8100 -o puertos.json

# Cabeceras HTTP e indicios tecnológicos
moprix headers https://example.com

# Cookies, CORS y métodos HTTP
moprix web https://example.com

# Descubrimiento de superficie web
moprix crawl https://example.com

# Ajustar límites del crawler
moprix crawl https://example.com --max-pages 50 --max-depth 3 --max-requests 60 --delay 1.5

# Inspección TLS en un puerto personalizado
moprix tls example.com --port 8443

# Descubrimiento DNS opcional de subdominios
moprix subdomains example.com

# Escaneo completo estándar (los subdominios siguen siendo opcionales)
moprix all example.com

# Perfil profundo: puertos 1-1024 + puertos habituales y crawler web acotado
moprix all example.com --profile deep -o informe-profundo.pdf
moprix inventory informe.json -o inventario.csv

# Informes PDF separados para dirección y equipo técnico
moprix all example.com --report-mode executive -o resumen.pdf
moprix all example.com --report-mode technical -o tecnico.pdf

# Incluir subdominios y exportar un informe PDF
moprix all example.com --include-subdomains -o informe.pdf
```

### Opciones útiles

| Opción | Descripción |
|---|---|
| `-o FICHERO` | Guardar informe `.pdf`, `.html`, `.json` o `.md` |
| `--json` | Imprimir JSON procesable por scripts |
| `-p PUERTOS` | Seleccionar puertos, por ejemplo `22,80,443,8000-8100` |
| `--threads N` | Configurar el número de trabajadores |
| `--profile standard/deep` | Perfil estándar o profundo en `all`; el profundo amplía puertos y ejecuta el crawler acotado |
| `--report-mode executive/technical/full` | Elige el contenido del PDF; por defecto genera el informe completo |
| `--crawl-timeout SEGUNDOS` | Tiempo máximo de cada petición HTTP del perfil profundo (por defecto 5 s) |
| `--timeout SEGUNDOS` | Tiempo máximo de conexión TCP; tiempo de espera HTTP en `crawl` |
| `--max-pages N` | Máximo de páginas del crawler (1–500; por defecto 30) |
| `--max-depth N` | Profundidad máxima de enlaces (0–10; por defecto 2) |
| `--max-requests N` | Presupuesto de peticiones, incluidos robots/sitemaps (1–1000; por defecto 40) |
| `--delay SEGUNDOS` | Intervalo mínimo entre peticiones del crawler (0,5–60; por defecto 1) |
| `--no-banner` | Omitir recogida de banners |
| `-q` | Ocultar banner y mensajes de estado |
| `--no-color` | Desactivar colores de terminal |
| `--insecure` | Desactivar verificación TLS en peticiones HTTP (solo pruebas controladas) |

Códigos de salida: `0` correcto, `1` fallo de módulo, `2` uso incorrecto, `130` interrupción.

## Informes

Puedes volver a generar cualquier formato desde un análisis JSON guardado, sin repetir el escaneo: `moprix report analisis.json -o informe.pdf` (también admite `.html`, `.md` y `.json`). Los informes se generan en español por defecto; añade `--language en` para obtenerlos en inglés. La opción `--language es` selecciona español explícitamente. Usa `--report-mode executive`, `technical` o `full` para elegir el contenido del PDF.

También puedes indicar el idioma durante el análisis: `moprix all example.com --language es -o informe.pdf`. El JSON conserva los datos y evidencias originales y no se traduce, para mantener la compatibilidad con automatizaciones.


El informe PDF es el formato recomendado para entregar resultados: incluye resumen ejecutivo, recuento por severidad, hallazgos con evidencias y recomendaciones, comprobaciones satisfactorias, observaciones técnicas y limitaciones. El HTML sigue disponible para consulta interactiva/local; JSON y Markdown permiten automatización y análisis posterior. Los resultados son observaciones de reconocimiento y deben validarse manualmente. moprix no es anónimo: se identifica mediante su User-Agent y el servidor puede registrar la IP de origen y las peticiones.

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

### Comparar dos análisis

Guarda los análisis originales en JSON (`-o anterior.json` y `-o actual.json`) y compáralos con `moprix compare anterior.json actual.json`. Añade `-o diferencias.pdf` para generar un informe. Una diferencia observada no es automáticamente una vulnerabilidad.

## Límites de interpretación y seguridad

- moprix utiliza escaneo TCP connect; no es un escáner SYN.
- Las sondas HTTP en claro se limitan a puertos HTTP comunes. Los servicios TLS se inspeccionan con clientes compatibles con TLS.
- Los banners y las firmas tecnológicas son indicios, no pruebas. Pueden estar ocultos, incompletos o falsificados.
- Las calificaciones de cabeceras son orientativas; no representan una evaluación completa de seguridad.
- El informe TLS muestra el protocolo negociado, no todas las versiones que podría admitir el servidor.
- La búsqueda de subdominios genera consultas DNS por cada entrada de la wordlist y es opcional en el escaneo completo.
- Las comprobaciones de cabeceras e identificación tecnológica no siguen redirecciones. El comando `web` envía una petición GET (con un Origin de prueba inocuo) y otra OPTIONS. No sigue redirecciones, no envía formularios ni modifica datos de la aplicación.
- El crawler `crawl` sigue únicamente enlaces descubiertos del mismo origen, usa peticiones secuenciales, respeta las exclusiones de `robots.txt` cuando está disponible, no sigue redirecciones, no envía formularios y aplica límites de páginas, profundidad, peticiones, tamaño y demora. Registra los recursos enlazados, pero no los descarga. No realiza fuerza bruta de rutas.
- El crawler identifica nombres de campos de formularios, pero no recopila valores introducidos por usuarios ni campos de contraseña/ocultos.
- Las observaciones CORS deben validarse manualmente según la política de orígenes prevista. Que un método HTTP aparezca anunciado no implica por sí solo una vulnerabilidad.
- moprix no ejecuta exploits, ataques de credenciales, validación de CVE ni comprobaciones intrusivas de vulnerabilidades.

Consulta las [notas de arquitectura y diseño](docs/ARCHITECTURE.md) · [versión en español](docs/ARQUITECTURA.md) para conocer los módulos, las decisiones de implementación y las limitaciones conocidas.

## Prueba local sin sistemas públicos

Puedes levantar un objetivo deliberadamente vulnerable en Docker, limitado a tu propio equipo, y probar los módulos de moprix sin depender de una web externa. Consulta la [guía del laboratorio local](docs/demo-lab/README.md). El contenedor se publica únicamente en `127.0.0.1:3000`; no cambies ese enlace a una interfaz pública.

## Informes de demostración automatizados

El repositorio incluye un flujo manual de extremo a extremo que inicia el laboratorio aislado de OWASP Juice Shop, ejecuta moprix contra `127.0.0.1:3000` y comprueba las exportaciones PDF, JSON, inventario CSV y comparación. Para generar entregables reales de demostración, abre [Actions → Demo lab integration → Run workflow](https://github.com/ikergarciaf/moprix/actions/workflows/demo-lab.yml). Cuando termine la ejecución, descarga el artefacto `moprix-demo-lab-reports`. Los informes se generan con la versión actual de la imagen de Juice Shop, por lo que los hallazgos pueden variar. El flujo limita el servicio a loopback e intenta detener el contenedor incluso si falla una fase.

## Desarrollo

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

Las pruebas utilizan servicios TCP, HTTP y TLS locales y respuestas DNS/HTTP simuladas. No necesitan escanear sistemas públicos. CI cubre Python 3.11–3.13 y Windows.

Guía para contribuir: [Español](CONTRIBUTING.es.md) · [English](CONTRIBUTING.md).  
Política de seguridad: [Español](SECURITY.es.md) · [English](SECURITY.md).

## Autor y desarrollo

Moprix es un proyecto personal creado y mantenido por **Iker García Fernández**. Su alcance, prioridades y evolución se han trabajado de forma iterativa, revisando el comportamiento de cada módulo, sus límites y la utilidad de los informes.

Se han utilizado herramientas de IA como apoyo en tareas de programación, revisión y documentación. La dirección del proyecto, las decisiones sobre su alcance y su mantenimiento corresponden a su autor.

- GitHub: [@ikergarciaf](https://github.com/ikergarciaf)
- Incidencias y propuestas: [GitHub Issues](https://github.com/ikergarciaf/moprix/issues)

## Licencia

MIT. Consulta [LICENSE](LICENSE).
