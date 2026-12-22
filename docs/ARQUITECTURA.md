# Arquitectura de moprix

## Propósito

moprix es una herramienta de reconocimiento acotado para la fase inicial de una auditoría de seguridad autorizada. Recopila información observable sobre servicios TCP, configuración HTTP, TLS, nombres DNS y contenido web enlazado.

No es un escáner de vulnerabilidades, un framework de explotación, una herramienta de anonimato ni un sustituto de Nmap. Los resultados son indicios que deben validarse manualmente.

## Flujo de ejecución

1. **Entrada del objetivo** — la CLI acepta un dominio, una IP o una URL. No verifica la propiedad, la autorización ni el alcance acordado.
2. **Descubrimiento TCP** — realiza conexiones TCP a los puertos seleccionados, identifica servicios comunes y puede recoger un banner breve. Las sondas HTTP HEAD en claro se limitan a puertos web reconocidos.
3. **Evaluación HTTP** — las comprobaciones de cabeceras y la identificación tecnológica analizan respuestas HTTP sin seguir redirecciones. El comando `web` envía una petición GET con un Origin de prueba y otra OPTIONS para revisar atributos de cookies, comportamiento CORS y métodos anunciados.
4. **Descubrimiento de superficie web** — `crawl` solicita `robots.txt`, puede leer sitemaps del mismo origen y sigue enlaces internos descubiertos dentro de los límites configurados de páginas, profundidad, peticiones, tamaño de respuesta y tiempo de espera. Las peticiones son secuenciales y espaciadas. Registra recursos enlazados sin descargarlos como páginas, recoge metadatos de formularios sin enviarlos y observa redirecciones sin seguirlas.
5. **Inspección TLS** — informa de metadatos del certificado, estado de confianza y protocolo/cifrado negociados. Utiliza un primer handshake sin verificar para leer el certificado y un segundo handshake verificado para evaluar la confianza.
6. **Descubrimiento DNS opcional** — la resolución de subdominios mediante wordlist es un comando independiente y se activa expresamente en el perfil completo.
7. **Informes** — los resultados estructurados se representan en terminal, JSON, Markdown, HTML independiente o PDF.

## Perfiles de uso

| Entrada | Uso previsto | Módulos |
|---|---|---|
| `moprix OBJETIVO` / `quick` | Primera revisión rápida | Puertos TCP comunes, cabeceras e indicios HTTP, TLS si se detecta |
| `moprix` | Uso guiado | Selección interactiva de perfil o módulo |
| Subcomandos específicos | Comprobaciones concretas | Puertos, cabeceras, configuración web, crawler, subdominios o TLS |
| `all` | Evaluación combinada estándar o profunda | `standard`: puertos habituales y comprobaciones HTTP/TLS. `deep`: puertos 1–1024 más habituales y crawler web acotado. Subdominios siguen siendo opcionales. |

## Inventario y seguimiento

El comando inventory genera una vista normalizada de hosts, direcciones IP y servicios TCP incluidos en un informe guardado. No realiza nuevas conexiones ni atribuye puertos a subdominios que no se hayan escaneado. compare ignora el contador diario days_left de TLS para evitar cambios artificiales, pero compara la fecha real de expiración.

## Separación de módulos

- `cli.py` — argumentos y orquestación; no aplica una verificación de autorización.
- `ports.py` — escaneo TCP connect, etiquetas de servicio y recogida prudente de banners.
- `headers.py` — revisión de cabeceras HTTP y puntuación orientativa.
- `web_assessment.py` — observaciones de cookies, CORS y métodos HTTP.
- `fingerprint.py` — muestreo limitado de respuestas HTTP y firmas tecnológicas.
- `crawler.py` — descubrimiento de enlaces del mismo origen, análisis de robots/sitemaps, metadatos de formularios e inventario de recursos enlazados.
- `tls.py` — metadatos de certificados, confianza y propiedades TLS negociadas.
- `subdomains.py` — carga de wordlists, resolución DNS y filtrado wildcard heurístico.
- `compare.py` — comparación de informes JSON guardados, con inventario de puertos, subdominios, superficie web, tecnologías, HTTP y TLS.
- `inventory.py` — normalización de hosts, direcciones IP y servicios TCP para exportación JSON/CSV.
- `report.py` y `pdf_report.py` — salida en terminal, JSON, Markdown, HTML y PDF; asignan identificadores estables a los hallazgos.

## Comportamiento de bajo impacto y privacidad

- Los módulos HTTP se identifican mediante un User-Agent de moprix; no suplantan la identidad de un navegador.
- El crawler realiza peticiones secuenciales, aplica una demora configurable (mínimo 0,5 segundos), un presupuesto de peticiones y límites de tamaño y tiempo de espera.
- El crawler permanece en el origen inicial, respeta las exclusiones publicadas en robots.txt, no envía formularios, no sigue redirecciones y no fuerza rutas.
- Los recursos enlazados se registran como metadatos; el crawler no los descarga.
- La enumeración de subdominios es opcional en el perfil completo.
- No hay rotación de proxies, suplantación de identidad, evasión de WAF/IDS ni garantía de anonimato. Los servidores y proveedores de red pueden registrar la IP de origen, las horas, las rutas solicitadas y el User-Agent.
- La CLI no verifica la autorización ni aplica técnicamente el alcance. El operador debe obtener permiso y configurar un objetivo adecuado.

## Límites de interpretación

moprix informa de observaciones; no demuestra que exista una vulnerabilidad ni que un sistema sea seguro.

- El escaneo TCP connect no es SYN; los cortafuegos y límites de velocidad pueden afectar a los resultados.
- Un puerto abierto no es una vulnerabilidad por sí solo. Los banners pueden estar ocultos, alterados o ser engañosos.
- Las firmas tecnológicas pueden producir falsos positivos.
- Las calificaciones de cabeceras son orientativas y no constituyen una evaluación completa de seguridad de aplicaciones.
- CORS y los métodos HTTP anunciados requieren interpretación manual según la política prevista por la aplicación.
- TLS informa del protocolo y cifrado negociados; no enumera todas las versiones o cifrados que admite el endpoint. La evaluación de confianza realiza un segundo handshake.
- El filtrado DNS wildcard es heurístico. Los resultados de la wordlist no son exhaustivos.
- El crawler solo descubre páginas accesibles mediante enlaces encontrados o entradas de sitemap compatibles dentro de sus presupuestos. Puede no descubrir rutas generadas por JavaScript, áreas autenticadas, rutas sin enlaces, contenido que requiere interacción con formularios o contenido excluido por robots.txt.
- Las comprobaciones HTTP pueden encontrar redirecciones o comportamientos específicos del servidor; los hallazgos deben confirmarse manualmente.
- moprix no explota vulnerabilidades, no realiza ataques de credenciales, no valida CVE ni certifica la seguridad.

## Estrategia de pruebas

Las pruebas utilizan servicios TCP, HTTP y TLS locales y respuestas DNS/HTTP simuladas. CI prueba Python 3.11–3.13, construye el paquete y ejecuta una comprobación en Windows. Estas pruebas validan el comportamiento implementado, pero no garantizan compatibilidad con todas las redes, servidores, proxies o configuraciones de sistema operativo.
