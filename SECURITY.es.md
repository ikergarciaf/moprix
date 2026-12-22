# Política de seguridad

moprix es una herramienta de reconocimiento para pruebas de seguridad autorizadas. Utilízala únicamente en sistemas propios o para los que tengas autorización expresa.

## Notificación de vulnerabilidades

No publiques una vulnerabilidad antes de que haya sido evaluada y corregida.

- Comunica los problemas de seguridad de forma privada mediante el formulario GitHub Security Advisory de este repositorio.
- Incluye versiones afectadas, pasos de reproducción, impacto y una prueba de concepto mínima.
- No adjuntes credenciales ni datos sensibles de sistemas reales.

El mantenedor intentará confirmar la recepción de los informes válidos en un plazo de 7 días y facilitar una actualización tras la evaluación inicial. Es un objetivo de buena fe, no un compromiso contractual.


## Excepción temporal de una alerta de dependencia

La auditoría automatizada de dependencias excluye temporalmente **CVE-2026-137940** de Pillow. El aviso afecta a los operadores de división y módulo de ImageMath. moprix no utiliza ImageMath ni procesa imágenes aportadas por usuarios; ReportLab se utiliza únicamente para componer PDF a partir de texto y tablas generados por moprix. Es una aceptación de riesgo documentada y temporal, ya que la versión de Pillow resuelta desde PyPI es la 13.0.0 y la versión corregida todavía no está disponible en el índice de paquetes en el momento de este cambio. La excepción deberá eliminarse en cuanto exista una versión corregida y se haya validado. Cualquier otra vulnerabilidad detectada en dependencias seguirá bloqueando la auditoría.
