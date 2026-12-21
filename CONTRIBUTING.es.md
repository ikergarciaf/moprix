# Contribuir a moprix

Gracias por tu interés en mejorar moprix.

## Entorno de desarrollo

```powershell
git clone https://github.com/ikergarciaf/moprix.git
cd moprix
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m pytest -q
```

En Linux/macOS, activa el entorno con `source .venv/bin/activate`.

## Normas

- Las funciones deben estar pensadas para sistemas propios o con autorización escrita.
- Añade o actualiza pruebas cuando cambie el comportamiento.
- Mantén las dependencias de ejecución en la biblioteca estándar de Python, salvo que exista una justificación clara.
- Ejecuta toda la batería de pruebas antes de enviar un pull request.
- No incluyas credenciales, hosts privados, datos de objetivos ni resultados de auditorías reales.
- Documenta las limitaciones y el riesgo de falsos positivos. No presentes un indicio como vulnerabilidad confirmada si la herramienta no lo valida.

## Pull requests

Mantén los cambios enfocados. Explica el problema, la decisión de diseño, las pruebas realizadas y cualquier impacto en compatibilidad. Incluye capturas solo cuando demuestren un cambio real en la interfaz o los informes.
