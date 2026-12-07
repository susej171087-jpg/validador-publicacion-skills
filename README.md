# Validador de publicación de skills

Herramienta de línea de comandos, escrita sin dependencias externas, para revisar un manifiesto JSON antes de publicar un catálogo de skills o conectores.

Su objetivo es detectar referencias que normalmente no deben pasar a un repositorio público: rutas privadas, nombres reservados y posibles secretos en valores de configuración.

## Alcance

- Analiza objetos y arreglos JSON de forma recursiva.
- Señala claves y valores que coinciden con reglas de riesgo configurables.
- Emite un informe JSON reproducible.
- No carga archivos a Internet, no modifica el manifiesto y no sustituye una revisión legal o de licencias.

## Uso

Requiere Python 3.10 o posterior.

```bash
python -m validador_publicacion_skills archivo.json
python -m validador_publicacion_skills archivo.json --policy policy.example.json --fail-on-findings
```

La segunda orden termina con código `2` cuando existen hallazgos.

## Política

La política predeterminada detecta expresiones comunes de secreto y de contenido privado. Para añadir reglas propias, usa un JSON con esta estructura:

```json
{
  "forbidden_key_patterns": ["mi_clave_privada"],
  "forbidden_value_patterns": ["nombre-de-proyecto-interno"]
}
```

Los patrones se interpretan como expresiones regulares sin distinguir mayúsculas/minúsculas.

## Seguridad y licencia

Este proyecto contiene únicamente código y documentación originales para validación local. No incluye catálogos privados, credenciales, paquetes de terceros ni instrucciones internas. Se distribuye bajo la licencia MIT; consulta [LICENSE](LICENSE).

## Estado

Versión inicial `0.1.0`. Se agradecen reportes de falsos positivos, nuevas reglas y pruebas.
