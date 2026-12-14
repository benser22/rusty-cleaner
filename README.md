<div align="center">

# 🧹 rusty-cleaner

**Limpia restos de aplicaciones y recupera rendimiento en Windows — con la seguridad que esperas de una herramienta seria y el encanto de lo retro.**

[![Release](https://img.shields.io/badge/release-2.0.0-blue)](../../releases)
[![License](https://img.shields.io/badge/licencia-MIT-green)](LICENSE)
[![Rust](https://img.shields.io/badge/hecho%20con-Rust-orange)](https://www.rust-lang.org)

</div>

---

## ¿Para quién es?

¿Desinstalaste una app hace meses y sus carpetas siguen ocupando GB en tu disco?
¿Caches gigantes que se regeneran solas? `Rusty-Cleaner` las encuentra, te
muestra exactamente qué es cada cosa, y **solo actúa sobre lo que tú apruebas,
y siempre a la Papelera**.

También encuentra los archivos grandes y viejos, los duplicados y las apps que
tienes instaladas, y te explica qué consume memoria y CPU sin tocar nada.

> 🔒 **Primero informar, después decidir.** Por defecto la app no toca nada.
> No hay borrado permanente. Cada limpieza queda registrada en un informe.

## Descarga

| Opción | Cómo |
|---|---|
| **Portable** (recomendado) | Descarga `rusty-cleaner.exe` desde [Releases](../../releases) y ejecútalo donde quieras |
| **Con Rust** | `cargo install rusty-cleaner` |

> Windows 10/11 (64 bits). No requiere administrador: el modo administrador es
> de solo lectura y sirve para mirar, no para tocar más.

## Interfaz

Ventana directa, sin menús enrevesados, con cinco pestañas:

- **Escáner**: temporales, caches de navegador, caches de desarrollo, caches de
  apps y restos de apps (Cursor, Kiro, Windsurf, Discord, Slack, Notion,
  Postman, Claude, Ollama, JetBrains, Docker…). Ves tamaño, tipo y fecha de cada
  resto, con la explicación de por qué aparece. Limpieza asistida a la Papelera
  tras confirmar, e informe HTML exportable.
- **Análisis**: archivos grandes y viejos, y duplicados exactos por contenido.
  Solo lee; lo que marques va a la Papelera con su confirmación.
- **Rendimiento**: memoria, presión, CPU y mayores consumidores, en vivo. Desde
  aquí puedes aplicar modo eficiencia o prioridad baja a un proceso, cerrar una
  app con cierre amable, o detener WSL2 y Docker. Nada se aplica sin confirmar.
- **Apps**: inventario de aplicaciones instaladas, versión, ruta y si están en
  uso. Solo lectura.
- **Whitelist**: marca carpetas para que nunca se sugieran.

Al salir con una sesión de alivio activa, la app **avisa y lista qué queda
aplicado** antes de cerrar; solo el plan de energía vuelve a su estado anterior.

## Consola

Todo lo de la interfaz tiene su versión para scripting. Los escaneos no
modifican nada: primero se muestra el plan y solo se ejecuta con `--yes`.

```powershell
rusty-cleaner scan --category temp --category browser-cache
rusty-cleaner scan --format json --output informe.json
rusty-cleaner clean --from informe.json

rusty-cleaner apps
rusty-cleaner resources status
rusty-cleaner resources advise
rusty-cleaner resources session preview work
rusty-cleaner resources stop docker --yes
```

`rusty-cleaner --help` y `rusty-cleaner resources --help` muestran el resto:
sesiones, historial, cierre de apps, plan de energía y forzado como paso aparte.

## Seguridad, en detalle

- `scan` y todo lo de `resources` sin `--yes` es **solo lectura**.
- La limpieza **solo acepta rutas dentro de tu perfil de usuario**; el sistema y
  otros usuarios quedan fuera de alcance por diseño.
- Nunca se siguen enlaces simbólicos.
- Los informes antiguos o manipulados se revalidan elemento a elemento antes de
  mover nada.
- Cada limpieza genera un registro JSON auditable.
- Los ajustes de proceso y de energía son **reversibles**: se guarda el estado
  anterior en un manifiesto y se restaura por identidad (PID, hora de inicio y
  ejecutable), sin pisar un cambio hecho por fuera.
- El cierre de apps es amable primero; forzar es un paso separado y con su
  propia confirmación.
- Con `--admin`, la app es de solo lectura: no se piden permisos para actuar.
- Nada sale del equipo: sin red, sin telemetría y sin cuentas.

## Novedades 2.0.0

- **Rendimiento**: estado en vivo, mayores consumidores, recomendaciones y
  historial de sesiones.
- **Sesiones de alivio**: presets Ligero, Trabajo y Juego, siempre como
  previsualización; aplicar exige confirmación y todo queda en un manifiesto.
- **Aviso al salir**: cierra con una sesión activa y te dice qué queda y qué
  vuelve atrás.
- **Análisis de disco**: archivos grandes y viejos, y duplicados exactos.
- **Inventario de apps** y modo administrador de solo lectura.

## Compilar desde el código

```powershell
git clone https://github.com/tuusuario/rusty-cleaner
cd rusty-cleaner
cargo run          # abre la interfaz
cargo test         # pruebas
cargo build --release
```

## Licencia

[MIT](LICENSE)
