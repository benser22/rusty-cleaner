<div align="center">

# 🧹 rusty-cleaner

**Detecta y limpia restos de aplicaciones en Windows — con la seguridad que esperas de una herramienta seria y el encanto de un Windows 98.**

[![Release](https://img.shields.io/badge/release-descargar-blue)](../../releases)
[![License](https://img.shields.io/badge/licencia-MIT-green)](LICENSE)
[![Rust](https://img.shields.io/badge/hecho%20con-Rust-orange)](https://www.rust-lang.org)

</div>

---

## ¿Para quién es?

¿Desinstalaste una app hace meses y sus carpetas siguen ocupando GB en tu disco?
¿Descargas olvidadas, archivos gigantes que ni recuerdas? `rusty-cleaner` las
encuentra, te muestra exactamente qué es cada cosa, y **solo borra lo que tú
apruebas, y siempre a la Papelera**.

> 🔒 **Primero informar, después decidir.** Por defecto la app no toca nada.
> No hay borrado permanente. Cada limpieza queda registrada en un informe.

## Descarga

| Opción | Cómo |
|---|---|
| **Portable** (recomendado) | Descarga `rusty-cleaner.exe` desde [Releases](../../releases) y ejecútalo donde quieras |
| **Con Rust** | `cargo install rusty-cleaner` |

> Windows 10/11 (64 bits). No requiere administrador.

## Interfaz

Ventana directa, sin menús enrevesados:

- **Escanea** las ubicaciones conocidas de tus apps (Cursor, Kiro, Windsurf, Discord, Slack, Notion, Postman, Claude, Ollama, JetBrains, Docker).
- Ve tamaño, tipo y fecha de cada resto, con explicación de por qué aparece.
- **Limpieza asistida**: eliges los elementos, confirmas, y van a la Papelera.
- **Informe HTML** exportable con un clic.
- **Whitelist**: marca carpetas para que nunca se sugieran.
- Modo consola completo para quien prefiera scripting:

```powershell
rusty-cleaner scan --app kiro --format json --output informe.json
rusty-cleaner find --path C:\Users\tu\Downloads --min-size 500MB
rusty-cleaner clean --from informe.json
```

## Seguridad, en detalle

- `scan` y `find` son **solo lectura**.
- La limpieza **solo acepta rutas dentro de tu perfil de usuario**; el sistema y
  otros usuarios quedan fuera de alcance por diseño.
- Nunca se siguen enlaces simbólicos.
- Los informes antiguos o manipulados se revalidan elemento a elemento antes de
  mover nada.
- Cada limpieza genera un registro JSON auditable.

## Compilar desde el código

```powershell
git clone https://github.com/tuusuario/rusty-cleaner
cd rusty-cleaner
cargo run          # abre la interfaz
cargo test         # pruebas
cargo build --release
```

## Hoja de ruta

- [x] Motor de reglas y escaneo de solo lectura
- [x] Limpieza reversible a la Papelera con confirmación
- [x] Interfaz gráfica estilo Windows 98
- [x] Whitelist persistente
- [ ] Distribución vía winget

## Licencia

[MIT](LICENSE)
