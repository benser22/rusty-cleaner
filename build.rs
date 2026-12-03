//! Windows-only resource embedding: the exe icon and its version
//! info. No-op on other targets, where the file has no PE resources.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .set("FileDescription", "Rusty-Cleaner")
            .set("ProductName", "Rusty-Cleaner")
            .set("FileVersion", &version)
            .set("ProductVersion", &version)
            .compile()
            .expect("no se pudo compilar el recurso del icono de Windows");
    }
}
