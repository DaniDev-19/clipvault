# ClipVault Local

Este repositorio contiene la aplicación de escritorio ClipVault Local, construida con Tauri v2, Rust y React. Los proyectos de aprendizaje CLI y CRUD se trasladaron a [DaniDev-19/backend-practicas-rust](https://github.com/DaniDev-19/backend-practicas-rust).

Consulta la [documentación completa de ClipVault](clipvault-local/README.md) para arquitectura, desarrollo, compilación y releases.

## ClipVault Local

Aplicación de escritorio para crear, buscar, fijar, duplicar y copiar snippets, e inspeccionar la red local con auditoría defensiva (hallazgos y recomendaciones, túneles y accesos remotos) y exportaciones del mapa/informe a PNG, JPEG, PDF y Excel. Los informes guardados como snippet se abren en un visor ampliado. Usa Tauri v2 con React/TypeScript. Los datos son locales en SQLite dentro del directorio de datos de la aplicación. Al migrar desde versiones anteriores, importa el JSON existente sin eliminarlo.

### Desarrollo

```bash
cd clipvault-local
npm ci
npm run tauri dev
```

No abras el URL de Vite directamente en el navegador para probar comandos nativos: el IPC, el portapapeles y otras APIs requieren que la aplicación se ejecute dentro de Tauri.

### Compilar en Linux

En Debian/Ubuntu, instala los requisitos de Tauri:

```bash
sudo apt update
sudo apt install \
  libwebkit2gtk-4.1-dev \
  build-essential \
  curl \
  wget \
  file \
  libxdo-dev \
  libssl-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev
```

Desde `clipvault-local`:

```bash
npm ci
TAURI_SIGNING_PRIVATE_KEY="$HOME/.tauri/clipvault-local-v2.key" npm run tauri build
```

Los instaladores se generan en `clipvault-local/src-tauri/target/release/bundle/`. Según la plataforma Linux, Tauri puede generar `.deb`, `.rpm`, AppImage y otros formatos.

La release `v0.4.0` está publicada en [GitHub Releases](https://github.com/DaniDev-19/Rust-Project/releases/latest). Los artefactos actuales son para **Linux x86_64**. En Debian/Ubuntu se puede instalar el `.deb` con:

```bash
sudo apt install ./src-tauri/target/release/bundle/deb/clipvault-local_0.4.0_amd64.deb
```

AppImage es portable. La actualización automática de ClipVault actualmente está disponible solo para AppImage Linux; `.deb` y `.rpm` se actualizan instalando un paquete nuevo. La clave se rotó en `v0.2.0`: instalaciones anteriores a esa versión deben instalar manualmente una versión firmada con la clave actual antes de usar el actualizador.

### Crear instalador de Windows

La forma recomendada es compilar el instalador en Windows (es obligatorio para generar MSI); también se puede automatizar con CI de GitHub Actions. NSIS permite compilación cruzada desde Linux/macOS, pero requiere configuración adicional y es menos directa. Requisitos para compilar en Windows:

- Node.js LTS y npm.
- Rust para la toolchain MSVC.
- Visual Studio Build Tools con la carga **Desktop development with C++**.
- Runtime de Microsoft Edge WebView2.

En PowerShell, desde la carpeta `clipvault-local`:

```powershell
npm ci
$env:TAURI_SIGNING_PRIVATE_KEY = "$env:USERPROFILE\.tauri\clipvault-local-v2.key"
npm run tauri build
Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY
```

Configura la variable con la misma clave privada, transferida al equipo Windows de forma segura (nunca mediante GitHub o el repositorio). Tauri pedirá su contraseña al firmar los artefactos.

Los resultados aparecen bajo:

```text
src-tauri\target\release\bundle\msi\
src-tauri\target\release\bundle\nsis\
```

Busca los archivos `.msi` o `*-setup.exe` y pruébalos en Windows. Si la creación de MSI falla con un error de `light.exe`, habilita la característica opcional **VBScript** de Windows. Para una distribución pública, firma digitalmente los instaladores para reducir las advertencias de SmartScreen.

El updater configurado en el proyecto todavía publica únicamente el manifiesto `linux-x86_64`; el instalador Windows funciona como instalador, pero no tiene aún un canal de actualización automática publicado.

### Estado de Android y APK

**ClipVault aún no está listo para generar un APK funcional.** El código actual inicializa la bandeja de sistema y usa `arboard`, integraciones de escritorio que no están implementadas para Android. El hecho de que Tauri permita crear proyectos Android no hace que estas APIs de escritorio funcionen en móvil.

Antes de generar APK hay que adaptar esas responsabilidades por plataforma: excluir el tray de Android, implementar acceso al portapapeles móvil (por ejemplo con el plugin de Tauri) y probar el ciclo de vida y permisos en Android. No ejecutes `android init/build` esperando un APK utilizable hasta hacer esa adaptación.

Cuando la versión móvil esté adaptada, los pasos generales de Tauri son:

1. Instalar Android Studio, Java (JDK), Android SDK, Platform Tools, Build Tools y NDK.
2. Configurar `JAVA_HOME`, `ANDROID_HOME` y `NDK_HOME`.
3. Instalar los targets Rust de Android:

   ```bash
   rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
   ```

4. Desde `clipvault-local`, inicializar Android una vez y construir:

   ```bash
   npm ci
   npm run tauri android init
   npm run tauri android build -- --apk
   ```

   Para una Android App Bundle de publicación:

   ```bash
   npm run tauri android build -- --aab
   ```

Los artefactos quedan bajo `src-tauri/gen/android/app/build/outputs/`. Para distribuir fuera de desarrollo, configura firma Android con una keystore propia y guarda la clave privada de forma segura.

## Publicar una release de ClipVault

Cada versión de ClipVault debe usar el mismo número SemVer en `clipvault-local/package.json`, `clipvault-local/src-tauri/Cargo.toml` y `clipvault-local/src-tauri/tauri.conf.json`. Sube el código fuente y crea un tag como `v0.5.0`.

Para compilar una AppImage de actualización firmada en Linux x86_64, se necesita la clave privada de Tauri guardada fuera del repositorio:

```bash
cd clipvault-local
TAURI_SIGNING_PRIVATE_KEY="$HOME/.tauri/clipvault-local-v2.key" npm run tauri build
npm run release:manifest -- "Resumen de cambios"
```

Adjunta a la release el AppImage, su `.sig`, `clipvault-update.json` y los instaladores manuales que quieras distribuir. El endpoint de actualización usa la última release publicada. Nunca subas la clave privada al repositorio ni a los assets de GitHub.

## Estado de publicación y compatibilidad

- La release `v0.4.0` es pública y se puede descargar desde GitHub.
- Los paquetes publicados son para Linux x86_64; no son instaladores Windows ni APK.
- El `.deb` requiere una distribución Debian/Ubuntu compatible con las dependencias del paquete.
- AppImage requiere una arquitectura compatible y librerías del sistema compatibles con el entorno Linux.
- El botón de actualización automática solo aplica al AppImage Linux y requiere publicar futuras versiones correctamente firmadas.
- El instalador Windows debe compilarse en Windows; el APK requiere terminar primero la adaptación móvil descrita arriba.

## Licencia

No se ha definido una licencia en este repositorio. Añade un archivo `LICENSE` antes de conceder permisos de redistribución o reutilización a terceros.
