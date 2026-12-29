# ClipVault Local

Aplicación de escritorio para guardar, buscar, fijar, duplicar y copiar snippets locales, e inspeccionar la red local desde la que trabajas con auditoría defensiva, exportaciones e informes guardados como snippet. Construida con Tauri v2, Rust, React 19, TypeScript, Tailwind CSS 4 y SQLite.

Los datos se guardan en una base SQLite dentro de `app_data_dir`, sin servidor HTTP ni base de datos externa.

Versión actual: `0.4.0`.

## Funcionalidades

### Snippets

- CRUD completo de snippets.
- Búsqueda por título, contenido y etiqueta.
- Fijado de snippets frecuentes.
- Copiado al portapapeles mediante un comando Rust.
- Bandeja del sistema con acceso rápido a elementos fijados.
- Notificación nativa después de copiar.
- Comprobación e instalación firmada de actualizaciones desde la interfaz (AppImage Linux).
- Persistencia SQLite local con transacciones, journal WAL e índice para los snippets.
- Migración automática de una sola vez desde el antiguo archivo JSON, conservándolo como respaldo.
- Empaquetado nativo mediante Tauri.

### Inventario de red local

- Detección de la interfaz IPv4 activa, subred, IP local y puerta de enlace por defecto.
- Descubrimiento de equipos de la subred local mediante TCP connect estándar y lectura de la tabla ARP del sistema.
- Identificación de fabricante por OUI (tabla local), nombre por DNS inverso, NetBIOS y nombre del equipo local.
- Escaneo TCP de puertos por perfiles (rápido, común o personalizado) con detección básica de banners.
- Listado opcional de recursos compartidos SMB anónimos visibles (`smbclient -L -N -g`), solo nombres y comentarios, sin acceder al contenido ni a recursos administrativos.
- Listado opcional de redes Wi-Fi cercanas en Linux mediante NetworkManager (`nmcli`), sin captura ni inyección de tráfico.
- Diagrama interactivo de topología desde Internet hasta la puerta de enlace, los dispositivos y sus servicios abiertos, con distinción entre relaciones observadas e inferidas.
- Auditoría defensiva por dispositivo y por escaneo: mapa de riesgos por puertos/servicios/banners, recursos SMB anónimos, cabeceras HTTP en puertos HTTP planos, Wi-Fi conectada y detección de túneles locales (interfaces y procesos) en Linux.
- Hallazgos con severidad, evidencia y recomendación; URLs de administración web detectadas (incluida prueba TCP de puertos web habituales del gateway si el escaneo no los encontró).
- Acciones seguras al seleccionar un dispositivo: copiar IP, abrir URLs de administración en el navegador del sistema, probar `http`/`https` en el gateway y re-auditar el equipo bajo demanda.
- Indicadores de túneles y accesos remotos: locales observados en este equipo e inferidos por puertos observados (SSH, RDP, VNC, OpenVPN, PPTP, L2TP, proxies), con aviso explícito de que lo remoto es inferido y no hay explotación.
- Exportaciones del resultado o de un informe guardado: mapa a PNG y JPEG, informe completo a PDF (resumen, mapa, dispositivos, servicios, hallazgos, túneles, SMB y Wi-Fi), datos a Excel (`.xlsx` con hojas Resumen, Dispositivos, Servicios, Hallazgos, Túneles, Recursos SMB y WiFi) y JSON. Se guardan mediante el diálogo nativo del sistema.
- Historial persistente de escaneos en SQLite con detalle por equipo e informe Markdown guardado como snippet (etiqueta `red`) junto a una instantánea del escaneo. En Snippets, el icono de informe abre un visor ampliado con pestañas Mapa/Dispositivos/Hallazgos/Wi-Fi y barra de exportaciones.
- Cancelación de escaneos con conservación de resultados parciales.
- Interfaz en español con aviso explícito del alcance del escaneo.

## Stack

**Frontend:** React 19, TypeScript, Vite, Tailwind CSS 4, `@xyflow/react` y `@dagrejs/dagre` para el diagrama de topología; `jspdf` y `jspdf-autotable` para el PDF; `@tauri-apps/plugin-dialog` y `@tauri-apps/plugin-opener` para el diálogo nativo de guardado y la apertura de URLs.

**Backend:** Tauri v2 y Rust. El módulo de red usa `tokio` para tareas asíncronas y timeouts, `if-addrs` para enumerar interfaces, `dns-lookup` para resolución inversa local, `rust_xlsxwriter` para Excel y `base64` para recibir exportaciones serializadas desde el frontend.

**Actualizaciones:** `tauri-plugin-updater` valida artefactos con minisign; `tauri-plugin-process` reinicia la aplicación después de instalar.

El icono de marca está dibujado en `public/clipvault.svg`. Se usa como favicon de la interfaz y es la fuente para generar los PNG, ICO e ICNS que Tauri integra en la ventana, la bandeja y los instaladores.

**Crates principales:** `serde`, `serde_json`, `rusqlite` con SQLite integrado, `uuid`, `arboard`, `tauri-plugin-notification`, `tauri-plugin-dialog`, `rust_xlsxwriter`, `base64`, `tokio`, `if-addrs` y `dns-lookup`.

## Arquitectura

```text
src/
├── api/
│   ├── network.ts        # Llamadas invoke del módulo de red
│   └── snippets.ts       # Llamadas invoke de snippets
├── components/
│   ├── Modal.tsx              # Modal con ancho normal o amplio
│   ├── NetworkExportBar.tsx   # Botones de exportación PNG/JPEG/PDF/XLSX/JSON
│   ├── NetworkHostDetail.tsx  # Detalle, acciones, hallazgos y túneles del equipo
│   ├── NetworkScanResult.tsx  # Resultado compartido con pestañas y exportaciones
│   ├── NetworkTopology.tsx    # Diagrama React Flow + dagre
│   ├── SnippetCard.tsx        # Tarjeta de snippet e icono de informe de red
│   ├── SnippetEditor.tsx
│   └── UpdateControl.tsx
├── hooks/
│   ├── useNetwork.ts     # Estado de red, progreso, re-auditoría y eventos Tauri
│   ├── useSnippets.ts    # Estado React y operaciones de snippets
│   └── useUpdater.ts     # Comprobación, descarga e instalación segura
├── lib/
│   ├── networkExports.ts # Guardado con diálogo nativo (PNG/JPEG/PDF/XLSX/JSON)
│   ├── networkMapSvg.ts  # Mapa SVG propio y rasterizado a PNG/JPEG con canvas
│   ├── networkPdf.ts     # Informe PDF con jsPDF + autotable
│   ├── networkReport.ts  # Etiquetas, formato, métricas y informe Markdown
│   └── topologyLayout.ts # Layout dagre compartido por React Flow y el SVG
├── types/
│   ├── network.ts
│   └── snippet.ts
├── views/
│   ├── NetworkView.tsx   # Formulario, progreso, historial y resultado de red
│   └── SnippetsView.tsx  # Listado, edición y visor modal de informes de red
├── App.tsx               # Navegación entre Snippets y Red
└── App.css

src-tauri/src/
├── commands.rs           # Frontera IPC de snippets
├── lib.rs                # Plugins, estado y arranque
├── main.rs               # Entrada nativa
├── models.rs             # Modelo y validación de snippets
├── network/
│   ├── mod.rs
│   ├── models.rs         # Modelos serde del módulo de red
│   ├── netinfo.rs        # Interfaces, subred, ruta por defecto y ARP
│   ├── discovery.rs      # Sondeo TCP, DNS inverso, NetBIOS y clasificación
│   ├── vendor.rs         # Tabla OUI estática
│   ├── ports.rs          # Puertos, banners, SMB anónimo y smbclient
│   ├── wifi.rs           # Listado Wi-Fi con nmcli
│   ├── audit.rs          # Auditoría defensiva: hallazgos, URLs y túneles
│   ├── exports.rs        # Generación de libros Excel con rust_xlsxwriter
│   ├── topology.rs       # Construcción del grafo de topología
│   ├── scan.rs           # Orquestación asíncrona del escaneo
│   ├── storage.rs        # Persistencia SQLite del historial e informes de red
│   └── commands.rs       # Frontera IPC de red, exportaciones e informes
├── state.rs              # Conexión SQLite compartida y escaneos activos
├── storage.rs            # SQLite y migración inicial desde JSON
├── tray.rs               # Bandeja del sistema
└── updater.rs            # Detecta si corre como AppImage

src-tauri/capabilities/
└── default.json
```

Cada responsabilidad está separada: React no accede directamente al sistema de archivos ni ejecuta comandos del sistema; Rust no contiene componentes visuales. El escaneo y la topología se calculan en el backend y el frontend solo presenta los resultados.

## Flujo de datos

Ejemplo al crear un snippet:

1. `SnippetEditor` valida y construye un `SnippetInput`.
2. `useSnippets` llama al módulo `snippetsApi`.
3. `snippets.ts` ejecuta `invoke("create_snippet", { input })`.
4. Tauri deserializa el argumento Rust.
5. `SnippetInput::validate` aplica los límites.
6. `commands.rs` genera el UUID y coordina la operación con SQLite.
7. `storage.rs` persiste el snippet en SQLite.
8. `tray.rs` reconstruye el menú con los elementos fijados.
9. React recibe el resultado y actualiza la interfaz.

Ejemplo al lanzar un escaneo de red:

1. `NetworkView` valida el perfil de puertos y construye un `ScanRequest`.
2. `useNetwork` se suscribe al evento `network-scan-progress` y llama a `networkApi.start`.
3. `network/commands.rs` comprueba que no haya otro escaneo activo, registra un indicador de cancelación en `AppState` y ejecuta `scan::run_scan`.
4. `scan.rs` detecta la interfaz privada, descubre equipos (TCP connect y ARP), identifica nombres y fabricantes, escanea puertos y, si se solicita, consulta recursos SMB visibles y redes Wi-Fi. Emite progreso y comprueba la cancelación entre fases y tareas.
5. `topology::build` genera el grafo de nodos y aristas a partir de lo observado.
6. `audit::enrich_scan` añade la auditoría defensiva: riesgos por puerto/servicio/banner, recursos SMB anónimos, cabeceras HTTP en puertos planos, URLs de administración (con sondeo TCP de puertos web del gateway si hace falta), túneles locales en Linux e indicadores remotos inferidos por puerto.
7. `network/storage.rs` guarda el escaneo, sus equipos y la auditoría en una transacción SQLite.
8. React recibe el `NetworkScan`, dibuja el diagrama y actualiza el historial. Al cargar un escaneo del historial, la topología se recalcula desde los datos persistidos.

Ejemplo al guardar un informe como snippet:

1. `NetworkView` construye el informe Markdown con `buildNetworkReport` y llama a `networkApi.createReportSnippet`.
2. `network/commands.rs` valida el snippet, recupera el escaneo guardado y, en una sola transacción, crea el snippet y su instantánea en `network_report_snippets`.
3. `SnippetsView` consulta `list_network_report_snippet_ids` y muestra el icono de informe en la tarjeta.
4. Al pulsar el icono, `get_network_report_snippet` devuelve la instantánea y el modal amplio reutiliza `NetworkScanResult` para revisar pestañas y exportar.

Ejemplo al exportar el mapa a PNG:

1. `NetworkExportBar` abre el diálogo nativo de guardado (`@tauri-apps/plugin-dialog`).
2. `networkMapSvg.ts` construye un SVG propio con el layout de dagre y lo rasteriza en canvas mediante una data URL, sin captura DOM.
3. `networkApi.saveExport` envía el base64 al comando Rust, que valida la extensión y escribe el archivo.
4. Para Excel, `export_network_scan_xlsx` genera el libro con `rust_xlsxwriter` en el backend; para PDF, `jspdf` + `jspdf-autotable` construyen el documento en el frontend.

## Modelo

```typescript
type Snippet = {
  id: string;
  title: string;
  content: string;
  tag: string | null;
  pinned: boolean;
  createdAt: number;
};
```

El backend usa `i64` para las marcas de tiempo. Serde convierte los nombres al formato camelCase usado por TypeScript.

Los modelos del módulo de red están en `src/types/network.ts` y `src-tauri/src/network/models.rs`: solicitud de escaneo, hosts, servicios, recursos compartidos, redes Wi-Fi, topología, auditoría (`SecurityFinding`, `TunnelIndicator`, `HostAudit` y `ScanAudit`), progreso y resumen del historial. Cada host guarda `audit` con `checkedAt`, `adminUrls`, `findings` y `tunnels`; el escaneo guarda `audit` con `checkedAt` y hallazgos globales (por ejemplo, Wi-Fi conectada sin cifrado). Los campos nuevos usan `#[serde(default)]` para leer registros anteriores sin auditoría.

## Persistencia y migración

La base se llama `clipvault.sqlite3` y se encuentra dentro de `app_data_dir` (en Linux, normalmente `~/.local/share/com.jp.clipvault-local/clipvault.sqlite3`). La tabla `snippets` guarda identificador, título, contenido, etiqueta, estado fijado y fecha de creación. SQLite garantiza escrituras atómicas; WAL permite lecturas y escrituras locales eficientes. La conexión se comparte entre comandos mediante un `Mutex`, ya que `rusqlite::Connection` requiere sincronización para su uso compartido.

El módulo de red añade las tablas `network_scans`, `network_hosts`, `network_services`, `network_shares`, `network_wifi_networks` y `network_report_snippets`, con claves foráneas en cascada para que eliminar un escaneo o un snippet borre sus datos asociados. `network_scans.audit_json` y `network_hosts.audit_json` guardan la auditoría; en bases creadas por versiones anteriores, el módulo añade ambas columnas con `PRAGMA table_info` y `ALTER TABLE` al inicializar. La topología no se persiste en las tablas del historial: se recalcula al cargar un escaneo para mantener una única fuente de verdad. La instantánea de un informe guardado como snippet (`network_report_snippets.snapshot_json`, con FK a `snippets` y borrado en cascada) sí conserva el escaneo completo con topología y auditoría, de modo que el visor sigue funcionando aunque el escaneo original se elimine del historial. Al duplicar un snippet, su instantánea se copia al nuevo snippet.

Al primer inicio con la versión SQLite:

1. ClipVault busca el archivo anterior `clipvault-snippets.json` en el mismo directorio de datos.
2. Si existe, valida el JSON e importa sus snippets dentro de una transacción SQLite.
3. Registra que la importación se completó y no vuelve a importar en los siguientes inicios.
4. Mantiene el JSON original intacto como respaldo; no lo borra.

Si el JSON antiguo está dañado, la aplicación informa el error y conserva el archivo sin cambios para evitar perder datos. Para volver a JSON no se debe borrar el archivo SQLite accidentalmente: exportar/migrar datos deberá hacerse de forma explícita.

## Inventario de red local

Fases del escaneo:

1. **Preparación:** detecta la interfaz IPv4 principal, su subred y la puerta de enlace por defecto. Rechaza el escaneo si la IP local no pertenece a un rango privado permitido.
2. **Descubrimiento:** sondea las direcciones de la subred propia con conexiones TCP a puertos habituales y complementa con la tabla ARP del sistema.
3. **Identificación:** resuelve nombres con DNS inverso, consulta NetBIOS (UDP/137) y asigna fabricante según la MAC.
4. **Puertos y banners:** escanea los puertos TCP del perfil elegido y recoge banners básicos de los servicios abiertos.
5. **Recursos compartidos (opcional):** solo en equipos con SMB visible, consulta nombres de recursos públicos mediante `smbclient`.
6. **Wi-Fi (opcional):** lista redes cercanas con `nmcli` en Linux.
7. **Auditoría defensiva:** evalúa exposición de puertos/servicios/banners, recursos SMB anónimos, cabeceras HTTP de servicios web planos, URLs de administración (incluido sondeo TCP de puertos web habituales del gateway si no se observaron), túneles locales en Linux e indicadores remotos inferidos por puertos. Calcula hallazgos con severidad, evidencia y recomendación.
8. **Cierre:** clasifica cada equipo, construye la topología y persiste el resultado. Si se cancela, guarda lo obtenido hasta ese momento con estado `cancelled`.

La topología representa:

- `internet → gateway`: relación WAN inferida a partir de la puerta de enlace detectada.
- `gateway → equipo`: relación LAN inferida por pertenecer a la misma subred y por evidencia de ARP o respuesta TCP.
- `equipo → servicio`: relación observada porque el puerto TCP respondió abierto.

Las aristas indican su confianza (`observed` o `inferred`) y su evidencia, de modo que la interfaz no presenta suposiciones como hechos.

## Seguridad y validación

### Snippets

- Título: obligatorio y máximo 100 caracteres.
- Contenido: obligatorio y máximo 50.000 caracteres.
- Etiqueta: opcional y máximo 30 caracteres.
- Espacios externos eliminados antes de guardar.
- Identificadores generados con UUID v4.
- La copia al portapapeles del sistema se ejecuta en Rust y devuelve errores al frontend.
- Conexión SQLite protegida por `Mutex`.
- La base de datos local no está cifrada; protege el equipo y la cuenta del sistema operativo como lo harías con cualquier archivo local sensible.
- CSP restringida para recursos locales.
- Permisos Tauri declarados explícitamente en `src-tauri/capabilities/default.json`.
- Sin servidor HTTP local ni rutas quemadas al sistema.

### Escaneo de red

El módulo está diseñado para inspeccionar **tu propia red local** o una red sobre la que tengas autorización expresa:

- Solo se permiten direcciones IPv4 privadas: RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`) y link-local (`169.254/16`). Si la interfaz principal no es privada, el escaneo se rechaza.
- El descubrimiento usa TCP connect estándar (incluye respuestas `ConnectionRefused` como señal de host vivo) y la tabla ARP del sistema. No se usan sockets crudos, ICMP crudo ni captura de paquetes.
- El escaneo es activo y visible para los equipos sondeados. No implementa evasión, ofuscación, falsificación de origen, manipulación de tiempos, fuerza bruta ni explotación de vulnerabilidades.
- Redes más grandes que `/22` se recortan a un máximo de direcciones cercanas (hasta `/24` en la práctica) y el escaneo se limita a 1024 objetivos con timeouts y concurrencia acotada. Se muestran avisos cuando se aplica el recorte.
- Recursos compartidos: solo se ejecuta `smbclient -L <ip> -N -g` cuando el usuario lo solicita y el equipo tiene SMB visible. Se listan únicamente nombres y comentarios; se descartan recursos administrativos terminados en `$` y nunca se accede al contenido, no se prueban credenciales ni contraseñas.
- Wi-Fi: en Linux se consulta NetworkManager mediante `nmcli` para listar SSID, señal, frecuencia y seguridad. No se capturan tramas ni se inyecta tráfico. En otros sistemas el listado no está disponible.
- La cancelación es cooperativa: se comprueba entre tareas y fases, y los resultados parciales se guardan de forma explícita como escaneo cancelado.
- Los resultados permanecen en la base local. Exportar JSON o guardar un informe como snippet solo ocurre a petición del usuario.
- Todos los procesos externos (`smbclient`, `nmcli`) se ejecutan con argumentos fijos y timeout, sin interpolación de shell.

### Auditoría defensiva

La auditoría amplía el inventario sin convertirlo en una herramienta de ataque:

- Las comprobaciones son estándar y visibles: mapa estático de riesgos por puerto/servicio/banner, lista de recursos SMB ya obtenida, petición `HEAD` con timeout y límite de tamaño a puertos HTTP planos (sin inspección TLS ni descarga de contenido), lectura de `/sys/class/net` y `/proc` en Linux para detectar interfaces y procesos de túnel locales, y sondeo TCP de puertos web habituales del gateway (`80`, `443`, `8080`, `8443`) solo cuando el escaneo no encontró ninguno.
- No se ejecutan explotaciones, pruebas de credenciales, fuerza bruta, evasión ni recolección de datos de usuario.
- Los indicadores remotos (SSH, RDP, VNC, OpenVPN, PPTP, L2TP, proxies) se infieren únicamente de puertos observados y la interfaz lo indica; los locales provienen de interfaces y procesos del propio equipo.
- La re-auditoría de un equipo (`reaudit_network_host`) solo repite estas comprobaciones para una IP privada ya presente en un escaneo guardado y actualiza `audit_json`.
- Las recomendaciones son orientativas para revisar y endurecer la configuración; la ausencia de hallazgos no garantiza que un equipo sea invulnerable.

### Exportaciones y archivos

- El diálogo nativo de guardado (`dialog:default`) lo gestiona el plugin de Tauri; el usuario elige ruta y nombre.
- `save_network_export` solo acepta extensiones `png`, `jpg`, `jpeg`, `pdf` y `json`, decodifica base64 y limita el tamaño (base64 < 96 MiB, binario < 64 MiB).
- `export_network_scan_xlsx` solo acepta `.xlsx` y genera el libro en Rust con `rust_xlsxwriter`.
- El PDF se compone en el frontend con `jspdf` y `jspdf-autotable`; el mapa se construye como SVG propio (layout dagre) y se rasteriza en canvas con data URL (la CSP permite `data:` en `img-src`), sin captura DOM.
- La instantánea de un informe guardado permanece en SQLite local; exportarla solo ocurre a petición del usuario.

No agregues permisos Tauri que no sean necesarios para una funcionalidad concreta.

## Requisitos

- Node.js 20 o superior.
- npm.
- Rust estable y Cargo.
- Linux: GTK, WebKit y dependencias de Tauri.
- Opcional en Linux:
  - `smbclient` (paquete `smbclient`) para listar recursos compartidos SMB anónimos visibles.
  - NetworkManager (`nmcli`, paquete `network-manager`) para el listado Wi-Fi.

Ubuntu/Debian:

```bash
sudo apt-get update
sudo apt-get install \
  libwebkit2gtk-4.1-dev \
  build-essential \
  curl \
  wget \
  file \
  libxdo-dev \
  libssl-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev

# Opcionales para el módulo de red
sudo apt-get install smbclient network-manager
```

Windows: Visual Studio Build Tools con “Desktop development with C++”.

macOS: Xcode Command Line Tools mediante `xcode-select --install`.

El módulo de red compila en otras plataformas, pero el listado Wi-Fi y la lectura nativa de rutas/ARP están orientados a Linux y usan alternativas básicas o stubs fuera de Linux.

## Instalación

Desde la raíz:

```bash
npm install
```

Cargo descargará las dependencias Rust durante la primera compilación.

## Desarrollo

```bash
npm run tauri dev
```

No abras `http://localhost:1420` directamente en Chrome como sustituto de la aplicación. Vite sirve el frontend, pero el portapapeles, el sistema de archivos, los comandos Rust y el módulo de red solo existen dentro del WebView de Tauri.

El frontend usa Vite en `http://localhost:1420`. React tiene hot reload; Rust recompila al cambiar sus archivos.

Solo frontend:

```bash
npm run build
```

El resultado se genera en `dist/`.

## Comandos IPC

| Comando | Operación |
|---|---|
| `list_snippets` | Lee todos los snippets |
| `copy_snippet` | Copia al portapapeles y devuelve error si falla |
| `create_snippet` | Crea y persiste |
| `update_snippet` | Edita y persiste |
| `duplicate_snippet` | Crea una copia independiente |
| `toggle_pinned` | Activa o desactiva fijado |
| `delete_snippet` | Elimina y persiste |
| `get_local_network_info` | Devuelve interfaces, subred, gateway, estado Wi-Fi y SSID actual |
| `start_network_scan` | Valida, ejecuta y persiste un escaneo; emite `network-scan-progress` |
| `cancel_network_scan` | Marca para cancelar un escaneo activo (por ID o el activo actual) |
| `list_network_scans` | Devuelve resúmenes del historial de escaneos |
| `get_network_scan` | Carga un escaneo con sus equipos, servicios, auditoría y topología recalculada |
| `delete_network_scan` | Elimina un escaneo y sus datos asociados |
| `reaudit_network_host` | Repite la auditoría defensiva de un equipo de un escaneo guardado y persiste el resultado |
| `create_network_report_snippet` | Crea un snippet (etiqueta `red`) y guarda su instantánea del escaneo en una transacción |
| `get_network_report_snippet` | Devuelve la instantánea del escaneo asociada a un snippet |
| `list_network_report_snippet_ids` | Lista los IDs de snippets que tienen informe de red |
| `save_network_export` | Guarda PNG/JPEG/PDF/JSON recibido en base64 tras validar la extensión |
| `export_network_scan_xlsx` | Genera y guarda un libro `.xlsx` con los datos del escaneo |
| `is_appimage` | Informa si la aplicación corre desde un AppImage Linux |

Los resultados exitosos están tipados con Serde. Los errores se devuelven como `Result<T, String>`.

Al copiar, la tarjeta queda en estado “Copiado” brevemente. Si el portapapeles del sistema falla, la interfaz muestra el error en la tarjeta en lugar de indicar un éxito falso.

El escaneo de red emite eventos `network-scan-progress` con fase, mensaje, porcentaje y número de equipos encontrados. El resultado final llega como respuesta del comando `start_network_scan`; si se cancela, se devuelve y persiste el resultado parcial con estado `cancelled`.

## Pruebas

Las pruebas de SQLite y de la migración JSON están en `src-tauri/src/storage.rs`. El módulo de red incluye pruebas unitarias en `netinfo.rs`, `ports.rs`, `wifi.rs`, `discovery.rs`, `vendor.rs`, `audit.rs`, `exports.rs`, `topology.rs`, `storage.rs` y `models.rs`. Las de `audit.rs` cubren riesgos por servicio, cabeceras HTTP, Wi-Fi y accesos remotos; las de `exports.rs` validan la generación del libro Excel; las de `storage.rs` comprueban la auditoría persistida, las instantáneas de informes, la copia al duplicar y el borrado en cascada al eliminar el snippet.

```bash
cd src-tauri
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Validación del frontend:

```bash
npm run build
```

Prueba manual de snippets:

1. Crear varios snippets.
2. Buscar por título, etiqueta y contenido.
3. Fijar y desfijar un elemento.
4. Copiarlo y comprobar el portapapeles.
5. Reiniciar y comprobar persistencia.
6. Usar la bandeja para copiar un elemento fijado.
7. Editar, duplicar y eliminar.

Prueba manual de red local (en una red propia o autorizada):

1. Abrir la pestaña **Red** y comprobar que se muestran interfaz, subred, gateway y estado Wi-Fi.
2. Lanzar un escaneo con perfil **Rápido** sin recursos compartidos ni Wi-Fi; verificar la barra de progreso y el resultado.
3. En el **Mapa**, seleccionar nodos para ver el detalle del equipo. Distinguir aristas continuas (observadas) de discontinuas (inferidas).
4. Revisar **Dispositivos**, **Hallazgos** y, si se activó, la pestaña **Wi-Fi**. En el detalle de un equipo comprobar el botón **Re-auditar**, copiar IP, abrir URLs de administración y, si es gateway sin panel observado, probar `http`/`https`.
5. Exportar el mapa a PNG y JPEG, el informe a PDF, los datos a Excel (`.xlsx`) y JSON mediante el diálogo nativo; abrir los archivos y verificar el contenido (hojas Resumen, Dispositivos, Servicios, Hallazgos, Túneles, Recursos SMB y WiFi).
6. Guardar el informe como snippet y comprobarlo en la pestaña **Snippets** con etiqueta `red`: el icono de informe abre el visor ampliado con pestañas y exportaciones; duplicar el snippet conserva el informe y eliminar el snippet original no rompe la copia.
7. Eliminar el escaneo del historial y abrir de nuevo el informe del snippet para confirmar que la instantánea sigue disponible.
8. Cancelar un escaneo en curso y verificar que aparece como parcial en el historial.
9. Recargar un escaneo del historial y eliminarlo.
10. Activar recursos compartidos (si `smbclient` está instalado y hay SMB visible) y comprobar que solo aparecen nombres/comentarios de recursos públicos.
11. Si faltan `smbclient` o `nmcli`, confirmar que el escaneo continúa y muestra avisos claros.

## Empaquetado

Las actualizaciones automáticas requieren firmar cada artefacto. La clave privada para la release `v0.2.0` se guarda localmente en `~/.tauri/clipvault-local-v2.key`, fuera del repositorio. No la subas a GitHub ni la compartas. Consérvala junto con su contraseña en un lugar seguro: sin esa clave no se podrán firmar futuras actualizaciones.

El botón de actualización funciona solo con la versión AppImage en Linux. Los paquetes `.deb` y `.rpm` se deben actualizar instalando el paquete nuevo manualmente. Debido a la rotación de clave de `v0.2.0`, las instalaciones anteriores deben actualizarse manualmente; las versiones posteriores firmadas con la clave actual podrán usar el botón.

Para compilar una release firmada en Linux x86_64:

```bash
TAURI_SIGNING_PRIVATE_KEY="$HOME/.tauri/clipvault-local-v2.key" npm run tauri build
```

Antes de cada release, incrementa la misma versión SemVer en `package.json`, `src-tauri/Cargo.toml` y `src-tauri/tauri.conf.json`. Después de compilar, crea el manifiesto firmado:

```bash
npm run release:manifest -- "Descripción breve de los cambios"
```

Adjunta a una release GitHub con tag `v<VERSION>`:

- `src-tauri/target/release/bundle/appimage/clipvault-local_<VERSION>_amd64.AppImage`
- El archivo `.AppImage.sig` generado junto al AppImage.
- `src-tauri/target/release/bundle/appimage/clipvault-update.json`

El manifiesto incluye la firma y URL del AppImage. La release debe ser la última release publicada del repositorio porque el endpoint configurado consulta `/releases/latest/`.

Para regenerar los iconos después de editar el SVG:

```bash
npx tauri icon public/clipvault.svg --output src-tauri/icons
```

Los artefactos quedan bajo `src-tauri/target/release/bundle/`.

- Linux: `.deb`, AppImage u otros formatos configurados por Tauri.
- Windows: MSI o EXE.
- macOS: DMG o app bundle.

Después de instalar:

1. Ejecutar la aplicación instalada, no `tauri dev`.
2. Crear snippets y reiniciar.
3. Verificar el portapapeles y las notificaciones.
4. Verificar la bandeja.
5. Comprobar que los datos persisten fuera del modo desarrollo.
6. Abrir la pestaña Red y verificar la detección de interfaz/subred y un escaneo del historial si existe.

## Solución de problemas

**Puerto 1420 ocupado:** detén el proceso anterior o modifica puerto y configuración HMR.

**Falta GLib/WebKit:** instala las dependencias Linux indicadas arriba.

**No aparece la bandeja:** en Linux depende del entorno gráfico e indicador de aplicaciones.

**Datos no encontrados:** busca `clipvault.sqlite3` en `app_data_dir`, no junto al ejecutable. Si actualizaste desde la versión JSON, el archivo `clipvault-snippets.json` debe estar en ese mismo directorio para que se importe.

**Permiso denegado:** revisa `src-tauri/capabilities/default.json` y agrega únicamente el permiso usado.

**El botón dice que no es compatible:** instala y ejecuta la variante AppImage; el botón no actualiza `.deb` ni `.rpm`.

**No se puede comprobar la release:** publica los tres artefactos firmados indicados arriba en la última release del repositorio.

**La pestaña Red no encuentra equipos:** comprueba que la interfaz principal tenga una IP privada y que el aislamiento de clientes (AP/guest Wi-Fi) o el firewall no bloqueen las conexiones entre dispositivos. Revisa los avisos del escaneo y la subred detectada.

**No se listan recursos compartidos:** instala `smbclient` (`sudo apt-get install smbclient`), activa la opción antes de escanear y verifica que el equipo tenga SMB visible con listado anónimo permitido. Si no hay equipos con SMB o el servidor exige autenticación, no se muestran recursos.

**Wi-Fi no disponible:** en Linux requiere NetworkManager (`nmcli`) y una interfaz inalámbrica gestionada por él. En otros sistemas el listado Wi-Fi no está implementado todavía.

**Escaneo cancelado:** los resultados obtenidos hasta cancelar se guardan como parciales; vuelve a lanzarlo si quieres el inventario completo.

**No se puede exportar:** comprueba que la aplicación corre dentro de Tauri (no en un navegador normal), que `dialog:default` está en `src-tauri/capabilities/default.json` y que la ruta elegida tiene permisos de escritura. El diálogo nativo se abre para elegir la ruta; no se usa `<a download>`.

**No aparece el icono de informe en un snippet:** solo los snippets creados con “Guardar como snippet” desde un escaneo del historial tienen instantánea asociada. Si el escaneo original se eliminó del historial, el informe guardado en el snippet sigue funcionando; para volver a generarlo, la instantánea no se modifica automáticamente.

**La auditoría no muestra algunos riesgos:** las comprobaciones son defensivas y no exhaustivas: no se inspecciona TLS, no se autentican servicios, no se explotan vulnerabilidades ni se accede al contenido de recursos compartidos. Los accesos remotos por puerto son inferidos; los túneles locales solo se detectan en Linux a partir de interfaces y procesos visibles para el usuario que ejecuta la aplicación.
