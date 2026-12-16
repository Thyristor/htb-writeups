# Unit42 · Hack The Box (Sherlock, DFIR)

**Dificultad:** Very Easy · **Sistema:** Windows (log de Sysmon) · **Categoría:** Sherlock (análisis forense, contenido retirado)
**Autor:** Javier JIPE · **Fecha:** 5 de diciembre de 2026
**Incidente:** ejecución de un falso presupuesto descargado de Dropbox que instala componentes de control remoto (UltraVNC) y falsea las fechas de sus ficheros

---

## 1. Resumen

Unit42 no es una máquina que se ataca: es la **investigación de un ordenador ya infectado**. Solo se dispone del registro de actividad que graba Sysmon, una herramienta de Microsoft que anota los procesos, ficheros, conexiones y consultas DNS del equipo. A partir de ahí hay que reconstruir qué pasó.

El usuario descargó de Dropbox un fichero llamado `Preventivo24.02.14.exe.exe` ("presupuesto" en italiano, con doble extensión para parecer un documento) y lo ejecutó. En dos segundos el programa comprobó que había internet, se instaló con un paquete MSI propio, dejó en el equipo componentes de UltraVNC (un programa legítimo de control remoto, aquí usado como puerta trasera), cambió las fechas de sus ficheros para que parecieran antiguos y se cerró.

- **Qué encontré:** la cadena completa, desde la descarga hasta el cierre del proceso, en unos 35 segundos.
- **Qué riesgo supone:** un atacante con acceso remoto al equipo de la víctima.
- **Cómo se evita:** no ejecutar ficheros descargados sin comprobar su origen, mostrar las extensiones reales en Windows, restringir la ejecución desde `Downloads` y vigilar la instalación de herramientas de control remoto.

## 2. Datos del ejercicio

| Elemento | Valor |
|---|---|
| Plataforma | Hack The Box · Sherlocks |
| Reto | Unit42 (Very Easy, DFIR) |
| Artefacto | `Microsoft-Windows-Sysmon-Operational.evtx` (1,1 MB) |
| Herramientas | PowerShell (`Get-WinEvent`), Python 3 |
| Tareas | 8 (recuento de eventos, proceso, origen, time stomping, ruta, DNS, IP, fin del proceso) |

## 3. Metodología

1. Convertir el `.evtx` a datos manejables (cada evento con sus campos) sin ejecutar nada del reto.
2. Contar los eventos por ID para saber qué ofrece el log.
3. Identificar el proceso sospechoso con el ID 1 (Process Create) y seguirlo en el resto de eventos.
4. Reconstruir la cronología con DNS (22), red (3), ficheros (11), fechas (2) y fin del proceso (5).
5. Mapear la actividad a MITRE ATT&CK.

## 4. El artefacto

Sysmon registra cada tipo de actividad con un ID de evento. Los que se usan aquí:

| ID | Evento | Uso en este análisis |
|---|---|---|
| 1 | Process Create | Qué se ejecutó, con qué comando y quién lo lanzó |
| 2 | File creation time changed | Detecta el *time stomping* |
| 3 | Network connection | IP y puerto a los que conecta un proceso |
| 5 | Process terminated | Cuándo acaba un proceso |
| 11 | File Create | Qué ficheros se escriben y dónde |
| 22 | DNS query | Qué dominios resuelve un proceso |

Lectura del log en PowerShell, volcado a JSON para analizarlo después con Python:

```powershell
$ev = Get-WinEvent -Path .\Microsoft-Windows-Sysmon-Operational.evtx -Oldest
$rows = foreach ($e in $ev) {
  $x = [xml]$e.ToXml()
  $h = @{ Id = $e.Id; Time = $x.Event.System.TimeCreated.SystemTime }
  foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
  [pscustomobject]$h
}
$rows | Group-Object Id | Sort-Object { [int]$_.Name } | ForEach-Object { "ID $($_.Name): $($_.Count)" }
```

El log contiene, entre otros, **56 eventos de creación de fichero (ID 11)**.

## 5. Enumeración: el proceso sospechoso

Entre los procesos del ID 1 hay ruido normal (`pingsender.exe` es la telemetría de Firefox y varios `msiexec.exe` son hijos del instalador). El que destaca es:

```
03:41:56.538  Image=C:\Users\CyberJunkie\Downloads\Preventivo24.02.14.exe.exe
              ParentImage=C:\Windows\explorer.exe   User=DESKTOP-887GK2L\CyberJunkie
```

Tres rasgos lo delatan: se ejecuta desde `Downloads`, su padre es `explorer.exe` (un doble clic del usuario) y su nombre tiene **doble extensión** (`.exe.exe`).

**Origen.** En el ID 22 (DNS), `firefox.exe` resuelve `*.dl.dropboxusercontent.com` a las 03:41:25 y `d.dropbox.com` a las 03:41:43. En el ID 11, Firefox crea el fichero en `Downloads` a las 03:41:26 y su flujo `:Zone.Identifier` a las 03:41:30 (la marca de "descargado de internet"). La nube desde la que se distribuyó es **Dropbox**.

## 6. Ejecución y actividad del proceso

Todo lo que sigue sucede en menos de tres segundos desde la ejecución:

```
03:41:56.538  ID 1   se ejecuta Preventivo24.02.14.exe.exe
03:41:56.955  ID 22  consulta DNS de www.example.com
03:41:57.159  ID 3   conexión TCP a 93.184.216.34:80
03:41:57.905  ID 1   msiexec /i "...\install\F97891C\main1.msi" (lo lanza el propio malware)
03:41:58.389  ID 2   cambio de fecha de ficheros (time stomping)
03:41:58.795  ID 5   el proceso termina
```

- **Comprobación de internet.** El proceso resuelve `www.example.com`, un dominio de pruebas, y conecta a `93.184.216.34` por el puerto 80. No intercambia datos útiles: es una comprobación de conectividad previa a continuar.
- **Instalación.** El malware extrae `main1.msi` en `AppData\Roaming\Photo and Fax Vn\Photo and vn 1.1.2\install\F97891C\` y llama a `msiexec` para instalarlo. El MSI despliega después los ficheros en `C:\Games\`.

## 7. Persistencia, ficheros y *time stomping*

El ID 11 muestra el malware escribiendo, bajo la carpeta `...\F97891C\WindowsVolume\Games\`, entre otros: `once.cmd`, `on.cmd`, `c.cmd`, `cmmc.cmd`, `cmd.txt`, `taskhost.exe`, `viewer.exe`, `UltraVNC.ini`, `vnchooks.dll` y `UVncVirtualDisplay\`. Los nombres de `UltraVNC.ini`, `vnchooks.dll` y `UVncVirtualDisplay` corresponden a UltraVNC. Luego `msiexec` copia varios a `C:\Games\`.

Justo después, el ID 2 registra que el propio malware **modifica la fecha de creación de al menos 16 ficheros**. Cada evento trae la fecha nueva (`CreationUtcTime`) y la real (`PreviousCreationUtcTime`):

| Fichero | Fecha falsa | Fecha real |
|---|---|---|
| `...\TempFolder\~.pdf` | 2024-01-14 08:10:06 | 2024-02-14 03:41:58 |
| `...\Games\once.cmd` | 2024-01-10 18:12:26 | 2024-02-14 03:41:58 |
| `...\install\F97891C\main1.msi` | 2024-01-14 08:14:23 | 2024-02-14 03:41:57 |

Con las fechas retrasadas un mes, los ficheros no aparecen al ordenar por "creados hace poco" y un análisis cronológico simple los pasa por alto. El `~.pdf` probablemente sea un documento señuelo (no lo he abierto para comprobarlo). `taskhost.exe` fuera de `System32` imita el nombre de un proceso legítimo de Windows.

Fin del proceso (ID 5): `Preventivo24.02.14.exe.exe` termina a las **03:41:58.795**, unos dos segundos tras empezar a instalar, mientras `msiexec` sigue copiando ficheros.

## 8. Cronología (UTC, 14/02/2024)

| Hora | Evento |
|---|---|
| 03:41:25 | Firefox resuelve `dl.dropboxusercontent.com` |
| 03:41:26 | Se crea `Preventivo24.02.14.exe.exe` en `Downloads` |
| 03:41:56 | El usuario lo ejecuta (padre `explorer.exe`) |
| 03:41:56 | Consulta DNS de `www.example.com` |
| 03:41:57 | Conexión a `93.184.216.34:80` |
| 03:41:57 | Se lanza `msiexec /i main1.msi` |
| 03:41:58 | Time stomping de unos 16 ficheros |
| 03:41:58 | `msiexec` crea `C:\Games\once.cmd`, `taskhost.exe`, `viewer.exe`… |
| 03:41:58 | El proceso malicioso termina |

## 9. Impacto y riesgo

| Aspecto | Valoración |
|---|---|
| Confidencialidad | **Alta** si UltraVNC queda activo: el atacante puede ver la pantalla del usuario. |
| Integridad | Media-alta: ejecución de código con las credenciales del usuario e instalación de software. |
| Disponibilidad | Baja: no hay indicios de borrado ni cifrado. |
| Facilidad de explotación | Alta: bastó con que el usuario ejecutara un fichero. |
| Detección | Posible con Sysmon (ejecución desde `Downloads`, doble extensión, ID 2), pero solo si alguien lo revisa o hay alerta. |

Mapeo MITRE ATT&CK (propuesto por mí a partir de la actividad observada):

| Táctica | Técnica |
|---|---|
| Initial Access / Execution | T1204.002 User Execution: Malicious File |
| Defense Evasion | T1036.007 Masquerading: Double File Extension |
| Defense Evasion | T1036.005 Match Legitimate Name or Location (`taskhost.exe`) |
| Defense Evasion | T1070.006 Indicator Removal: Timestomp |
| Defense Evasion | T1218.007 System Binary Proxy Execution: Msiexec |
| Discovery | T1016.001 Internet Connection Discovery |
| Command and Control | T1219 Remote Access Software |

## 10. Mitigación (antes → después)

**Antes:** el usuario puede ejecutar cualquier `.exe` descargado, Windows oculta las extensiones conocidas y no hay alerta ante la instalación de herramientas de control remoto.

**Después:**

1. **Mostrar las extensiones reales** en el Explorador y formar al usuario para desconfiar de adjuntos y enlaces con nombres de documentos.
2. **Restringir la ejecución** de binarios desde `Downloads` y `AppData` (AppLocker o App Control for Business) y exigir reputación o firma digital.
3. **Detectar:** reglas sobre ejecutables con doble extensión, procesos hijos de `explorer.exe` lanzados desde `Downloads`, eventos ID 2 de Sysmon, `msiexec` lanzado por un proceso de usuario y ficheros en `C:\Games\`. Enviar los logs a un SIEM.
4. **Responder:** aislar el equipo, localizar y eliminar `C:\Games\` y la carpeta de `AppData`, rotar las credenciales del usuario y revisar si UltraVNC está en ejecución o programado.

## 11. Lo que he aprendido

- Sysmon permite reconstruir un incidente completo con solo seis IDs de evento.
- Casi todo el análisis consiste en elegir el proceso sospechoso y seguirlo por cada tipo de evento.
- En el ID 2 hay que distinguir la fecha nueva (falsa) de la real: son campos distintos.
- El ruido legítimo (Firefox, `msiexec`, Prefetch) abunda: se descarta fijándose en el padre y en la ruta del proceso.
- Una conexión a un dominio de pruebas como `example.com` suele ser una comprobación de conectividad del malware.

## 12. Nota sobre el uso de IA

La redacción de este documento se ha apoyado en un asistente de IA (Claude) a partir de mis propios análisis del log. Los comandos y sus salidas proceden de mi sesión real; yo los he revisado. Para un informe real habría que verificar cualquier afirmación del asistente contra la fuente (por ejemplo, la documentación de MITRE ATT&CK) y no compartir con la herramienta datos de clientes.

## 13. Referencias

- Hack The Box: [Directrices sobre write-ups](https://help.hackthebox.com/en/articles/5188925-streaming-writeups-walkthrough-guidelines) (solo contenido retirado y Starting Point).
- Microsoft Sysinternals: documentación de Sysmon (eventos ID 1, 2, 3, 5, 11 y 22).
- MITRE ATT&CK: T1204.002, T1036.007, T1036.005, T1070.006, T1218.007, T1016.001, T1219.

> **Aviso:** ejercicio realizado en el laboratorio autorizado de Hack The Box. Las técnicas descritas solo deben usarse sobre sistemas propios o con autorización por escrito del propietario.
